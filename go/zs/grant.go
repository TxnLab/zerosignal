/*
 * Copyright (c) 2026. TxnLab Inc.
 * SPDX-License-Identifier: Apache-2.0
 */

package zs

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"sync"
	"time"

	"github.com/TxnLab/zerosignal/go/escrow"
	"github.com/TxnLab/zerosignal/go/grant"
	"github.com/TxnLab/zerosignal/go/solana"
	"github.com/TxnLab/zerosignal/go/solana/rpc"
	"github.com/TxnLab/zerosignal/go/ticket"
	"github.com/TxnLab/zerosignal/go/wire"
)

// Paying from a spending grant (SPEC.md § 3a "Spending grants"). The payer's
// key is then an agent key the grant's owner listed on it: the grant pays for
// every ticket and takes every refund, the node pays for the open and the
// settle, and the agent holds nothing. The TS twin is sdk/src/grant.ts.

// GrantSpender is optional on a WalletOpener: one that can open its tickets
// from a spending grant. dispatch names the grant on each reserve, and reads it
// to pass over nodes it can't pay. *Wallet and *SolanaWallet implement it.
type GrantSpender interface {
	// GrantID is the grant as a reserve names it, "" for a wallet that pays
	// with its own funds.
	GrantID() string
	// ReadGrant is the grant and this wallet's key on it, each nil when it
	// isn't on chain.
	ReadGrant(ctx context.Context) (*grant.Grant, *grant.Key, error)
}

var (
	_ GrantSpender = (*Wallet)(nil)
	_ GrantSpender = (*SolanaWallet)(nil)
)

// SolanaFeePayer is an account that pays for another key's Solana transaction:
// it is the transaction's fee payer, and signs it beside that key. Signer is
// handed the whole message, so one that lives elsewhere can check what it is
// paying for.
type SolanaFeePayer struct {
	Key    solana.PublicKey
	Signer solana.TransactionSigner
}

// ErrAgentUnfunded is a transaction of the payer's own that was not sent,
// because the payer is an agent key with nothing to pay its fee and no
// Config.FeePayer or SolanaFeePayer to pay it. The ticket is
// left to the node, or to the grant's owner: anyone may refund or lapse one
// past its deadline, and the money returns to the grant.
var ErrAgentUnfunded = errors.New("zs: the agent key holds nothing to pay this transaction's fee")

// parseGrantID reads Config.GrantID as rail spells a grant: its number on
// Algorand, its account's address on Solana.
func parseGrantID(rail ticket.Rail, id string) (algorand uint64, account solana.PublicKey, err error) {
	if rail == ticket.RailSolana {
		if account, err = solana.ParsePublicKey(id); err == nil && account.IsZero() {
			err = errors.New("it is the zero address")
		}
		return 0, account, err
	}
	algorand, err = escrow.ParseGrantID(id)
	return algorand, account, err
}

func (w *Wallet) GrantID() string {
	if w.grantID == 0 {
		return ""
	}
	return strconv.FormatUint(w.grantID, 10)
}

func (w *Wallet) ReadGrant(ctx context.Context) (*grant.Grant, *grant.Key, error) {
	return w.chain.ReadGrant(ctx, w.grantID, w.payerAddr)
}

// canPayFee refuses, before anything is signed, a call an agent has nothing to
// pay for. Only a balance of nothing is refused: an owner may fund the key, and
// one short of a fee fails at algod as any payer's does.
func (w *Wallet) canPayFee(ctx context.Context) error {
	if w.grantID == 0 || w.feePayer != nil {
		return nil
	}
	spendable, err := w.chain.SpendableMicroAlgos(ctx, w.payerAddr)
	if err != nil {
		return err
	}
	if spendable == 0 {
		return ErrAgentUnfunded
	}
	return nil
}

func (w *SolanaWallet) GrantID() string {
	if w.grant.IsZero() {
		return ""
	}
	return w.grant.String()
}

func (w *SolanaWallet) ReadGrant(ctx context.Context) (*grant.Grant, *grant.Key, error) {
	return rpc.ReadGrant(ctx, w.rpc, w.deployment, w.grant, w.payer, rentCommitment)
}

// canPayFee is Wallet.canPayFee.
func (w *SolanaWallet) canPayFee(ctx context.Context) error {
	if w.grant.IsZero() || w.feePayer != nil {
		return nil
	}
	lamports, err := w.rpc.GetBalance(ctx, w.payer, rentCommitment)
	if err != nil {
		return err
	}
	if lamports == 0 {
		return ErrAgentUnfunded
	}
	return nil
}

const (
	// grantMaxAge is how long a read of the grant steers requests. A stale one
	// costs a round trip to a node that refuses, or passes over an operator
	// approved since, for no longer than this.
	grantMaxAge = 30 * time.Second
	// grantReadTimeout bounds the read, which a request waits for.
	grantReadTimeout = 5 * time.Second
	// grantListTimeout bounds it for a catalog, whose readers give up sooner: a
	// CLI allows the whole answer 5 s.
	grantListTimeout = 2 * time.Second
	// grantListRetry is how long a catalog goes without a read after one
	// failed, so that a page of them, or the several reads of one, wait once.
	grantListRetry = 10 * time.Second
)

// grantPayer is the grant a Client's wallet pays from, as last read.
type grantPayer struct {
	wallet GrantSpender
	now    func() time.Time
	log    *slog.Logger

	mu    sync.Mutex
	grant *grant.Grant
	key   *grant.Key
	at    time.Time // zero: not read, or forgotten
	// known is whether grant and key were ever read, which forget leaves: a
	// catalog still goes by them while the chain can't be read.
	known bool
	// listFailed is when a catalog's read last failed.
	listFailed time.Time
}

// newGrantPayer is w's grant, nil when w pays with its own funds.
func newGrantPayer(w WalletOpener, now func() time.Time, log *slog.Logger) *grantPayer {
	g, ok := w.(GrantSpender)
	if !ok || g.GrantID() == "" {
		return nil
	}
	return &grantPayer{wallet: g, now: now, log: log}
}

// id is the grant as a reserve names it, "" for none.
func (p *grantPayer) id() string {
	if p == nil {
		return ""
	}
	return p.wallet.GrantID()
}

// standing is the grant, and why it may not be used at all if it may not. A
// refusal is always from a fresh read, so an owner's fix takes effect at once.
// A failed read gives a nil grant and no refusal: each node reads the grant for
// itself, and the contract decides.
func (p *grantPayer) standing(ctx context.Context) (*grant.Grant, grant.Reason) {
	now := p.now()
	p.mu.Lock()
	g, k, at := p.grant, p.key, p.at
	p.mu.Unlock()
	if !at.IsZero() && now.Sub(at) < grantMaxAge && grant.CheckStanding(g, k, uint64(now.Unix())) == grant.Allowed {
		return g, grant.Allowed
	}
	g, k, ok := p.read(ctx, now)
	if !ok {
		return nil, grant.Allowed
	}
	return g, grant.CheckStanding(g, k, uint64(now.Unix()))
}

// listed is the grant a catalog lists for, and whether it is gone, when it pays
// for nothing. Unlike standing it goes by a recent read whatever that read says,
// since a listing refuses nobody, and by the last one while the chain can't be
// read: a tool's config written from a wider list would keep models the grant
// can't pay for. A nil grant that isn't gone was never read.
func (p *grantPayer) listed(ctx context.Context) (g *grant.Grant, gone bool) {
	now := p.now()
	p.mu.Lock()
	fresh := !p.at.IsZero() && now.Sub(p.at) < grantMaxAge
	waiting := !p.listFailed.IsZero() && now.Sub(p.listFailed) < grantListRetry
	p.mu.Unlock()
	if !fresh && !waiting {
		bound, cancel := context.WithTimeout(ctx, grantListTimeout)
		defer cancel()
		if _, _, err := p.fetch(bound, now); err != nil && ctx.Err() == nil {
			p.log.Warn("spending grant could not be read; listing models by its last read",
				slog.String("grant", p.id()), slog.Any("err", err))
			p.mu.Lock()
			p.listFailed = p.now()
			p.mu.Unlock()
		}
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.grant, p.known && p.grant == nil
}

// recheck reads the grant again after a node gave a reason every node would,
// and returns why it pays for no ticket at all. Allowed when it would pay for
// one, or can't be read: on one node's word alone that node could end every
// turn, as could one whose own read of the grant is behind.
func (p *grantPayer) recheck(ctx context.Context) grant.Reason {
	p.forget()
	now := p.now()
	g, k, ok := p.read(ctx, now)
	if !ok {
		return grant.Allowed
	}
	return grant.CheckAnyTicket(g, k, uint64(now.Unix()))
}

// read is fetch for a request, which goes on without the grant when it can't be
// read: ok is false then.
func (p *grantPayer) read(ctx context.Context, now time.Time) (g *grant.Grant, k *grant.Key, ok bool) {
	g, k, err := p.fetch(ctx, now)
	if err != nil && ctx.Err() == nil {
		p.log.Warn("spending grant could not be read; leaving it to the nodes",
			slog.String("grant", p.id()), slog.Any("err", err))
	}
	return g, k, err == nil
}

// fetch reads the grant and keeps what it read as of now.
func (p *grantPayer) fetch(ctx context.Context, now time.Time) (*grant.Grant, *grant.Key, error) {
	ctx, cancel := context.WithTimeout(ctx, grantReadTimeout)
	defer cancel()
	g, k, err := p.wallet.ReadGrant(ctx)
	if err != nil {
		return nil, nil, err
	}
	p.mu.Lock()
	p.grant, p.key, p.at, p.known = g, k, now, true
	p.listFailed = time.Time{}
	p.mu.Unlock()
	return g, k, nil
}

// forget drops the last read: a node's answer says it is out of date, or it
// ended a turn, and the owner may be about to change what it says.
func (p *grantPayer) forget() {
	if p == nil {
		return
	}
	p.mu.Lock()
	p.at = time.Time{}
	p.mu.Unlock()
}

// grantTurn is what one request's candidates came to under its grant. It is the
// zero value, and does nothing, for a payer with its own funds.
type grantTurn struct {
	id string
	// grant is the last read of it, nil when it could not be read.
	grant *grant.Grant
	// unsupported is a node that opens no ticket from any grant, by its version
	// or its own word. skipped is the first reason a node was passed over for
	// unasked, and refused the one a node gave (see refuse).
	unsupported      bool
	skipped, refused grant.Reason
}

// refuse records a node's refusal, Allowed from one that opens no ticket from
// any grant. The first one stands, except that a reason every node would give
// yields to one about a node's price: the payer's own read contradicted it.
func (t *grantTurn) refuse(r grant.Reason) {
	switch {
	case r == grant.Allowed:
		t.unsupported = true
	case t.refused == grant.Allowed, t.refused.EveryNode() && !r.EveryNode():
		t.refused = r
	}
}

// passOver reports whether op can't serve model from the grant, and records
// why.
func (t *grantTurn) passOver(rail ticket.Rail, op Operator, model string) bool {
	if t.id == "" {
		return false
	}
	r, unsupported := grantBars(rail, op, model, t.grant)
	switch {
	case unsupported:
		t.unsupported = true
	case r == grant.Allowed:
		return false
	case t.skipped == grant.Allowed:
		t.skipped = r
	}
	return true
}

// grantBars is why g, nil when it could not be read, can't pay op for model:
// unsupported from a node that opens no ticket from any grant, else the reason,
// and Allowed when nothing bars it. It decides only what no ticket is needed
// for; the limits are the node's to check, at its price. Routing passes over the
// nodes it bars, and the catalog leaves them out.
func grantBars(rail ticket.Rail, op Operator, model string, g *grant.Grant) (r grant.Reason, unsupported bool) {
	capacity, ok := op.ModelCapacities[model]
	free := ok && capacity.pricesNothing()
	switch {
	case !wire.OpensFromGrants(op.ProtoVersion):
		return grant.Allowed, true
	// It opens no ticket, so neither the approval nor the price is needed.
	case free && rail == ticket.RailSolana:
		return grant.Allowed, false
	case g != nil && !g.ApprovesOperator(op.ID):
		return grant.ReasonOperatorNotApproved, false
	case free:
		return grant.ReasonFreeTicket, false
	}
	return grant.Allowed, false
}

// failure is the error of a request no candidate served because of the grant,
// nil when the grant kept none of them from it. A node's own refusal says the
// most, since it was given at a price.
func (t *grantTurn) failure(model string) *Error {
	switch {
	case t.refused != grant.Allowed:
		return grantError(t.id, model, t.refused)
	case t.skipped != grant.Allowed:
		return grantError(t.id, model, t.skipped)
	case t.unsupported:
		return newError("no_grant_capacity", fmt.Sprintf(
			"no operator that serves %s takes a spending grant yet: its node must run protocol %s or later, started after the escrow gained grants",
			model, wire.GrantsMinVersion))
	}
	return nil
}

// grantBusyRetryAfter is the wait advised when the grant or the key has every
// ticket it may have open. One frees as soon as a turn in flight settles, as a
// slot of a payer's own pool does (poolExhaustedError).
const grantBusyRetryAfter = 2 * time.Second

// grantError is the error a grant's refusal ends a request with. Its words are
// the SDK's, not the node's: only the reason is the node's to say.
func grantError(id, model string, r grant.Reason) *Error {
	e := &Error{
		Kind: errorKinds[string(r)], Code: string(r),
		Message: fmt.Sprintf("spending grant %s won't pay for %s: %s", id, model, r.Text()),
	}
	if e.Kind == KindBusy {
		e.RetryAfter = grantBusyRetryAfter
	}
	return e
}
