/*
 * Copyright (c) 2026. TxnLab Inc.
 * SPDX-License-Identifier: Apache-2.0
 */

package zs

import (
	"cmp"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"time"

	"github.com/algorand/go-algorand-sdk/v2/transaction"
	"github.com/algorand/go-algorand-sdk/v2/types"

	"github.com/TxnLab/zerosignal/go/escrow"
	"github.com/TxnLab/zerosignal/go/grant"
	"github.com/TxnLab/zerosignal/go/settle"
)

// The owner's side of a spending grant (SPEC.md § 3a "The owner's calls"):
// creating and funding it, the agent keys on it and their limits, and getting
// the money back. The TS twin is sdk/src/grant-owner.ts.

// OwnedGrant is a grant as its owner sees it.
type OwnedGrant struct {
	// ID names it as Config.GrantID does.
	ID    string
	Owner string
	grant.Grant
	OpenTickets uint64
	// FreeDeposit is the ticket-storage deposit no open ticket holds, which
	// the owner can withdraw: µALGO on Algorand, lamports on Solana.
	FreeDeposit uint64
	// Keys are the agent keys on it, ordered by address.
	Keys []OwnedGrantKey
}

// OwnedGrantKey is an agent key on a grant.
type OwnedGrantKey struct {
	Agent string
	grant.Key
}

// Key is agent's key on the grant, nil when it has none.
func (g *OwnedGrant) Key(agent string) *OwnedGrantKey {
	for i := range g.Keys {
		if g.Keys[i].Agent == agent {
			return &g.Keys[i]
		}
	}
	return nil
}

// GrantCosts is what a grant's storage costs, in µALGO or lamports. Each is
// returned: the ticket's when the ticket ends, the key's when it is deleted, and
// the grant's when it closes.
type GrantCosts struct {
	Grant, Key, Ticket uint64
}

// GrantTicket is a live ticket opened from a grant, as Tickets lists it.
// EndTicket takes only one that Tickets returned.
type GrantTicket struct {
	ID                 string // base64, as everywhere off chain
	Agent              string
	OperatorID, NodeID uint64
	MaxPrice           uint64
	Deadline           time.Time
	// Verdict is what the contract allows on it now. EndTicket acts on
	// VerdictRefund and VerdictLapse.
	Verdict settle.Verdict

	box     *escrow.TicketBox
	account *SolanaPayerTicket
}

// Refusals of an owner's call, made before anything is signed, but for
// ErrGrantHasTickets, which can be the chain's.
var (
	ErrGrantNotFound = errors.New("zs: no such spending grant")
	ErrNotGrantOwner = errors.New("zs: the spending grant belongs to another account")
	// ErrGrantHasTickets is a close, or a key's deletion, while a ticket it
	// opened is live, on either rail. EndTicket ends one past its deadline.
	ErrGrantHasTickets = escrow.ErrGrantHasTickets
	// ErrNoOwnerKey is a call that needs a signature on a GrantOwner built
	// without a signer.
	ErrNoOwnerKey = errors.New("zs: the grant owner has no signer")
)

// GrantOwner manages the spending grants one account owns, on either rail.
// NewGrantOwner and NewSolanaGrantOwner build one; without a signer it only
// reads. Its calls wait for the chain to confirm them, and it is safe for
// concurrent use, but two calls on one grant at once can each act on what the
// other is changing.
type GrantOwner struct {
	chain grantOwnerChain
	now   func() time.Time
}

// grantOwnerChain is what each rail does. GrantOwner has read the grant and
// checked the call before it asks for one.
type grantOwnerChain interface {
	owner() string
	canSign() bool
	costs(ctx context.Context) (GrantCosts, error)
	list(ctx context.Context) ([]OwnedGrant, error)
	// read returns nil for a grant that isn't on chain.
	read(ctx context.Context, id string) (*OwnedGrant, error)
	checkAgent(agent string) error

	create(ctx context.Context, t grant.Terms, usdc, deposit uint64) (id, txid string, err error)
	fund(ctx context.Context, id string, usdc, deposit uint64) (string, error)
	update(ctx context.Context, id string, t grant.Terms) (string, error)
	withdraw(ctx context.Context, id string, usdc, deposit uint64) (string, error)
	revoke(ctx context.Context, id string) (string, error)
	// close deletes the keys of agents, at most GrantCloseKeys, and the grant,
	// all or none of them.
	close(ctx context.Context, id string, agents []string) (string, error)
	addKey(ctx context.Context, id, agent string, l grant.Limits) (string, error)
	updateKey(ctx context.Context, id, agent string, l grant.Limits) (string, error)
	revokeKey(ctx context.Context, id, agent string) (string, error)
	deleteKey(ctx context.Context, id, agent string) (string, error)

	// tickets are the grant's live tickets, judged at now.
	tickets(ctx context.Context, id string, now time.Time) ([]GrantTicket, error)
	end(ctx context.Context, t GrantTicket) (string, error)
}

// Owner is the account that owns the grants, signs and pays for each call, and
// takes every withdrawal.
func (o *GrantOwner) Owner() string { return o.chain.owner() }

// Costs reads what a grant's storage costs now.
func (o *GrantOwner) Costs(ctx context.Context) (GrantCosts, error) { return o.chain.costs(ctx) }

// Grants lists every grant the owner holds, revoked ones included.
func (o *GrantOwner) Grants(ctx context.Context) ([]OwnedGrant, error) { return o.chain.list(ctx) }

// Grant reads one grant and its keys. It must be the owner's: ErrGrantNotFound
// and ErrNotGrantOwner say it isn't.
func (o *GrantOwner) Grant(ctx context.Context, id string) (*OwnedGrant, error) {
	g, err := o.chain.read(ctx, id)
	switch {
	case err != nil:
		return nil, err
	case g == nil:
		return nil, fmt.Errorf("%w: %s", ErrGrantNotFound, id)
	case g.Owner != o.chain.owner():
		return nil, fmt.Errorf("%w: %s is %s's", ErrNotGrantOwner, id, g.Owner)
	}
	return g, nil
}

// Create makes a grant holding usdc, with a ticket-storage deposit of deposit
// (Costs.Ticket for each ticket open at once), and returns its id. It has no
// agent keys yet: AddKey lists one.
func (o *GrantOwner) Create(ctx context.Context, t grant.Terms, usdc, deposit uint64) (id, txid string, err error) {
	if err := o.checkTerms(t); err != nil {
		return "", "", err
	}
	return o.chain.create(ctx, t, usdc, deposit)
}

// Fund adds usdc to a grant's balance and deposit to its ticket storage.
func (o *GrantOwner) Fund(ctx context.Context, id string, usdc, deposit uint64) (string, error) {
	if usdc == 0 && deposit == 0 {
		return "", errors.New("zs: fund a spending grant with nothing")
	}
	g, err := o.toChange(ctx, id)
	if err != nil {
		return "", err
	}
	if !g.Active {
		return "", errRevokedGrant(id)
	}
	return o.chain.fund(ctx, id, usdc, deposit)
}

// Update replaces an active grant's terms. What today's tickets spent still
// counts.
func (o *GrantOwner) Update(ctx context.Context, id string, t grant.Terms) (string, error) {
	if err := o.checkTerms(t); err != nil {
		return "", err
	}
	g, err := o.toChange(ctx, id)
	if err != nil {
		return "", err
	}
	if !g.Active {
		return "", errRevokedGrant(id)
	}
	return o.chain.update(ctx, id, t)
}

// Withdraw sends the owner usdc of the grant's balance and deposit of its free
// ticket storage, whether or not the grant is revoked.
func (o *GrantOwner) Withdraw(ctx context.Context, id string, usdc, deposit uint64) (string, error) {
	if usdc == 0 && deposit == 0 {
		return "", errors.New("zs: withdraw nothing from a spending grant")
	}
	g, err := o.toChange(ctx, id)
	switch {
	case err != nil:
		return "", err
	case usdc > g.Balance:
		return "", fmt.Errorf("zs: spending grant %s holds %d micro-USDC outside its open tickets, not %d", id, g.Balance, usdc)
	case deposit > g.FreeDeposit:
		return "", fmt.Errorf("zs: spending grant %s has %d of its deposit free of open tickets, not %d", id, g.FreeDeposit, deposit)
	}
	return o.chain.withdraw(ctx, id, usdc, deposit)
}

// Revoke stops new tickets from a grant for good. It moves no money: Withdraw
// takes the balance back at once, and Close the rest when its tickets have
// ended. Revoking a revoked grant does nothing and returns no transaction.
func (o *GrantOwner) Revoke(ctx context.Context, id string) (string, error) {
	g, err := o.toChange(ctx, id)
	if err != nil || !g.Active {
		return "", err
	}
	return o.chain.revoke(ctx, id)
}

// GrantCloseKeys is how many keys the transaction that closes a grant can delete
// with it. An Algorand group holds 16 transactions, and the close is one. A
// Solana transaction has room for as many.
const GrantCloseKeys = 15

// Close deletes a grant and its keys, and sends the owner all they held.
// ErrGrantHasTickets when a ticket is still open. It is one transaction, or one
// group of them, so a close that is refused changes nothing: a grant that was
// active still is. Only a grant with more than GrantCloseKeys keys takes
// several: it is revoked first, the keys over that number are deleted one by
// one, and a Close that failed partway can be called again.
func (o *GrantOwner) Close(ctx context.Context, id string) (string, error) {
	g, err := o.toClose(ctx, id)
	if err != nil {
		return "", err
	}
	// A key could open a ticket between the calls, which would stop the close
	// with some of the keys gone.
	if g.Active && len(g.Keys) > GrantCloseKeys {
		if txid, err := o.chain.revoke(ctx, id); err != nil {
			return txid, err
		}
		if g, err = o.toClose(ctx, id); err != nil {
			return "", err
		}
	}
	agents := make([]string, len(g.Keys))
	for i, k := range g.Keys {
		agents[i] = k.Agent
	}
	for ; len(agents) > GrantCloseKeys; agents = agents[1:] {
		if txid, err := o.chain.deleteKey(ctx, id, agents[0]); err != nil {
			return txid, err
		}
	}
	return o.chain.close(ctx, id, agents)
}

// toClose is the owner's grant, with no ticket open.
func (o *GrantOwner) toClose(ctx context.Context, id string) (*OwnedGrant, error) {
	g, err := o.toChange(ctx, id)
	if err == nil && g.OpenTickets > 0 {
		return nil, fmt.Errorf("%w: %d on spending grant %s", ErrGrantHasTickets, g.OpenTickets, id)
	}
	return g, err
}

// AddKey lists agent on an active grant with limits of its own.
func (o *GrantOwner) AddKey(ctx context.Context, id, agent string, l grant.Limits) (string, error) {
	if err := o.checkLimits(l); err != nil {
		return "", err
	}
	if err := o.chain.checkAgent(agent); err != nil {
		return "", fmt.Errorf("zs: agent address: %w", err)
	}
	g, err := o.toChange(ctx, id)
	switch {
	case err != nil:
		return "", err
	case !g.Active:
		return "", errRevokedGrant(id)
	case g.Key(agent) != nil:
		return "", fmt.Errorf("zs: spending grant %s already has agent key %s", id, agent)
	}
	return o.chain.addKey(ctx, id, agent, l)
}

// UpdateKey replaces an active key's limits. What it has spent still counts, so
// a total limit under that stops it.
func (o *GrantOwner) UpdateKey(ctx context.Context, id, agent string, l grant.Limits) (string, error) {
	if err := o.checkLimits(l); err != nil {
		return "", err
	}
	k, err := o.keyToChange(ctx, id, agent)
	if err != nil {
		return "", err
	}
	if !k.Active {
		return "", fmt.Errorf("zs: agent key %s is revoked; delete it and add it again to use it", agent)
	}
	return o.chain.updateKey(ctx, id, agent, l)
}

// RevokeKey stops a key opening tickets. Revoking a revoked key does nothing
// and returns no transaction.
func (o *GrantOwner) RevokeKey(ctx context.Context, id, agent string) (string, error) {
	k, err := o.keyToChange(ctx, id, agent)
	if err != nil || !k.Active {
		return "", err
	}
	return o.chain.revokeKey(ctx, id, agent)
}

// DeleteKey removes a key and returns its storage to the owner.
// ErrGrantHasTickets while a ticket it opened is live.
func (o *GrantOwner) DeleteKey(ctx context.Context, id, agent string) (string, error) {
	k, err := o.keyToChange(ctx, id, agent)
	if err != nil {
		return "", err
	}
	if k.OpenTickets > 0 {
		return "", fmt.Errorf("%w: %d of agent key %s", ErrGrantHasTickets, k.OpenTickets, agent)
	}
	return o.chain.deleteKey(ctx, id, agent)
}

// Tickets lists a grant's live tickets, the soonest deadline first.
func (o *GrantOwner) Tickets(ctx context.Context, id string) ([]GrantTicket, error) {
	if _, err := o.Grant(ctx, id); err != nil {
		return nil, err
	}
	// The deadline is padded as the reconciler's is: the contract reads the
	// chain's clock.
	out, err := o.chain.tickets(ctx, id, o.now().Add(-reconcileSkew))
	if err != nil {
		return nil, err
	}
	slices.SortFunc(out, func(a, b GrantTicket) int {
		return cmp.Or(a.Deadline.Compare(b.Deadline), cmp.Compare(a.ID, b.ID))
	})
	return out, nil
}

// EndTicket ends a ticket past its deadline with the call its Verdict names,
// which anyone may send: a refund of one the node never claimed, or the lapse
// that pays its claim. The rest of its price and its storage return to the
// grant. The agent can't always do this itself, since it may hold nothing to
// pay the fee.
func (o *GrantOwner) EndTicket(ctx context.Context, t GrantTicket) (string, error) {
	if !o.chain.canSign() {
		return "", ErrNoOwnerKey
	}
	if t.Verdict != settle.VerdictRefund && t.Verdict != settle.VerdictLapse {
		return "", fmt.Errorf("zs: nothing can end ticket %s now (%s)", t.ID, t.Verdict)
	}
	return o.chain.end(ctx, t)
}

// errTicketNotListed is a GrantTicket a host rebuilt, from JSON say, which lacks
// what its ending names.
func errTicketNotListed(t GrantTicket) error {
	return fmt.Errorf("zs: ticket %s didn't come from Tickets, which reads what ending it needs", t.ID)
}

func errRevokedGrant(id string) error {
	return fmt.Errorf("zs: spending grant %s is revoked, which is for good", id)
}

// toChange is the owner's grant, for a call that signs.
func (o *GrantOwner) toChange(ctx context.Context, id string) (*OwnedGrant, error) {
	if !o.chain.canSign() {
		return nil, ErrNoOwnerKey
	}
	return o.Grant(ctx, id)
}

func (o *GrantOwner) keyToChange(ctx context.Context, id, agent string) (*OwnedGrantKey, error) {
	g, err := o.toChange(ctx, id)
	if err != nil {
		return nil, err
	}
	k := g.Key(agent)
	if k == nil {
		return nil, fmt.Errorf("zs: spending grant %s has no agent key %s", id, agent)
	}
	return k, nil
}

func (o *GrantOwner) checkTerms(t grant.Terms) error {
	switch {
	case !o.chain.canSign():
		return ErrNoOwnerKey
	case t.DailyLimit == 0:
		return errors.New("zs: a spending grant's daily limit can't be 0; the largest uint64 is no limit")
	}
	return o.checkExpiry("spending grant", t.ExpiresAt)
}

func (o *GrantOwner) checkLimits(l grant.Limits) error {
	if l.MaxPerTicket == 0 || l.DailyLimit == 0 || l.TotalLimit == 0 || l.MaxOpenTickets == 0 {
		return errors.New("zs: an agent key's limits can't be 0; the largest uint64 is no limit")
	}
	return o.checkExpiry("agent key", l.ExpiresAt)
}

// checkExpiry refuses an expiry already past. The contract takes one in most of
// these calls, but revoking is the way to stop a grant or a key, and an expiry
// that never worked is a mistaken one.
func (o *GrantOwner) checkExpiry(what string, at uint64) error {
	if now := o.now(); at <= uint64(now.Unix()) {
		return fmt.Errorf("zs: the %s's expiry, %s, has passed", what, time.Unix(int64(at), 0).UTC().Format(time.RFC3339))
	}
	return nil
}

// NewGrantOwner manages owner's grants through chain, whose config must be
// loaded (escrow.Client.RefreshConfig). A nil signer only reads.
func NewGrantOwner(chain *escrow.Client, owner string, signer transaction.TransactionSigner) (*GrantOwner, error) {
	if _, err := types.DecodeAddress(owner); err != nil {
		return nil, fmt.Errorf("zs: grant owner: %w", err)
	}
	if !chain.HasGrants {
		return nil, escrow.ErrNoGrants
	}
	return &GrantOwner{chain: &algorandGrantOwner{chain, owner, signer}, now: time.Now}, nil
}

type algorandGrantOwner struct {
	c      *escrow.Client
	addr   string
	signer transaction.TransactionSigner
}

func (a *algorandGrantOwner) owner() string { return a.addr }
func (a *algorandGrantOwner) canSign() bool { return a.signer != nil }

func (a *algorandGrantOwner) costs(context.Context) (GrantCosts, error) {
	return GrantCosts{Grant: escrow.GrantMbr, Key: escrow.GrantKeyMbr, Ticket: a.c.TicketMbr}, nil
}

func (a *algorandGrantOwner) checkAgent(agent string) error {
	_, err := types.DecodeAddress(agent)
	return err
}

func (a *algorandGrantOwner) list(ctx context.Context) ([]OwnedGrant, error) {
	recs, err := a.c.FetchGrants(ctx, a.addr)
	if err != nil {
		return nil, err
	}
	out := make([]OwnedGrant, len(recs))
	for i := range recs {
		if out[i], err = a.view(ctx, &recs[i]); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func (a *algorandGrantOwner) read(ctx context.Context, id string) (*OwnedGrant, error) {
	n, err := escrow.ParseGrantID(id)
	if err != nil {
		return nil, err
	}
	rec, err := escrow.ReadGrantBox(ctx, a.c.AppID, n, a.c.Algod)
	if err != nil || rec == nil {
		return nil, err
	}
	g, err := a.view(ctx, rec)
	return &g, err
}

func (a *algorandGrantOwner) view(ctx context.Context, rec *escrow.GrantRecord) (OwnedGrant, error) {
	keys, err := a.c.FetchGrantKeys(ctx, rec.ID)
	if err != nil {
		return OwnedGrant{}, err
	}
	held := rec.OpenTickets * a.c.TicketMbr
	g := OwnedGrant{
		ID: strconv.FormatUint(rec.ID, 10), Owner: rec.OwnerAddr, Grant: *rec.View(a.c.TicketMbr),
		OpenTickets: rec.OpenTickets, FreeDeposit: rec.AlgoBalance - min(rec.AlgoBalance, held),
	}
	for i := range keys {
		g.Keys = append(g.Keys, OwnedGrantKey{Agent: keys[i].AgentAddr, Key: *keys[i].View()})
	}
	sortGrantKeys(g.Keys)
	return g, nil
}

func sortGrantKeys(keys []OwnedGrantKey) {
	slices.SortFunc(keys, func(a, b OwnedGrantKey) int { return cmp.Compare(a.Agent, b.Agent) })
}

func (a *algorandGrantOwner) create(ctx context.Context, t grant.Terms, usdc, deposit uint64) (string, string, error) {
	id, txid, err := a.c.CreateGrant(ctx, t, usdc, deposit, a.signer, a.addr)
	if err != nil {
		return "", txid, err
	}
	return strconv.FormatUint(id, 10), txid, nil
}

// grantNumber reads an id that read has already accepted.
func grantNumber(id string) uint64 {
	n, _ := escrow.ParseGrantID(id)
	return n
}

// agentKey reads an address checkAgent or the chain has already vouched for.
func agentKey(agent string) types.Address {
	a, _ := types.DecodeAddress(agent)
	return a
}

func (a *algorandGrantOwner) fund(ctx context.Context, id string, usdc, deposit uint64) (string, error) {
	return a.c.FundGrant(ctx, grantNumber(id), usdc, deposit, a.signer, a.addr)
}

func (a *algorandGrantOwner) update(ctx context.Context, id string, t grant.Terms) (string, error) {
	return a.c.UpdateGrant(ctx, grantNumber(id), t, a.signer, a.addr)
}

func (a *algorandGrantOwner) withdraw(ctx context.Context, id string, usdc, deposit uint64) (string, error) {
	return a.c.WithdrawGrant(ctx, grantNumber(id), usdc, deposit, a.signer, a.addr)
}

func (a *algorandGrantOwner) revoke(ctx context.Context, id string) (string, error) {
	return a.c.RevokeGrant(ctx, grantNumber(id), a.signer, a.addr)
}

func (a *algorandGrantOwner) close(ctx context.Context, id string, agents []string) (string, error) {
	keys := make([]types.Address, len(agents))
	for i, agent := range agents {
		keys[i] = agentKey(agent)
	}
	return a.c.CloseGrant(ctx, grantNumber(id), keys, a.signer, a.addr)
}

func (a *algorandGrantOwner) addKey(ctx context.Context, id, agent string, l grant.Limits) (string, error) {
	return a.c.AddGrantKey(ctx, grantNumber(id), agentKey(agent), l, a.signer, a.addr)
}

func (a *algorandGrantOwner) updateKey(ctx context.Context, id, agent string, l grant.Limits) (string, error) {
	return a.c.UpdateGrantKey(ctx, grantNumber(id), agentKey(agent), l, a.signer, a.addr)
}

func (a *algorandGrantOwner) revokeKey(ctx context.Context, id, agent string) (string, error) {
	return a.c.RevokeGrantKey(ctx, grantNumber(id), agentKey(agent), a.signer, a.addr)
}

func (a *algorandGrantOwner) deleteKey(ctx context.Context, id, agent string) (string, error) {
	return a.c.DeleteGrantKey(ctx, grantNumber(id), agentKey(agent), a.signer, a.addr)
}

func (a *algorandGrantOwner) tickets(ctx context.Context, id string, now time.Time) ([]GrantTicket, error) {
	fetched, err := a.c.FetchAllTickets(ctx)
	if err != nil {
		return nil, err
	}
	n := grantNumber(id)
	var out []GrantTicket
	for i := range fetched.Tickets {
		b := &fetched.Tickets[i]
		if b.Record.GrantID != n {
			continue
		}
		out = append(out, GrantTicket{
			ID: base64.StdEncoding.EncodeToString(b.IDRaw), Agent: b.Record.PayerAddr,
			OperatorID: b.Record.OperatorID, NodeID: b.Record.NodeID, MaxPrice: b.Record.MaxPrice,
			Deadline: b.Record.SettlementDeadline(), Verdict: escrow.Classify(&b.Record, now), box: b,
		})
	}
	return out, nil
}

func (a *algorandGrantOwner) end(ctx context.Context, t GrantTicket) (string, error) {
	if t.box == nil {
		return "", errTicketNotListed(t)
	}
	return a.c.EndGrantTicket(ctx, t.box, t.Verdict == settle.VerdictLapse, a.signer, a.addr)
}
