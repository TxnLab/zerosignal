/*
 * Copyright (c) 2026. TxnLab Inc.
 * SPDX-License-Identifier: Apache-2.0
 */

package solanastub

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"math"
	"net/http"
	"time"

	"github.com/TxnLab/zerosignal/go/grant"
	"github.com/TxnLab/zerosignal/go/solana"
	"github.com/TxnLab/zerosignal/go/solana/rpc"
	"github.com/TxnLab/zerosignal/go/solana/zsescrow"
)

// Grant is a spending grant a run made for one agent key, with its owner's
// key.
type Grant struct {
	Account solana.PublicKey
	Agent   solana.PublicKey
	owner   ed25519.PrivateKey
}

// GrantOptions is what a grant holds and allows; the zero value holds
// PayerUSDC and limits nothing.
type GrantOptions struct {
	USDC uint64
	// MaxPerTicket is the most one of the agent's tickets may lock.
	MaxPerTicket uint64
}

const (
	// grantSlots is how many tickets' rent a grant holds. A scenario opens
	// one or two.
	grantSlots = 4
	// ownerSOL pays a grant's rent, its key's, its slots' and the owner's
	// fees.
	ownerSOL = 50_000_000
	// anchorFallbackNotFound is Anchor's InstructionFallbackNotFound: the
	// program has no such instruction.
	anchorFallbackNotFound = 101
)

// ErrNoGrants is NewGrant on a cluster whose program was deployed before
// spending grants.
var ErrNoGrants = errors.New("solanastub: this cluster's program has no spending grants")

// IsNoGrants is whether err, from sending a grant instruction, is a program
// without them refusing it.
func IsNoGrants(err error) bool {
	rpcErr, ok := errors.AsType[*rpc.Error](err)
	if !ok {
		return false
	}
	code, ok := rpc.TxCustomError(rpcErr.TxErr())
	return ok && code == anchorFallbackNotFound
}

// NewGrant makes a grant under an owner of its own, with agent's key on it.
// agent gets nothing: it has no account on chain before or after.
func (s *Stub) NewGrant(ctx context.Context, agent solana.PublicKey, o GrantOptions) (*Grant, error) {
	ch, d := s.Chain, s.Chain.Deployment
	owner := newKey()
	ownerKey := PublicKey(owner)
	g := &Grant{Account: d.Grant(ownerKey, 1), Agent: agent, owner: owner}
	if o.USDC == 0 {
		o.USDC = PayerUSDC
	}
	if o.MaxPerTicket == 0 {
		o.MaxPerTicket = math.MaxUint64
	}
	ticketRent, err := ch.RPC.GetMinimumBalanceForRentExemption(ctx, zsescrow.TicketSize, rpc.Confirmed)
	if err != nil {
		return nil, err
	}
	if err := ch.FundSOL(ctx, s.Funding, ownerKey, ownerSOL); err != nil {
		return nil, err
	}
	expires := time.Now().Add(time.Hour).Unix()
	_, err = ch.Send(ctx, []solana.Instruction{
		d.CreateGrant(ownerKey, 1, zsescrow.GrantTerms{ExpiresAt: expires, DailyLimit: math.MaxUint64}),
		d.AddGrantKey(ownerKey, g.Account, agent, zsescrow.GrantKeyLimits{
			ExpiresAt: expires, MaxPerTicket: o.MaxPerTicket, DailyLimit: math.MaxUint64, TotalLimit: math.MaxUint64, MaxOpenTickets: grantSlots,
		}),
		solana.SystemTransfer(ownerKey, g.Account, grantSlots*ticketRent),
	}, owner)
	if IsNoGrants(err) {
		return nil, errors.Join(ErrNoGrants, ch.returnTo(ctx, s.Funding, owner))
	}
	if err != nil {
		return nil, fmt.Errorf("solanastub: create grant: %w", err)
	}
	return g, ch.FundUSDC(ctx, s.Funding, g.Account, o.USDC)
}

// CloseGrant closes g and hands what it and its owner held back to a run's
// funder. A grant with a ticket still open can't close, which leaves its funds
// behind, as a payer's rent pool does. It does nothing for a run that mints.
func (s *Stub) CloseGrant(ctx context.Context, g *Grant) error {
	if s.Funding.Funder == nil {
		return nil
	}
	d, owner := s.Chain.Deployment, PublicKey(g.owner)
	_, err := s.Chain.Send(ctx, []solana.Instruction{
		solana.CreateAssociatedTokenAccountIdempotent(owner, owner, d.Mint),
		d.DeleteGrantKey(owner, g.Account, g.Agent),
		d.CloseGrant(owner, g.Account),
	}, g.owner)
	if err != nil {
		return fmt.Errorf("solanastub: close grant %s: %w", g.Account, err)
	}
	return s.Chain.returnTo(ctx, s.Funding, g.owner)
}

func (ch *Chain) returnTo(ctx context.Context, f Funding, owner ed25519.PrivateKey) error {
	if f.Funder == nil {
		return nil
	}
	return ch.ReturnFunds(ctx, f, owner)
}

// checkGrant answers a reserve whose grant would not pay for t, as a node
// does, and reports whether it would. A free ticket opens nothing, so only the
// grant's and the key's standing count.
func (n *Node) checkGrant(ctx context.Context, w http.ResponseWriter, account, agent solana.PublicKey, t grant.Ticket) bool {
	g, k, err := rpc.ReadGrant(ctx, n.chain.RPC, n.chain.Deployment, account, agent, rpc.Confirmed)
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "grant_unavailable", err.Error())
		return false
	}
	now := uint64(time.Now().Unix())
	reason := grant.CheckStanding(g, k, now)
	if t.MaxPrice > 0 {
		reason = grant.Check(g, k, t, now)
	}
	if reason != grant.Allowed {
		writeError(w, http.StatusForbidden, string(reason), reason.Text())
		return false
	}
	return true
}
