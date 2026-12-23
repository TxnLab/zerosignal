/*
 * Copyright (c) 2026. TxnLab Inc.
 * SPDX-License-Identifier: Apache-2.0
 */

// Package grant says whether a spending grant would pay for a ticket, before
// anyone signs one. An owner funds a grant and lists agent keys on it; an agent
// approves a ticket and the escrow takes the price from the grant, within the
// limits of both (SPEC.md § 3a "Spending grants").
//
// The contract has the final say. A node asks here so it refuses the reserve
// with a reason rather than signing an open that reverts, and a payer so it
// can say which limit it met. The rules are the same on every rail:
// ZeroSignalEscrow.openFromGrant and zs_escrow's open_from_grant check them in
// this order, and each rail's package maps its own records onto Grant and Key.
//
// ts/src/grant mirrors this file; testdata/grant_vectors.json pins the two.
package grant

import "slices"

const (
	// windowSeconds is how long a spending window lasts. Windows are fixed, not
	// sliding: the first ticket at or after one ends starts the next.
	windowSeconds = 86_400
	// MaxTicketSeconds is the longest a grant ticket may run, its settlement
	// grace included. An open ticket holds the grant's money and its place on
	// the key, and neither the agent nor the node that open it owns the grant.
	MaxTicketSeconds = 86_400
	// MaxOperators is how many operator ids a grant can list.
	MaxOperators = 8
)

// Grant is a rail's grant record, reduced to what decides a ticket.
type Grant struct {
	// Active is false once the owner revoked the grant, which is permanent.
	Active    bool
	ExpiresAt uint64 // unix seconds; no new tickets from then on
	// DailyLimit is the most micro-USDC all keys together may commit in one
	// window; WindowSpent is what they have, in the window from WindowStart.
	DailyLimit, WindowStart, WindowSpent uint64
	// Operators are the approved operator ids, 0 for an empty slot. All zeros
	// approves every operator.
	Operators [MaxOperators]uint64
	// Balance is the micro-USDC no open ticket holds.
	Balance uint64
	// FreeSlots is how many more tickets the grant's storage deposit backs.
	FreeSlots uint64
}

// Key is a rail's agent-key record, reduced to what decides a ticket.
type Key struct {
	Active                               bool
	ExpiresAt                            uint64 // unix seconds
	MaxPerTicket                         uint64
	DailyLimit, WindowStart, WindowSpent uint64
	TotalLimit, TotalSpent               uint64
	MaxOpenTickets, OpenTickets          uint64
}

// Ticket is the ticket an agent asks a grant to pay for.
type Ticket struct {
	OperatorID uint64
	MaxPrice   uint64
	ExpiresAt  uint64 // unix seconds
	// GraceSeconds is the grace the contract will apply, its default filled in.
	GraceSeconds uint64
}

// Reason is why a grant won't pay for a ticket. It is a wire value: a node
// names it when it refuses a reserve.
type Reason string

const (
	// Allowed is the zero Reason: the grant would pay.
	Allowed Reason = ""

	ReasonTicketTooLong       Reason = "ticket_too_long"
	ReasonFreeTicket          Reason = "free_ticket"
	ReasonGrantNotFound       Reason = "grant_not_found"
	ReasonGrantRevoked        Reason = "grant_revoked"
	ReasonGrantExpired        Reason = "grant_expired"
	ReasonKeyNotFound         Reason = "key_not_found"
	ReasonKeyRevoked          Reason = "key_revoked"
	ReasonKeyExpired          Reason = "key_expired"
	ReasonOverTicketLimit     Reason = "over_ticket_limit"
	ReasonOperatorNotApproved Reason = "operator_not_approved"
	ReasonOverGrantDailyLimit Reason = "over_grant_daily_limit"
	ReasonOverKeyDailyLimit   Reason = "over_key_daily_limit"
	ReasonOverKeyTotalLimit   Reason = "over_key_total_limit"
	ReasonTooManyOpenTickets  Reason = "too_many_open_tickets"
	ReasonBalanceTooLow       Reason = "balance_too_low"
	ReasonDepositTooLow       Reason = "deposit_too_low"
)

// ApprovesOperator reports whether the grant lets its keys pay operatorID.
func (g *Grant) ApprovesOperator(operatorID uint64) bool {
	return g.Operators == [MaxOperators]uint64{} || slices.Contains(g.Operators[:], operatorID)
}

// Check returns why the grant won't pay for t at now (unix seconds), or
// Allowed. A nil g or k is a record that isn't on chain. Where several limits
// are met it names the one the contract would.
func Check(g *Grant, k *Key, t Ticket, now uint64) Reason {
	latest := now + MaxTicketSeconds
	switch {
	case !fits(t.GraceSeconds, t.ExpiresAt, latest):
		return ReasonTicketTooLong
	case t.MaxPrice == 0:
		return ReasonFreeTicket
	case g == nil:
		return ReasonGrantNotFound
	case !g.Active:
		return ReasonGrantRevoked
	case now >= g.ExpiresAt:
		return ReasonGrantExpired
	case k == nil:
		return ReasonKeyNotFound
	case !k.Active:
		return ReasonKeyRevoked
	case now >= k.ExpiresAt:
		return ReasonKeyExpired
	case t.MaxPrice > k.MaxPerTicket:
		return ReasonOverTicketLimit
	case !g.ApprovesOperator(t.OperatorID):
		return ReasonOperatorNotApproved
	case !fits(spentInWindow(g.WindowStart, g.WindowSpent, now), t.MaxPrice, g.DailyLimit):
		return ReasonOverGrantDailyLimit
	case !fits(spentInWindow(k.WindowStart, k.WindowSpent, now), t.MaxPrice, k.DailyLimit):
		return ReasonOverKeyDailyLimit
	case !fits(k.TotalSpent, t.MaxPrice, k.TotalLimit):
		return ReasonOverKeyTotalLimit
	case k.OpenTickets >= k.MaxOpenTickets:
		return ReasonTooManyOpenTickets
	case t.MaxPrice > g.Balance:
		return ReasonBalanceTooLow
	case g.FreeSlots == 0:
		return ReasonDepositTooLow
	}
	return Allowed
}

// spentInWindow is what counts against a daily limit at now: nothing once the
// window has ended.
func spentInWindow(start, spent, now uint64) uint64 {
	if now >= start && now-start >= windowSeconds {
		return 0
	}
	return spent
}

// fits reports used + add <= limit without the sum, which could wrap. The
// limits are the owner's to choose, 2^64-1 for none, and lowering one can leave
// used above it.
func fits(used, add, limit uint64) bool {
	return used <= limit && add <= limit-used
}
