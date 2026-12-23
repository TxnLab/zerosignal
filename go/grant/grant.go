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
// can say which limit it met. The rules are the same on every rail, and each
// rail's package maps its own records onto Grant and Key. The order is
// ZeroSignalEscrow.openFromGrant's. zs_escrow's open_from_grant refuses a free
// ticket before one that runs too long, and a missing grant or key before
// anything else, so there it can name another reason than Check when a ticket
// breaks more than one rule.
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

// Terms are what the owner sets on a grant, and can change until revoking it.
type Terms struct {
	ExpiresAt  uint64 // unix seconds
	DailyLimit uint64 // micro-USDC; the contract refuses 0
	Operators  [MaxOperators]uint64
}

// Limits are what the owner sets on an agent key, and can change until revoking
// it. The contract refuses a 0 in all but ExpiresAt, which would read as either
// "nothing" or "no limit": an owner who wants no cap passes the largest uint64.
type Limits struct {
	ExpiresAt      uint64 // unix seconds
	MaxPerTicket   uint64
	DailyLimit     uint64
	TotalLimit     uint64
	MaxOpenTickets uint64
}

// SpentToday is what counts against the grant's daily limit at now.
func (g *Grant) SpentToday(now uint64) uint64 {
	return spentInWindow(g.WindowStart, g.WindowSpent, now)
}

// SpentToday is what counts against the key's daily limit at now.
func (k *Key) SpentToday(now uint64) uint64 {
	return spentInWindow(k.WindowStart, k.WindowSpent, now)
}

// Ticket is the ticket an agent asks a grant to pay for.
type Ticket struct {
	OperatorID uint64
	MaxPrice   uint64
	ExpiresAt  uint64 // unix seconds
	// GraceSeconds is the grace the contract will apply, its default filled in.
	GraceSeconds uint64
}

// Reason is why a grant won't pay for a ticket. It is the error code a node
// refuses the reserve with, and what a payer's caller sees.
type Reason string

const (
	// Allowed is the zero Reason: the grant would pay.
	Allowed Reason = ""

	ReasonTicketTooLong       Reason = "grant_ticket_too_long"
	ReasonFreeTicket          Reason = "grant_free_ticket"
	ReasonGrantNotFound       Reason = "grant_not_found"
	ReasonGrantRevoked        Reason = "grant_revoked"
	ReasonGrantExpired        Reason = "grant_expired"
	ReasonKeyNotFound         Reason = "grant_key_not_found"
	ReasonKeyRevoked          Reason = "grant_key_revoked"
	ReasonKeyExpired          Reason = "grant_key_expired"
	ReasonOverTicketLimit     Reason = "grant_key_ticket_limit"
	ReasonOperatorNotApproved Reason = "grant_operator_not_approved"
	ReasonOverGrantDailyLimit Reason = "grant_daily_limit"
	ReasonOverKeyDailyLimit   Reason = "grant_key_daily_limit"
	ReasonOverKeyTotalLimit   Reason = "grant_key_total_limit"
	ReasonTooManyOpenTickets  Reason = "grant_key_too_many_tickets"
	ReasonBalanceTooLow       Reason = "grant_balance_too_low"
	ReasonDepositTooLow       Reason = "grant_deposit_too_low"
)

// reasons says of each Reason whether every node would give it, and what it
// means. The ones another node may not give turn on the node: its operator, its
// price, or how long its tickets run.
var reasons = map[Reason]struct {
	everyNode bool
	text      string
}{
	ReasonTicketTooLong:       {false, "the ticket would run past the 24 hours a grant allows"},
	ReasonFreeTicket:          {false, "a grant pays only for tickets with a price"},
	ReasonGrantNotFound:       {true, "there is no such grant, or its owner closed it"},
	ReasonGrantRevoked:        {true, "its owner revoked it"},
	ReasonGrantExpired:        {true, "it has expired"},
	ReasonKeyNotFound:         {true, "its owner hasn't listed this agent key on it"},
	ReasonKeyRevoked:          {true, "its owner revoked this agent key"},
	ReasonKeyExpired:          {true, "this agent key has expired"},
	ReasonOverTicketLimit:     {false, "the price is over this agent key's limit for one ticket"},
	ReasonOperatorNotApproved: {false, "its owner hasn't approved the operator"},
	ReasonOverGrantDailyLimit: {false, "the price would pass its daily limit"},
	ReasonOverKeyDailyLimit:   {false, "the price would pass this agent key's daily limit"},
	ReasonOverKeyTotalLimit:   {false, "the price would pass this agent key's total limit"},
	ReasonTooManyOpenTickets:  {true, "this agent key has as many tickets open as its limit allows"},
	ReasonBalanceTooLow:       {false, "it doesn't hold enough USDC for the price"},
	ReasonDepositTooLow:       {true, "its storage deposit doesn't cover another open ticket"},
}

// ParseReason reads an error code as a Reason, and reports whether it is one.
func ParseReason(code string) (Reason, bool) {
	r := Reason(code)
	_, ok := reasons[r]
	return r, ok
}

// EveryNode reports whether every other node would refuse the ticket with r
// too, so a payer whose own read of the grant agrees stops asking. The rest are
// worth another node: a cheaper one may fit under the limit this one's price
// passed.
func (r Reason) EveryNode() bool { return reasons[r].everyNode }

// Text is r in words, a clause about the grant to follow "the grant won't pay
// for this:". Empty for Allowed.
func (r Reason) Text() string { return reasons[r].text }

// ApprovesOperator reports whether the grant lets its keys pay operatorID.
func (g *Grant) ApprovesOperator(operatorID uint64) bool {
	return g.Operators == [MaxOperators]uint64{} || slices.Contains(g.Operators[:], operatorID)
}

// Check returns why the grant won't pay for t at now (unix seconds), or
// Allowed. A nil g or k is a record that isn't on chain. Where several limits
// are met it names the one Algorand's contract would.
func Check(g *Grant, k *Key, t Ticket, now uint64) Reason {
	latest := now + MaxTicketSeconds
	switch {
	case !fits(t.GraceSeconds, t.ExpiresAt, latest):
		return ReasonTicketTooLong
	case t.MaxPrice == 0:
		return ReasonFreeTicket
	}
	if r := CheckStanding(g, k, now); r != Allowed {
		return r
	}
	switch {
	case t.MaxPrice > k.MaxPerTicket:
		return ReasonOverTicketLimit
	case !g.ApprovesOperator(t.OperatorID):
		return ReasonOperatorNotApproved
	case !fits(g.SpentToday(now), t.MaxPrice, g.DailyLimit):
		return ReasonOverGrantDailyLimit
	case !fits(k.SpentToday(now), t.MaxPrice, k.DailyLimit):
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

// CheckStanding is the part of Check that no ticket changes: whether the grant
// and the key on it may be used at all. A Solana node asks only this of a free
// turn, which opens no ticket.
func CheckStanding(g *Grant, k *Key, now uint64) Reason {
	switch {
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
	}
	return Allowed
}

// CheckAnyTicket is why the grant would pay for no ticket at all at now,
// however cheap and from whichever node, or Allowed.
func CheckAnyTicket(g *Grant, k *Key, now uint64) Reason {
	t := Ticket{MaxPrice: 1}
	if g != nil {
		// Its own first slot, which it always approves, an empty one included.
		t.OperatorID = g.Operators[0]
	}
	return Check(g, k, t, now)
}

// Count adds a ticket of maxPrice, opened at now, to a reading of the grant and
// the key that allowed it, as the contract does when it opens. A node judges
// one agent's next ticket on the same reading, which shows the last one only
// once read again. There is no TypeScript twin: payers don't count.
func Count(g *Grant, k *Key, maxPrice, now uint64) {
	g.Balance -= min(g.Balance, maxPrice)
	g.FreeSlots -= min(g.FreeSlots, 1)
	k.TotalSpent += maxPrice
	k.OpenTickets++
	for _, w := range []struct{ start, spent *uint64 }{
		{&g.WindowStart, &g.WindowSpent}, {&k.WindowStart, &k.WindowSpent},
	} {
		if now >= *w.start && now-*w.start >= windowSeconds {
			*w.start, *w.spent = now, 0
		}
		*w.spent += maxPrice
	}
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
