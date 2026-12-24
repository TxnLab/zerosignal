/*
 * Copyright (c) 2026. TxnLab Inc.
 * SPDX-License-Identifier: Apache-2.0
 */

package solanastub_test

import (
	"context"
	"encoding/base64"
	"errors"
	"math"
	"testing"
	"time"

	"github.com/TxnLab/zerosignal/go/escrow"
	"github.com/TxnLab/zerosignal/go/grant"
	"github.com/TxnLab/zerosignal/go/internal/solanastub"
	"github.com/TxnLab/zerosignal/go/solana"
	"github.com/TxnLab/zerosignal/go/solana/rpc"
	"github.com/TxnLab/zerosignal/go/solana/zsescrow"
	"github.com/TxnLab/zerosignal/go/zs"
)

// agent is a payer whose key holds nothing and spends from a grant.
type agent struct {
	*payer
	grant *solanastub.Grant
}

// newAgent makes a grant with a fresh key on it and a Client on that key.
// sponsored also gives the Client a funded fee payer. It returns nil when the
// cluster's program predates grants, which ends the scenario: devnet's is
// upgraded on its own schedule. A local validator runs the program under test,
// so there it is a failure.
func (l *harness) newAgent(t *testing.T, b solanastub.Behavior, o solanastub.GrantOptions, sponsored bool) *agent {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	key := newKey()
	pub := solanastub.PublicKey(key)
	g, err := l.NewGrant(ctx, pub, o)
	if errors.Is(err, solanastub.ErrNoGrants) && l.Funding.Funder != nil {
		t.Log(err)
		return nil
	}
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 4*l.confirm)
		defer cancel()
		if err := retrySweep(ctx, func() error { return l.CloseGrant(ctx, g) }); err != nil {
			t.Logf("sweep: %v", err)
		}
	})
	l.Node.SetBehavior(pub, b)

	var feePayer *zs.SolanaFeePayer
	if sponsored {
		sponsor := newKey()
		l.sweep(t, sponsor)
		if err := l.Chain.FundSOL(ctx, l.Funding, solanastub.PublicKey(sponsor), 10_000_000); err != nil {
			t.Fatal(err)
		}
		feePayer = &zs.SolanaFeePayer{Key: solanastub.PublicKey(sponsor), Signer: payerSigner{sponsor}}
	}
	return &agent{grant: g, payer: l.newClient(t, key, func(cfg *zs.Config, _ solana.PublicKey) {
		cfg.GrantID = g.Account.String()
		cfg.SolanaFeePayer = feePayer
	})}
}

// checkUnfunded fails if a's key came to hold anything: no SOL, no USDC
// account and no rent pool of its own.
func (l *harness) checkUnfunded(t *testing.T, a *agent) {
	t.Helper()
	d := l.Chain.Deployment
	for name, k := range map[string]solana.PublicKey{"account": a.key, "USDC account": d.TokenAccount(a.key), "rent pool": d.RentPool(a.key)} {
		if _, err := l.Chain.RPC.GetAccountInfo(t.Context(), k, rpc.Confirmed); !errors.Is(err, rpc.ErrNotFound) {
			t.Errorf("the agent's %s: %v, want none on chain", name, err)
		}
	}
}

// checkReleased fails unless the grant took back the ticket's rent and its
// open count, and counts spent against the key's total.
func (l *harness) checkReleased(t *testing.T, a *agent, before *grant.Grant, spent uint64) {
	t.Helper()
	g, k := l.readGrant(t, a)
	if g.FreeSlots != before.FreeSlots {
		t.Errorf("the grant has rent for %d tickets, want the %d it started with", g.FreeSlots, before.FreeSlots)
	}
	if k.OpenTickets != 0 || k.TotalSpent != spent {
		t.Errorf("the agent's key has %d open tickets and %d spent, want none and %d", k.OpenTickets, k.TotalSpent, spent)
	}
}

func (l *harness) readGrant(t *testing.T, a *agent) (*grant.Grant, *grant.Key) {
	t.Helper()
	g, k, err := rpc.ReadGrant(t.Context(), l.Chain.RPC, l.Chain.Deployment, a.grant.Account, a.key, rpc.Confirmed)
	if err != nil || g == nil || k == nil {
		t.Fatalf("read the grant: %v, %v, %v", g, k, err)
	}
	return g, k
}

// A key that holds nothing spends from a grant: the node opens the ticket from
// the grant's USDC and settles it on the key's ack, and the grant pays exactly
// the receipt's amount.
func TestSolanaE2E_AnAgentSpendsFromAGrant(t *testing.T) {
	l := setup(t)
	for _, stream := range []bool{false, true} {
		name := map[bool]string{false: "buffered", true: "streamed"}[stream]
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			a := l.newAgent(t, solanastub.Behavior{}, solanastub.GrantOptions{}, false)
			if a == nil {
				return
			}
			before, _ := l.readGrant(t, a)
			text, set, err, werr := a.ask(t, stream)
			if err != nil || werr != nil {
				t.Fatalf("turn: %v; settle: %v", err, werr)
			}
			if text != solanastub.Reply {
				t.Errorf("text = %q, want %q", text, solanastub.Reply)
			}
			if set.Kind != zs.SettleAtomic || set.Frozen {
				t.Errorf("settlement = %+v, want the node's settle on the agent's ack", set)
			}
			l.waitTicket(t, l.onlyTicket(t, a.payer), l.confirm, "settled", closed)
			receipts := l.Node.Receipts(a.key)
			if len(receipts) != 1 {
				t.Fatalf("%d receipts, want 1", len(receipts))
			}
			paid := l.WithFee(receipts[0].AmountCharged)
			if got := payerUSDC - l.usdc(t, a.grant.Account); got != paid {
				t.Errorf("the grant paid %d, want the receipt's %d and its fee", got, receipts[0].AmountCharged)
			}
			l.checkReleased(t, a, before, paid)
			l.checkUnfunded(t, a)
			l.checkStub(t, a.payer)
		})
	}
}

// A ticket over the key's limit is refused with the grant's reason and opens
// nothing.
func TestSolanaE2E_AGrantRefusesATicketOverTheKeysLimit(t *testing.T) {
	l := setup(t)
	t.Parallel()
	a := l.newAgent(t, solanastub.Behavior{}, solanastub.GrantOptions{MaxPerTicket: 1}, false)
	if a == nil {
		return
	}
	_, _, err, _ := a.ask(t, false)
	wantCode(t, err, string(grant.ReasonOverTicketLimit))
	if ids := l.Node.Opened(a.key); len(ids) != 0 {
		t.Errorf("the agent opened %d tickets", len(ids))
	}
	if got := l.usdc(t, a.grant.Account); got != payerUSDC {
		t.Errorf("the grant holds %d, want %d", got, payerUSDC)
	}
	l.checkStub(t, a.payer)
}

// A key that holds nothing protests a bad receipt through its fee payer, and
// the admin's resolve returns the operator's unearned part to the grant.
func TestSolanaE2E_AnAgentProtestsThroughAFeePayer(t *testing.T) {
	l := setup(t)
	t.Parallel()
	a := l.newAgent(t, solanastub.Behavior{BadBodyHash: true}, solanastub.GrantOptions{}, true)
	if a == nil {
		return
	}
	before, _ := l.readGrant(t, a)
	_, set, _, werr := a.ask(t, false)
	if werr != nil {
		t.Fatalf("settle: %v", werr)
	}
	if set.Kind != zs.SettleProtest || !set.Frozen {
		t.Errorf("settlement = %+v, want a protest that freezes", set)
	}
	id := l.onlyTicket(t, a.payer)
	tk := l.waitTicket(t, id, l.confirm, "frozen by the protest", func(tk *zsescrow.Ticket) bool {
		return tk != nil && tk.Status == zsescrow.TicketFrozen
	})
	if tk.FreezeOrigin != zsescrow.FreezeOriginProtest {
		t.Errorf("freeze origin = %d, want the protest's", tk.FreezeOrigin)
	}
	l.checkUnfunded(t, a)
	l.checkStub(t, a.payer)

	// As in FreezesAnOverClaim, a run without the admin ends at the freeze.
	if l.Funding.Admin() == nil {
		t.Log("resolving the freeze needs the Config's admin, which this run doesn't hold")
		return
	}
	const share = 5_000
	if err := l.Resolve(t.Context(), id, a.key, share); err != nil {
		t.Fatal(err)
	}
	l.waitTicket(t, id, l.confirm, "resolved", closed)
	maxPrice, feeBps := l.maxPrice(t, a.payer, id), uint64(l.Chain.Config.FeeBps)
	paid := l.WithFee(maxPrice * 10_000 / (10_000 + feeBps) * share / 10_000)
	if got := payerUSDC - l.usdc(t, a.grant.Account); got != paid {
		t.Errorf("the grant paid %d after the resolve, want the award and its fee, %d", got, paid)
	}
	l.checkReleased(t, a, before, paid)
}

// An owner runs a grant from its creation to its close through the SDK, around a
// ticket its agent leaves stuck: the agent holds nothing to pay a refund's fee
// with, so the owner sends it. All the owner put in comes back but the fees.
func TestSolanaE2E_AnOwnerRunsAGrant(t *testing.T) {
	l := setup(t)
	t.Parallel()
	ctx := t.Context()
	owner, key := newKey(), newKey()
	l.sweep(t, owner)
	ownerKey, agentKey := solanastub.PublicKey(owner), solanastub.PublicKey(key)
	if err := l.Chain.FundSOL(ctx, l.Funding, ownerKey, 50_000_000); err != nil {
		t.Fatal(err)
	}
	if err := l.Chain.FundUSDC(ctx, l.Funding, ownerKey, payerUSDC); err != nil {
		t.Fatal(err)
	}
	o, err := zs.NewSolanaGrantOwner(zs.SolanaGrantOwnerConfig{RPC: l.Chain.RPC, Deployment: l.Chain.Deployment, Owner: ownerKey, Signer: payerSigner{owner}})
	if err != nil {
		t.Fatal(err)
	}
	costs, err := o.Costs(ctx)
	if err != nil {
		t.Fatal(err)
	}
	must := func(tx string, err error) {
		t.Helper()
		if err != nil || tx == "" {
			t.Fatalf("transaction %q: %v", tx, err)
		}
	}
	expires := uint64(time.Now().Add(time.Hour).Unix())
	terms := grant.Terms{ExpiresAt: expires, DailyLimit: math.MaxUint64}
	limits := grant.Limits{ExpiresAt: expires, MaxPerTicket: math.MaxUint64, DailyLimit: math.MaxUint64, TotalLimit: math.MaxUint64, MaxOpenTickets: 1}

	id, tx, err := o.Create(ctx, terms, payerUSDC/2, costs.Ticket)
	if solanastub.IsNoGrants(err) && l.Funding.Funder != nil {
		t.Log(solanastub.ErrNoGrants)
		return
	}
	must(tx, err)
	// As many keys as one transaction can delete with the grant.
	must(o.AddKey(ctx, id, agentKey.String(), limits))
	for range 14 {
		must(o.AddKey(ctx, id, solanastub.PublicKey(newKey()).String(), limits))
	}
	must(o.Fund(ctx, id, payerUSDC/4, costs.Ticket))

	l.Node.SetBehavior(agentKey, solanastub.Behavior{NoReceipt: true, TicketLifetime: 10 * time.Second})
	a := l.newClient(t, key, func(cfg *zs.Config, _ solana.PublicKey) { cfg.GrantID = id })
	if _, _, err, _ := a.ask(t, false); err == nil {
		t.Fatal("turn succeeded, want the node's failure")
	}
	ticket := l.onlyTicket(t, a)
	g, err := o.Grant(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	price := payerUSDC/2 + payerUSDC/4 - g.Balance
	if k := g.Key(agentKey.String()); g.OpenTickets != 1 || g.FreeSlots != 1 || price == 0 || k == nil || k.OpenTickets != 1 || k.TotalSpent != price {
		t.Errorf("with a ticket open the grant is %+v, want one ticket at the price it lost", g)
	}
	tickets, err := o.Tickets(ctx, id)
	if err != nil || len(tickets) != 1 || tickets[0].ID != base64.StdEncoding.EncodeToString(ticket[:]) || tickets[0].Agent != agentKey.String() || tickets[0].MaxPrice != price {
		t.Fatalf("tickets = %+v, %v; want the agent's", tickets, err)
	}
	if _, err := o.EndTicket(ctx, tickets[0]); err == nil {
		t.Error("ended a ticket still in its window")
	}

	// Everything but the ticket can change around it.
	must(o.Update(ctx, id, grant.Terms{ExpiresAt: expires, DailyLimit: 5, Operators: [grant.MaxOperators]uint64{1, 2}}))
	limits.MaxOpenTickets = 3
	must(o.UpdateKey(ctx, id, agentKey.String(), limits))
	must(o.RevokeKey(ctx, id, agentKey.String()))
	must(o.Revoke(ctx, id))
	must(o.Withdraw(ctx, id, g.Balance, g.FreeDeposit))
	if g, err = o.Grant(ctx, id); err != nil {
		t.Fatal(err)
	}
	if k := g.Key(agentKey.String()); g.Active || g.DailyLimit != 5 || g.Operators != [grant.MaxOperators]uint64{1, 2} || g.Balance != 0 || g.FreeDeposit != 0 || k.Active || k.MaxOpenTickets != 3 {
		t.Errorf("the grant is %+v, want it revoked, changed and empty", g)
	}
	if _, err := o.Close(ctx, id); !errors.Is(err, zs.ErrGrantHasTickets) {
		t.Errorf("close with a ticket open: %v", err)
	}

	deadline := time.Now().Add(10*time.Second + time.Duration(l.Chain.Config.DefaultGrace)*time.Second + 2*time.Minute)
	for {
		if tickets, err = o.Tickets(ctx, id); err != nil || len(tickets) != 1 {
			t.Fatalf("tickets = %+v, %v", tickets, err)
		}
		// The validator's clock can trail this one, and it then refuses the
		// refund as early.
		if tickets[0].Verdict == escrow.VerdictRefund {
			if _, err = o.EndTicket(ctx, tickets[0]); err == nil {
				break
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("the ticket is %v and won't end: %v", tickets[0].Verdict, err)
		}
		time.Sleep(time.Second)
	}
	l.waitTicket(t, ticket, time.Minute, "refunded", closed)
	must(o.Close(ctx, id))
	if _, err := o.Grant(ctx, id); !errors.Is(err, zs.ErrGrantNotFound) {
		t.Errorf("the closed grant reads as %v", err)
	}
	if got := l.usdc(t, ownerKey); got != payerUSDC {
		t.Errorf("the owner holds %d micro-USDC at the end, want the %d it started with", got, payerUSDC)
	}
	// Its own token account's rent was the harness's; the rest is fees.
	if got, err := l.Chain.RPC.GetBalance(ctx, ownerKey, rpc.Confirmed); err != nil || got < 50_000_000-35*5_000 {
		t.Errorf("the owner holds %d lamports at the end, %v; want all but the fees back", got, err)
	}
}

// The watchdog refunds an unserved ticket to the grant in full, its fee paid by
// the fee payer.
func TestSolanaE2E_RefundsAGrantThroughAFeePayer(t *testing.T) {
	l := setup(t)
	t.Parallel()
	a := l.newAgent(t, solanastub.Behavior{NoReceipt: true, TicketLifetime: 10 * time.Second}, solanastub.GrantOptions{}, true)
	if a == nil {
		return
	}
	before, _ := l.readGrant(t, a)
	if _, _, err, _ := a.ask(t, false); err == nil {
		t.Fatal("turn succeeded, want the node's failure")
	}
	id := l.onlyTicket(t, a.payer)
	grace := time.Duration(l.Chain.Config.DefaultGrace) * time.Second
	l.waitTicket(t, id, 10*time.Second+grace+2*time.Minute, "refunded", closed)
	if got := l.usdc(t, a.grant.Account); got != payerUSDC {
		t.Errorf("the grant holds %d after the refund, want %d", got, payerUSDC)
	}
	l.checkReleased(t, a, before, 0)
	l.checkUnfunded(t, a)
	l.checkStub(t, a.payer)
}
