/*
 * Copyright (c) 2026. TxnLab Inc.
 * SPDX-License-Identifier: Apache-2.0
 */

package solanastub_test

import (
	"context"
	"errors"
	"testing"
	"time"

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
