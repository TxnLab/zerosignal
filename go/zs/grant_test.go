/*
 * Copyright (c) 2026. TxnLab Inc.
 * SPDX-License-Identifier: Apache-2.0
 */

package zs

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/algorand/go-algorand-sdk/v2/transaction"

	"github.com/TxnLab/zerosignal/go/escrow"
	"github.com/TxnLab/zerosignal/go/grant"
	"github.com/TxnLab/zerosignal/go/solana"
	"github.com/TxnLab/zerosignal/go/solana/rpc"
	"github.com/TxnLab/zerosignal/go/solana/zsescrow"
	"github.com/TxnLab/zerosignal/go/ticket"
	"github.com/TxnLab/zerosignal/go/wire"
)

const testGrantAccount = "7Rr8NZgsbqYWkKeJPQ5sPC8gBfstLGxZmEw5ePDYTSaN"

// grantWallet is a test wallet that pays from a spending grant.
type grantWallet struct {
	WalletOpener
	id    string
	grant *grant.Grant
	key   *grant.Key
	err   error
	reads int
	// waits is how long the last read was allowed.
	waits time.Duration
	// change, when set, is what happens on chain after the first read.
	change func(*grantWallet)
}

func (w *grantWallet) GrantID() string { return w.id }

func (w *grantWallet) ReadGrant(ctx context.Context) (*grant.Grant, *grant.Key, error) {
	if by, ok := ctx.Deadline(); ok {
		w.waits = time.Until(by)
	}
	if w.reads++; w.reads == 2 && w.change != nil {
		w.change(w)
	}
	return w.grant, w.key, w.err
}

// newGrantWallet pays from grant 7, in good standing, approving every operator
// and far from every limit.
func newGrantWallet() *grantWallet {
	until := uint64(time.Now().Add(time.Hour).Unix())
	return &grantWallet{
		WalletOpener: fakeFeeWallet{}, id: "7",
		grant: &grant.Grant{Active: true, ExpiresAt: until, DailyLimit: 1e9, Balance: 1e9, FreeSlots: 10},
		key:   &grant.Key{Active: true, ExpiresAt: until, MaxPerTicket: 1e9, DailyLimit: 1e9, TotalLimit: 1e9, MaxOpenTickets: 10},
	}
}

// grantClient is admitClient over a grantWallet.
func grantClient(t *testing.T, w *grantWallet, ops []Operator, script ...error) (*Client, *scriptedReserveClient) {
	t.Helper()
	c, rc := admitClient(t, ops, nil)
	if len(script) > 0 {
		rc.script = script
	}
	c.wallet, c.grant = w, newGrantPayer(w, time.Now, discardLogger())
	return c, rc
}

// New refuses a grant id it can't pay from, rather than paying from the
// signer's own funds or failing at the first request.
func TestNew_RefusesAGrantItCannotPayFrom(t *testing.T) {
	for _, tc := range []struct {
		name, id string
		wallet   WalletOpener
		want     string
	}{
		{"not a number", "grant-7", nil, "names no grant"},
		{"zero, which a ticket reads as no grant", "0", nil, "names no grant"},
		{"a Solana account", testGrantAccount, nil, "names no grant"},
		{"a wallet that pays for itself", "7", fakeFeeWallet{}, "does not pay from GrantID"},
		{"a wallet on another grant", "8", newGrantWallet(), "does not pay from GrantID"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := suppliedParts(t)
			cfg.GrantID, cfg.Wallet = tc.id, tc.wallet
			_, err := New(t.Context(), cfg)
			var e *Error
			if !errors.As(err, &e) || e.Code != "invalid_config" || !strings.Contains(e.Message, tc.want) {
				t.Fatalf("err = %v, want invalid_config %q", err, tc.want)
			}
		})
	}

	cfg := suppliedParts(t)
	cfg.GrantID, cfg.Wallet = "7", newGrantWallet()
	c, err := New(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if c.grant.id() != "7" {
		t.Errorf("the Client pays from grant %q, want 7", c.grant.id())
	}
}

func TestParseGrantID_BySolanaAccount(t *testing.T) {
	if _, a, err := parseGrantID(ticket.RailSolana, testGrantAccount); err != nil || a.String() != testGrantAccount {
		t.Errorf("parseGrantID = %s, %v", a, err)
	}
	for _, id := range []string{"7", "", solana.PublicKey{}.String()} {
		if _, a, err := parseGrantID(ticket.RailSolana, id); err == nil {
			t.Errorf("%q parsed as %s", id, a)
		}
	}
}

// An escrow deployed before grants can't open from one, so the wallet is
// refused when it is built.
func TestNewWallet_GrantNeedsAnEscrowThatHasThem(t *testing.T) {
	cfg := WalletConfig{Escrow: &escrow.Client{AppID: 5}, Keystore: fakeKeystore{}, PayerAddr: testPayerAddr, GrantID: 7}
	if _, err := NewWallet(cfg); err == nil || !strings.Contains(err.Error(), "no spending grants") {
		t.Fatalf("err = %v, want a refusal of an escrow without grants", err)
	}
	cfg.Escrow.HasGrants = true
	w, err := NewWallet(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if w.GrantID() != "7" {
		t.Errorf("GrantID = %q", w.GrantID())
	}
	if cfg.GrantID = 0; w != nil {
		if w, err = NewWallet(cfg); err != nil || w.GrantID() != "" {
			t.Errorf("a wallet on its own funds: GrantID %q, err %v", w.GrantID(), err)
		}
	}
}

// Every reserve names the grant, and one from a payer with its own funds names
// none.
func TestDispatch_ReserveNamesTheGrant(t *testing.T) {
	c, rc := grantClient(t, newGrantWallet(), []Operator{retryOp(1, "OWNER_A")})
	turnErr(t, c, string(admitBody))
	if len(rc.reqs) != 1 || rc.reqs[0].GrantID != "7" {
		t.Errorf("reserves %+v, want one naming grant 7", rc.reqs)
	}
	c, rc = admitClient(t, []Operator{retryOp(1, "OWNER_A")}, nil)
	turnErr(t, c, string(admitBody))
	if len(rc.reqs) != 1 || rc.reqs[0].GrantID != "" {
		t.Errorf("reserves %+v, want one naming no grant", rc.reqs)
	}
}

// A grant or key that can't be used at all ends the request before any node
// is asked, on a fresh read each time, so the owner's fix takes effect at once.
func TestDispatch_GrantInBadStandingAsksNoNode(t *testing.T) {
	w := newGrantWallet()
	c, rc := grantClient(t, w, []Operator{retryOp(1, "OWNER_A")})
	for _, tc := range []struct {
		set  func()
		want string
	}{
		{func() { w.key.Active = false }, "grant_key_revoked"},
		{func() { w.key = nil }, "grant_key_not_found"},
		{func() { w.grant.ExpiresAt = 1 }, "grant_expired"},
		{func() { w.grant = nil }, "grant_not_found"},
	} {
		tc.set()
		reads := w.reads
		e := turnErr(t, c, string(admitBody))
		if e.Code != tc.want || e.Kind != KindFunds || e.Retryable || !strings.Contains(e.Message, "grant 7") {
			t.Errorf("error %+v, want %s naming the grant", e, tc.want)
		}
		if w.reads != reads+1 {
			t.Errorf("%s: %d reads of the grant, want 1", tc.want, w.reads-reads)
		}
	}
	if rc.calls() != 0 {
		t.Errorf("%d reserves, want 0", rc.calls())
	}
	fixed := newGrantWallet()
	w.grant, w.key = fixed.grant, fixed.key
	turnErr(t, c, string(admitBody))
	if rc.calls() != 1 {
		t.Errorf("%d reserves once the grant is good again, want 1", rc.calls())
	}
}

// A good read of the grant steers requests for grantMaxAge; a node's answer
// that contradicts it drops it. A failed read leaves the request to the nodes,
// which read the grant themselves.
func TestGrantPayer_ReadsAgainWhenStale(t *testing.T) {
	w := newGrantWallet()
	now := time.Now()
	p := newGrantPayer(w, func() time.Time { return now }, discardLogger())
	read := func(what string, want int) {
		t.Helper()
		if g, r := p.standing(t.Context()); g != w.grant || r != grant.Allowed {
			t.Errorf("%s: standing = %v, %q", what, g, r)
		}
		if w.reads != want {
			t.Errorf("%s: %d reads, want %d", what, w.reads, want)
		}
	}
	read("first", 1)
	now = now.Add(grantMaxAge - time.Second)
	read("still fresh", 1)
	now = now.Add(time.Second)
	read("stale", 2)
	p.forget()
	read("after a node's refusal", 3)

	w.err = errors.New("algod is down")
	now = now.Add(grantMaxAge)
	if g, r := p.standing(t.Context()); g != nil || r != grant.Allowed {
		t.Errorf("unreadable: standing = %v, %q; want it left to the nodes", g, r)
	}
}

// When the grant is read again after a read that took time or failed.
func TestGrantPayer_ReadsAreTimed(t *testing.T) {
	down := errors.New("algod is down")
	setup := func() (w *grantWallet, now *time.Time, p *grantPayer, wantReads func(what string, want int)) {
		w, now = newGrantWallet(), new(time.Now())
		p = newGrantPayer(w, func() time.Time { return *now }, discardLogger())
		p.standing(t.Context())
		return w, now, p, func(what string, want int) {
			t.Helper()
			if w.reads != want {
				t.Errorf("%s: %d reads, want %d", what, w.reads, want)
			}
		}
	}

	// It says what was so when it was asked, not when it was answered.
	w, now, p, wantReads := setup()
	p.forget()
	asked := *now
	w.change = func(*grantWallet) { *now = now.Add(time.Second) }
	p.standing(t.Context())
	*now = asked.Add(grantMaxAge)
	p.standing(t.Context())
	wantReads("a slow read, once it is stale", 3)

	// A listing that failed holds off the next one from when it failed, and only
	// until the grant is next read.
	w, now, p, wantReads = setup()
	p.forget()
	w.change = func(w *grantWallet) { w.err, *now = down, now.Add(grantListTimeout) }
	p.listed(t.Context())
	*now = now.Add(grantListRetry - 1)
	p.listed(t.Context())
	wantReads("a listing soon after one that failed", 2)
	w.err = nil
	p.standing(t.Context())
	p.forget()
	p.listed(t.Context())
	wantReads("a listing after a request read the grant", 4)

	// A node contradicted the last read, so no request goes by it, even when it
	// can't be read again now.
	w, _, p, wantReads = setup()
	w.err = down
	if r := p.recheck(t.Context()); r != grant.Allowed {
		t.Errorf("recheck = %q, want it left to the nodes", r)
	}
	p.standing(t.Context())
	wantReads("a request after a recheck that failed", 3)
}

// A node the grant can't pay is passed over unasked, and when that leaves none
// the request ends with why.
func TestDispatch_PassesOverNodesTheGrantCannotPay(t *testing.T) {
	old := pricedOp(1, 1, 2)
	old.ProtoVersion = "9.15"
	priced, free := pricedOp(2, 1, 2), pricedOp(3, 0, 0)
	for _, tc := range []struct {
		name      string
		approved  []uint64
		ops       []Operator
		wantAsked []uint64
		wantCode  string
		wantKind  Kind
	}{
		{"an old node", nil, []Operator{old}, nil, "no_grant_capacity", KindNoRoute},
		{"an operator the owner didn't approve", []uint64{9}, []Operator{priced}, nil, "grant_operator_not_approved", KindFunds},
		{"a free offer", nil, []Operator{free}, nil, "grant_free_ticket", KindFunds},
		{"an unapproved operator says more than an old node", []uint64{1}, []Operator{old, priced}, nil, "grant_operator_not_approved", KindFunds},
		{"the one it can pay", []uint64{2, 3}, []Operator{old, priced, free}, []uint64{2}, "grant_free_ticket", KindFunds},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := newGrantWallet()
			copy(w.grant.Operators[:], tc.approved)
			c, rc := grantClient(t, w, tc.ops)
			e := turnErr(t, c, string(admitBody))
			if e.Code != tc.wantCode || e.Kind != tc.wantKind {
				t.Errorf("error %s (%s), want %s (%s)", e.Code, e.Kind, tc.wantCode, tc.wantKind)
			}
			var asked []uint64
			for _, op := range rc.ops {
				asked = append(asked, op.ID)
			}
			if !slices.Equal(asked, tc.wantAsked) {
				t.Errorf("asked %v, want %v", asked, tc.wantAsked)
			}
		})
	}
}

// A turn that ended for the operators the grant approves is not repeated from
// the same read: the owner's approval takes effect on the next one.
func TestDispatch_AnApprovalTakesEffectAtOnce(t *testing.T) {
	w := newGrantWallet()
	approve := func(id uint64) {
		g := *w.grant
		g.Operators[0] = id
		w.grant = &g
	}
	approve(9)
	c, rc := grantClient(t, w, []Operator{pricedOp(2, 1, 2)})
	if e := turnErr(t, c, string(admitBody)); e.Code != "grant_operator_not_approved" {
		t.Fatalf("error %s, want grant_operator_not_approved", e.Code)
	}
	approve(2)
	turnErr(t, c, string(admitBody))
	if rc.calls() != 1 {
		t.Errorf("%d reserves once the operator is approved, want 1", rc.calls())
	}
}

// A node the grant can't pay is reported as that, not as a gap in the relay
// fleet or a tool no node offers: the first is decided before a relay is picked
// for it, and the second is not known of a node that was never asked.
func TestDispatch_TheGrantIsBlamedForTheNodesItKeptOut(t *testing.T) {
	for _, tc := range []struct {
		name string
		ops  []Operator
		req  Request
	}{
		{"no relay for it either", []Operator{pricedOp(2, 1, 2)}, Request{
			Endpoint: EndpointChatCompletions, Body: admitBody,
		}},
		{"the only one with the tool", []Operator{pricedOp(1, 1, 2), pricedOp(2, 1, 2)}, Request{
			Endpoint: EndpointResponses,
			Body:     []byte(`{"model":"gpt-test","input":[{"role":"user","content":"hi"}],"max_output_tokens":50,"tool_budgets":{"zs_image_generation":{"max_n":1}}}`),
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := newGrantWallet()
			w.grant.Operators[0] = 1
			c, rc := grantClient(t, w, tc.ops)
			if len(tc.ops) == 1 {
				c.cfg.Privacy = PrivacyRelayRequired
			}
			if e := requestErr(t, c, tc.req); e.Code != "grant_operator_not_approved" {
				t.Errorf("error %s, want grant_operator_not_approved", e.Code)
			}
			if rc.calls() != 0 {
				t.Errorf("%d reserves, want 0", rc.calls())
			}
		})
	}
}

// A free Solana turn opens no ticket, so a grant doesn't keep it from a node,
// whoever its operator is.
func TestGrantTurn_FreeOfferByRail(t *testing.T) {
	op := pricedOp(1, 0, 0)
	for _, approved := range []uint64{0, 9} {
		for rail, want := range map[ticket.Rail]bool{ticket.RailAlgorand: true, ticket.RailSolana: false} {
			turn := grantTurn{id: "7", grant: newGrantWallet().grant}
			turn.grant.Operators[0] = approved
			if got := turn.passOver(rail, op, "gpt-test"); got != want {
				t.Errorf("rail %v, approving %d: passed over %v, want %v", rail, approved, got, want)
			}
		}
	}
	// A payer with its own funds passes over nobody.
	if own := (&grantTurn{}); own.passOver(ticket.RailAlgorand, op, "gpt-test") || own.failure("m") != nil {
		t.Error("a payer with no grant was kept from a node by one")
	}
}

// The first node passed over names the reason, whatever kept it from the rest.
func TestGrantTurn_ReportsTheFirstReason(t *testing.T) {
	unapproved, free := pricedOp(2, 1, 2), pricedOp(1, 0, 0)
	for want, ops := range map[string][]Operator{
		"grant_operator_not_approved": {unapproved, free},
		"grant_free_ticket":           {free, unapproved},
	} {
		turn := grantTurn{id: "7", grant: newGrantWallet().grant}
		turn.grant.Operators[0] = 1
		for _, op := range ops {
			turn.passOver(ticket.RailAlgorand, op, "gpt-test")
		}
		if e := turn.failure("gpt-test"); e == nil || e.Code != want {
			t.Errorf("failure = %v, want %s", e, want)
		}
	}
}

// A node's refusal goes on to the next node, and is what the request ends with
// if none serves. The payer stops only when its own read agrees that no node
// would do otherwise: one node could end every turn on its word alone. A busy or
// unreachable node may still serve, so the grant isn't blamed.
func TestDispatch_GrantRefusals(t *testing.T) {
	refusal := func(r grant.Reason) error { return &GrantRefusalError{Reason: r} }
	limit, revoked, tooMany := refusal(grant.ReasonOverTicketLimit), refusal(grant.ReasonGrantRevoked), refusal(grant.ReasonTooManyOpenTickets)
	unsupported := refusal(grant.Allowed)
	revoke := func(w *grantWallet) { w.grant = &grant.Grant{} }
	fill := func(w *grantWallet) { w.key.OpenTickets = w.key.MaxOpenTickets }
	for _, tc := range []struct {
		name          string
		first, second error
		change        func(*grantWallet)
		wantCode      string
		wantKind      Kind
		wantSecond    int // -1 skips the check
	}{
		{"over a limit at both", limit, refusal(grant.ReasonOverGrantDailyLimit), nil, "grant_key_ticket_limit", KindFunds, 1},
		{"over a limit, then refused otherwise", limit, &ReserveHTTPError{Status: 400, Code: "invalid_reserve"}, nil, "grant_key_ticket_limit", KindFunds, 1},
		{"over a limit, then busy", limit, &BusyError{Code: "payer_slot_cap"}, nil, "operators_busy", KindBusy, 1},
		{"over a limit, then unreachable", limit, gatewayErr(http.StatusBadGateway), nil, "operators_busy", KindBusy, -1},
		{"revoked, as the payer reads it", revoked, limit, revoke, "grant_revoked", KindFunds, 0},
		{"revoked, on the node's word alone", revoked, limit, nil, "grant_key_ticket_limit", KindFunds, 1},
		{"revoked, on every node's word", revoked, revoked, nil, "grant_revoked", KindFunds, 1},
		{"revoked, and the payer can't read it", revoked, limit, func(w *grantWallet) { w.err = errors.New("algod is down") }, "grant_key_ticket_limit", KindFunds, 1},
		{"every ticket the key may have open", tooMany, limit, fill, "grant_key_too_many_tickets", KindBusy, 0},
		{"every ticket open, on the node's word alone", tooMany, limit, nil, "grant_key_ticket_limit", KindFunds, 1},
		{"the payer's own read names the reason", tooMany, limit, revoke, "grant_revoked", KindFunds, 0},
		{"no ticket from any grant", unsupported, unsupported, nil, "no_grant_capacity", KindNoRoute, 1},
		{"no ticket from any grant, then over a limit", unsupported, limit, nil, "grant_key_ticket_limit", KindFunds, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := newGrantWallet()
			w.change = tc.change
			c, _ := grantClient(t, w, []Operator{pricedOp(1, 1, 2), pricedOp(2, 3, 4)})
			rc := &byOpReserveClient{scripts: map[uint64][]error{1: {tc.first}, 2: {tc.second}}, calls: map[uint64]int{}}
			c.reserveClient = rc
			c.sweepDelayFn = func(int) time.Duration { return time.Millisecond }
			c.retryBudget = 2 * time.Second
			e := turnErr(t, c, string(admitBody))
			if e.Code != tc.wantCode || e.Kind != tc.wantKind {
				t.Fatalf("error %s (%s), want %s (%s)", e.Code, e.Kind, tc.wantCode, tc.wantKind)
			}
			if tc.wantSecond >= 0 && rc.callsTo(2) != tc.wantSecond {
				t.Errorf("node 2 asked %d times, want %d", rc.callsTo(2), tc.wantSecond)
			}
			if strings.HasPrefix(tc.wantCode, "grant_") {
				if wait := tc.wantKind == KindBusy; e.Retryable != wait || (e.RetryAfter > 0) != wait {
					t.Errorf("retryable %v after %s, want %v", e.Retryable, e.RetryAfter, wait)
				}
			}
			reads := w.reads
			turnErr(t, c, string(admitBody))
			if w.reads == reads {
				t.Error("the next request didn't read the grant again after a refusal")
			}
		})
	}
}

// Every reason a node can give has a Kind, or the request it ends reads as the
// SDK's own failure.
func TestErrorKinds_ListEveryGrantReason(t *testing.T) {
	for _, r := range []grant.Reason{
		grant.ReasonTicketTooLong, grant.ReasonFreeTicket, grant.ReasonGrantNotFound, grant.ReasonGrantRevoked,
		grant.ReasonGrantExpired, grant.ReasonKeyNotFound, grant.ReasonKeyRevoked, grant.ReasonKeyExpired,
		grant.ReasonOverTicketLimit, grant.ReasonOperatorNotApproved, grant.ReasonOverGrantDailyLimit,
		grant.ReasonOverKeyDailyLimit, grant.ReasonOverKeyTotalLimit, grant.ReasonTooManyOpenTickets,
		grant.ReasonBalanceTooLow, grant.ReasonDepositTooLow,
	} {
		if e := grantError("7", "m", r); e.Kind != KindFunds && e.Kind != KindBusy {
			t.Errorf("%s: kind %q", r, e.Kind)
		}
	}
}

// A grant's reason, or a node with no grants, is a refusal of the grant only to
// a reserve that named one, and only at the status a node gives it.
func TestHTTPReserveClient_GrantRefusal(t *testing.T) {
	const none = "no typed refusal"
	for _, tc := range []struct {
		grantID string
		status  int
		code    string
		want    string // the typed refusal's code
		stop    bool
	}{
		{"7", 403, "grant_key_ticket_limit", "grant_key_ticket_limit", false},
		{"7", 403, "grant_revoked", "grant_revoked", false},
		{"7", 400, "grants_unsupported", "", false},
		{"7", 403, "free_quota_exhausted", "free_quota_exhausted", true},
		{"7", 503, "grant_unavailable", none, false},
		{"7", 400, "grant_revoked", none, false},
		{"7", 403, "grants_unsupported", none, false},
		{"", 403, "grant_revoked", none, false},
		{"", 403, "grant_key_ticket_limit", none, false},
		{"", 400, "grants_unsupported", none, false},
	} {
		h := newReserveHarness(t, func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.Copy(io.Discard, r.Body)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(tc.status)
			fmt.Fprintf(w, `{"error":{"message":"no","type":"invalid_request_error","code":%q}}`, tc.code)
		})
		req := sampleReserveReq()
		req.GrantID = tc.grantID
		_, err := (&HTTPReserveClient{Deployment: harnessDeployment, HTTPClient: http.DefaultClient}).Reserve(t.Context(), h.operator, req, nil)
		got := none
		if pr, ok := AsPayerRefusal(err); ok {
			got = pr.Code
		}
		if gr, ok := AsGrantRefusal(err); ok {
			got = string(gr.Reason)
		}
		if got != tc.want || IsPayerRefusal(err) != tc.stop {
			t.Errorf("grant %q, %d %s: err = %v (%q), want %q, stop %v", tc.grantID, tc.status, tc.code, err, got, tc.want, tc.stop)
		}
	}
}

// grantChain records what each ending is composed with.
type grantChain struct {
	*fakePool
	settled  []escrow.SettleArgs
	refunded []escrow.RefundInactiveArgs
	lapsed   []escrow.SettleLapsedArgs
	protests int
}

func (c *grantChain) Config() EscrowChainConfig { return EscrowChainConfig{ResolvesFrozen: true} }

func (c *grantChain) ComposeSettleStandalone(_ context.Context, a escrow.SettleArgs, _ transaction.TransactionSigner, _ string) (escrow.CallResult, error) {
	c.settled = append(c.settled, a)
	return escrow.CallResult{TxID: "SETTLE"}, nil
}

func (c *grantChain) ComposeRefundInactive(_ context.Context, a escrow.RefundInactiveArgs, _ transaction.TransactionSigner, _ string) (escrow.CallResult, error) {
	c.refunded = append(c.refunded, a)
	return escrow.CallResult{TxID: "REFUND"}, nil
}

func (c *grantChain) ComposeSettleLapsed(_ context.Context, a escrow.SettleLapsedArgs, _ transaction.TransactionSigner, _ string) (escrow.CallResult, error) {
	c.lapsed = append(c.lapsed, a)
	return escrow.CallResult{TxID: "LAPSE"}, nil
}

func (c *grantChain) ComposeProtest(context.Context, escrow.ProtestArgs, transaction.TransactionSigner, string) (escrow.CallResult, error) {
	c.protests++
	return escrow.CallResult{TxID: "PROTEST"}, nil
}

func newGrantAlgorandWallet(spendable uint64) (*Wallet, *grantChain) {
	c := &grantChain{fakePool: &fakePool{
		ticketMbr: testTicketMbr, minFee: 1_000, spendable: spendable,
		submitResults: []submitOutcome{{res: escrow.OpenResult{TxIDs: []string{"PAY", "OPEN"}, Encoded: "group"}}},
	}}
	return &Wallet{chain: c, keystore: fakeKeystore{}, payerAddr: testPayerAddr, grantID: 7}, c
}

// The agent signs an open of the grant it was configured with and deposits
// nothing, having no pool of its own; its endings name the same grant.
func TestWallet_OpensAndEndsFromAGrant(t *testing.T) {
	w, chain := newGrantAlgorandWallet(1)
	if err := w.PrepareDeposit(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, err := w.Open(t.Context(), validTicket(), validOperator(), testOpenGroup); err == nil || chain.submitCalls != 0 {
		t.Errorf("Open: err %v, %d submits; want only the node to submit a grant's open", err, chain.submitCalls)
	}
	h, err := w.OpenForNode(t.Context(), validTicket(), validOperator(), testOpenGroup)
	if err != nil {
		t.Fatal(err)
	}
	if chain.lastSpec.GrantID != 7 || chain.lastSpec.PayerAddr.String() != testPayerAddr {
		t.Errorf("open checked against %+v, want grant 7 and the agent", chain.lastSpec)
	}
	if chain.depositCalls != 0 {
		t.Errorf("%d deposits, want none", chain.depositCalls)
	}

	if _, err := h.settleStandalone(t.Context(), settled); err != nil {
		t.Fatal(err)
	}
	if _, err := h.RefundInactive(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, err := h.SettleLapsed(t.Context()); err != nil {
		t.Fatal(err)
	}
	if len(chain.settled) != 1 || chain.settled[0].GrantID != 7 ||
		len(chain.refunded) != 1 || chain.refunded[0].GrantID != 7 ||
		len(chain.lapsed) != 1 || chain.lapsed[0].GrantID != 7 {
		t.Errorf("settled %+v\nrefunded %+v\nlapsed %+v\nwant each to name grant 7", chain.settled, chain.refunded, chain.lapsed)
	}
}

// A swept row ends as its box says it was paid for: the same key may have
// opened it from another grant, or with its own funds.
func TestWalletChain_EndsWithTheBoxesGrant(t *testing.T) {
	w, chain := newGrantAlgorandWallet(1)
	c := walletChain{w}
	rec := TicketRecord{TicketID: "NkImzFiSJz3WK6cx7PFU1Q==", Target: NodeRef{Op: 3, Node: 4}, MaxPrice: 99, Settle: &settled}
	for _, id := range []uint64{0, 9} {
		box := &escrow.TicketRecord{OperatorOwnerAddr: testSignerAddr, GrantID: id}
		if _, err := c.refund(t.Context(), rec, box); err != nil {
			t.Fatal(err)
		}
		if _, err := c.lapse(t.Context(), rec, box); err != nil {
			t.Fatal(err)
		}
		if _, err := c.resettle(t.Context(), rec, box); err != nil {
			t.Fatal(err)
		}
		n := len(chain.refunded) - 1
		if chain.refunded[n].GrantID != id || chain.lapsed[n].GrantID != id || chain.settled[n].GrantID != id {
			t.Errorf("box of grant %d: refund %d, lapse %d, settle %d", id, chain.refunded[n].GrantID, chain.lapsed[n].GrantID, chain.settled[n].GrantID)
		}
	}
}

// An agent with nothing to pay a fee sends nothing of its own, and says so in
// a way a caller can tell from a failed send. A payer with its own funds is
// never asked for its balance first.
func TestWallet_UnfundedAgentSendsNothing(t *testing.T) {
	w, chain := newGrantAlgorandWallet(0)
	h := w.handleFor(validTicket(), validOperator(), escrow.OpenResult{TxIDs: []string{"PAY", "OPEN"}})
	receipt := &ticket.UsageReceipt{AmountCharged: 11, Sig: base64.StdEncoding.EncodeToString(make([]byte, 64))}
	calls := map[string]func() error{
		"settle":  func() error { _, err := h.settleStandalone(t.Context(), settled); return err },
		"ack":     func() error { _, err := h.AckSettle(t.Context(), receipt, ""); return err },
		"protest": func() error { _, _, err := h.Protest(t.Context(), receipt, escrow.ProtestReasonBodyHash); return err },
		"refund":  func() error { _, err := h.RefundInactive(t.Context()); return err },
		"lapse":   func() error { _, err := h.SettleLapsed(t.Context()); return err },
	}
	chain.EscrowChain = ticketlessChain{}
	for name, call := range calls {
		if err := call(); !errors.Is(err, ErrAgentUnfunded) {
			t.Errorf("%s: err = %v, want ErrAgentUnfunded", name, err)
		}
	}
	if n := len(chain.settled) + len(chain.refunded) + len(chain.lapsed) + chain.protests; n != 0 {
		t.Errorf("%d calls sent, want 0", n)
	}
	chain.spendErr = errors.New("algod is down")
	if _, err := h.RefundInactive(t.Context()); err == nil || errors.Is(err, ErrAgentUnfunded) {
		t.Errorf("unreadable balance: err = %v, want the read's own failure", err)
	}
	w.grantID = 0
	if _, err := h.RefundInactive(t.Context()); err != nil {
		t.Errorf("a payer with its own funds: %v", err)
	}
}

// ticketlessChain has no ticket boxes.
type ticketlessChain struct{ EscrowChain }

func (ticketlessChain) ReadTicketBox(context.Context, []byte) (*escrow.TicketRecord, error) {
	return nil, nil
}

// The watchdog tries an unfunded agent's refund or lapse once: no later attempt
// ends differently, and the ticket isn't lost, so it isn't reported as given up.
func TestRefundWatchdog_UnfundedAgentIsLeftToOthers(t *testing.T) {
	for _, tc := range []struct {
		name    string
		verdict escrow.Verdict
	}{{"refund", escrow.VerdictRefund}, {"lapse", escrow.VerdictLapse}} {
		t.Run(tc.name, func(t *testing.T) {
			rw := testWatchdog()
			var logs bytes.Buffer
			rw.log = slog.New(slog.NewTextHandler(&logs, nil))
			calls := make(chan struct{}, 10)
			unfunded := func(context.Context) (string, error) {
				calls <- struct{}{}
				return "", fmt.Errorf("wallet: %w", ErrAgentUnfunded)
			}
			rw.track("T", time.Now(), boxAt(time.Now().Add(-time.Minute), tc.verdict), unfunded, unfunded)
			waitFor(t, "the watchdog to let go", func() bool { return !rw.watching("T") })
			if n := len(calls); n != 1 {
				t.Errorf("%d attempts, want 1", n)
			}
			if s := logs.String(); !strings.Contains(s, "grant's owner") || strings.Contains(s, "giving up") {
				t.Errorf("logs:\n%s", s)
			}
		})
	}
}

// The reconciler keeps an unfunded agent's row without counting a failure, so
// it is still there to finish when the ticket is found gone.
func TestReconciler_UnfundedAgentKeepsTheRow(t *testing.T) {
	j := newMemJournal()
	put(t, j, openRec())
	chain := &fakeChain{boxes: map[string]*escrow.TicketRecord{"T": box(escrow.StatusOpen, 0, -time.Minute)}, callErr: fmt.Errorf("wallet: %w", ErrAgentUnfunded)}
	r := testReconciler(j, chain)
	for range reconcileMaxFailures + 2 {
		r.sweep()
	}
	if r.exhausted("T") || len(ids(t, j)) != 1 {
		t.Fatalf("exhausted %v, journal %v; want the row kept and still swept", r.exhausted("T"), ids(t, j))
	}
	chain.boxes["T"] = nil
	r.sweep()
	if got := ids(t, j); len(got) != 0 {
		t.Errorf("journal %v once the ticket is gone, want it forgotten", got)
	}
}

// solanaGrantFixture is the program's own grant ticket: the open the node
// offered the agent, the ticket account it made, and a cluster where the agent
// holds nothing at all.
type solanaGrantFixture struct {
	cluster    *walletCluster
	signer     *countingSolanaSigner
	wallet     *SolanaWallet
	grant      solana.PublicKey
	ticket     *ticket.Ticket
	op         Operator
	offer      string
	wire       []byte
	ticketAcct *rpc.Account
}

func newSolanaGrantFixture(t *testing.T, lamports uint64) *solanaGrantFixture {
	t.Helper()
	base := newSolanaOpenFixture(t, 0, -1)
	var sv struct {
		Offers []struct {
			Name  string `json:"name"`
			Offer string `json:"offer_base64"`
			Wire  string `json:"wire_base64"`
			Spec  struct {
				Payer string `json:"payer"`
				Grant string `json:"grant"`
			} `json:"spec"`
		} `json:"offers"`
	}
	readSolanaFixture(t, "solana_sign_vectors.json", &sv)
	var av struct {
		Accounts []struct {
			Name    string `json:"name"`
			Address string `json:"address"`
			Data    string `json:"data_base64"`
		} `json:"accounts"`
	}
	readSolanaFixture(t, "solana_account_vectors.json", &av)

	f := &solanaGrantFixture{op: base.op}
	// The fixtures' grant_agent key, 32 bytes of its seed.
	f.signer = &countingSolanaSigner{testSolanaSigner: testSolanaSigner{ed25519.NewKeyFromSeed(bytes.Repeat([]byte{23}, 32))}}
	for _, o := range sv.Offers {
		if o.Name == "open_from_grant" {
			if o.Spec.Payer != f.signer.Address() {
				t.Fatalf("agent key %s, offer's agent %s", f.signer.Address(), o.Spec.Payer)
			}
			f.grant, f.offer = solana.MustPublicKey(o.Spec.Grant), o.Offer
			f.wire, _ = base64.StdEncoding.DecodeString(o.Wire)
		}
	}
	id := bytes.Repeat([]byte{0x70}, 16)
	f.ticket = &ticket.Ticket{TicketID: base64.StdEncoding.EncodeToString(id), OperatorID: 1, NodeID: 1, MaxPrice: 250_000, ExpiresAt: 1_790_174_363}
	rc := newRentChain(t, f.signer.testSolanaSigner, lamports)
	rc.d.Mint = base.cluster.d.Mint
	accounts := map[solana.PublicKey]*rpc.Account{
		rc.d.TokenAccount(f.grant): payerTokenAccount(rc.d.Mint, f.grant, zsescrow.TokenInitialized),
	}
	ticketAddr := rc.d.Ticket(rc.d.Node(1, 1), [16]byte(id))
	for _, a := range av.Accounts {
		if a.Name == "ticket_from_grant" {
			if a.Address != ticketAddr.String() {
				t.Fatalf("the program's grant ticket is at %s, not %s", a.Address, ticketAddr)
			}
			data, _ := base64.StdEncoding.DecodeString(a.Data)
			f.ticketAcct = &rpc.Account{Owner: rc.d.Program, Data: data}
			accounts[ticketAddr] = f.ticketAcct
		}
	}
	f.cluster = &walletCluster{rentChain: rc, config: base.cluster.config, accounts: accounts}
	w, err := NewSolanaWallet(t.Context(), SolanaWalletConfig{RPC: f.cluster, Deployment: rc.d, Signer: f.signer, Grant: f.grant,
		Confirm: rpc.ConfirmOptions{Poll: time.Millisecond, HeightCheck: time.Millisecond}})
	if err != nil {
		t.Fatal(err)
	}
	w.now = func() time.Time { return time.Unix(1_790_000_000, 0) }
	f.wallet = w
	return f
}

func (f *solanaGrantFixture) handle() *OpenHandle {
	return &OpenHandle{TicketID: f.ticket.TicketID, Operator: f.op, solana: f.wallet}
}

// An agent that holds nothing signs the program's own grant open, byte for
// byte, and puts no deposit up for it. An offer from another grant this key is
// on is refused unsigned, since the node would be choosing whose money to spend.
func TestSolanaWallet_SignsAGrantsOffer(t *testing.T) {
	f := newSolanaGrantFixture(t, 0)
	h, err := f.wallet.OpenForNode(t.Context(), f.ticket, f.op, f.offer)
	if err != nil {
		t.Fatal(err)
	}
	if len(h.SignedGroup) != 1 || !bytes.Equal(h.SignedGroup[0], f.wire) {
		t.Error("the signed offer is not the program's agent-signed transaction")
	}
	if len(f.cluster.sent) != 0 || f.wallet.GrantID() != testGrantAccount {
		t.Errorf("%d deposits, grant %q", len(f.cluster.sent), f.wallet.GrantID())
	}

	f = newSolanaGrantFixture(t, 0)
	f.wallet.grant = f.wallet.payer
	if _, err := f.wallet.OpenForNode(t.Context(), f.ticket, f.op, f.offer); err == nil || f.signer.asked.Load() != 0 {
		t.Errorf("an offer from another grant: err %v, %d signatures", err, f.signer.asked.Load())
	}
}

// An agent that has lamports ends a grant's ticket as the program does: the
// refund and the rent to the grant, the agent's key named after them, and the
// treasury's account only when the grant's own can't take the refund.
func TestSolanaHandle_EndsAGrantsTicket(t *testing.T) {
	for _, forfeit := range []bool{false, true} {
		f := newSolanaGrantFixture(t, 1_000_000)
		e := zsescrow.Ending{Submitter: f.wallet.payer, OperatorID: 1, NodeID: 1, TicketID: [16]byte(bytes.Repeat([]byte{0x70}, 16)),
			RentPayer: f.grant, Payer: f.wallet.payer, Grant: f.grant}
		if forfeit {
			f.cluster.accounts[f.cluster.d.TokenAccount(f.grant)] = nil
			cfg, err := zsescrow.DecodeConfig(f.cluster.config.Data)
			if err != nil {
				t.Fatal(err)
			}
			e.Treasury, e.Fallback = cfg.Treasury, zsescrow.FallbackWritable
		}
		if _, err := f.handle().RefundInactive(t.Context()); err != nil {
			t.Fatal(err)
		}
		if len(f.cluster.acks) != 1 {
			t.Fatalf("%d transactions sent", len(f.cluster.acks))
		}
		want, err := solana.Compile(f.wallet.payer, solana.Hash{9}, []solana.Instruction{f.cluster.d.RefundInactive(e)}, solana.Legacy)
		if err != nil {
			t.Fatal(err)
		}
		wantBytes, _ := want.MarshalBinary()
		if got, _ := f.cluster.acks[0].Message.MarshalBinary(); !bytes.Equal(got, wantBytes) {
			t.Errorf("forfeit %v: the refund's message is not the one that ends the grant's ticket", forfeit)
		}
	}
}

func TestSolanaWallet_UnfundedAgentSendsNothing(t *testing.T) {
	f := newSolanaGrantFixture(t, 0)
	for name, call := range map[string]func() error{
		"refund": func() error { _, err := f.handle().RefundInactive(t.Context()); return err },
		"lapse":  func() error { _, err := f.handle().SettleLapsed(t.Context()); return err },
		"protest": func() error {
			r := &ticket.UsageReceipt{Sig: base64.StdEncoding.EncodeToString(make([]byte, 64))}
			_, _, err := f.handle().Protest(t.Context(), r, escrow.ProtestReasonBodyHash)
			return err
		},
	} {
		if err := call(); !errors.Is(err, ErrAgentUnfunded) {
			t.Errorf("%s: err = %v, want ErrAgentUnfunded", name, err)
		}
	}
	if len(f.cluster.acks) != 0 || f.signer.asked.Load() != 0 {
		t.Errorf("%d sent, %d signed", len(f.cluster.acks), f.signer.asked.Load())
	}
}

// Every node that reads grant_id also submits the open itself, which is why a
// grant's Open has no path that broadcasts.
func TestGrantNodesSubmitTheOpen(t *testing.T) {
	if !wire.SubmitsOpen(wire.GrantsMinVersion) {
		t.Errorf("a %s node doesn't submit the open", wire.GrantsMinVersion)
	}
}
