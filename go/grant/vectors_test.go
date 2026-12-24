/*
 * Copyright (c) 2026. TxnLab Inc.
 * SPDX-License-Identifier: Apache-2.0
 */

package grant_test

// Cross-impl parity for what a spending grant will pay for: each limit just
// met and just passed, the windows' edges, sums that would wrap, and which
// limit is named when several are met. Generates / verifies
// proto/testdata/grant_vectors.json, which proto/ts replays.
//
// To regenerate after an intentional change:
//
//	cd proto/go && go test ./grant -run TestGrantVectors -update
//
// Without -update, this asserts the on-disk file matches current Go output.

import (
	"bytes"
	"encoding/json"
	"flag"
	"math"
	"os"
	"slices"
	"strconv"
	"testing"

	"github.com/TxnLab/zerosignal/go/grant"
)

var updateVectors = flag.Bool("update", false, "regenerate proto/testdata/grant_vectors.json")

const vectorsPath = "../../testdata/grant_vectors.json"

const (
	now  uint64 = 1_800_000_000
	day  uint64 = 86_400
	none uint64 = math.MaxUint64
)

// The grant, key and ticket every case starts from. No two limits are equal, so
// a check that reads another limit gives another answer somewhere below.
func baseGrant() *grant.Grant {
	return &grant.Grant{
		Active: true, ExpiresAt: now + 30*day,
		DailyLimit: 900_000, WindowStart: now - 1000, WindowSpent: 100_000,
		Operators: [grant.MaxOperators]uint64{7, 0, 12},
		Balance:   600_000, FreeSlots: 3,
	}
}

func baseKey() *grant.Key {
	return &grant.Key{
		Active: true, ExpiresAt: now + 20*day,
		MaxPerTicket: 500_000,
		DailyLimit:   800_000, WindowStart: now - 2000, WindowSpent: 50_000,
		TotalLimit: 2_000_000, TotalSpent: 1_000_000,
		MaxOpenTickets: 4, OpenTickets: 1,
	}
}

func baseTicket() grant.Ticket {
	return grant.Ticket{OperatorID: 7, MaxPrice: 40_000, ExpiresAt: now + 600, GraceSeconds: 100}
}

type input struct {
	g   *grant.Grant
	k   *grant.Key
	t   grant.Ticket
	now uint64
}

var cases = []struct {
	name string
	edit func(in *input)
	want grant.Reason
}{
	{"allowed", func(*input) {}, grant.Allowed},

	{"ends_at_24_hours", func(in *input) { in.t.ExpiresAt, in.t.GraceSeconds = now+day-100, 100 }, grant.Allowed},
	{"ends_past_24_hours", func(in *input) { in.t.ExpiresAt, in.t.GraceSeconds = now+day-99, 100 }, grant.ReasonTicketTooLong},
	{"grace_alone_past_24_hours", func(in *input) { in.t.GraceSeconds = now + day + 1 }, grant.ReasonTicketTooLong},
	{"end_wraps", func(in *input) { in.t.ExpiresAt, in.t.GraceSeconds = none, 600 }, grant.ReasonTicketTooLong},

	{"free", func(in *input) { in.t.MaxPrice = 0 }, grant.ReasonFreeTicket},

	{"no_grant", func(in *input) { in.g = nil }, grant.ReasonGrantNotFound},
	{"grant_revoked", func(in *input) { in.g.Active = false }, grant.ReasonGrantRevoked},
	{"grant_last_second", func(in *input) { in.g.ExpiresAt = now + 1 }, grant.Allowed},
	{"grant_expired", func(in *input) { in.g.ExpiresAt = now }, grant.ReasonGrantExpired},

	{"no_key", func(in *input) { in.k = nil }, grant.ReasonKeyNotFound},
	{"key_revoked", func(in *input) { in.k.Active = false }, grant.ReasonKeyRevoked},
	{"key_last_second", func(in *input) { in.k.ExpiresAt = now + 1 }, grant.Allowed},
	{"key_expired", func(in *input) { in.k.ExpiresAt = now }, grant.ReasonKeyExpired},

	{"at_ticket_limit", func(in *input) { in.k.MaxPerTicket = 40_000 }, grant.Allowed},
	{"over_ticket_limit", func(in *input) { in.k.MaxPerTicket = 39_999 }, grant.ReasonOverTicketLimit},

	{"operator_in_a_later_slot", func(in *input) { in.t.OperatorID = 12 }, grant.Allowed},
	{"operator_not_listed", func(in *input) { in.t.OperatorID = 8 }, grant.ReasonOperatorNotApproved},
	{"no_operators_listed", func(in *input) { in.g.Operators = [grant.MaxOperators]uint64{} }, grant.Allowed},
	{"operator_in_the_last_slot", func(in *input) {
		in.g.Operators = [grant.MaxOperators]uint64{7: 9}
		in.t.OperatorID = 9
	}, grant.Allowed},
	// With no empty slot, operator 0 isn't one CheckAnyTicket can ask about.
	{"every_slot_listed", func(in *input) { in.g.Operators = [grant.MaxOperators]uint64{7, 8, 9, 10, 11, 12, 13, 14} }, grant.Allowed},
	{"only_the_last_slot_listed", func(in *input) { in.g.Operators = [grant.MaxOperators]uint64{7: 9} }, grant.ReasonOperatorNotApproved},

	{"at_grant_daily_limit", func(in *input) { in.g.WindowSpent = 860_000 }, grant.Allowed},
	{"over_grant_daily_limit", func(in *input) { in.g.WindowSpent = 860_001 }, grant.ReasonOverGrantDailyLimit},
	{"grant_window_last_second", func(in *input) { in.g.WindowSpent, in.g.WindowStart = 900_000, now-day+1 }, grant.ReasonOverGrantDailyLimit},
	{"grant_window_over", func(in *input) { in.g.WindowSpent, in.g.WindowStart = 900_000, now-day }, grant.Allowed},
	{"grant_never_spent", func(in *input) { in.g.WindowSpent, in.g.WindowStart = 0, 0 }, grant.Allowed},
	// The contract's clock is the last block's, so a window can start after now.
	{"grant_window_starts_after_now", func(in *input) { in.g.WindowSpent, in.g.WindowStart = 900_000, now+5 }, grant.ReasonOverGrantDailyLimit},
	{"grant_limit_lowered_below_spent", func(in *input) { in.g.DailyLimit = 50_000 }, grant.ReasonOverGrantDailyLimit},
	{"over_grant_daily_limit_in_a_new_window", func(in *input) { in.g.DailyLimit, in.g.WindowStart = 39_999, 0 }, grant.ReasonOverGrantDailyLimit},

	{"at_key_daily_limit", func(in *input) { in.k.WindowSpent = 760_000 }, grant.Allowed},
	{"over_key_daily_limit", func(in *input) { in.k.WindowSpent = 760_001 }, grant.ReasonOverKeyDailyLimit},
	{"key_window_last_second", func(in *input) { in.k.WindowSpent, in.k.WindowStart = 800_000, now-day+1 }, grant.ReasonOverKeyDailyLimit},
	{"key_window_over", func(in *input) { in.k.WindowSpent, in.k.WindowStart = 800_000, now-day }, grant.Allowed},
	{"key_limit_lowered_below_spent", func(in *input) { in.k.DailyLimit = 45_000 }, grant.ReasonOverKeyDailyLimit},

	{"at_key_total_limit", func(in *input) { in.k.TotalSpent = 1_960_000 }, grant.Allowed},
	{"over_key_total_limit", func(in *input) { in.k.TotalSpent = 1_960_001 }, grant.ReasonOverKeyTotalLimit},

	{"last_open_ticket", func(in *input) { in.k.OpenTickets = 3 }, grant.Allowed},
	{"too_many_open_tickets", func(in *input) { in.k.OpenTickets = 4 }, grant.ReasonTooManyOpenTickets},

	{"whole_balance", func(in *input) { in.g.Balance = 40_000 }, grant.Allowed},
	{"balance_too_low", func(in *input) { in.g.Balance = 39_999 }, grant.ReasonBalanceTooLow},
	{"last_slot", func(in *input) { in.g.FreeSlots = 1 }, grant.Allowed},
	{"no_slots", func(in *input) { in.g.FreeSlots = 0 }, grant.ReasonDepositTooLow},

	{"no_limits", func(in *input) {
		in.g.ExpiresAt, in.g.DailyLimit = none, none
		in.k.ExpiresAt, in.k.MaxPerTicket, in.k.DailyLimit, in.k.TotalLimit, in.k.MaxOpenTickets = none, none, none, none, none
	}, grant.Allowed},
	// spent + price wraps to a small number a plain comparison would allow.
	{"grant_daily_sum_wraps", func(in *input) { in.g.WindowSpent, in.g.DailyLimit = none-10, none }, grant.ReasonOverGrantDailyLimit},
	{"key_total_sum_wraps", func(in *input) { in.k.TotalSpent, in.k.TotalLimit = none-10, none }, grant.ReasonOverKeyTotalLimit},

	// Which limit is named when more than one is met: each rule beside the next,
	// since a payer stops asking nodes on some reasons and not on others.
	{"too_long_before_free", func(in *input) { in.t.ExpiresAt, in.t.MaxPrice = now+day+1, 0 }, grant.ReasonTicketTooLong},
	{"free_before_no_grant", func(in *input) { in.t.MaxPrice, in.g = 0, nil }, grant.ReasonFreeTicket},
	{"grant_revoked_before_expired", func(in *input) { in.g.Active, in.g.ExpiresAt = false, 0 }, grant.ReasonGrantRevoked},
	{"grant_expired_before_no_key", func(in *input) { in.g.ExpiresAt, in.k = 0, nil }, grant.ReasonGrantExpired},
	{"grant_before_key", func(in *input) { in.g.Active, in.k.Active = false, false }, grant.ReasonGrantRevoked},
	{"key_revoked_before_expired", func(in *input) { in.k.Active, in.k.ExpiresAt = false, 0 }, grant.ReasonKeyRevoked},
	{"key_expired_before_ticket_limit", func(in *input) { in.k.ExpiresAt, in.k.MaxPerTicket = 0, 1 }, grant.ReasonKeyExpired},
	{"ticket_limit_before_operator", func(in *input) { in.k.MaxPerTicket, in.t.OperatorID = 1, 8 }, grant.ReasonOverTicketLimit},
	{"operator_before_grant_daily", func(in *input) { in.t.OperatorID, in.g.DailyLimit = 8, 1 }, grant.ReasonOperatorNotApproved},
	{"grant_daily_before_key_daily", func(in *input) { in.g.DailyLimit, in.k.DailyLimit = 1, 1 }, grant.ReasonOverGrantDailyLimit},
	{"key_daily_before_key_total", func(in *input) { in.k.DailyLimit, in.k.TotalLimit = 1, 1 }, grant.ReasonOverKeyDailyLimit},
	{"key_total_before_open_tickets", func(in *input) { in.k.TotalLimit, in.k.MaxOpenTickets = 1, 0 }, grant.ReasonOverKeyTotalLimit},
	{"open_tickets_before_balance", func(in *input) { in.k.MaxOpenTickets, in.g.Balance = 0, 0 }, grant.ReasonTooManyOpenTickets},
	{"balance_before_deposit", func(in *input) { in.g.Balance, in.g.FreeSlots = 0, 0 }, grant.ReasonBalanceTooLow},
}

type grantVector struct {
	Active      bool     `json:"active"`
	ExpiresAt   string   `json:"expires_at"`
	DailyLimit  string   `json:"daily_limit"`
	WindowStart string   `json:"window_start"`
	WindowSpent string   `json:"window_spent"`
	Operators   []string `json:"operators"`
	Balance     string   `json:"balance"`
	FreeSlots   string   `json:"free_slots"`
}

type keyVector struct {
	Active         bool   `json:"active"`
	ExpiresAt      string `json:"expires_at"`
	MaxPerTicket   string `json:"max_per_ticket"`
	DailyLimit     string `json:"daily_limit"`
	WindowStart    string `json:"window_start"`
	WindowSpent    string `json:"window_spent"`
	TotalLimit     string `json:"total_limit"`
	TotalSpent     string `json:"total_spent"`
	MaxOpenTickets string `json:"max_open_tickets"`
	OpenTickets    string `json:"open_tickets"`
}

type ticketVector struct {
	OperatorID   string `json:"operator_id"`
	MaxPrice     string `json:"max_price"`
	ExpiresAt    string `json:"expires_at"`
	GraceSeconds string `json:"grace_seconds"`
}

type checkVector struct {
	Name string `json:"name"`
	// Grant and Key are null for a record that isn't on chain.
	Grant  *grantVector `json:"grant"`
	Key    *keyVector   `json:"key"`
	Ticket ticketVector `json:"ticket"`
	Now    string       `json:"now"`
	Reason grant.Reason `json:"reason"`
	// Standing is CheckStanding's answer for the same records.
	Standing grant.Reason `json:"standing"`
	// AnyTicket is CheckAnyTicket's.
	AnyTicket grant.Reason `json:"any_ticket"`
	// What each has spent today, null for a record that isn't on chain.
	GrantSpentToday *string `json:"grant_spent_today"`
	KeySpentToday   *string `json:"key_spent_today"`
}

// reasonVector is an error code: whether it is a Reason, and if so whether
// every node would give it, and what it says.
type reasonVector struct {
	Code      string `json:"code"`
	Known     bool   `json:"known"`
	EveryNode bool   `json:"every_node"`
	Text      string `json:"text"`
}

type vectorsFile struct {
	Version int            `json:"version"`
	Comment string         `json:"comment"`
	Check   []checkVector  `json:"check"`
	Reasons []reasonVector `json:"reasons"`
}

// Every Reason and whether every node would give it, written out apart from
// the package's own table: a payer stops asking on a true, so a wrong one ends
// turns another node would have served.
var reasons = map[grant.Reason]bool{
	grant.ReasonTicketTooLong: false, grant.ReasonFreeTicket: false,
	grant.ReasonGrantNotFound: true, grant.ReasonGrantRevoked: true, grant.ReasonGrantExpired: true,
	grant.ReasonKeyNotFound: true, grant.ReasonKeyRevoked: true, grant.ReasonKeyExpired: true,
	grant.ReasonOverTicketLimit: false, grant.ReasonOperatorNotApproved: false,
	grant.ReasonOverGrantDailyLimit: false, grant.ReasonOverKeyDailyLimit: false, grant.ReasonOverKeyTotalLimit: false,
	grant.ReasonTooManyOpenTickets: true, grant.ReasonBalanceTooLow: false, grant.ReasonDepositTooLow: true,
}

func u64(v uint64) string { return strconv.FormatUint(v, 10) }

func grantOf(g *grant.Grant) *grantVector {
	if g == nil {
		return nil
	}
	v := &grantVector{
		Active: g.Active, ExpiresAt: u64(g.ExpiresAt), DailyLimit: u64(g.DailyLimit),
		WindowStart: u64(g.WindowStart), WindowSpent: u64(g.WindowSpent),
		Balance: u64(g.Balance), FreeSlots: u64(g.FreeSlots),
	}
	for _, id := range g.Operators {
		v.Operators = append(v.Operators, u64(id))
	}
	return v
}

func keyOf(k *grant.Key) *keyVector {
	if k == nil {
		return nil
	}
	return &keyVector{
		Active: k.Active, ExpiresAt: u64(k.ExpiresAt), MaxPerTicket: u64(k.MaxPerTicket),
		DailyLimit: u64(k.DailyLimit), WindowStart: u64(k.WindowStart), WindowSpent: u64(k.WindowSpent),
		TotalLimit: u64(k.TotalLimit), TotalSpent: u64(k.TotalSpent),
		MaxOpenTickets: u64(k.MaxOpenTickets), OpenTickets: u64(k.OpenTickets),
	}
}

func inputFor(edit func(*input)) input {
	in := input{g: baseGrant(), k: baseKey(), t: baseTicket(), now: now}
	edit(&in)
	return in
}

func TestCheck(t *testing.T) {
	seen := map[grant.Reason]bool{}
	for _, c := range cases {
		in := inputFor(c.edit)
		if got := grant.Check(in.g, in.k, in.t, in.now); got != c.want {
			t.Errorf("%s: Check = %q, want %q", c.name, got, c.want)
		}
		seen[c.want] = true
	}
	if !seen[grant.Allowed] {
		t.Error("no case expects the ticket to be allowed")
	}
	for r, every := range reasons {
		if !seen[r] {
			t.Errorf("no case expects %q", r)
		}
		if got, ok := grant.ParseReason(string(r)); got != r || !ok {
			t.Errorf("ParseReason(%q) = %q, %v", r, got, ok)
		}
		if r.EveryNode() != every {
			t.Errorf("%q.EveryNode() = %v, want %v", r, r.EveryNode(), every)
		}
		if r.Text() == "" {
			t.Errorf("%q has no text", r)
		}
	}
	if len(seen) != len(reasons)+1 {
		t.Errorf("the cases expect %d reasons, the table has %d", len(seen)-1, len(reasons))
	}
}

// CheckStanding answers for the records alone: Check's reason when it is about
// the grant or the key, whatever the ticket asks for.
func TestCheckStanding(t *testing.T) {
	standing := map[grant.Reason]bool{
		grant.ReasonGrantNotFound: true, grant.ReasonGrantRevoked: true, grant.ReasonGrantExpired: true,
		grant.ReasonKeyNotFound: true, grant.ReasonKeyRevoked: true, grant.ReasonKeyExpired: true,
	}
	// Check names the ticket's fault here, ahead of the records'.
	masked := map[string]grant.Reason{"free_before_no_grant": grant.ReasonGrantNotFound}
	for _, c := range cases {
		want := masked[c.name]
		if standing[c.want] {
			want = c.want
		}
		in := inputFor(c.edit)
		if got := grant.CheckStanding(in.g, in.k, in.now); got != want {
			t.Errorf("%s: CheckStanding = %q, want %q", c.name, got, want)
		}
	}
}

// CheckAnyTicket refuses only what no ticket could get past: a grant that would
// pay for a cheaper one, or one from another operator, isn't refused.
func TestCheckAnyTicket(t *testing.T) {
	spent := map[string]grant.Reason{
		"grant_window_last_second":        grant.ReasonOverGrantDailyLimit,
		"grant_window_starts_after_now":   grant.ReasonOverGrantDailyLimit,
		"grant_limit_lowered_below_spent": grant.ReasonOverGrantDailyLimit,
		"operator_before_grant_daily":     grant.ReasonOverGrantDailyLimit,
		"grant_daily_before_key_daily":    grant.ReasonOverGrantDailyLimit,
		"key_window_last_second":          grant.ReasonOverKeyDailyLimit,
		"key_limit_lowered_below_spent":   grant.ReasonOverKeyDailyLimit,
		"key_daily_before_key_total":      grant.ReasonOverKeyDailyLimit,
		"key_total_before_open_tickets":   grant.ReasonOverKeyTotalLimit,
		"too_many_open_tickets":           grant.ReasonTooManyOpenTickets,
		"open_tickets_before_balance":     grant.ReasonTooManyOpenTickets,
		"balance_before_deposit":          grant.ReasonBalanceTooLow,
		"no_slots":                        grant.ReasonDepositTooLow,
	}
	seen := 0
	for _, c := range cases {
		in := inputFor(c.edit)
		want, isSpent := spent[c.name]
		if isSpent {
			seen++
		} else {
			want = grant.CheckStanding(in.g, in.k, in.now)
		}
		if got := grant.CheckAnyTicket(in.g, in.k, in.now); got != want {
			t.Errorf("%s: CheckAnyTicket = %q, want %q", c.name, got, want)
		}
	}
	if seen != len(spent) {
		t.Errorf("%d of the %d named cases exist", seen, len(spent))
	}
}

// A window lasts a day from its first ticket, and one that starts after now, by
// a chain clock ahead of this one, still counts.
func TestSpentToday(t *testing.T) {
	for _, c := range []struct {
		start, want uint64
	}{{now, 9}, {now - day + 1, 9}, {now - day, 0}, {0, 0}, {now + 5, 9}} {
		g, k := grant.Grant{WindowStart: c.start, WindowSpent: 9}, grant.Key{WindowStart: c.start, WindowSpent: 9}
		if got := g.SpentToday(now); got != c.want {
			t.Errorf("grant from %d: %d, want %d", c.start, got, c.want)
		}
		if got := k.SpentToday(now); got != c.want {
			t.Errorf("key from %d: %d, want %d", c.start, got, c.want)
		}
	}
}

func TestGrantVectors(t *testing.T) {
	f := vectorsFile{
		Version: 1,
		Comment: "Whether a spending grant would pay for a ticket, and the limit named when it wouldn't; standing is the answer for the grant and key alone, " +
			"any_ticket the answer for a ticket of any price from any node, and the two spent_today what counts against each daily limit. " +
			"reasons: which error codes are one, which of those every node would give, and each in words. " +
			"Regenerate via: cd proto/go && go test ./grant -run TestGrantVectors -update. " +
			"Loaded by proto/go/grant/vectors_test.go and proto/ts/test/grant-vectors.test.ts.",
	}
	for _, c := range cases {
		in := inputFor(c.edit)
		var grantSpent, keySpent *string
		if in.g != nil {
			grantSpent = new(u64(in.g.SpentToday(in.now)))
		}
		if in.k != nil {
			keySpent = new(u64(in.k.SpentToday(in.now)))
		}
		f.Check = append(f.Check, checkVector{
			GrantSpentToday: grantSpent, KeySpentToday: keySpent,
			Name: c.name, Grant: grantOf(in.g), Key: keyOf(in.k),
			Ticket: ticketVector{
				OperatorID: u64(in.t.OperatorID), MaxPrice: u64(in.t.MaxPrice),
				ExpiresAt: u64(in.t.ExpiresAt), GraceSeconds: u64(in.t.GraceSeconds),
			},
			Now: u64(in.now), Reason: grant.Check(in.g, in.k, in.t, in.now),
			Standing: grant.CheckStanding(in.g, in.k, in.now), AnyTicket: grant.CheckAnyTicket(in.g, in.k, in.now),
		})
	}
	var codes []string
	for r := range reasons {
		codes = append(codes, string(r))
	}
	slices.Sort(codes)
	for _, code := range append(codes, "", "grant_unavailable", "GRANT_REVOKED", "grant_revoked ", "constructor") {
		r, known := grant.ParseReason(code)
		f.Reasons = append(f.Reasons, reasonVector{Code: code, Known: known, EveryNode: r.EveryNode(), Text: r.Text()})
	}
	got, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	got = append(got, '\n')
	if *updateVectors {
		if err := os.WriteFile(vectorsPath, got, 0o644); err != nil {
			t.Fatalf("write %s: %v", vectorsPath, err)
		}
		return
	}
	want, err := os.ReadFile(vectorsPath)
	if err != nil {
		t.Fatalf("read %s (regenerate with -update): %v", vectorsPath, err)
	}
	if !bytes.Equal(want, got) {
		t.Fatalf("%s is stale. If intentional, run `cd proto/go && go test ./grant -run TestGrantVectors -update` "+
			"and port the same change to proto/ts/src/grant.", vectorsPath)
	}
}
