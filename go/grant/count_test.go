/*
 * Copyright (c) 2026. TxnLab Inc.
 * SPDX-License-Identifier: Apache-2.0
 */

package grant_test

import (
	"testing"

	"github.com/TxnLab/zerosignal/go/grant"
)

// A counted ticket is held against every limit the contract holds it against,
// so the next one is refused for the limit the first reached.
func TestCount(t *testing.T) {
	const price uint64 = 100_000
	cases := []struct {
		name string
		edit func(g *grant.Grant, k *grant.Key)
		want grant.Reason
	}{
		{"grant daily", func(g *grant.Grant, _ *grant.Key) { g.DailyLimit = g.WindowSpent + price }, grant.ReasonOverGrantDailyLimit},
		{"grant daily, new window", func(g *grant.Grant, _ *grant.Key) { g.WindowStart, g.DailyLimit = now-day, price }, grant.ReasonOverGrantDailyLimit},
		{"key daily", func(_ *grant.Grant, k *grant.Key) { k.DailyLimit = k.WindowSpent + price }, grant.ReasonOverKeyDailyLimit},
		{"key daily, new window", func(_ *grant.Grant, k *grant.Key) { k.WindowStart, k.DailyLimit = now-day, price }, grant.ReasonOverKeyDailyLimit},
		{"key total", func(_ *grant.Grant, k *grant.Key) { k.TotalLimit = k.TotalSpent + price }, grant.ReasonOverKeyTotalLimit},
		{"open tickets", func(_ *grant.Grant, k *grant.Key) { k.MaxOpenTickets = k.OpenTickets + 1 }, grant.ReasonTooManyOpenTickets},
		{"balance", func(g *grant.Grant, _ *grant.Key) { g.Balance = price }, grant.ReasonBalanceTooLow},
		{"deposit", func(g *grant.Grant, _ *grant.Key) { g.FreeSlots = 1 }, grant.ReasonDepositTooLow},
	}
	ticket := grant.Ticket{OperatorID: 7, MaxPrice: price, ExpiresAt: now + 60, GraceSeconds: 60}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			g, k := baseGrant(), baseKey()
			tc.edit(g, k)
			if r := grant.Check(g, k, ticket, now); r != grant.Allowed {
				t.Fatalf("the first ticket is refused: %s", r)
			}
			grant.Count(g, k, price, now)
			if r := grant.Check(g, k, ticket, now); r != tc.want {
				t.Errorf("the second ticket: %q, want %q", r, tc.want)
			}
		})
	}
}

// A window the chain opened by a clock ahead of the node's hasn't ended, so what
// was spent in it still counts.
func TestCount_WindowStartsAfterNow(t *testing.T) {
	g, k := baseGrant(), baseKey()
	g.WindowStart, k.WindowStart = now+5, now+5
	grant.Count(g, k, 100_000, now)
	if g.WindowStart != now+5 || g.WindowSpent != 200_000 || k.WindowStart != now+5 || k.WindowSpent != 150_000 {
		t.Errorf("after one ticket: %+v %+v", g, k)
	}
}

// Counting leaves room the limits still have.
func TestCount_LeavesTheRest(t *testing.T) {
	g, k := baseGrant(), baseKey()
	grant.Count(g, k, 100_000, now)
	if g.Balance != 500_000 || g.FreeSlots != 2 || g.WindowSpent != 200_000 ||
		k.WindowSpent != 150_000 || k.TotalSpent != 1_100_000 || k.OpenTickets != 2 {
		t.Errorf("after one ticket: %+v %+v", g, k)
	}
}
