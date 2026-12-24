package escrow

import "testing"

// The contract's side of the settle budget: zerosignal-contracts'
// ZeroSignalEscrow.algo.ts has the target, and the rest was measured by running
// the compiled program (the lowest of each path). The numbers are literals, not
// the code's own constants, so a wrong constant there shows up here.
const (
	settleBaseBudget    = 620
	groupedSameDayEntry = 659 // left at ensureBudget in a co-signed settle group
	groupedEntryBudget  = 627 // the same, on a day change
	leastSoloEntry      = 247 // a settle sent alone that finalizes, on a day change
	maxTotalRingOpcodes = 2 * 28 * 40
	grantRelease        = 160 // what a grant ticket adds to the target
)

// opUpsIssued is how many op-ups the compiled ensureBudget issues for target: it
// adds 10 to it, and each op-up spends 21 of the 700 opcodes it brings.
func opUpsIssued(entry, target uint64) uint64 {
	target += 10
	if entry >= target {
		return 0
	}
	return (target - entry + 679 - 1) / 679
}

// TestRingOpcodes pins the off-chain mirror to ZeroSignalEscrow.revenueRingOpcodes.
// Drift here means the composer mis-sizes the settle fee, so keep this table in
// lockstep with the contract.
func TestRingOpcodes(t *testing.T) {
	cases := []struct {
		name             string
		lastDay, current uint64
		want             uint64
	}{
		{"never written (0)", 0, 100, 120},
		{"same day", 100, 100, 0},
		{"clock regressed (current < last)", 100, 99, 0},
		{"next day", 100, 101, 120},
		{"gap 4: 3 buckets cost the floor", 100, 104, 120},
		{"gap 5: 4 buckets", 100, 105, 160},
		{"gap 10: 9 buckets", 100, 110, 360},
		{"gap 29: 28 buckets, the longest catch-up", 100, 129, 1120},
		{"gap == RevenueBucketCount resets", 100, 100 + RevenueBucketCount, 120},
		{"gap > RevenueBucketCount resets", 100, 200, 120},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := ringOpcodes(tc.lastDay, tc.current); got != tc.want {
				t.Fatalf("ringOpcodes(%d, %d) = %d, want %d", tc.lastDay, tc.current, got, tc.want)
			}
		})
	}
}

func TestOpUpsForRingOpcodes(t *testing.T) {
	for _, tc := range []struct{ opcodes, want uint64 }{
		{0, 0},
		{1, 1},
		{120, 1},
		{669, 1},
		{670, 2},
		{1348, 2},
		{1349, 3},
		{1360, 3}, // both boxes 18 days old: refused when funded for 2
		{2080, 4}, // both boxes 27 days old: refused when funded for 3
		{2320, 4}, // both boxes at the bound's longest catch-up
	} {
		if got := OpUpsForRingOpcodes(tc.opcodes); got != tc.want {
			t.Errorf("OpUpsForRingOpcodes(%d) = %d, want %d", tc.opcodes, got, tc.want)
		}
	}
}

// Neither path may fund fewer op-ups than the contract issues, at any total the
// two rings can reach.
func TestSettleOpUpsNeverUnderFund(t *testing.T) {
	if issued := opUpsIssued(groupedSameDayEntry, settleBaseBudget); issued != 0 {
		t.Fatalf("a same-day grouped settle issues %d op-ups, want 0", issued)
	}
	for opcodes := uint64(1); opcodes <= maxTotalRingOpcodes; opcodes++ {
		target := settleBaseBudget + opcodes
		funded := OpUpsForRingOpcodes(opcodes)
		if issued := opUpsIssued(groupedEntryBudget, target); funded < issued {
			t.Fatalf("grouped settle at %d ring opcodes: funds %d op-ups, contract issues %d", opcodes, funded, issued)
		}
		if issued := opUpsIssued(leastSoloEntry, target); 1+funded < issued {
			t.Fatalf("separate settle at %d ring opcodes: funds %d op-ups, contract issues %d", opcodes, 1+funded, issued)
		}
	}
	if got := OpUpsForRingOpcodes(0); got != 0 {
		t.Fatalf("a same-day grouped settle must fund 0 op-ups, got %d", got)
	}
}

// The same for a grant ticket, whose op-ups a composer adds to the rings' own.
// The entry budgets were measured on wallet tickets, so this also asks for 100
// opcodes to spare.
func TestGrantSettleOpUpsNeverUnderFund(t *testing.T) {
	if got := grantSettleOpUps(0); got != 0 {
		t.Fatalf("a wallet ticket funds %d grant op-ups, want 0", got)
	}
	if got := grantSettleOpUps(1); got != 1 {
		t.Fatalf("a grant ticket funds %d op-ups of its own, want 1", got)
	}
	for opcodes := uint64(0); opcodes <= maxTotalRingOpcodes; opcodes++ {
		target := uint64(settleBaseBudget + grantRelease + opcodes)
		funded := OpUpsForRingOpcodes(opcodes) + grantSettleOpUps(1)
		if issued := opUpsIssued(groupedEntryBudget-100, target); funded < issued {
			t.Fatalf("grouped settle at %d ring opcodes: funds %d op-ups, contract issues %d", opcodes, funded, issued)
		}
		if issued := opUpsIssued(leastSoloEntry-100, target); 1+funded < issued {
			t.Fatalf("separate settle at %d ring opcodes: funds %d op-ups, contract issues %d", opcodes, 1+funded, issued)
		}
	}
}

// One box a day behind is enough to make the grouped settle op-up, and a
// separate settle whose box reads failed still funds a day change on both.
func TestADayChangeBuysExactlyOneOpUp(t *testing.T) {
	for _, boxes := range []uint64{1, 2} {
		target := settleBaseBudget + boxes*dayChangeOpcodes
		if got := opUpsIssued(groupedEntryBudget, target); got != 1 {
			t.Errorf("grouped settle, %d box(es) behind: contract issues %d op-ups, want 1", boxes, got)
		}
		if got := opUpsIssued(leastSoloEntry, target); got != 1 {
			t.Errorf("separate settle, %d box(es) behind: contract issues %d op-ups, want 1", boxes, got)
		}
	}
}

// TestBoundedRingOpcodes checks the two properties that make it usable as an
// upper bound by a caller holding only a LOWER bound on a box's bucketsLastDay
// (the node's own last-settle day): it is monotonically non-increasing in
// lastDay, and it dominates the exact ringOpcodes for every actual day at or
// after that lower bound.
func TestBoundedRingOpcodes(t *testing.T) {
	const today = 1_000

	for _, tc := range []struct {
		name    string
		lastDay uint64
		want    uint64
	}{
		{"nothing known (0)", 0, 1160},
		{"same day", today, 0},
		{"clock regressed", today + 1, 0},
		{"next day", today - 1, 120},
		{"gap 5", today - 5, 160},
		{"gap 29", today - 29, 1120},
		{"gap == RevenueBucketCount does NOT reset", today - RevenueBucketCount, 1160},
		{"far past clamps", today - 500, 1160},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := BoundedRingOpcodes(tc.lastDay, today); got != tc.want {
				t.Fatalf("BoundedRingOpcodes(%d, %d) = %d, want %d", tc.lastDay, today, got, tc.want)
			}
		})
	}

	// Monotone non-increasing in lastDay. ringOpcodes is NOT (its reset drops
	// back to the floor), which is exactly why this variant exists.
	for lastDay := uint64(today - 60); lastDay < today; lastDay++ {
		cur, next := BoundedRingOpcodes(lastDay, today), BoundedRingOpcodes(lastDay+1, today)
		if next > cur {
			t.Fatalf("not monotone: BoundedRingOpcodes(%d)=%d < BoundedRingOpcodes(%d)=%d",
				lastDay, cur, lastDay+1, next)
		}
	}

	// Domination: for any actual box day d >= the tracked lower bound, the
	// contract's exact figure never exceeds the bound. This is the property
	// ComposeSettleGroup's fee relies on: the operator box can be FRESHER than
	// the node's tracked day (a sibling node settled), and a fresher box can
	// zero MORE buckets than one stale enough to reset.
	for lowerBound := uint64(today - 60); lowerBound <= today; lowerBound++ {
		bound := BoundedRingOpcodes(lowerBound, today)
		for d := lowerBound; d <= today; d++ {
			if exact := ringOpcodes(d, today); exact > bound {
				t.Fatalf("bound violated: lowerBound=%d bound=%d, but ringOpcodes(%d)=%d",
					lowerBound, bound, d, exact)
			}
		}
	}
}
