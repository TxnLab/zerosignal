package escrow

import (
	"context"
	"time"
)

// Op-up sizing for the settle fee. finalizeSettlement tops its opcode budget up
// to SETTLE_BASE_BUDGET plus revenueRingOpcodes for the node box and for the
// operator box (zerosignal-contracts' algorand/contracts/ZeroSignalEscrow.algo.ts),
// and each op-up is an inner-txn paid from the group's pooled fee. A composer
// that funds fewer than the contract issues has its settle refused, so the
// constants and ringOpcodes below MIRROR the contract's: change them together,
// the mirror released first.
//
// They size wallet tickets. A grant ticket's target is higher by the contract's
// GRANT_RELEASE_OPCODES, which grantSettleOpUps covers.
const (
	// dayChangeOpcodes mirrors the contract's DAY_CHANGE_OPCODES, what it adds
	// for a box last written on an earlier day. It is not a measured cost: it
	// is large enough that a grouped settle, which has no opcodes to spare for
	// moving a ring to a new day, always op-ups on one.
	dayChangeOpcodes = 120
	// ringGapOpcodesPerIter mirrors the contract's RING_GAP_OPCODES_PER_ITER:
	// an upper bound on the opcode cost of ONE revenue-ring catch-up iteration
	// (bucket zeroing), which the contract runs on BOTH the node and operator
	// boxes.
	ringGapOpcodesPerIter = 40
	// opUpNetOpcodes is what one ensureBudget op-up adds to the budget: the 700
	// opcodes the AVM grants an app call, less the 20 its loop spends issuing
	// the call and the 1 the call itself runs.
	opUpNetOpcodes = 679
	// ensureBudgetMargin is what the compiled ensureBudget adds to the target
	// it is given.
	ensureBudgetMargin = 10
)

// ringOpcodes mirrors ZeroSignalEscrow.revenueRingOpcodes: what the contract
// adds to its opcode target for a box whose revenue ring was last written on
// day lastDay, evaluated at currentDay. 0 on the same day; otherwise the
// zeroing of the skipped days' buckets, and at least dayChangeOpcodes. A gap of
// the ring's whole length or more resets it in one step, so it costs only
// dayChangeOpcodes, as does a box never written (lastDay 0).
//
// Exact, and only safe to call with a box's ACTUAL bucketsLastDay. The reset
// makes it non-monotonic in lastDay (a staler box can score FEWER opcodes than
// a fresher one), so a caller holding only a lower bound on lastDay must use
// BoundedRingOpcodes instead.
func ringOpcodes(lastDay, currentDay uint64) uint64 {
	if currentDay <= lastDay {
		return 0
	}
	gap := currentDay - lastDay
	if gap >= RevenueBucketCount {
		return dayChangeOpcodes
	}
	return max(dayChangeOpcodes, (gap-1)*ringGapOpcodesPerIter)
}

// BoundedRingOpcodes is the monotone upper-bound form of ringOpcodes, for
// callers that know only a LOWER bound on a box's bucketsLastDay (e.g. a node
// tracking the day of its own last settle, which pins both its node box and its
// operator rollup at or after that day). It charges a gap past the ring's
// length for the longest catch-up rather than for the contract's one-step
// reset.
//
// That is what makes it usable as a bound: a 40-day-stale box resets for
// dayChangeOpcodes while a 20-day-stale box zeroes 19 buckets, so
// ringOpcodes(lowerBound) can UNDER-state a fresher box and under-fund the fee.
// Here, for any actual day d >= lastDay,
// ringOpcodes(d, currentDay) <= BoundedRingOpcodes(lastDay, currentDay).
func BoundedRingOpcodes(lastDay, currentDay uint64) uint64 {
	if currentDay <= lastDay {
		return 0
	}
	gap := min(currentDay-lastDay, RevenueBucketCount)
	return max(dayChangeOpcodes, (gap-1)*ringGapOpcodesPerIter)
}

// OpUpsForRingOpcodes converts ring opcodes (summed across the node + operator
// boxes) into the number of finalize op-up inner-txns to fund for them:
// ceil((opcodes + ensureBudgetMargin) / opUpNetOpcodes), and 0 for none.
//
// The single-app-call settles add one base op-up of their own for
// SETTLE_BASE_BUDGET, which their entry budget doesn't cover. The grouped
// settle needs no base op-up. When both boxes were last written today it
// arrives with the whole target, margin included. Otherwise it arrives with at
// least SETTLE_BASE_BUDGET, so this many op-ups always reach the target.
func OpUpsForRingOpcodes(opcodes uint64) uint64 {
	if opcodes == 0 {
		return 0
	}
	return (opcodes + ensureBudgetMargin + opUpNetOpcodes - 1) / opUpNetOpcodes
}

// grantReleaseOpcodes mirrors the contract's GRANT_RELEASE_OPCODES, what a grant
// ticket's settle adds to its opcode target for rewriting the grant and key
// boxes.
const grantReleaseOpcodes = 160

// grantSettleOpUps is the op-ups a settle funds beyond a wallet ticket's: one
// for a grant ticket, 0 when grantID is 0. Sized on its own rather than with the
// rings, so a caller passes GapOpUps without knowing what paid for the ticket.
// That can fund one more than the contract issues, a min fee: always for a settle
// or lapse sent alone, whose base op-up has room for the two boxes, and after a
// day change for a grouped one.
func grantSettleOpUps(grantID uint64) uint64 {
	if grantID == 0 {
		return 0
	}
	return OpUpsForRingOpcodes(grantReleaseOpcodes)
}

// gapSettleOpUps reads the node + operator boxes' bucketsLastDay and returns the
// extra finalize op-up inner-txns a single-app-call settle must fund, beyond its
// base one, so it does not revert on group credit when finalize tops the opcode
// budget up for the two revenue rings.
//
// Best-effort: a box-read error or an absent box (mid-flight unregister, which
// the contract skips too) contributes 0. The base op-up alone still covers a
// day change; the worst case is a fee-short revert on a rare long-gap settle,
// which the driver's retry / lapse backstop re-attempts. Day bucketing uses
// wall-clock time, which mirrors the contract's Global.latestTimestamp closely
// enough for fee sizing: the base op-up also covers a settle that lands just
// after midnight.
func (c *Client) gapSettleOpUps(ctx context.Context, operatorID, nodeID uint64) uint64 {
	currentDay := uint64(time.Now().Unix()) / SecondsPerDay
	var opcodes uint64
	if node, err := ReadNodeBox(ctx, c.AppID, operatorID, nodeID, c.Algod); err == nil && node != nil {
		opcodes += ringOpcodes(node.BucketsLastDay, currentDay)
	}
	if op, err := ReadOperatorBox(ctx, c.AppID, operatorID, c.Algod); err == nil && op != nil {
		opcodes += ringOpcodes(op.BucketsLastDay, currentDay)
	}
	return OpUpsForRingOpcodes(opcodes)
}
