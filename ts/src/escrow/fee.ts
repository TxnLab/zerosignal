/*
 * Copyright (c) 2026. TxnLab Inc.
 * SPDX-License-Identifier: Apache-2.0
 */

// Settle-fee sizing for ZeroSignalEscrow. Mirrors proto/go/escrow/fee.go and
// settle_budget.go, which mirror ZeroSignalEscrow.finalizeSettlement. The fee
// itself is the same on every rail and lives in ../settle; it is re-exported
// here for callers that import it from escrow. All amounts are microUSDC.

import { REVENUE_BUCKET_COUNT } from './constants.js'

export { computeFeeBreakdown, netFee, type FeeBreakdown } from '../settle/fee.js'

// Mirror the contract's DAY_CHANGE_OPCODES, RING_GAP_OPCODES_PER_ITER and
// GRANT_RELEASE_OPCODES, then what one op-up adds to the opcode budget (700 less
// the 21 it costs) and what the compiled ensureBudget adds to its target. Go's
// settle_budget.go says what each is for.
const DAY_CHANGE_OPCODES = 120n
const RING_GAP_OPCODES_PER_ITER = 40n
const GRANT_RELEASE_OPCODES = 160n
const OP_UP_NET_OPCODES = 679n
const ENSURE_BUDGET_MARGIN = 10n

// settleInnerCount is an upper bound on the USDC disbursement inner-txns a
// settle submits: operator payout and treasury fee when amountCharged > 0, and
// a refund when maxPrice > amountCharged. It deliberately takes no feeBps: a
// composer holding a cached fee global that the admin rotated mid-ticket would
// under-count either way and under-fund the settle, while this bound never
// under-counts and over-counts by at most one. A grant ticket (grantId not 0)
// sends no refund: the USDC never leaves the app, and the grant's balance is
// raised instead.
export function settleInnerCount(amountCharged: bigint, maxPrice: bigint, grantId = 0n): bigint {
    let inners = 0n
    if (amountCharged > 0n) inners += 2n
    if (grantId === 0n && maxPrice > amountCharged) inners += 1n
    return inners
}

// grantSettleOpUps is the op-ups a settle funds beyond a wallet ticket's: what
// rewriting the grant and key boxes adds to the contract's opcode target, 0 when
// grantId is 0. Go's grantSettleOpUps says why it is sized apart from the rings.
export function grantSettleOpUps(grantId: bigint): bigint {
    return grantId === 0n ? 0n : opUpsForRingOpcodes(GRANT_RELEASE_OPCODES)
}

// The cost of moving a ring on by gap days, at least DAY_CHANGE_OPCODES.
function catchUpOpcodes(gap: bigint): bigint {
    const zeroing = (gap - 1n) * RING_GAP_OPCODES_PER_ITER
    return zeroing > DAY_CHANGE_OPCODES ? zeroing : DAY_CHANGE_OPCODES
}

// ringOpcodes is what the contract adds to its opcode target for a box whose
// revenue ring was last written on lastDay: 0 on the same day, otherwise the
// zeroing of the skipped days' buckets and at least DAY_CHANGE_OPCODES. Only
// safe with the box's ACTUAL bucketsLastDay: a gap of the whole ring resets it
// in one step, so a staler box can cost less. Given only a lower bound on
// lastDay, use boundedRingOpcodes.
export function ringOpcodes(lastDay: bigint, currentDay: bigint): bigint {
    if (currentDay <= lastDay) return 0n
    const gap = currentDay - lastDay
    if (gap >= BigInt(REVENUE_BUCKET_COUNT)) return DAY_CHANGE_OPCODES
    return catchUpOpcodes(gap)
}

// boundedRingOpcodes is ringOpcodes made monotone by charging a gap past the
// ring's length for the longest catch-up rather than the reset, so it
// upper-bounds any box written on or after lastDay.
export function boundedRingOpcodes(lastDay: bigint, currentDay: bigint): bigint {
    if (currentDay <= lastDay) return 0n
    const gap = currentDay - lastDay
    const ring = BigInt(REVENUE_BUCKET_COUNT)
    return catchUpOpcodes(gap < ring ? gap : ring)
}

// opUpsForRingOpcodes converts ring opcodes (summed over the node and operator
// boxes) into the op-up inner-txns a settle must fund for them:
// ceil((opcodes + ENSURE_BUDGET_MARGIN) / OP_UP_NET_OPCODES), and 0 for none.
// The settles sent alone add one base op-up of their own.
export function opUpsForRingOpcodes(opcodes: bigint): bigint {
    if (opcodes === 0n) return 0n
    return (opcodes + ENSURE_BUDGET_MARGIN + OP_UP_NET_OPCODES - 1n) / OP_UP_NET_OPCODES
}
