/*
 * Copyright (c) 2026. TxnLab Inc.
 * SPDX-License-Identifier: Apache-2.0
 */

// Whether a spending grant would pay for a ticket, before anyone signs one. An
// owner funds a grant and lists agent keys on it; an agent approves a ticket
// and the escrow takes the price from the grant, within the limits of both
// (SPEC.md § 3a "Spending grants").
//
// The contract has the final say. A payer asks here so it can say which limit
// it met. The rules are the same on every rail, checked in the contracts'
// order, and each rail's package maps its own records onto Grant and GrantKey.
//
// Mirrors proto/go/grant; proto/testdata/grant_vectors.json pins the two.

/** How long a spending window lasts. Windows are fixed, not sliding: the first ticket at or after one ends starts the next. */
const WINDOW_SECONDS = 86_400n

/**
 * The longest a grant ticket may run, its settlement grace included. An open
 * ticket holds the grant's money and its place on the key, and neither the
 * agent nor the node that open it owns the grant.
 */
export const MAX_GRANT_TICKET_SECONDS = 86_400n

/** How many operator ids a grant can list. */
export const MAX_GRANT_OPERATORS = 8

/** A rail's grant record, reduced to what decides a ticket. */
export interface Grant {
    /** False once the owner revoked the grant, which is permanent. */
    active: boolean
    /** Unix seconds; no new tickets from then on. */
    expiresAt: bigint
    /** The most micro-USDC all keys together may commit in one window. */
    dailyLimit: bigint
    windowStart: bigint
    /** What they have committed in the window from windowStart. */
    windowSpent: bigint
    /** The approved operator ids, 0 for an empty slot. All zeros approves every operator. */
    operators: readonly bigint[]
    /** The micro-USDC no open ticket holds. */
    balance: bigint
    /** How many more tickets the grant's storage deposit backs. */
    freeSlots: bigint
}

/** A rail's agent-key record, reduced to what decides a ticket. */
export interface GrantKey {
    active: boolean
    expiresAt: bigint
    maxPerTicket: bigint
    dailyLimit: bigint
    windowStart: bigint
    windowSpent: bigint
    totalLimit: bigint
    totalSpent: bigint
    maxOpenTickets: bigint
    openTickets: bigint
}

/** The ticket an agent asks a grant to pay for. */
export interface GrantTicket {
    operatorId: bigint
    maxPrice: bigint
    /** Unix seconds. */
    expiresAt: bigint
    /** The grace the contract will apply, its default filled in. */
    graceSeconds: bigint
}

/**
 * Why a grant won't pay for a ticket. These are wire values: a node names one
 * when it refuses a reserve.
 */
export type GrantReason =
    | 'ticket_too_long'
    | 'free_ticket'
    | 'grant_not_found'
    | 'grant_revoked'
    | 'grant_expired'
    | 'key_not_found'
    | 'key_revoked'
    | 'key_expired'
    | 'over_ticket_limit'
    | 'operator_not_approved'
    | 'over_grant_daily_limit'
    | 'over_key_daily_limit'
    | 'over_key_total_limit'
    | 'too_many_open_tickets'
    | 'balance_too_low'
    | 'deposit_too_low'

/** Whether the grant lets its keys pay operatorId. */
export function approvesOperator(g: Pick<Grant, 'operators'>, operatorId: bigint): boolean {
    return g.operators.every((id) => id === 0n) || g.operators.includes(operatorId)
}

/**
 * checkGrant returns why the grant won't pay for t at now (unix seconds), or
 * undefined when it would. A null g or k is a record that isn't on chain. Where
 * several limits are met it names the one the contract would.
 */
export function checkGrant(g: Grant | null, k: GrantKey | null, t: GrantTicket, now: bigint): GrantReason | undefined {
    if (t.expiresAt + t.graceSeconds > now + MAX_GRANT_TICKET_SECONDS) return 'ticket_too_long'
    if (t.maxPrice === 0n) return 'free_ticket'
    if (g === null) return 'grant_not_found'
    if (!g.active) return 'grant_revoked'
    if (now >= g.expiresAt) return 'grant_expired'
    if (k === null) return 'key_not_found'
    if (!k.active) return 'key_revoked'
    if (now >= k.expiresAt) return 'key_expired'
    if (t.maxPrice > k.maxPerTicket) return 'over_ticket_limit'
    if (!approvesOperator(g, t.operatorId)) return 'operator_not_approved'
    if (spentInWindow(g, now) + t.maxPrice > g.dailyLimit) return 'over_grant_daily_limit'
    if (spentInWindow(k, now) + t.maxPrice > k.dailyLimit) return 'over_key_daily_limit'
    if (k.totalSpent + t.maxPrice > k.totalLimit) return 'over_key_total_limit'
    if (k.openTickets >= k.maxOpenTickets) return 'too_many_open_tickets'
    if (t.maxPrice > g.balance) return 'balance_too_low'
    if (g.freeSlots === 0n) return 'deposit_too_low'
    return undefined
}

/** What counts against a daily limit at now: nothing once the window has ended. */
function spentInWindow(w: { windowStart: bigint; windowSpent: bigint }, now: bigint): bigint {
    return now - w.windowStart >= WINDOW_SECONDS ? 0n : w.windowSpent
}
