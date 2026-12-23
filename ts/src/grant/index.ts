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
 * Why a grant won't pay for a ticket. Each is the error code a node refuses the
 * reserve with, and what a payer's caller sees.
 */
export type GrantReason =
    | 'grant_ticket_too_long'
    | 'grant_free_ticket'
    | 'grant_not_found'
    | 'grant_revoked'
    | 'grant_expired'
    | 'grant_key_not_found'
    | 'grant_key_revoked'
    | 'grant_key_expired'
    | 'grant_key_ticket_limit'
    | 'grant_operator_not_approved'
    | 'grant_daily_limit'
    | 'grant_key_daily_limit'
    | 'grant_key_total_limit'
    | 'grant_key_too_many_tickets'
    | 'grant_balance_too_low'
    | 'grant_deposit_too_low'

// Whether every node would give each reason. The others turn on the node: its
// operator, its price, or how long its tickets run.
const EVERY_NODE: ReadonlyMap<string, boolean> = new Map<GrantReason, boolean>([
    ['grant_ticket_too_long', false],
    ['grant_free_ticket', false],
    ['grant_not_found', true],
    ['grant_revoked', true],
    ['grant_expired', true],
    ['grant_key_not_found', true],
    ['grant_key_revoked', true],
    ['grant_key_expired', true],
    ['grant_key_ticket_limit', false],
    ['grant_operator_not_approved', false],
    ['grant_daily_limit', false],
    ['grant_key_daily_limit', false],
    ['grant_key_total_limit', false],
    ['grant_key_too_many_tickets', true],
    ['grant_balance_too_low', false],
    ['grant_deposit_too_low', true],
])

/** Whether an error code is a GrantReason. */
export function isGrantReason(code: string): code is GrantReason {
    return EVERY_NODE.has(code)
}

/**
 * Whether every other node would refuse the ticket for this reason too, so a
 * payer that gets it stops asking. The rest are worth another node: a cheaper
 * one may fit under the limit this one's price passed.
 */
export function everyNodeRefuses(reason: GrantReason): boolean {
    return EVERY_NODE.get(reason) ?? false
}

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
    if (t.expiresAt + t.graceSeconds > now + MAX_GRANT_TICKET_SECONDS) return 'grant_ticket_too_long'
    if (t.maxPrice === 0n) return 'grant_free_ticket'
    // The nulls again for the compiler: checkGrantStanding refuses both.
    if (g === null || k === null) return checkGrantStanding(g, k, now)
    const standing = checkGrantStanding(g, k, now)
    if (standing) return standing
    if (t.maxPrice > k.maxPerTicket) return 'grant_key_ticket_limit'
    if (!approvesOperator(g, t.operatorId)) return 'grant_operator_not_approved'
    if (spentInWindow(g, now) + t.maxPrice > g.dailyLimit) return 'grant_daily_limit'
    if (spentInWindow(k, now) + t.maxPrice > k.dailyLimit) return 'grant_key_daily_limit'
    if (k.totalSpent + t.maxPrice > k.totalLimit) return 'grant_key_total_limit'
    if (k.openTickets >= k.maxOpenTickets) return 'grant_key_too_many_tickets'
    if (t.maxPrice > g.balance) return 'grant_balance_too_low'
    if (g.freeSlots === 0n) return 'grant_deposit_too_low'
    return undefined
}

/**
 * The part of checkGrant that no ticket changes: whether the grant and the key
 * on it may be used at all.
 */
export function checkGrantStanding(g: Grant | null, k: GrantKey | null, now: bigint): GrantReason | undefined {
    if (g === null) return 'grant_not_found'
    if (!g.active) return 'grant_revoked'
    if (now >= g.expiresAt) return 'grant_expired'
    if (k === null) return 'grant_key_not_found'
    if (!k.active) return 'grant_key_revoked'
    if (now >= k.expiresAt) return 'grant_key_expired'
    return undefined
}

/** What counts against a daily limit at now: nothing once the window has ended. */
function spentInWindow(w: { windowStart: bigint; windowSpent: bigint }, now: bigint): bigint {
    return now - w.windowStart >= WINDOW_SECONDS ? 0n : w.windowSpent
}
