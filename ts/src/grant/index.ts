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
// it met. The rules are the same on every rail, and each rail's package maps
// its own records onto Grant and GrantKey. The order is Algorand's; the Solana
// program can name another reason when a ticket breaks more than one rule (see
// proto/go/grant).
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

/** What the owner sets on a grant, and can change until revoking it. */
export interface GrantTerms {
    /** Unix seconds. */
    expiresAt: bigint
    /** Micro-USDC; the contract refuses 0. */
    dailyLimit: bigint
    /** At most MAX_GRANT_OPERATORS approved operator ids, 0 for an empty slot; none approves every operator. */
    operators: readonly bigint[]
}

/**
 * What the owner sets on an agent key, and can change until revoking it. The
 * contract refuses a 0 in all but expiresAt, which would read as either
 * "nothing" or "no limit": an owner who wants no cap passes the largest u64.
 */
export interface GrantKeyLimits {
    /** Unix seconds. */
    expiresAt: bigint
    maxPerTicket: bigint
    dailyLimit: bigint
    totalLimit: bigint
    maxOpenTickets: bigint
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

const everyNode = (text: string) => ({ everyNode: true, text })
const thisNode = (text: string) => ({ everyNode: false, text })

// Whether every node would give each reason, and what it means. The ones
// another node may not give turn on the node: its operator, its price, or how
// long its tickets run. A Map, because codes reach it from the node.
const REASONS: ReadonlyMap<string, { everyNode: boolean; text: string }> = new Map<GrantReason, { everyNode: boolean; text: string }>([
    ['grant_ticket_too_long', thisNode('the ticket would run past the 24 hours a grant allows')],
    ['grant_free_ticket', thisNode('a grant pays only for tickets with a price')],
    ['grant_not_found', everyNode('there is no such grant, or its owner closed it')],
    ['grant_revoked', everyNode('its owner revoked it')],
    ['grant_expired', everyNode('it has expired')],
    ['grant_key_not_found', everyNode("its owner hasn't listed this agent key on it")],
    ['grant_key_revoked', everyNode('its owner revoked this agent key')],
    ['grant_key_expired', everyNode('this agent key has expired')],
    ['grant_key_ticket_limit', thisNode("the price is over this agent key's limit for one ticket")],
    ['grant_operator_not_approved', thisNode("its owner hasn't approved the operator")],
    ['grant_daily_limit', thisNode('the price would pass its daily limit')],
    ['grant_key_daily_limit', thisNode("the price would pass this agent key's daily limit")],
    ['grant_key_total_limit', thisNode("the price would pass this agent key's total limit")],
    ['grant_key_too_many_tickets', everyNode('this agent key has as many tickets open as its limit allows')],
    ['grant_balance_too_low', thisNode("it doesn't hold enough USDC for the price")],
    ['grant_deposit_too_low', everyNode("its storage deposit doesn't cover another open ticket")],
])

/** Whether an error code is a GrantReason. */
export function isGrantReason(code: string): code is GrantReason {
    return REASONS.has(code)
}

/**
 * Whether every other node would refuse the ticket for this reason too, so a
 * payer whose own read of the grant agrees stops asking. The rest are worth
 * another node: a cheaper one may fit under the limit this one's price passed.
 */
export function everyNodeRefuses(reason: GrantReason): boolean {
    return REASONS.get(reason)?.everyNode ?? false
}

/** The reason in words, a clause about the grant to follow "the grant won't pay for this:". */
export function grantReasonText(reason: GrantReason): string {
    return REASONS.get(reason)?.text ?? ''
}

/** Whether the grant lets its keys pay operatorId. */
export function approvesOperator(g: Pick<Grant, 'operators'>, operatorId: bigint): boolean {
    return g.operators.every((id) => id === 0n) || g.operators.includes(operatorId)
}

/**
 * checkGrant returns why the grant won't pay for t at now (unix seconds), or
 * undefined when it would. A null g or k is a record that isn't on chain. Where
 * several limits are met it names the one Algorand's contract would.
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
    if (grantSpentToday(g, now) + t.maxPrice > g.dailyLimit) return 'grant_daily_limit'
    if (grantSpentToday(k, now) + t.maxPrice > k.dailyLimit) return 'grant_key_daily_limit'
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

/**
 * Why the grant would pay for no ticket at all at now, however cheap and from
 * whichever node, or undefined. Go's CheckAnyTicket.
 */
export function checkAnyGrantTicket(g: Grant | null, k: GrantKey | null, now: bigint): GrantReason | undefined {
    // Its own first slot, which it always approves, an empty one included.
    return checkGrant(g, k, { operatorId: g?.operators[0] ?? 0n, maxPrice: 1n, expiresAt: 0n, graceSeconds: 0n }, now)
}

/**
 * What counts against a grant's or a key's daily limit at now: nothing once the
 * window has ended. Go's Grant.SpentToday and Key.SpentToday.
 */
export function grantSpentToday(w: Pick<Grant | GrantKey, 'windowStart' | 'windowSpent'>, now: bigint): bigint {
    return now - w.windowStart >= WINDOW_SECONDS ? 0n : w.windowSpent
}
