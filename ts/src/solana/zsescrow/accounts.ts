/*
 * Copyright (c) 2026. TxnLab Inc.
 * SPDX-License-Identifier: Apache-2.0
 */

// The program's account decoders. Mirrors proto/go/solana/zsescrow/accounts.go,
// pinned by solana_account_vectors.json. None checks the account's owner,
// which is not in the data: a caller must check the owner is the program (the
// token program for a TokenAccount) before it trusts anything decoded here.

import { type Grant as RailGrant, type GrantKey as RailGrantKey, MAX_GRANT_OPERATORS } from '../../grant/index.js'
import { equalBytes } from '../../util/bytes.js'
import { type Hash, type PublicKey, encodeBase58 } from '../key.js'
import { DecodeError, Reader, decodeUtf8 } from './borsh.js'
import type { ClaimFields } from './instructions.js'
import { ACCOUNT_VERSION, type Addresses, BASE_URL_MAX, discriminator } from './program.js'

export class DiscriminatorError extends Error {
    constructor(want: string) {
        super(`zsescrow: not this account type: want ${want}`)
        this.name = 'DiscriminatorError'
    }
}

/** An account a later program wrote: its reserve bytes may hold fields this decoder can't see, so it refuses rather than guesses. */
export class AccountVersionError extends Error {
    constructor(name: string, v: number) {
        super(`zsescrow: unknown account version: ${name} version ${v}`)
        this.name = 'AccountVersionError'
    }
}

export const CONFIG_SIZE = 349
export const OPERATOR_SIZE = 171
export const NODE_SIZE = 880
export const TICKET_SIZE = 291
export const RENT_POOL_SIZE = 82
export const GRANT_SIZE = 227
export const GRANT_KEY_SIZE = 179
export const TOKEN_ACCOUNT_SIZE = 165

export const OUTPUT_UNITS_LEN = 8
export const RING_DAYS = 30

/** The only status a node is created with. */
export const NODE_ACTIVE = 1

function accountReader(name: string, data: Uint8Array, size: number): Reader {
    if (data.length < 8 || !equalBytes(data.subarray(0, 8), discriminator('account', name))) throw new DiscriminatorError(name)
    if (data.length < size) throw new DecodeError(`${name} of ${data.length} bytes, want ${size}`)
    if (data[8] !== ACCOUNT_VERSION) throw new AccountVersionError(name, data[8]!)
    return new Reader(data, 8)
}

/**
 * The retired fields are the program's: retired with the owed vault, the
 * separate registry pause, the arbiter seat and the grace and lifetime bounds
 * (open takes any, as Algorand's does), but kept in the layout so
 * every later offset stays put on the clusters that already hold a Config.
 * A Config initialized before their retirement holds values there until the
 * admin's next set_config, which zeroes them; nothing reads them.
 */
export interface Config {
    version: number
    bump: number
    stakeVaultBump: number
    retiredOwedVaultBump: number
    usdcDecimals: number
    /** Stops open and every registry write, as Algorand's paused does. */
    paused: boolean
    retiredPauseRegistry: boolean
    feeBps: number
    retiredMaxGrace: number
    defaultGrace: number
    retiredMaxTicketLifetime: bigint
    operatorStake: bigint
    nodeStake: bigint
    nextOperatorId: bigint
    admin: PublicKey
    retiredArbiter: PublicKey
    usdcMint: PublicKey
    treasury: PublicKey
    genesisHash: Hash
    pendingAdmin: PublicKey
    retiredMinGrace: number
    retiredPendingArbiter: PublicKey
    reserve: Uint8Array
}

export function decodeConfig(data: Uint8Array): Config {
    const r = accountReader('Config', data, CONFIG_SIZE)
    return {
        version: r.u8(),
        bump: r.u8(),
        stakeVaultBump: r.u8(),
        retiredOwedVaultBump: r.u8(),
        usdcDecimals: r.u8(),
        paused: r.bool(),
        retiredPauseRegistry: r.bool(),
        feeBps: r.u16(),
        retiredMaxGrace: r.u32(),
        defaultGrace: r.u32(),
        retiredMaxTicketLifetime: r.i64(),
        operatorStake: r.u64(),
        nodeStake: r.u64(),
        nextOperatorId: r.u64(),
        admin: r.key(),
        retiredArbiter: r.key(),
        usdcMint: r.key(),
        treasury: r.key(),
        genesisHash: encodeBase58(r.array(32)),
        pendingAdmin: r.key(),
        retiredMinGrace: r.u32(),
        retiredPendingArbiter: r.key(),
        reserve: r.array(64),
    }
}

/** Variant names; an unknown byte reads as `OperatorStatus(n)`, never as Active. */
export function operatorStatusName(s: number): string {
    return ['Active', 'Evicted'][s] ?? `OperatorStatus(${s})`
}
export const OPERATOR_STATUS_ACTIVE = 0
export const OPERATOR_STATUS_EVICTED = 1

export interface Operator {
    version: number
    status: number
    bump: number
    id: bigint
    nextNodeId: bigint
    liveNodeCount: bigint
    stake: bigint
    owner: PublicKey
    nameRef: PublicKey
    reserve: Uint8Array
}

export function decodeOperator(data: Uint8Array): Operator {
    const r = accountReader('Operator', data, OPERATOR_SIZE)
    return {
        version: r.u8(),
        status: r.u8(),
        bump: r.u8(),
        id: r.u64(),
        nextNodeId: r.u64(),
        liveNodeCount: r.u64(),
        stake: r.u64(),
        owner: r.key(),
        nameRef: r.key(),
        reserve: r.array(64),
    }
}

/** Zero-copy on chain: its fields sit at fixed offsets with no padding, the same bytes a sequential read gives. */
export interface Node {
    version: number
    status: number
    staging: number
    bump: number
    vaultBump: number
    baseUrlLen: number
    pad0: Uint8Array
    signing: PublicKey
    vault: PublicKey
    operator: PublicKey
    baseUrl: string
    operatorId: bigint
    nodeId: bigint
    stake: bigint
    accruedPayout: bigint
    accruedFee: bigint
    liveTickets: bigint
    opensTotal: bigint
    // The metrics are the Algorand NodeRecord's, folded by the same rules.
    lastActivityAt: bigint
    settledCount: bigint
    lapsedCount: bigint
    refundedCount: bigint
    refundedTotal: bigint
    latencyTotalMs: bigint
    latencySamples: bigint
    ttftEwmaMs: bigint
    decodeTpsEwma: bigint
    revenueTotal: bigint
    inputUnitsTotal: bigint
    outputUnits: bigint[]
    ringDay: bigint
    ringRevenue: bigint[]
    protestedCount: bigint
    protestedTotal: bigint
    /** Algorand's ticketsFrozenDispute and totalFrozenDisputeUsdc: the tickets whose two settle halves differed, and Σ what each first half charged. */
    frozenDisputeCount: bigint
    frozenDisputeTotal: bigint
    /** Algorand's ticketsResolvedAdmin and totalResolvedUsdc: the frozen tickets the admin resolved, and Σ the node's award before its fee. */
    resolvedCount: bigint
    resolvedTotal: bigint
    reserve: Uint8Array
}

export function decodeNode(data: Uint8Array): Node {
    const r = accountReader('Node', data, NODE_SIZE)
    const head = { version: r.u8(), status: r.u8(), staging: r.u8(), bump: r.u8(), vaultBump: r.u8(), baseUrlLen: r.u8(), pad0: r.array(2) }
    const keys = { signing: r.key(), vault: r.key(), operator: r.key() }
    const url = r.take(BASE_URL_MAX)
    if (head.baseUrlLen > BASE_URL_MAX) throw new DecodeError(`base_url_len ${head.baseUrlLen}`)
    const baseUrl = decodeUtf8(url.subarray(0, head.baseUrlLen), 'base_url')
    const n = {
        ...head,
        ...keys,
        baseUrl,
        operatorId: r.u64(),
        nodeId: r.u64(),
        stake: r.u64(),
        accruedPayout: r.u64(),
        accruedFee: r.u64(),
        liveTickets: r.u64(),
        opensTotal: r.u64(),
        lastActivityAt: r.i64(),
        settledCount: r.u64(),
        lapsedCount: r.u64(),
        refundedCount: r.u64(),
        refundedTotal: r.u64(),
        latencyTotalMs: r.u64(),
        latencySamples: r.u64(),
        ttftEwmaMs: r.u64(),
        decodeTpsEwma: r.u64(),
        revenueTotal: r.u64(),
        inputUnitsTotal: r.u64(),
        outputUnits: Array.from({ length: OUTPUT_UNITS_LEN }, () => r.u64()),
        ringDay: r.i64(),
        ringRevenue: Array.from({ length: RING_DAYS }, () => r.u64()),
        protestedCount: r.u64(),
        protestedTotal: r.u64(),
        frozenDisputeCount: r.u64(),
        frozenDisputeTotal: r.u64(),
        resolvedCount: r.u64(),
        resolvedTotal: r.u64(),
        reserve: r.array(16),
    }
    return n
}

/**
 * Variant names; an unknown byte reads as `TicketStatus(n)`. The program
 * appends variants and never reorders them, so a value's meaning never
 * changes under a reader.
 */
export function ticketStatusName(s: number): string {
    return ['Open', 'PendingByOperator', 'Frozen', 'PendingByPayer'][s] ?? `TicketStatus(${s})`
}
export const TICKET_OPEN = 0
/** The node posted the first half; it lapses to the node at the deadline unless the payer answers. */
export const TICKET_PENDING_BY_OPERATOR = 1
/** The two halves differed, or the payer protested; only the admin's resolve_frozen ends it. */
export const TICKET_FROZEN = 2
/** The payer posted the first half; refund_inactive refunds it in full at the deadline unless the node answers. */
export const TICKET_PENDING_BY_PAYER = 3

/** Which path froze a ticket, as Algorand's freezeOrigin. Zero unless the ticket is frozen. */
export const FREEZE_ORIGIN_SETTLE_MISMATCH = 1
export const FREEZE_ORIGIN_PROTEST = 2

export interface Ticket {
    version: number
    status: number
    bump: number
    feeBps: number
    grace: number
    openSeq: bigint
    maxPrice: bigint
    /**
     * The first half's claim, all zero on an open ticket, as Algorand's box keeps its pending fields: the other
     * side's half must equal it, settle_lapsed pays it, and a protest's receipt must carry its digest.
     */
    pending: ClaimFields
    openedAt: bigint
    expiresAt: bigint
    payer: PublicKey
    node: PublicKey
    /** The node's key at open, which signs this ticket's receipt; a protest checks the receipt against it, not the current key. */
    nodeSigning: PublicKey
    rentPayer: PublicKey
    /** Algorand's frozenAt and freezeOrigin (FREEZE_ORIGIN_*), for whoever resolves the ticket. */
    frozenAt: bigint
    freezeOrigin: number
    /**
     * The id the address derives from, which the address can't give back. Everything off chain names a ticket by
     * it, so a walk of a node's tickets can match each to the ledger, receipts and journal that name it, as an
     * Algorand box's name is its ticket id.
     */
    ticketId: Uint8Array
    reserve: Uint8Array
}

/**
 * Where a Ticket account's payer key sits, discriminator included: what a
 * getProgramAccounts memcmp matches to list one payer's tickets. Go's
 * TicketPayerOffset.
 */
export const TICKET_PAYER_OFFSET = 131

/**
 * Where a Ticket account's rent payer sits, which is the grant on a grant's
 * ticket: what lists one grant's tickets. Go's TicketRentPayerOffset.
 */
export const TICKET_RENT_PAYER_OFFSET = 227

/** Where a Grant account's owner sits, and a GrantKey account's grant. Go's GrantOwnerOffset and GrantKeyGrantOffset. */
export const GRANT_OWNER_OFFSET = 11
export const GRANT_KEY_GRANT_OFFSET = 11

const I64_MAX = (1n << 63n) - 1n

/** The last moment either half, a cooperative settle or a protest is accepted; settle_lapsed and refund_inactive open after it. */
export function ticketDeadline(t: Pick<Ticket, 'expiresAt' | 'grace'>): bigint {
    const d = t.expiresAt + BigInt(t.grace)
    return d > I64_MAX ? I64_MAX : d
}

export function decodeTicket(data: Uint8Array): Ticket {
    const r = accountReader('Ticket', data, TICKET_SIZE)
    return {
        version: r.u8(),
        status: r.u8(),
        bump: r.u8(),
        feeBps: r.u16(),
        grace: r.u32(),
        openSeq: r.u64(),
        maxPrice: r.u64(),
        pending: {
            amount: r.u64(),
            receiptDigest: r.array(32),
            ttftMs: r.u64(),
            decodeMs: r.u64(),
            inputUnits: r.u64(),
            outputUnits: r.u64(),
            outputUsageType: r.u8(),
            auxUsageType: r.u8(),
            auxCount: r.u64(),
        },
        openedAt: r.i64(),
        expiresAt: r.i64(),
        payer: r.key(),
        node: r.key(),
        nodeSigning: r.key(),
        rentPayer: r.key(),
        frozenAt: r.i64(),
        freezeOrigin: r.u8(),
        ticketId: r.array(16),
        reserve: r.array(7),
    }
}

/**
 * The lamports a payer prepaid for its tickets' rent. What an open can draw,
 * and a withdraw take, is the pool's lamports above its own rent exemption,
 * which is not in the data: the rent of a live ticket sits in the ticket.
 */
export interface RentPool {
    version: number
    bump: number
    openTickets: bigint
    payer: PublicKey
    reserve: Uint8Array
}

export function decodeRentPool(data: Uint8Array): RentPool {
    const r = accountReader('RentPool', data, RENT_POOL_SIZE)
    return { version: r.u8(), bump: r.u8(), openTickets: r.u64(), payer: r.key(), reserve: r.array(32) }
}

/** A grant's status, and an agent key's on one, by variant name; an unknown byte reads as `GrantStatus(n)`, never as Active. */
export function grantStatusName(s: number): string {
    return ['Active', 'Revoked'][s] ?? `GrantStatus(${s})`
}
export const GRANT_STATUS_ACTIVE = 0
export const GRANT_STATUS_REVOKED = 1

/**
 * A spending grant: Algorand's GrantRecord, without its two balances, which
 * are its accounts' own. The USDC is in the grant's associated token account,
 * and the ticket rent is the lamports the grant holds above its own rent.
 */
export interface Grant {
    version: number
    bump: number
    status: number
    owner: PublicKey
    /** The owner's choice, which with the owner gives the address. */
    id: bigint
    openTickets: bigint
    keyCount: bigint
    expiresAt: bigint
    dailyLimit: bigint
    windowStart: bigint
    windowSpent: bigint
    /** The approved operator ids, 0 for an empty slot; all zeros approves every operator. */
    operators: bigint[]
    reserve: Uint8Array
}

export function decodeGrant(data: Uint8Array): Grant {
    const r = accountReader('Grant', data, GRANT_SIZE)
    return {
        version: r.u8(),
        bump: r.u8(),
        status: r.u8(),
        owner: r.key(),
        id: r.u64(),
        openTickets: r.u64(),
        keyCount: r.u64(),
        expiresAt: r.i64(),
        dailyLimit: r.u64(),
        windowStart: r.i64(),
        windowSpent: r.u64(),
        operators: Array.from({ length: MAX_GRANT_OPERATORS }, () => r.u64()),
        reserve: r.array(64),
    }
}

/** One agent's limits on one grant: Algorand's GrantKeyRecord. */
export interface GrantKey {
    version: number
    bump: number
    status: number
    grant: PublicKey
    agent: PublicKey
    expiresAt: bigint
    maxPerTicket: bigint
    dailyLimit: bigint
    windowStart: bigint
    windowSpent: bigint
    totalLimit: bigint
    totalSpent: bigint
    maxOpenTickets: bigint
    openTickets: bigint
    reserve: Uint8Array
}

export function decodeGrantKey(data: Uint8Array): GrantKey {
    const r = accountReader('GrantKey', data, GRANT_KEY_SIZE)
    return {
        version: r.u8(),
        bump: r.u8(),
        status: r.u8(),
        grant: r.key(),
        agent: r.key(),
        expiresAt: r.i64(),
        maxPerTicket: r.u64(),
        dailyLimit: r.u64(),
        windowStart: r.i64(),
        windowSpent: r.u64(),
        totalLimit: r.u64(),
        totalSpent: r.u64(),
        maxOpenTickets: r.u64(),
        openTickets: r.u64(),
        reserve: r.array(32),
    }
}

/**
 * The grant as checkGrant reads it (Grant.View in Go). usdc is its token
 * account's balance, 0 for one that doesn't exist; freeTickets is how many
 * tickets' rent its lamports above its own rent cover, which is what the open
 * draws on.
 */
export function grantView(g: Grant, usdc: bigint, freeTickets: bigint): RailGrant {
    return {
        active: g.status === GRANT_STATUS_ACTIVE,
        expiresAt: unixSeconds(g.expiresAt),
        dailyLimit: g.dailyLimit,
        windowStart: unixSeconds(g.windowStart),
        windowSpent: g.windowSpent,
        operators: g.operators,
        balance: usdc,
        freeSlots: freeTickets,
    }
}

/** The key as checkGrant reads it (GrantKey.View in Go). */
export function grantKeyView(k: GrantKey): RailGrantKey {
    return {
        active: k.status === GRANT_STATUS_ACTIVE,
        expiresAt: unixSeconds(k.expiresAt),
        maxPerTicket: k.maxPerTicket,
        dailyLimit: k.dailyLimit,
        windowStart: unixSeconds(k.windowStart),
        windowSpent: k.windowSpent,
        totalLimit: k.totalLimit,
        totalSpent: k.totalSpent,
        maxOpenTickets: k.maxOpenTickets,
        openTickets: k.openTickets,
    }
}

// A time before 1970 reads as 0, as in Go, whose rules take unsigned seconds.
const unixSeconds = (v: bigint): bigint => (v > 0n ? v : 0n)

/**
 * The grant that paid for the ticket, or undefined for one a wallet paid for.
 * The program records it only as the rent payer, which is otherwise the
 * payer's rent pool or, from before pools, the node's key. Go's Ticket.Grant.
 */
export function ticketGrant(d: Addresses, t: Pick<Ticket, 'payer' | 'nodeSigning' | 'rentPayer'>): PublicKey | undefined {
    return t.rentPayer === d.rentPool(t.payer) || t.rentPayer === t.nodeSigning ? undefined : t.rentPayer
}

export function tokenAccountStateName(s: number): string {
    return ['Uninitialized', 'Initialized', 'Frozen'][s] ?? `TokenAccountState(${s})`
}
export const TOKEN_UNINITIALIZED = 0
export const TOKEN_INITIALIZED = 1
export const TOKEN_FROZEN = 2

/** An SPL token account: a vault, or an owner's USDC account. */
export interface TokenAccount {
    mint: PublicKey
    owner: PublicKey
    amount: bigint
    delegate: PublicKey | null
    state: number
    isNative: bigint | null
    delegatedAmount: bigint
    closeAuthority: PublicKey | null
}

/** The token program's COption: a u32 tag, then the value, which is present (zeroed) even when the tag is 0. */
function cOption<T>(r: Reader, get: () => T): T | null {
    const tag = r.u32()
    const v = get()
    if (tag === 1) return v
    if (tag !== 0) throw new DecodeError(`COption tag ${tag}`)
    return null
}

export function decodeTokenAccount(data: Uint8Array): TokenAccount {
    if (data.length !== TOKEN_ACCOUNT_SIZE) throw new DecodeError(`token account of ${data.length} bytes`)
    const r = new Reader(data)
    return {
        mint: r.key(),
        owner: r.key(),
        amount: r.u64(),
        delegate: cOption(r, () => r.key()),
        state: r.u8(),
        isNative: cOption(r, () => r.u64()),
        delegatedAmount: r.u64(),
        closeAuthority: cOption(r, () => r.key()),
    }
}
