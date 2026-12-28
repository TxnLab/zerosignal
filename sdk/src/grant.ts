/*
 * Copyright (c) 2026. TxnLab Inc.
 * SPDX-License-Identifier: Apache-2.0
 */

// Paying from a spending grant (SPEC.md § 3a "Spending grants"). The payer's
// key is then an agent key the grant's owner listed on it: the grant pays for
// every ticket and takes every refund, the node pays for the open and the
// settle, and the agent holds nothing. The twin of proto/go/zs grant.go.

import { parseGrantId as parseAlgorandGrantId } from '@txnlab/zs-proto/escrow'
import {
    type Grant,
    type GrantReason,
    approvesOperator,
    checkAnyGrantTicket,
    checkGrantStanding,
    everyNodeRefuses,
    grantReasonText,
} from '@txnlab/zs-proto/grant'
import { publicKeyBytes } from '@txnlab/zs-proto/solana'
import { GRANTS_MIN_VERSION, opensFromGrants } from '@txnlab/zs-proto/wire'

import { errorKinds, newError } from './codes.js'
import { ZsError, findError } from './errors.js'
import type { Rail } from './network.js'
import type { Operator } from './operator.js'
import type { GrantReading, WalletOpener } from './parts.js'
import type { Clock, Logger } from './ports.js'
import { capacityOf } from './sizing.js'
import { untilAborted } from './sleep.js'
import { pricesNothing } from './solana/credits.js'

/**
 * AgentUnfundedError is a transaction of the payer's own that was not sent,
 * because the payer is an agent key with nothing to pay its fee and no
 * Config.feePayer or solanaFeePayer to pay it. The ticket is
 * left to the node, or to the grant's owner: anyone may refund or lapse one
 * past its deadline, and the money returns to the grant. Go's
 * ErrAgentUnfunded.
 */
export class AgentUnfundedError extends Error {
    override readonly name = 'AgentUnfundedError'

    constructor() {
        super("the agent key holds nothing to pay this transaction's fee")
    }
}

/** Whether err is, or was caused by, an AgentUnfundedError. */
export function isAgentUnfunded(err: unknown): boolean {
    return findError(err, AgentUnfundedError) !== undefined
}

/** The refusal of a grant on an Algorand escrow deployed before them. */
export function noGrantsError(appId: bigint, grantId: bigint): Error {
    return new Error(`wallet: escrow app ${appId} has no spending grants, so it can't pay from grant ${grantId}`)
}

/**
 * checkGrantId throws unless id names a grant as rail spells one: its number on
 * Algorand, its account's address on Solana. Go's parseGrantID.
 */
export function checkGrantId(rail: Rail, id: string): void {
    if (rail !== 'solana') {
        parseAlgorandGrantId(id)
        return
    }
    if (publicKeyBytes(id).every((b) => b === 0)) throw new RangeError('it is the zero address')
}

/**
 * How long a read of the grant steers requests. A stale one costs a round trip
 * to a node that refuses, or passes over an operator approved since, for no
 * longer than this.
 */
export const GRANT_MAX_AGE_MS = 30_000

/** Bounds the read, which a request waits for. */
const GRANT_READ_TIMEOUT_MS = 5_000

/** Bounds it for a catalog, whose readers give up sooner: a CLI allows the whole answer 5 s. */
const GRANT_LIST_TIMEOUT_MS = 2_000

/**
 * How long a catalog goes without a read after one failed, so that a page of
 * them, or the several reads of one, wait once.
 */
export const GRANT_LIST_RETRY_MS = 10_000

/** GrantPayer is the grant a Client's wallet pays from, as last read. Go's grantPayer. */
export class GrantPayer {
    readonly #read: (signal: AbortSignal) => Promise<GrantReading>
    readonly #clock: Clock
    readonly #log: Logger
    // at is undefined once forgotten: a catalog still goes by the rest while the
    // chain can't be read.
    #last: (GrantReading & { at: number | undefined }) | undefined
    // When a catalog's read last failed.
    #listFailed: number | undefined

    private constructor(
        /** The grant as a reserve names it. */
        readonly id: string,
        read: (signal: AbortSignal) => Promise<GrantReading>,
        clock: Clock,
        log: Logger,
    ) {
        this.#read = read
        this.#clock = clock
        this.#log = log
    }

    /** w's grant, undefined when w pays with its own funds. */
    static of(w: Pick<WalletOpener, 'grantId' | 'readGrant'>, clock: Clock, log: Logger): GrantPayer | undefined {
        const id = w.grantId?.() ?? ''
        const read = w.readGrant?.bind(w)
        return id === '' || read === undefined ? undefined : new GrantPayer(id, read, clock, log)
    }

    /**
     * The grant, and why it may not be used at all if it may not. A refusal is
     * always from a fresh read, so an owner's fix takes effect at once. A
     * failed read gives a null grant and no refusal: each node reads the grant
     * for itself, and the contract decides.
     */
    async standing(signal?: AbortSignal): Promise<{ grant: Grant | null; refusal: GrantReason | undefined }> {
        const now = this.#clock()
        const seconds = BigInt(Math.floor(now / 1000))
        const last = this.#last
        if (last !== undefined && this.#fresh(now) && checkGrantStanding(last.grant, last.key, seconds) === undefined) {
            return { grant: last.grant, refusal: undefined }
        }
        const read = await this.#tryFetch(signal)
        if (read === undefined) return { grant: null, refusal: undefined }
        return { grant: read.grant, refusal: checkGrantStanding(read.grant, read.key, seconds) }
    }

    /**
     * The grant a catalog lists for, and whether it is gone, when it pays for
     * nothing. Unlike standing it goes by a recent read whatever that read says,
     * since a listing refuses nobody, and by the last one while the chain can't
     * be read: a tool's config written from a wider list would keep models the
     * grant can't pay for. A null grant that isn't gone was never read.
     */
    async listed(signal?: AbortSignal): Promise<{ grant: Grant | null; gone: boolean }> {
        const now = this.#clock()
        const waiting = this.#listFailed !== undefined && now - this.#listFailed < GRANT_LIST_RETRY_MS
        if (!this.#fresh(now) && !waiting) {
            try {
                await this.#fetch(GRANT_LIST_TIMEOUT_MS, signal)
            } catch (err) {
                signal?.throwIfAborted()
                this.#warn('spending grant could not be read; listing models by its last read', err)
                this.#listFailed = this.#clock()
            }
        }
        const last = this.#last
        return { grant: last?.grant ?? null, gone: last !== undefined && last.grant === null }
    }

    #fresh(now: number): boolean {
        const at = this.#last?.at
        return at !== undefined && now - at < GRANT_MAX_AGE_MS
    }

    /**
     * Reads the grant again after a node gave a reason every node would, and
     * returns why it pays for no ticket at all. undefined when it would pay for
     * one, or can't be read: on one node's word alone that node could end every
     * turn, as could one whose own read of the grant is behind.
     */
    async recheck(signal?: AbortSignal): Promise<GrantReason | undefined> {
        this.forget()
        const now = this.#clock()
        const read = await this.#tryFetch(signal)
        return read && checkAnyGrantTicket(read.grant, read.key, BigInt(Math.floor(now / 1000)))
    }

    /** The grant and the payer's key on it, read now: the caller's own copy, since requests read the original. */
    async fetch(signal?: AbortSignal): Promise<GrantReading> {
        return structuredClone(await this.#fetch(GRANT_READ_TIMEOUT_MS, signal))
    }

    async #fetch(timeoutMs: number, signal?: AbortSignal): Promise<GrantReading> {
        const now = this.#clock()
        const timeout = AbortSignal.timeout(timeoutMs)
        const bound = signal ? AbortSignal.any([signal, timeout]) : timeout
        const read = await untilAborted(this.#read(bound), bound)
        this.#last = { ...read, at: now }
        this.#listFailed = undefined
        return read
    }

    // fetch for a request, which goes on without the grant when it can't be
    // read: undefined then.
    async #tryFetch(signal?: AbortSignal): Promise<GrantReading | undefined> {
        try {
            return await this.#fetch(GRANT_READ_TIMEOUT_MS, signal)
        } catch (err) {
            if (signal?.aborted !== true) this.#warn('spending grant could not be read; leaving it to the nodes', err)
            return undefined
        }
    }

    #warn(message: string, err: unknown): void {
        this.#log.warn(message, { grant: this.id, err: err instanceof Error ? err.message : String(err) })
    }

    /**
     * Drops the last read: a node's answer says it is out of date, or it ended
     * a turn, and the owner may be about to change what it says.
     */
    forget(): void {
        if (this.#last !== undefined) this.#last = { ...this.#last, at: undefined }
    }
}

/**
 * grantBars is why g, null when it could not be read, can't pay op for model:
 * 'unsupported' from a node that opens no ticket from any grant, else the
 * reason, and undefined when nothing bars it. It decides only what no ticket is
 * needed for; the limits are the node's to check, at its price. Routing passes
 * over the nodes it bars, and the catalog leaves them out.
 */
export function grantBars(rail: Rail | undefined, op: Operator, model: string, g: Grant | null): GrantReason | 'unsupported' | undefined {
    if (!opensFromGrants(op.protoVersion)) return 'unsupported'
    const capacity = capacityOf(op, model)
    const free = capacity !== undefined && pricesNothing(capacity)
    // It opens no ticket, so neither the approval nor the price is needed.
    if (free && rail === 'solana') return undefined
    if (g !== null && !approvesOperator(g, BigInt(op.id))) return 'grant_operator_not_approved'
    return free ? 'grant_free_ticket' : undefined
}

/**
 * GrantTurn is what one request's candidates came to under its grant. Go's
 * grantTurn, whose zero value is a payer with its own funds; here such a payer
 * has none.
 */
export class GrantTurn {
    // A node that opens no ticket from any grant, by its version or its own word.
    #unsupported = false
    // The first reason a node was passed over for unasked, and the one a node
    // gave (see refuse).
    #skipped: GrantReason | undefined
    #refused: GrantReason | undefined

    constructor(
        readonly id: string,
        /** The last read of it, null when it could not be read. */
        readonly grant: Grant | null,
    ) {}

    /** Whether op can't serve model from the grant, recording why. */
    passOver(rail: Rail | undefined, op: Operator, model: string): boolean {
        const bar = grantBars(rail, op, model, this.grant)
        if (bar === 'unsupported') this.#unsupported = true
        else if (bar === undefined) return false
        else this.#skipped ??= bar
        return true
    }

    /**
     * Records a node's refusal, undefined from one that opens no ticket from
     * any grant. The first one stands, except that a reason every node would
     * give yields to one about a node's price: the payer's own read
     * contradicted it.
     */
    refuse(reason: GrantReason | undefined): void {
        if (reason === undefined) this.#unsupported = true
        else if (this.#refused === undefined || (everyNodeRefuses(this.#refused) && !everyNodeRefuses(reason))) this.#refused = reason
    }

    /**
     * The error of a request no candidate served because of the grant,
     * undefined when the grant kept none of them from it. A node's own refusal
     * says the most, since it was given at a price.
     */
    failure(model: string): ZsError | undefined {
        const reason = this.#refused ?? this.#skipped
        if (reason !== undefined) return grantError(this.id, model, reason)
        if (!this.#unsupported) return undefined
        return newError(
            'no_grant_capacity',
            `no operator that serves ${model} takes a spending grant yet: its node must run protocol ${GRANTS_MIN_VERSION} or later, started after the escrow gained grants`,
        )
    }
}

/**
 * The wait advised when the grant or the key has every ticket it may have open.
 * One frees as soon as a turn in flight settles, as a slot of a payer's own
 * pool does (poolExhaustedError).
 */
const GRANT_BUSY_RETRY_AFTER_MS = 2_000

/**
 * grantError is the error a grant's refusal ends a request with. Its words are
 * the SDK's, not the node's: only the reason is the node's to say.
 */
export function grantError(id: string, model: string, reason: GrantReason): ZsError {
    const message = `spending grant ${id} won't pay for ${model}: ${grantReasonText(reason)}`
    return newError(reason, message, errorKinds.get(reason) === 'busy' ? { retryAfter: GRANT_BUSY_RETRY_AFTER_MS } : {})
}
