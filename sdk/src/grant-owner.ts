/*
 * Copyright (c) 2026. TxnLab Inc.
 * SPDX-License-Identifier: Apache-2.0
 */

// The owner's side of a spending grant (SPEC.md § 3a "The owner's calls"):
// creating and funding it, the agent keys on it and their limits, and getting
// the money back. The twin of go/zs grant_owner.go; each rail's half is in
// escrow/grant-owner.ts and solana/grant-owner.ts.

import { type Grant, type GrantKey, type GrantKeyLimits, type GrantTerms, MAX_GRANT_OPERATORS } from '@txnlab/zs-proto/grant'
import type { Verdict } from '@txnlab/zs-proto/settle'

import type { Clock } from './ports.js'
import { RECONCILE_SKEW_MS } from './reconcile.js'

/** A grant as its owner sees it. */
export interface OwnedGrant extends Grant {
    /** Names it as Config.grantId does. */
    id: string
    owner: string
    openTickets: bigint
    /** The ticket-storage deposit no open ticket holds, which the owner can withdraw: µALGO on Algorand, lamports on Solana. */
    freeDeposit: bigint
    /** The agent keys on it, ordered by address. */
    keys: OwnedGrantKey[]
}

/** An agent key on a grant. */
export interface OwnedGrantKey extends GrantKey {
    agent: string
}

/**
 * What a grant's storage costs, in µALGO or lamports. Each is returned: the
 * ticket's when the ticket ends, the key's when it is deleted, and the grant's
 * when it closes.
 */
export interface GrantCosts {
    grant: bigint
    key: bigint
    ticket: bigint
}

/** What an owner puts in a grant or takes out of it. */
export interface GrantFunds {
    /** Micro-USDC of its balance; absent is none. */
    usdc?: bigint | undefined
    /** Ticket-storage deposit, in µALGO or lamports: GrantCosts.ticket for each ticket open at once. Absent is none. */
    deposit?: bigint | undefined
}

/** A live ticket opened from a grant. Go's GrantTicket. */
export interface OwnedGrantTicket {
    /** Base64, as everywhere off chain. */
    id: string
    grantId: string
    agent: string
    operatorId: bigint
    nodeId: bigint
    maxPrice: bigint
    /** Unix seconds. */
    deadline: bigint
    /** What the contract allows on it now. endTicket acts on refundInactive and settleLapsed. */
    verdict: Verdict
}

/** No grant has the id: never created, or closed. Go's ErrGrantNotFound. */
export class GrantNotFoundError extends Error {
    override readonly name = 'GrantNotFoundError'
    constructor(readonly grantId: string) {
        super(`no such spending grant: ${grantId}`)
    }
}

/** The grant belongs to another account. Go's ErrNotGrantOwner. */
export class NotGrantOwnerError extends Error {
    override readonly name = 'NotGrantOwnerError'
    constructor(
        readonly grantId: string,
        readonly owner: string,
    ) {
        super(`the spending grant belongs to another account: ${grantId} is ${owner}'s`)
    }
}

/**
 * A close, or a key's deletion, while a ticket it opened is live. endTicket ends
 * one past its deadline. The chain's refusal is one too, as the cause, since a
 * ticket can open after the owner's read, and a fresh read may not show it yet.
 * Go's ErrGrantHasTickets.
 */
export class GrantHasTicketsError extends Error {
    override readonly name = 'GrantHasTicketsError'
    constructor(why: string, cause?: unknown) {
        super(`tickets are still open: ${why}`, { cause })
    }
}

/** A call that needs a signature on a GrantOwner built without a signer. Go's ErrNoOwnerKey. */
export class NoOwnerKeyError extends Error {
    override readonly name = 'NoOwnerKeyError'
    constructor() {
        super('the grant owner has no signer')
    }
}

/** The deployed escrow has no spending grants. Go's escrow.ErrNoGrants. */
export class NoGrantsError extends Error {
    override readonly name = 'NoGrantsError'
    constructor() {
        super('escrow: the deployed app has no spending grants')
    }
}

/**
 * An owner's call that was sent and then failed, or that was sent, or may have
 * been, and was never seen to confirm. It may have landed in the second case, so
 * txid lets the caller look before it calls again. Go returns the txid beside
 * the error.
 */
export class GrantCallSentError extends Error {
    override readonly name = 'GrantCallSentError'
    constructor(
        readonly txid: string,
        msg: string,
        cause?: unknown,
    ) {
        super(msg, { cause })
    }
}

/** Funds with both halves said. */
export type GrantAmounts = Required<{ [K in keyof GrantFunds]: bigint }>

/**
 * What each rail does. GrantOwner has read the grant and checked the call
 * before it asks for one. Go's grantOwnerChain.
 */
export interface GrantOwnerChain {
    readonly owner: string
    readonly canSign: boolean
    costs(signal?: AbortSignal): Promise<GrantCosts>
    list(signal?: AbortSignal): Promise<OwnedGrant[]>
    /** Null for a grant that isn't on chain. */
    read(id: string, signal?: AbortSignal): Promise<OwnedGrant | null>
    /** Throws for an address no agent can have. */
    checkAgent(agent: string): void

    create(t: GrantTerms, f: GrantAmounts, signal?: AbortSignal): Promise<{ id: string; txid: string }>
    fund(id: string, f: GrantAmounts, signal?: AbortSignal): Promise<string>
    update(id: string, t: GrantTerms, signal?: AbortSignal): Promise<string>
    withdraw(id: string, f: GrantAmounts, signal?: AbortSignal): Promise<string>
    revoke(id: string, signal?: AbortSignal): Promise<string>
    /** Deletes the keys of agents, at most GRANT_CLOSE_KEYS, and the grant, all or none of them. */
    close(id: string, agents: readonly string[], signal?: AbortSignal): Promise<string>
    addKey(id: string, agent: string, l: GrantKeyLimits, signal?: AbortSignal): Promise<string>
    updateKey(id: string, agent: string, l: GrantKeyLimits, signal?: AbortSignal): Promise<string>
    revokeKey(id: string, agent: string, signal?: AbortSignal): Promise<string>
    deleteKey(id: string, agent: string, signal?: AbortSignal): Promise<string>

    /** The grant's live tickets, judged at now. */
    tickets(id: string, now: Date, signal?: AbortSignal): Promise<OwnedGrantTicket[]>
    end(t: OwnedGrantTicket, signal?: AbortSignal): Promise<string>
}

/**
 * How many keys the transaction that closes a grant can delete with it. An
 * Algorand group holds 16 transactions, and the close is one. A Solana
 * transaction has room for as many. Go's GrantCloseKeys.
 */
export const GRANT_CLOSE_KEYS = 15

/**
 * GrantOwner manages the spending grants one account owns, on either rail.
 * algorandGrantOwner and solanaGrantOwner build one; without a signer it only
 * reads. Its calls resolve once the chain has confirmed them, to the
 * transaction's id. Two calls on one grant at once can each act on what the
 * other is changing.
 */
export class GrantOwner {
    readonly #chain: GrantOwnerChain
    readonly #clock: Clock

    /** @internal */
    constructor(chain: GrantOwnerChain, clock: Clock = Date.now) {
        this.#chain = chain
        this.#clock = clock
    }

    /** The account that owns the grants, signs and pays for each call, and takes every withdrawal. */
    get owner(): string {
        return this.#chain.owner
    }

    /** What a grant's storage costs now. */
    costs(signal?: AbortSignal): Promise<GrantCosts> {
        return this.#chain.costs(signal)
    }

    /** Every grant the owner holds, revoked ones included. */
    grants(signal?: AbortSignal): Promise<OwnedGrant[]> {
        return this.#chain.list(signal)
    }

    /** One grant and its keys. It must be the owner's: GrantNotFoundError and NotGrantOwnerError say it isn't. */
    async grant(id: string, signal?: AbortSignal): Promise<OwnedGrant> {
        const g = await this.#chain.read(id, signal)
        if (g === null) throw new GrantNotFoundError(id)
        if (g.owner !== this.#chain.owner) throw new NotGrantOwnerError(id, g.owner)
        return g
    }

    /** Makes a grant holding f. It has no agent keys yet: addKey lists one. */
    async create(t: GrantTerms, f: GrantFunds, signal?: AbortSignal): Promise<{ id: string; txid: string }> {
        this.#checkTerms(t)
        return this.#chain.create(t, amounts(f), signal)
    }

    /** Adds f to a grant's balance and ticket storage. */
    async fund(id: string, f: GrantFunds, signal?: AbortSignal): Promise<string> {
        const a = amounts(f)
        if (a.usdc === 0n && a.deposit === 0n) throw new Error('fund a spending grant with nothing')
        activeGrant(await this.#toChange(id, signal))
        return this.#chain.fund(id, a, signal)
    }

    /** Replaces an active grant's terms. What today's tickets spent still counts. */
    async update(id: string, t: GrantTerms, signal?: AbortSignal): Promise<string> {
        this.#checkTerms(t)
        activeGrant(await this.#toChange(id, signal))
        return this.#chain.update(id, t, signal)
    }

    /** Sends the owner f of the grant's balance and free ticket storage, whether or not the grant is revoked. */
    async withdraw(id: string, f: GrantFunds, signal?: AbortSignal): Promise<string> {
        const a = amounts(f)
        if (a.usdc === 0n && a.deposit === 0n) throw new Error('withdraw nothing from a spending grant')
        const g = await this.#toChange(id, signal)
        if (a.usdc > g.balance) throw new Error(`spending grant ${id} holds ${g.balance} micro-USDC outside its open tickets, not ${a.usdc}`)
        if (a.deposit > g.freeDeposit) {
            throw new Error(`spending grant ${id} has ${g.freeDeposit} of its deposit free of open tickets, not ${a.deposit}`)
        }
        return this.#chain.withdraw(id, a, signal)
    }

    /**
     * Stops new tickets from a grant for good. It moves no money: withdraw
     * takes the balance back at once, and close the rest when its tickets have
     * ended. Revoking a revoked grant does nothing and resolves to ''.
     */
    async revoke(id: string, signal?: AbortSignal): Promise<string> {
        return (await this.#toChange(id, signal)).active ? this.#chain.revoke(id, signal) : ''
    }

    /**
     * Deletes a grant and its keys, and sends the owner all they held.
     * GrantHasTicketsError when a ticket is still open. It is one transaction,
     * or one group of them, so a close that is refused changes nothing: a grant
     * that was active still is. Only a grant with more than GRANT_CLOSE_KEYS
     * keys takes several: it is revoked first, the keys over that number are
     * deleted one by one, and a close that failed partway can be called again.
     */
    async close(id: string, signal?: AbortSignal): Promise<string> {
        let g = await this.#toClose(id, signal)
        // A key could open a ticket between the calls, which would stop the
        // close with some of the keys gone.
        if (g.active && g.keys.length > GRANT_CLOSE_KEYS) {
            await this.#chain.revoke(id, signal)
            g = await this.#toClose(id, signal)
        }
        const agents = g.keys.map((k) => k.agent)
        while (agents.length > GRANT_CLOSE_KEYS) await this.#chain.deleteKey(id, agents.shift()!, signal)
        return this.#chain.close(id, agents, signal)
    }

    /** The owner's grant, with no ticket open. */
    async #toClose(id: string, signal?: AbortSignal): Promise<OwnedGrant> {
        const g = await this.#toChange(id, signal)
        if (g.openTickets > 0n) throw new GrantHasTicketsError(`${g.openTickets} on spending grant ${id}`)
        return g
    }

    /** Lists agent on an active grant with limits of its own. */
    async addKey(id: string, agent: string, l: GrantKeyLimits, signal?: AbortSignal): Promise<string> {
        this.#checkLimits(l)
        try {
            this.#chain.checkAgent(agent)
        } catch (err) {
            throw new Error(`agent address: ${err instanceof Error ? err.message : String(err)}`, { cause: err })
        }
        const g = activeGrant(await this.#toChange(id, signal))
        if (g.keys.some((k) => k.agent === agent)) throw new Error(`spending grant ${id} already has agent key ${agent}`)
        return this.#chain.addKey(id, agent, l, signal)
    }

    /** Replaces an active key's limits. What it has spent still counts, so a total limit under that stops it. */
    async updateKey(id: string, agent: string, l: GrantKeyLimits, signal?: AbortSignal): Promise<string> {
        this.#checkLimits(l)
        const k = await this.#keyToChange(id, agent, signal)
        if (!k.active) throw new Error(`agent key ${agent} is revoked; delete it and add it again to use it`)
        return this.#chain.updateKey(id, agent, l, signal)
    }

    /** Stops a key opening tickets. Revoking a revoked key does nothing and resolves to ''. */
    async revokeKey(id: string, agent: string, signal?: AbortSignal): Promise<string> {
        return (await this.#keyToChange(id, agent, signal)).active ? this.#chain.revokeKey(id, agent, signal) : ''
    }

    /** Removes a key and returns its storage to the owner. GrantHasTicketsError while a ticket it opened is live. */
    async deleteKey(id: string, agent: string, signal?: AbortSignal): Promise<string> {
        const k = await this.#keyToChange(id, agent, signal)
        if (k.openTickets > 0n) throw new GrantHasTicketsError(`${k.openTickets} of agent key ${agent}`)
        return this.#chain.deleteKey(id, agent, signal)
    }

    /** A grant's live tickets, the soonest deadline first. */
    async tickets(id: string, signal?: AbortSignal): Promise<OwnedGrantTicket[]> {
        await this.grant(id, signal)
        // The deadline is padded as the reconciler's is: the contract reads
        // the chain's clock.
        const out = await this.#chain.tickets(id, new Date(this.#clock() - RECONCILE_SKEW_MS), signal)
        const order = (a: bigint | string, b: bigint | string) => (a < b ? -1 : a > b ? 1 : 0)
        return out.sort((a, b) => order(a.deadline, b.deadline) || order(a.id, b.id))
    }

    /**
     * Ends a ticket past its deadline with the call its verdict names, which
     * anyone may send: a refund of one the node never claimed, or the lapse
     * that pays its claim. The rest of its price and its storage return to the
     * grant. The agent can't always do this itself, since it may hold nothing
     * to pay the fee.
     */
    async endTicket(t: OwnedGrantTicket, signal?: AbortSignal): Promise<string> {
        if (!this.#chain.canSign) throw new NoOwnerKeyError()
        if (t.verdict !== 'refundInactive' && t.verdict !== 'settleLapsed') throw new Error(`nothing can end ticket ${t.id} now (${t.verdict})`)
        return this.#chain.end(t, signal)
    }

    /** The owner's grant, for a call that signs. */
    async #toChange(id: string, signal?: AbortSignal): Promise<OwnedGrant> {
        if (!this.#chain.canSign) throw new NoOwnerKeyError()
        return this.grant(id, signal)
    }

    async #keyToChange(id: string, agent: string, signal?: AbortSignal): Promise<OwnedGrantKey> {
        const k = (await this.#toChange(id, signal)).keys.find((x) => x.agent === agent)
        if (k === undefined) throw new Error(`spending grant ${id} has no agent key ${agent}`)
        return k
    }

    #checkTerms(t: GrantTerms): void {
        if (!this.#chain.canSign) throw new NoOwnerKeyError()
        if (t.dailyLimit <= 0n) throw new Error("a spending grant's daily limit can't be 0; the largest uint64 is no limit")
        // Go's array type rules this out.
        if (t.operators.length > MAX_GRANT_OPERATORS) {
            throw new Error(`a spending grant approves at most ${MAX_GRANT_OPERATORS} operators, not ${t.operators.length}`)
        }
        this.#checkExpiry('spending grant', t.expiresAt)
    }

    #checkLimits(l: GrantKeyLimits): void {
        if (l.maxPerTicket <= 0n || l.dailyLimit <= 0n || l.totalLimit <= 0n || l.maxOpenTickets <= 0n) {
            throw new Error("an agent key's limits can't be 0; the largest uint64 is no limit")
        }
        this.#checkExpiry('agent key', l.expiresAt)
    }

    // Refuses an expiry already past. The contract takes one in most of these
    // calls, but revoking is the way to stop a grant or a key, and an expiry
    // that never worked is a mistaken one.
    #checkExpiry(what: string, at: bigint): void {
        if (at > BigInt(Math.floor(this.#clock() / 1000))) return
        throw new Error(`the ${what}'s expiry, ${new Date(Number(at) * 1000).toISOString().replace('.000Z', 'Z')}, has passed`)
    }
}

function activeGrant(g: OwnedGrant): OwnedGrant {
    if (!g.active) throw new Error(`spending grant ${g.id} is revoked, which is for good`)
    return g
}

// Go's uint64 rules out an amount below 0.
function amounts(f: GrantFunds): GrantAmounts {
    const a = { usdc: f.usdc ?? 0n, deposit: f.deposit ?? 0n }
    if (a.usdc < 0n || a.deposit < 0n) throw new RangeError('a spending grant is funded and withdrawn from in amounts above 0')
    return a
}

/** Agent keys in the order OwnedGrant.keys keeps, by address. */
export function sortGrantKeys(keys: OwnedGrantKey[]): OwnedGrantKey[] {
    return keys.sort((a, b) => (a.agent < b.agent ? -1 : a.agent > b.agent ? 1 : 0))
}
