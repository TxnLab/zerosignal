/*
 * Copyright (c) 2026. TxnLab Inc.
 * SPDX-License-Identifier: Apache-2.0
 */

// GrantOwner on Solana, the twin of go/zs solana_grant_owner.go.

import { base64 } from '@scure/base'
import type { GrantKeyLimits, GrantTerms } from '@txnlab/zs-proto/grant'
import {
    type Instruction,
    type PublicKey,
    createAssociatedTokenAccountIdempotent,
    publicKeyBytes,
    systemTransfer,
    transferChecked,
} from '@txnlab/zs-proto/solana'
import {
    type Deployment,
    ERR_GRANT_HAS_OPEN_TICKETS,
    ERR_KEY_HAS_OPEN_TICKETS,
    GRANT_KEY_GRANT_OFFSET,
    GRANT_KEY_SIZE,
    GRANT_OWNER_OFFSET,
    GRANT_SIZE,
    TICKET_RENT_PAYER_OFFSET,
    TICKET_SIZE,
    TOKEN_ACCOUNT_SIZE,
    classify,
    decodeGrant,
    decodeGrantKey,
    discriminator,
    grantKeyView,
    grantView,
    ticketDeadline,
} from '@txnlab/zs-proto/solana/zsescrow'

import {
    type GrantAmounts,
    GrantCallSentError,
    type GrantCosts,
    GrantHasTicketsError,
    GrantOwner,
    type GrantOwnerChain,
    NoOwnerKeyError,
    type OwnedGrant,
    type OwnedGrantTicket,
    sortGrantKeys,
} from '../grant-owner.js'
import { type Clock, SignerAddressError, type SolanaFeePayer } from '../ports.js'
import type { ConfirmOptions } from './confirm.js'
import { spendableUsdc } from './grant.js'
import { SOLANA_SIGNATURE_FEE } from './rent.js'
import type { Account, KeyedAccount, SolanaRpc } from './rpc.js'
import { SolanaAckSendError, refundFallback, sendSolana } from './send.js'
import { fetchSolanaTickets } from './tickets.js'
import { readSolanaConfig, refusedAs } from './wallet.js'

// Confirmed, as the wallet reads.
const COMMITMENT = 'confirmed'

const I64_MAX = (1n << 63n) - 1n

export interface SolanaGrantOwnerOptions {
    rpc: SolanaRpc
    /** Its mint included. */
    deployment: Deployment
    /** The account that owns the grants. */
    owner: PublicKey
    /** owner's; absent only reads. */
    signer?: SolanaFeePayer | undefined
    /** Tunes the wait for a call to land; absent polls. */
    confirm?: Omit<ConfirmOptions, 'signal'> | undefined
    clock?: Clock | undefined
}

/** Manages the grants owner holds on a Solana deployment. Go's NewSolanaGrantOwner. */
export function solanaGrantOwner(o: SolanaGrantOwnerOptions): GrantOwner {
    try {
        publicKeyBytes(o.owner)
        // Without the mint every grant would read as holding no USDC.
        publicKeyBytes(o.deployment.mint)
    } catch (err) {
        throw new Error(`a Solana grant owner needs its owner and the deployment's mint: ${message(err)}`, { cause: err })
    }
    if (o.signer !== undefined && o.signer.address !== o.owner) throw new SignerAddressError(o.signer.address, o.owner)
    return new GrantOwner(new SolanaGrants(o), o.clock)
}

class SolanaGrants implements GrantOwnerChain {
    readonly owner: PublicKey
    readonly #rpc: SolanaRpc
    readonly #d: Deployment
    readonly #signer: SolanaFeePayer | undefined
    readonly #confirm: Omit<ConfirmOptions, 'signal'> | undefined
    readonly #clock: Clock

    constructor(o: SolanaGrantOwnerOptions) {
        this.owner = o.owner
        this.#rpc = o.rpc
        this.#d = o.deployment
        this.#signer = o.signer
        this.#confirm = o.confirm
        this.#clock = o.clock ?? Date.now
    }

    get canSign(): boolean {
        return this.#signer !== undefined
    }

    checkAgent(agent: string): void {
        if (publicKeyBytes(agent).every((b) => b === 0)) throw new Error('it is the zero address')
    }

    // ---- reads ----

    #rent(size: number, signal: AbortSignal | undefined): Promise<bigint> {
        return named(`rent of ${size} bytes`, this.#rpc.getMinimumBalanceForRentExemption(size, { commitment: COMMITMENT, signal }))
    }

    // Counts the grant's token account with the grant, since close closes both.
    async costs(signal?: AbortSignal): Promise<GrantCosts> {
        const [record, token, key, ticket] = await Promise.all(
            [GRANT_SIZE, TOKEN_ACCOUNT_SIZE, GRANT_KEY_SIZE, TICKET_SIZE].map((n) => this.#rent(n, signal)),
        )
        return { grant: record! + token!, key: key!, ticket: ticket! }
    }

    #accounts(what: string, type: 'Grant' | 'GrantKey', offset: number, key: PublicKey, signal: AbortSignal | undefined): Promise<KeyedAccount[]> {
        const filters = [
            { memcmp: { offset: 0, bytes: discriminator('account', type) } },
            { memcmp: { offset, bytes: publicKeyBytes(key) } },
        ]
        return named(`list ${what}`, this.#rpc.getProgramAccounts(this.#d.program, { commitment: COMMITMENT, filters, signal }))
    }

    async list(signal?: AbortSignal): Promise<OwnedGrant[]> {
        const out: OwnedGrant[] = []
        for (const a of await this.#accounts('spending grants', 'Grant', GRANT_OWNER_OFFSET, this.owner, signal)) {
            out.push(await this.#view(a.key, a.account, signal))
        }
        return out
    }

    async read(id: string, signal?: AbortSignal): Promise<OwnedGrant | null> {
        try {
            publicKeyBytes(id)
        } catch (err) {
            throw new Error(`spending grant address: ${message(err)}`, { cause: err })
        }
        const acct = await named(`read spending grant ${id}`, this.#rpc.getAccountInfo(id, { commitment: COMMITMENT, signal }))
        return acct === null || acct.owner !== this.#d.program ? null : this.#view(id, acct, signal)
    }

    async #view(id: PublicKey, acct: Account, signal: AbortSignal | undefined): Promise<OwnedGrant> {
        const rec = decoded(`spending grant ${id}`, () => decodeGrant(acct.data))
        const [grantRent, ticketRent, token, keys] = await Promise.all([
            this.#rent(GRANT_SIZE, signal),
            this.#rent(TICKET_SIZE, signal),
            named(`read the token account of spending grant ${id}`, this.#rpc.getAccountInfo(this.#d.tokenAccount(id), { commitment: COMMITMENT, signal })),
            this.#accounts(`the keys of spending grant ${id}`, 'GrantKey', GRANT_KEY_GRANT_OFFSET, id, signal),
        ])
        const usdc = decoded(`token account of spending grant ${id}`, () => spendableUsdc(token, this.#d, id))
        const freeDeposit = acct.lamports > grantRent ? acct.lamports - grantRent : 0n
        return {
            ...grantView(rec, usdc, ticketRent > 0n ? freeDeposit / ticketRent : 0n),
            id,
            owner: rec.owner,
            openTickets: rec.openTickets,
            freeDeposit,
            keys: sortGrantKeys(
                keys.map((a) => {
                    const k = decoded(`key ${a.key} of spending grant ${id}`, () => decodeGrantKey(a.account.data))
                    return { ...grantKeyView(k), agent: k.agent }
                }),
            ),
        }
    }

    async tickets(id: string, now: Date, signal?: AbortSignal): Promise<OwnedGrantTicket[]> {
        const { tickets } = await fetchSolanaTickets(this.#rpc, this.#d, TICKET_RENT_PAYER_OFFSET, id, signal)
        return tickets.map((t) => ({
            id: base64.encode(t.ticket.ticketId),
            grantId: id,
            agent: t.ticket.payer,
            operatorId: t.operatorId,
            nodeId: t.nodeId,
            maxPrice: t.ticket.maxPrice,
            deadline: ticketDeadline(t.ticket),
            verdict: classify(t.ticket, now),
        }))
    }

    // ---- calls ----

    async #send(what: string, signal: AbortSignal | undefined, ...ixs: Instruction[]): Promise<string> {
        if (this.#signer === undefined) throw new NoOwnerKeyError()
        const s = { rpc: this.#rpc, signer: this.#signer, confirm: this.#confirm }
        try {
            return (await sendSolana(s, what, ixs, SOLANA_SIGNATURE_FEE, signal)).signature
        } catch (err) {
            const sent = err instanceof SolanaAckSendError ? new GrantCallSentError(err.signature, err.message, err) : err
            if (refusedAs(err, ERR_GRANT_HAS_OPEN_TICKETS) || refusedAs(err, ERR_KEY_HAS_OPEN_TICKETS)) throw new GrantHasTicketsError(message(err), sent)
            throw sent
        }
    }

    // Names the grant by the time in milliseconds. Its address comes from the
    // id, so an owner that closed a grant doesn't get its address again and
    // leave an agent still configured with it pointed at another grant.
    async create(t: GrantTerms, f: GrantAmounts, signal?: AbortSignal): Promise<{ id: string; txid: string }> {
        const n = BigInt(this.#clock())
        const id = this.#d.grant(this.owner, n)
        const funds = await this.#funds(id, f, signal)
        return { id, txid: await this.#send('create grant', signal, this.#d.createGrant(this.owner, n, clamped(t)), ...funds) }
    }

    // The transfers that put f in a grant. Its token account is made even for
    // none, since a node refuses a grant whose refunds have nowhere to go.
    async #funds(id: PublicKey, f: GrantAmounts, signal: AbortSignal | undefined): Promise<Instruction[]> {
        const d = this.#d
        const ixs = [createAssociatedTokenAccountIdempotent(this.owner, id, d.mint)]
        if (f.usdc > 0n) {
            const { usdcDecimals } = await readSolanaConfig(this.#rpc, d, signal)
            ixs.push(transferChecked(d.tokenAccount(this.owner), d.mint, d.tokenAccount(id), this.owner, f.usdc, usdcDecimals))
        }
        if (f.deposit > 0n) ixs.push(systemTransfer(this.owner, id, f.deposit))
        return ixs
    }

    async fund(id: string, f: GrantAmounts, signal?: AbortSignal): Promise<string> {
        return this.#send('fund grant', signal, ...(await this.#funds(id, f, signal)))
    }

    update(id: string, t: GrantTerms, signal?: AbortSignal): Promise<string> {
        return this.#send('update grant', signal, this.#d.updateGrant(this.owner, id, clamped(t)))
    }

    // Makes the owner's token account when it has none, for a withdrawal to
    // arrive in.
    #ownUsdc(): Instruction {
        return createAssociatedTokenAccountIdempotent(this.owner, this.owner, this.#d.mint)
    }

    withdraw(id: string, f: GrantAmounts, signal?: AbortSignal): Promise<string> {
        return this.#send('withdraw from grant', signal, this.#ownUsdc(), this.#d.withdrawGrant(this.owner, id, f.usdc, f.deposit))
    }

    revoke(id: string, signal?: AbortSignal): Promise<string> {
        return this.#send('revoke grant', signal, this.#d.revokeGrant(this.owner, id))
    }

    close(id: string, agents: readonly string[], signal?: AbortSignal): Promise<string> {
        const keys = agents.map((agent) => this.#d.deleteGrantKey(this.owner, id, agent))
        // After the deletions, whose rent can pay for the owner's token account.
        return this.#send('close grant', signal, ...keys, this.#ownUsdc(), this.#d.closeGrant(this.owner, id))
    }

    addKey(id: string, agent: string, l: GrantKeyLimits, signal?: AbortSignal): Promise<string> {
        return this.#send('add grant key', signal, this.#d.addGrantKey(this.owner, id, agent, clamped(l)))
    }

    updateKey(id: string, agent: string, l: GrantKeyLimits, signal?: AbortSignal): Promise<string> {
        return this.#send('update grant key', signal, this.#d.updateGrantKey(this.owner, id, agent, clamped(l)))
    }

    revokeKey(id: string, agent: string, signal?: AbortSignal): Promise<string> {
        return this.#send('revoke grant key', signal, this.#d.revokeGrantKey(this.owner, id, agent))
    }

    deleteKey(id: string, agent: string, signal?: AbortSignal): Promise<string> {
        return this.#send('delete grant key', signal, this.#d.deleteGrantKey(this.owner, id, agent))
    }

    async end(t: OwnedGrantTicket, signal?: AbortSignal): Promise<string> {
        const lapse = t.verdict === 'settleLapsed'
        const what = lapse ? 'settle-lapsed' : 'refund-inactive'
        const e = {
            submitter: this.owner,
            operatorId: t.operatorId,
            nodeId: t.nodeId,
            ticketId: base64.decode(t.id),
            rentPayer: t.grantId,
            payer: t.agent,
            grant: t.grantId,
            ...(await refundFallback(this.#rpc, this.#d, what, t.grantId, signal)),
        }
        return this.#send(what, signal, lapse ? this.#d.settleLapsed(e) : this.#d.refundInactive(e))
    }
}

// The terms with an expiry the program can keep. One past its int64, which an
// owner who wants none may pass, is the latest it can hold.
function clamped<T extends { expiresAt: bigint }>(t: T): T {
    return t.expiresAt > I64_MAX ? { ...t, expiresAt: I64_MAX } : t
}

async function named<T>(what: string, p: Promise<T>): Promise<T> {
    try {
        return await p
    } catch (err) {
        throw new Error(`${what}: ${message(err)}`, { cause: err })
    }
}

function decoded<T>(what: string, read: () => T): T {
    try {
        return read()
    } catch (err) {
        throw new Error(`${what}: ${message(err)}`, { cause: err })
    }
}

function message(err: unknown): string {
    return err instanceof Error ? err.message : String(err)
}
