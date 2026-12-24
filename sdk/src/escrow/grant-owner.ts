/*
 * Copyright (c) 2026. TxnLab Inc.
 * SPDX-License-Identifier: Apache-2.0
 */

// GrantOwner on Algorand, the twin of go/escrow grant_owner.go and of the
// Algorand half of go/zs grant_owner.go. Each call waits for its transaction
// to confirm, since an owner makes them in sequence and the next one reads what
// the last wrote.

import algosdk, { ABIMethod, AtomicTransactionComposer } from 'algosdk'
import { base64 } from '@scure/base'
import {
    GRANT_KEY_RECORD_SIZE,
    GRANT_RECORD_SIZE,
    type GrantRecord,
    type TicketRecord,
    classify,
    decodeGrantKeyRecord,
    decodeGrantRecord,
    decodeTicketRecord,
    grantBoxKey,
    grantBoxPrefix,
    grantIdFromBoxName,
    grantKeyBoxKey,
    grantKeyBoxPrefixForGrant,
    grantKeyView,
    grantView,
    parseGrantId,
    settlementDeadline,
    ticketBoxPrefix,
    ticketIdFromBoxName,
} from '@txnlab/zs-proto/escrow'
import { type GrantKeyLimits, type GrantTerms, MAX_GRANT_OPERATORS } from '@txnlab/zs-proto/grant'

import { AlgodHTTPError } from '../algod-transport.js'
import {
    type GrantAmounts,
    GrantCallSentError,
    type GrantCosts,
    GrantHasTicketsError,
    GrantOwner,
    type GrantOwnerChain,
    NoGrantsError,
    NoOwnerKeyError,
    type OwnedGrant,
    type OwnedGrantTicket,
    sortGrantKeys,
} from '../grant-owner.js'
import { type Clock, type FeePayer, type Logger, SignerAddressError } from '../ports.js'
import { type ApplicationBox, BoxValuesUnsupportedError, listApplicationBoxes } from '../registry/chain.js'
import { untilAborted } from '../sleep.js'
import { AlgodEscrowChain, isNotFound, requestOptions, requestTimeoutOrDefault, suggestedParams } from './algod.js'
import { withReadBudget } from './calls.js'
import { ApprovalError } from './revert.js'

// Written out for the reason OPEN_FROM_GRANT_SIGNATURE is: the ABI this SDK is
// generated from can be that of an app without grants.
const SIGNATURES = {
    createGrant: 'createGrant(pay,axfer,uint64,uint64,uint64[8])uint64',
    fundGrant: 'fundGrant(uint64,pay,axfer)void',
    updateGrant: 'updateGrant(uint64,uint64,uint64,uint64[8])void',
    withdrawGrant: 'withdrawGrant(uint64,uint64,uint64)void',
    revokeGrant: 'revokeGrant(uint64)void',
    closeGrant: 'closeGrant(uint64)void',
    addGrantKey: 'addGrantKey(uint64,address,pay,uint64,uint64,uint64,uint64,uint64)void',
    updateGrantKey: 'updateGrantKey(uint64,address,uint64,uint64,uint64,uint64,uint64)void',
    revokeGrantKey: 'revokeGrantKey(uint64,address)void',
    deleteGrantKey: 'deleteGrantKey(uint64,address)void',
} as const

const boxMbr = (nameAndValue: number) => 2_500n + 400n * BigInt(nameAndValue)
/** The µALGO a grant's box and a key's lock up, which closing the grant and deleting the key return. */
const GRANT_MBR = boxMbr(10 + GRANT_RECORD_SIZE)
const GRANT_KEY_MBR = boxMbr(42 + GRANT_KEY_RECORD_SIZE)

/** The global the next grant's id is in, absent until the first. */
const NEXT_GRANT_ID_GLOBAL = 'ngid'

/** How long an owner's call is valid and waited for, so one that hasn't confirmed by then never will. */
const OWNER_CALL_ROUNDS = 20

// ABI transaction arguments of an owner's call: a payment of µALGO, or of
// micro-USDC, from the owner to the app.
type OwnerArg = algosdk.ABIArgument | { algoIn: bigint } | { usdcIn: bigint }

interface OwnerCall {
    method: keyof typeof SIGNATURES
    args: OwnerArg[]
    boxes: Uint8Array[]
    /** Transactions the app sends, whose fees this call covers; it names USDC when one of them moves it. */
    inners?: bigint
    usdc?: boolean
}

export interface AlgorandGrantOwnerOptions {
    /**
     * One from retryingAlgod. Another client doesn't say whether it sent a call
     * more than once, so each call it is refused is looked for on chain, about a
     * minute, before the refusal is reported.
     */
    algod: algosdk.Algodv2
    /** The escrow app. */
    appId: bigint
    /** The account that owns the grants. */
    owner: string
    /** owner's; absent only reads. */
    signer?: FeePayer | undefined
    /**
     * The most one algod request may take, but for the wait on a sent call,
     * which the caller's signal bounds; absent, zero or negative is 30 s.
     */
    requestTimeoutMs?: number | undefined
    logger?: Logger | undefined
    clock?: Clock | undefined
}

/** Manages owner's grants on an escrow app. Throws NoGrantsError on an app deployed before them. Go's NewGrantOwner. */
export async function algorandGrantOwner(o: AlgorandGrantOwnerOptions, signal?: AbortSignal): Promise<GrantOwner> {
    if (!algosdk.isValidAddress(o.owner)) throw new Error(`grant owner: ${o.owner} is not an address`)
    if (o.signer !== undefined && o.signer.address !== o.owner) throw new SignerAddressError(o.signer.address, o.owner)
    const escrow = new AlgodEscrowChain({
        algod: o.algod,
        appId: o.appId,
        signer: o.signer ?? { address: o.owner, signTransactions: () => Promise.reject(new NoOwnerKeyError()) },
        ...(o.requestTimeoutMs !== undefined && { requestTimeoutMs: o.requestTimeoutMs }),
        ...(o.logger !== undefined && { logger: o.logger }),
        ...(o.clock !== undefined && { clock: o.clock }),
    })
    const cfg = await escrow.config(signal)
    if (!cfg.hasGrants) throw new NoGrantsError()
    const ticketMbr = await untilAborted(escrow.ticketMbr(), signal)
    return new GrantOwner(new AlgorandGrants(o, escrow, cfg.usdcAssetId, ticketMbr), o.clock)
}

class AlgorandGrants implements GrantOwnerChain {
    readonly owner: string
    readonly #algod: algosdk.Algodv2
    readonly #appId: bigint
    readonly #signer: FeePayer | undefined
    readonly #timeoutMs: number
    /** Sends the endings, which any ticket's payer shares, and names a revert. */
    readonly #escrow: AlgodEscrowChain
    readonly #usdc: bigint
    readonly #ticketMbr: bigint

    constructor(o: AlgorandGrantOwnerOptions, escrow: AlgodEscrowChain, usdc: bigint, ticketMbr: bigint) {
        this.owner = o.owner
        this.#algod = o.algod
        this.#appId = o.appId
        this.#signer = o.signer
        this.#timeoutMs = requestTimeoutOrDefault(o.requestTimeoutMs)
        this.#escrow = escrow
        this.#usdc = usdc
        this.#ticketMbr = ticketMbr
    }

    get canSign(): boolean {
        return this.#signer !== undefined
    }

    async costs(): Promise<GrantCosts> {
        return { grant: GRANT_MBR, key: GRANT_KEY_MBR, ticket: this.#ticketMbr }
    }

    checkAgent(agent: string): void {
        if (!algosdk.isValidAddress(agent)) throw new Error(`${agent} is not an address`)
    }

    // ---- reads ----

    // An app keeps no index by owner, so this reads every grant there is.
    async list(signal?: AbortSignal): Promise<OwnedGrant[]> {
        const owner = algosdk.decodeAddress(this.owner).publicKey
        const recs: GrantRecord[] = []
        for (const b of await this.#boxes(grantBoxPrefix(), signal)) {
            const id = grantIdFromBoxName(b.name)
            // The owner leads the record, so another's box this build can't
            // parse hides nothing of owner's.
            if (id !== undefined && owner.every((x, i) => b.value[i] === x)) recs.push(decodeGrantRecord(id, b.value))
        }
        recs.sort((a, b) => (a.id < b.id ? -1 : 1))
        const out: OwnedGrant[] = []
        for (const r of recs) out.push(await this.#view(r, signal))
        return out
    }

    async read(id: string, signal?: AbortSignal): Promise<OwnedGrant | null> {
        const n = parseGrantId(id)
        const value = await this.#box(grantBoxKey(n), signal)
        return value === null ? null : this.#view(decodeGrantRecord(n, value), signal)
    }

    async #view(rec: GrantRecord, signal: AbortSignal | undefined): Promise<OwnedGrant> {
        const prefix = grantKeyBoxPrefixForGrant(rec.id)
        const keys = (await this.#boxes(prefix, signal))
            .filter((b) => b.name.length === prefix.length + 32)
            .map((b) => decodeGrantKeyRecord(rec.id, algosdk.encodeAddress(b.name.subarray(prefix.length)), b.value))
        const held = rec.openTickets * this.#ticketMbr
        return {
            ...grantView(rec, this.#ticketMbr),
            id: rec.id.toString(),
            owner: rec.ownerAddr,
            openTickets: rec.openTickets,
            freeDeposit: rec.algoBalance > held ? rec.algoBalance - held : 0n,
            keys: sortGrantKeys(keys.map((k) => ({ ...grantKeyView(k), agent: k.agentAddr }))),
        }
    }

    async tickets(id: string, now: Date, signal?: AbortSignal): Promise<OwnedGrantTicket[]> {
        const n = parseGrantId(id)
        const out: OwnedGrantTicket[] = []
        for (const b of await this.#boxes(ticketBoxPrefix(), signal)) {
            const ticketId = ticketIdFromBoxName(b.name)
            if (ticketId === undefined) continue
            let t: TicketRecord
            try {
                t = decodeTicketRecord(b.value)
            } catch {
                // The grant's id is in what failed to parse, so whose it is
                // can't be said. One of this grant's still counts in its
                // openTickets.
                continue
            }
            if (t.grantId !== n) continue
            out.push({
                id: base64.encode(ticketId),
                grantId: id,
                agent: t.payerAddr,
                operatorId: t.operatorId,
                nodeId: t.nodeId,
                maxPrice: t.maxPrice,
                deadline: settlementDeadline(t),
                verdict: classify(t, now),
            })
        }
        return out
    }

    async #box(name: Uint8Array, signal: AbortSignal | undefined): Promise<Uint8Array | null> {
        try {
            return (await this.#algod.getApplicationBoxByName(this.#appId, name).do(undefined, requestOptions(this.#timeoutMs, signal))).value
        } catch (err) {
            if (isNotFound(err)) return null
            throw new Error(`escrow: fetch box: ${message(err)}`, { cause: err })
        }
    }

    // The app's boxes whose names start with prefix. An algod too old to list
    // values is asked for the names, then for each box.
    async #boxes(prefix: Uint8Array, signal: AbortSignal | undefined): Promise<ApplicationBox[]> {
        try {
            return await listApplicationBoxes({ algod: this.#algod, appId: this.#appId, requestTimeoutMs: this.#timeoutMs }, prefix, signal)
        } catch (err) {
            if (!(err instanceof BoxValuesUnsupportedError)) throw err
        }
        const all = await this.#algod.getApplicationBoxes(this.#appId).do(undefined, requestOptions(this.#timeoutMs, signal))
        const out: ApplicationBox[] = []
        for (const { name } of all.boxes) {
            if (!prefix.every((x, i) => name[i] === x)) continue
            const value = await this.#box(name, signal)
            // null is one deleted since the listing.
            if (value !== null) out.push({ name, value })
        }
        return out
    }

    // ---- calls ----

    // The app numbers grants from a counter, and a call can touch only the box
    // it names, so a create that another one beat to its number reverts whole;
    // that is tried again on the next number, once it is known to have been
    // refused (refusedByAlgod): this owner's own create moves the counter too,
    // so after a lost answer a moved counter can mean the grant was made.
    async create(t: GrantTerms, f: GrantAmounts, signal?: AbortSignal): Promise<{ id: string; txid: string }> {
        let failed: unknown
        for (let i = 0; i < 3; i++) {
            const id = await this.#nextGrantId(signal)
            try {
                const args = [{ algoIn: GRANT_MBR + f.deposit }, { usdcIn: f.usdc }, t.expiresAt, t.dailyLimit, slots(t)]
                return { id: id.toString(), txid: await this.#send({ method: 'createGrant', args, boxes: [grantBoxKey(id)] }, signal) }
            } catch (err) {
                failed = err
            }
            if (!(failed instanceof RefusedCallError)) break
            if ((await this.#nextGrantId(signal).catch(() => id)) === id) break
        }
        throw failed
    }

    async #nextGrantId(signal: AbortSignal | undefined): Promise<bigint> {
        let app
        try {
            app = await this.#algod.getApplicationByID(this.#appId).do(undefined, requestOptions(this.#timeoutMs, signal))
        } catch (err) {
            throw new Error(`escrow: get application ${this.#appId}: ${message(err)}`, { cause: err })
        }
        const kv = app.params?.globalState?.find((x) => new TextDecoder().decode(x.key) === NEXT_GRANT_ID_GLOBAL)
        return kv === undefined ? 1n : BigInt(kv.value.uint)
    }

    fund(id: string, f: GrantAmounts, signal?: AbortSignal): Promise<string> {
        const n = parseGrantId(id)
        return this.#send({ method: 'fundGrant', args: [n, { algoIn: f.deposit }, { usdcIn: f.usdc }], boxes: [grantBoxKey(n)] }, signal)
    }

    update(id: string, t: GrantTerms, signal?: AbortSignal): Promise<string> {
        const n = parseGrantId(id)
        return this.#send({ method: 'updateGrant', args: [n, t.expiresAt, t.dailyLimit, slots(t)], boxes: [grantBoxKey(n)] }, signal)
    }

    withdraw(id: string, f: GrantAmounts, signal?: AbortSignal): Promise<string> {
        const n = parseGrantId(id)
        return this.#send({ method: 'withdrawGrant', args: [n, f.usdc, f.deposit], boxes: [grantBoxKey(n)], inners: 2n, usdc: true }, signal)
    }

    revoke(id: string, signal?: AbortSignal): Promise<string> {
        const n = parseGrantId(id)
        return this.#send({ method: 'revokeGrant', args: [n], boxes: [grantBoxKey(n)] }, signal)
    }

    // One group, so a refused close leaves every key as it was.
    close(id: string, agents: readonly string[], signal?: AbortSignal): Promise<string> {
        const n = parseGrantId(id)
        const close: OwnerCall = { method: 'closeGrant', args: [n], boxes: [grantBoxKey(n)], inners: 2n, usdc: true }
        return this.#sendAll([...agents.map((agent) => deleteKeyCall(n, agent)), close], signal)
    }

    addKey(id: string, agent: string, l: GrantKeyLimits, signal?: AbortSignal): Promise<string> {
        const n = parseGrantId(id)
        const args = [n, agent, { algoIn: GRANT_KEY_MBR }, l.expiresAt, l.maxPerTicket, l.dailyLimit, l.totalLimit, l.maxOpenTickets]
        return this.#send({ method: 'addGrantKey', args, boxes: [grantBoxKey(n), grantKeyBoxKey(n, agent)] }, signal)
    }

    updateKey(id: string, agent: string, l: GrantKeyLimits, signal?: AbortSignal): Promise<string> {
        const n = parseGrantId(id)
        const args = [n, agent, l.expiresAt, l.maxPerTicket, l.dailyLimit, l.totalLimit, l.maxOpenTickets]
        return this.#send({ method: 'updateGrantKey', args, boxes: [grantBoxKey(n), grantKeyBoxKey(n, agent)] }, signal)
    }

    revokeKey(id: string, agent: string, signal?: AbortSignal): Promise<string> {
        const n = parseGrantId(id)
        return this.#send({ method: 'revokeGrantKey', args: [n, agent], boxes: [grantBoxKey(n), grantKeyBoxKey(n, agent)] }, signal)
    }

    deleteKey(id: string, agent: string, signal?: AbortSignal): Promise<string> {
        return this.#send(deleteKeyCall(parseGrantId(id), agent), signal)
    }

    async end(t: OwnedGrantTicket, signal?: AbortSignal): Promise<string> {
        const call = {
            sender: this.owner,
            ticketIdRaw: base64.decode(t.id),
            operatorId: t.operatorId,
            nodeId: t.nodeId,
            payer: t.agent,
            grantId: parseGrantId(t.grantId),
        }
        if (t.verdict === 'refundInactive') return this.#confirm('refundInactive', await this.#escrow.refundInactive(call, signal), signal)
        const box = await this.#escrow.readTicketBox(call.ticketIdRaw, signal)
        if (box === null) throw new Error(`escrow: ticket ${t.id} has already ended`)
        const txid = await this.#escrow.settleLapsed({ ...call, operatorOwnerAddr: box.operatorOwnerAddr }, signal)
        return this.#confirm('settleLapsed', txid, signal)
    }

    async #confirm(name: string, txid: string, signal: AbortSignal | undefined): Promise<string> {
        try {
            await untilAborted(algosdk.waitForConfirmation(this.#algod, txid, OWNER_CALL_ROUNDS), signal)
        } catch (err) {
            throw new GrantCallSentError(txid, `escrow: ${name} ${txid} was sent and not confirmed: ${message(err)}`, err)
        }
        return txid
    }

    #send(call: OwnerCall, signal: AbortSignal | undefined): Promise<string> {
        return this.#sendAll([call], signal)
    }

    // Sends calls from the owner in one group and waits for it to confirm. The
    // last call names the group, in its id and in an error, and each pays its
    // own fees and its payments'.
    async #sendAll(calls: OwnerCall[], signal: AbortSignal | undefined): Promise<string> {
        const name = calls.at(-1)!.method
        const signer = this.#signer
        if (signer === undefined) throw new NoOwnerKeyError()
        const sign: algosdk.TransactionSigner = (txns, idx) => signer.signTransactions(txns, idx)
        const sp = await suggestedParams(this.#algod, this.#timeoutMs, signal)
        const free = { ...sp, flatFee: true, fee: 0n, lastValid: BigInt(sp.firstValid) + BigInt(OWNER_CALL_ROUNDS) }
        const receiver = algosdk.getApplicationAddress(this.#appId)
        const base = { sender: this.owner, receiver, suggestedParams: free }
        const atc = new AtomicTransactionComposer()
        for (const call of calls) {
            let size = 1n
            const methodArgs = call.args.map((a): algosdk.ABIArgument => {
                if (typeof a !== 'object') return a
                let txn
                if ('algoIn' in a) txn = algosdk.makePaymentTxnWithSuggestedParamsFromObject({ ...base, amount: a.algoIn })
                else if ('usdcIn' in a) txn = algosdk.makeAssetTransferTxnWithSuggestedParamsFromObject({ ...base, amount: a.usdcIn, assetIndex: this.#usdc })
                else return a
                size++
                return { txn, signer: sign }
            })
            const assets = call.usdc === true ? [this.#usdc] : []
            atc.addMethodCall({
                appID: this.#appId,
                method: ABIMethod.fromSignature(SIGNATURES[call.method]),
                methodArgs,
                sender: this.owner,
                signer: sign,
                suggestedParams: { ...free, fee: BigInt(sp.minFee) * (size + (call.inners ?? 0n)) },
                appForeignAssets: assets,
                boxes: withReadBudget(call.boxes, assets.length),
            })
        }
        // Taken from the group itself, since an answer that is lost names none.
        const txid = atc.buildGroup().at(-1)!.txn.txID()
        let signed: Uint8Array[]
        try {
            signed = await atc.gatherSignatures()
        } catch (err) {
            throw new Error(`escrow: sign ${name}: ${message(err)}`, { cause: err })
        }
        signal?.throwIfAborted()
        let lost: unknown
        try {
            await this.#algod.sendRawTransaction(signed).do(undefined, requestOptions(this.#timeoutMs, signal))
        } catch (err) {
            if (refusedByAlgod(err)) {
                const named = await this.#escrow.submitError(name, err, signal)
                if (named instanceof ApprovalError && ASSERTS_OPEN_TICKETS.includes(named.assert)) throw new GrantHasTicketsError(named.message, named)
                throw new RefusedCallError(named.message, { cause: named })
            }
            lost = err
        }
        try {
            return await this.#confirm(name, txid, signal)
        } catch (err) {
            if (lost === undefined) throw err
            throw new GrantCallSentError(txid, `escrow: ${name} ${txid} may have been sent, and wasn't seen to confirm: ${message(lost)}`, lost)
        }
    }
}

// The asserts behind a GrantHasTicketsError from the contract. They aren't in
// APPROVAL_ASSERT, which every known program must raise: the first to have
// grants is newer.
const ASSERTS_OPEN_TICKETS = ['grant has open tickets', 'key has open tickets']

/** A call algod refused, so nothing of it is on chain or will be. */
class RefusedCallError extends Error {}

// Whether a failed submit was refused on every attempt, so the group isn't on
// chain and won't be. Go's refusedByAlgod, whose comment gives the reasons.
function refusedByAlgod(err: unknown): boolean {
    return err instanceof AlgodHTTPError && err.refused && !err.message.includes('already in ledger')
}

const deleteKeyCall = (n: bigint, agent: string): OwnerCall => ({
    method: 'deleteGrantKey',
    args: [n, agent],
    boxes: [grantBoxKey(n), grantKeyBoxKey(n, agent)],
    inners: 1n,
})

// The approved operators as the contract takes them, every slot said.
function slots(t: GrantTerms): bigint[] {
    return Array.from({ length: MAX_GRANT_OPERATORS }, (_, i) => t.operators[i] ?? 0n)
}

function message(err: unknown): string {
    return err instanceof Error ? err.message : String(err)
}
