/*
 * Copyright (c) 2026. TxnLab Inc.
 * SPDX-License-Identifier: Apache-2.0
 */

// A grant owner's calls on Algorand (SPEC.md § 3a "The owner's calls"), as data
// that addGrantCalls adds to a group. GrantOwner signs and sends each action as
// a group of its own; a host that sends its groups itself, with a lease or a
// note on them (ZeroSignal Connect's), builds the same calls here. Go's are in
// go/escrow grant_owner.go, unexported, since no Go host composes such groups.

import algosdk, { ABIMethod, type AtomicTransactionComposer, type SuggestedParams, type TransactionSigner } from 'algosdk'
import { GRANT_KEY_RECORD_SIZE, GRANT_RECORD_SIZE, grantBoxKey, grantKeyBoxKey, parseGrantId } from '@txnlab/zs-proto/escrow'
import { type GrantKeyLimits, type GrantTerms, MAX_GRANT_OPERATORS } from '@txnlab/zs-proto/grant'

import type { GrantFunds } from '../grant-owner.js'
import { requestOptions, requestTimeoutOrDefault } from './algod.js'
import { withReadBudget } from './calls.js'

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
export const GRANT_MBR = boxMbr(10 + GRANT_RECORD_SIZE)
export const GRANT_KEY_MBR = boxMbr(42 + GRANT_KEY_RECORD_SIZE)

/** An ABI argument, or a transaction one: a payment of µALGO, or of micro-USDC, from the owner to the app. */
type OwnerArg = algosdk.ABIArgument | { algoIn: bigint } | { usdcIn: bigint }

/** One of a grant owner's calls, for addGrantCalls. Made by grantCalls; its fields are the SDK's. */
export interface GrantCall {
    readonly method: keyof typeof SIGNATURES
    readonly args: readonly OwnerArg[]
    readonly boxes: readonly Uint8Array[]
    /** Transactions the app sends, whose fees this call covers. */
    readonly inners: bigint
    /** Whether one of those moves USDC, which the call then has to name. */
    readonly usdc: boolean
}

function call(
    method: GrantCall['method'],
    args: OwnerArg[],
    boxes: Uint8Array[],
    sends: Partial<Pick<GrantCall, 'inners' | 'usdc'>> = {},
): GrantCall {
    return { method, args, boxes, inners: 0n, usdc: false, ...sends }
}

// The approved operators as the contract takes them, every slot said. A list too
// long for them is refused rather than cut: the owner approved every one.
function slots(t: GrantTerms): bigint[] {
    if (t.operators.length > MAX_GRANT_OPERATORS) {
        throw new Error(`a spending grant approves at most ${MAX_GRANT_OPERATORS} operators, not ${t.operators.length}`)
    }
    return Array.from({ length: MAX_GRANT_OPERATORS }, (_, i) => t.operators[i] ?? 0n)
}

const limits = (l: GrantKeyLimits): bigint[] => [l.expiresAt, l.maxPerTicket, l.dailyLimit, l.totalLimit, l.maxOpenTickets]

/** The boxes of a grant and of agent's key on it. */
const keyBoxes = (n: bigint, agent: string): Uint8Array[] => [grantBoxKey(n), grantKeyBoxKey(n, agent)]

/**
 * A grant owner's calls. Each takes the grant's id as Config.grantId spells it,
 * and checks nothing on chain: the contract refuses what it doesn't allow, and
 * a group with a refused call changes nothing.
 */
export const grantCalls = {
    /**
     * Makes grant id holding f, whose deposit is beside what the grant's own
     * box costs (GRANT_MBR). The app numbers grants itself: id has to be the
     * next number (nextGrantId), or the group is refused.
     */
    create(id: string, t: GrantTerms, f: GrantFunds): GrantCall {
        const args = [{ algoIn: GRANT_MBR + (f.deposit ?? 0n) }, { usdcIn: f.usdc ?? 0n }, t.expiresAt, t.dailyLimit, slots(t)]
        return call('createGrant', args, [grantBoxKey(parseGrantId(id))])
    },
    /** Adds f to the grant's balance and deposit, which the contract allows on a revoked grant too. */
    fund(id: string, f: GrantFunds): GrantCall {
        const n = parseGrantId(id)
        return call('fundGrant', [n, { algoIn: f.deposit ?? 0n }, { usdcIn: f.usdc ?? 0n }], [grantBoxKey(n)])
    },
    /** Replaces an active grant's terms. */
    update(id: string, t: GrantTerms): GrantCall {
        const n = parseGrantId(id)
        return call('updateGrant', [n, t.expiresAt, t.dailyLimit, slots(t)], [grantBoxKey(n)])
    },
    /** Sends the owner f, of the balance and of the deposit no open ticket holds, whatever the grant's status. */
    withdraw(id: string, f: GrantFunds): GrantCall {
        const n = parseGrantId(id)
        return call('withdrawGrant', [n, f.usdc ?? 0n, f.deposit ?? 0n], [grantBoxKey(n)], { inners: 2n, usdc: true })
    },
    /** Stops new tickets from the grant for good. It moves no money. */
    revoke(id: string): GrantCall {
        const n = parseGrantId(id)
        return call('revokeGrant', [n], [grantBoxKey(n)])
    },
    /** Deletes a grant with no open ticket and no key left, and sends the owner all it holds. */
    close(id: string): GrantCall {
        const n = parseGrantId(id)
        return call('closeGrant', [n], [grantBoxKey(n)], { inners: 2n, usdc: true })
    },
    /** Lets agent spend from the grant within l. The owner pays GRANT_KEY_MBR, which deleteKey returns. */
    addKey(id: string, agent: string, l: GrantKeyLimits): GrantCall {
        const n = parseGrantId(id)
        return call('addGrantKey', [n, agent, { algoIn: GRANT_KEY_MBR }, ...limits(l)], keyBoxes(n, agent))
    },
    /** Replaces an active key's limits. */
    updateKey(id: string, agent: string, l: GrantKeyLimits): GrantCall {
        const n = parseGrantId(id)
        return call('updateGrantKey', [n, agent, ...limits(l)], keyBoxes(n, agent))
    },
    /** Stops a key opening tickets. */
    revokeKey(id: string, agent: string): GrantCall {
        const n = parseGrantId(id)
        return call('revokeGrantKey', [n, agent], keyBoxes(n, agent))
    },
    /** Removes a key with no open ticket. */
    deleteKey(id: string, agent: string): GrantCall {
        const n = parseGrantId(id)
        return call('deleteGrantKey', [n, agent], keyBoxes(n, agent), { inners: 1n })
    },
}

/** The global the next grant's id is in, absent until the first. */
const NEXT_GRANT_ID_GLOBAL = 'ngid'

/**
 * The id the app gives the next grant made on it, by anyone, for
 * grantCalls.create. Another owner's create can take it first, and the group
 * that names it is then refused whole.
 */
export async function nextGrantId(
    o: { algod: algosdk.Algodv2; appId: bigint; requestTimeoutMs?: number | undefined },
    signal?: AbortSignal,
): Promise<string> {
    let app
    try {
        app = await o.algod.getApplicationByID(o.appId).do(undefined, requestOptions(requestTimeoutOrDefault(o.requestTimeoutMs), signal))
    } catch (err) {
        throw new Error(`escrow: get application ${o.appId}: ${err instanceof Error ? err.message : String(err)}`, { cause: err })
    }
    const kv = app.params?.globalState?.find((x) => new TextDecoder().decode(x.key) === NEXT_GRANT_ID_GLOBAL)
    return kv === undefined ? '1' : BigInt(kv.value.uint).toString()
}

/** The payments a call takes, which are transactions of its group. */
const paymentsOf = (c: GrantCall): number => c.args.filter((a) => typeof a === 'object' && ('algoIn' in a || 'usdcIn' in a)).length

const feeOf = (c: GrantCall, minFee: bigint): bigint => minFee * (1n + BigInt(paymentsOf(c)) + c.inners)

/** What addGrantCalls sets calls' fees to, in all: a minimum fee for each transaction, the app's included. */
export function grantCallsFee(calls: readonly GrantCall[], minFee: bigint): bigint {
    return calls.reduce((sum, c) => sum + feeOf(c, minFee), 0n)
}

export interface GrantCallsParams {
    appId: bigint
    usdcAssetId: bigint
    /** The grant's owner, who sends every call and pays what each takes. */
    owner: string
    signer: TransactionSigner
    /** The validity window and minFee are read from here; the fee is grantCallsFee's. */
    suggestedParams: SuggestedParams
    /** Set on the first transaction these calls add. */
    note?: Uint8Array | undefined
    lease?: Uint8Array | undefined
}

/**
 * Adds an owner's calls to atc, in order, each paying its own fees and its
 * payments'. A group holds 16 transactions, a create takes 3 of them, a fund 3,
 * an added key 2 and any other call 1.
 */
export function addGrantCalls(atc: AtomicTransactionComposer, calls: readonly GrantCall[], p: GrantCallsParams): void {
    const free: SuggestedParams = { ...p.suggestedParams, flatFee: true, fee: 0n }
    const minFee = BigInt(p.suggestedParams.minFee)
    const base = { sender: p.owner, receiver: algosdk.getApplicationAddress(p.appId), suggestedParams: free }
    let marks: { note?: Uint8Array; lease?: Uint8Array } = {
        ...(p.note !== undefined && { note: p.note }),
        ...(p.lease !== undefined && { lease: p.lease }),
    }
    const takeMarks = () => {
        const m = marks
        marks = {}
        return m
    }
    for (const c of calls) {
        const methodArgs = c.args.map((a): algosdk.ABIArgument => {
            if (typeof a !== 'object') return a
            let txn
            if ('algoIn' in a) txn = algosdk.makePaymentTxnWithSuggestedParamsFromObject({ ...base, ...takeMarks(), amount: a.algoIn })
            else if ('usdcIn' in a) {
                txn = algosdk.makeAssetTransferTxnWithSuggestedParamsFromObject({ ...base, ...takeMarks(), amount: a.usdcIn, assetIndex: p.usdcAssetId })
            } else return a
            return { txn, signer: p.signer }
        })
        const assets = c.usdc ? [p.usdcAssetId] : []
        atc.addMethodCall({
            appID: p.appId,
            method: ABIMethod.fromSignature(SIGNATURES[c.method]),
            methodArgs,
            sender: p.owner,
            signer: p.signer,
            suggestedParams: { ...free, fee: feeOf(c, minFee) },
            appForeignAssets: assets,
            boxes: withReadBudget(c.boxes, assets.length),
            ...takeMarks(),
        })
    }
}
