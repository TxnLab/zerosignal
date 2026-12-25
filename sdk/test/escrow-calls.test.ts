/*
 * Copyright (c) 2026. TxnLab Inc.
 * SPDX-License-Identifier: Apache-2.0
 */

// The escrow call builders a host adds to its own groups, and the simulated
// multi-call read under readTombstones. The builders are read back from the
// composer's own transactions, as algod would see them.

import algosdk, { type ABIValue, OnApplicationComplete } from 'algosdk'
import { tombstoneBoxKey } from '@txnlab/zs-proto/escrow'
import { describe, expect, it } from 'vitest'

import {
    GRANT_KEY_MBR,
    GRANT_MBR,
    SimulateFailedError,
    TOMBSTONE_READ_MAX,
    addCloseDeposit,
    addDepositMbr,
    addGrantCalls,
    addSetTombstone,
    escrowMethod,
    grantCalls,
    grantCallsFee,
    readTombstones,
    simulateEscrowReads,
    withReadBudget,
} from '../src/index.js'

const APP = 1234n
const APP_ADDR = algosdk.getApplicationAddress(APP).toString()
const addr = (seed: number) => algosdk.encodeAddress(new Uint8Array(32).fill(seed))
const MAIN = addr(1)
const CARD = addr(2)
const TOMB = addr(3)
const RETURN_PREFIX = new Uint8Array([0x15, 0x1f, 0x7c, 0x75])
const utf8 = (s: string) => new TextEncoder().encode(s)
/** The box names of a call that reads no box: withReadBudget's padding. */
const EMPTY_REFS = Array.from({ length: 5 }, () => new Uint8Array())
const signer = algosdk.makeEmptyTransactionSigner()
const params: algosdk.SuggestedParams = {
    fee: 0n,
    flatFee: true,
    minFee: 1000n,
    firstValid: 500n,
    lastValid: 510n,
    genesisHash: new Uint8Array(32),
    genesisID: 'dev-v1',
}

function built(atc: algosdk.AtomicTransactionComposer): algosdk.Transaction[] {
    return atc.buildGroup().map((t) => t.txn)
}

const selectorOf = (sig: string) => algosdk.ABIMethod.fromSignature(sig).getSelector()

describe('escrow call builders', () => {
    it('pins the signatures the host-side signers rebuild', () => {
        // ZeroSignal Connect's worker rebuilds and checks setTombstone byte by
        // byte before it signs as the tombstone key: a drifted signature here
        // is a revoke it refuses to sign.
        expect(escrowMethod('setTombstone').getSignature()).toBe('setTombstone(pay)void')
        expect(escrowMethod('hasTombstone').getSignature()).toBe('hasTombstone(address)bool')
        expect(escrowMethod('mbrForTombstone').getSignature()).toBe('mbrForTombstone()uint64')
        expect(escrowMethod('closeDeposit').getSignature()).toBe('closeDeposit()void')
        expect(escrowMethod('depositMbr').getSignature()).toBe('depositMbr(pay)void')
        expect(() => escrowMethod('noSuchMethod')).toThrow(/unknown method/)
    })

    // The rows of Go's TestWithReadBudget.
    it.each<[string, string[], number, string[]]>([
        ['no box', [], 0, ['', '', '', '', '']],
        ['no box beside three references', [], 3, ['', '', '', '', '']],
        ['one box', ['a'], 1, ['a', '', '', '', '']],
        ['three boxes beside four references: only one more fits', ['a', 'b', 'c'], 4, ['a', 'b', 'c', '']],
        ['three boxes beside five references: none fits', ['a', 'b', 'c'], 5, ['a', 'b', 'c']],
        ['already five', ['a', 'b', 'c', 'd', 'e'], 0, ['a', 'b', 'c', 'd', 'e']],
        ['already more', ['a', 'b', 'c', 'd', 'e', 'f'], 0, ['a', 'b', 'c', 'd', 'e', 'f']],
        ['more references than the AVM takes: left for algod to refuse', ['a'], 9, ['a']],
    ])('withReadBudget: %s', (_name, names, otherRefs, want) => {
        expect(withReadBudget(names.map(utf8), otherRefs)).toEqual(want.map((n) => ({ appIndex: 0, name: utf8(n) })))
    })

    it('adds depositMbr: the payment to the app, then the call, opting in on request', () => {
        for (const optIn of [true, false]) {
            const atc = new algosdk.AtomicTransactionComposer()
            addDepositMbr(atc, {
                appId: APP,
                sender: CARD,
                signer,
                suggestedParams: { ...params, fee: 2000n },
                payment: { sender: CARD, signer, amount: 250_000n, suggestedParams: params },
                optIn,
            })
            const [pay, call] = built(atc)
            expect(pay!.payment!.receiver.toString()).toBe(APP_ADDR)
            expect(pay!.payment!.amount).toBe(250_000n)
            expect(pay!.sender.toString()).toBe(CARD)
            expect(call!.applicationCall!.appIndex).toBe(APP)
            expect(call!.applicationCall!.appArgs[0]).toEqual(selectorOf('depositMbr(pay)void'))
            expect(call!.applicationCall!.onComplete).toBe(optIn ? OnApplicationComplete.OptInOC : OnApplicationComplete.NoOpOC)
            expect(call!.applicationCall!.boxes.map((b) => b.name)).toEqual(EMPTY_REFS)
            expect(call!.fee).toBe(2000n)
        }
        expect(() =>
            addDepositMbr(new algosdk.AtomicTransactionComposer(), {
                appId: APP,
                sender: CARD,
                signer,
                suggestedParams: params,
                payment: { sender: CARD, signer, amount: 0n, suggestedParams: params },
                optIn: false,
            }),
        ).toThrow(/> 0/)
    })

    it('adds closeDeposit as a CloseOut with the read budget', () => {
        const atc = new algosdk.AtomicTransactionComposer()
        addCloseDeposit(atc, { appId: APP, sender: CARD, signer, suggestedParams: params })
        const [call] = built(atc)
        expect(call!.sender.toString()).toBe(CARD)
        expect(call!.applicationCall!.appArgs[0]).toEqual(selectorOf('closeDeposit()void'))
        expect(call!.applicationCall!.onComplete).toBe(OnApplicationComplete.CloseOutOC)
        expect(call!.applicationCall!.boxes.map((b) => b.name)).toEqual(EMPTY_REFS)
    })

    it('adds setTombstone: main pays the app, the tombstone key calls, naming its own box and nothing else', () => {
        const atc = new algosdk.AtomicTransactionComposer()
        addSetTombstone(atc, {
            appId: APP,
            sender: TOMB,
            signer,
            suggestedParams: params,
            payment: { sender: MAIN, signer, amount: 15_700n, suggestedParams: { ...params, fee: 3000n } },
        })
        const [pay, call] = built(atc)
        expect(pay!.sender.toString()).toBe(MAIN)
        expect(pay!.payment!.receiver.toString()).toBe(APP_ADDR)
        expect(pay!.payment!.amount).toBe(15_700n)
        expect(pay!.fee).toBe(3000n)

        expect(call!.sender.toString()).toBe(TOMB)
        const ac = call!.applicationCall!
        expect(ac.appArgs[0]).toEqual(selectorOf('setTombstone(pay)void'))
        expect(ac.onComplete).toBe(OnApplicationComplete.NoOpOC)
        expect(ac.boxes.map((b) => [b.appIndex, b.name])).toEqual(
            [tombstoneBoxKey(TOMB), ...EMPTY_REFS.slice(1)].map((name) => [0n, name]),
        )
        // The box is 'r' + the sender's own public key: the only box the
        // contract lets this sender write.
        expect(ac.boxes[0]!.name[0]).toBe(0x72)
        expect(ac.boxes[0]!.name.subarray(1)).toEqual(algosdk.decodeAddress(TOMB).publicKey)
        expect(ac.accounts).toEqual([])
        expect(ac.foreignApps).toEqual([])
        expect(ac.foreignAssets).toEqual([])
        expect(call!.note).toEqual(new Uint8Array())
        expect(call!.lease).toBeUndefined()
        expect(call!.rekeyTo).toBeUndefined()
    })
})

// What each call sends alone is in grant-owner.test.ts, through GrantOwner. Here
// they share a group with a host's own transaction.
describe('addGrantCalls', () => {
    const terms = { expiresAt: 1_900_000_000n, dailyLimit: 5_000_000n, operators: [7n, 9n] }
    const limits = { expiresAt: 1_800_000_000n, maxPerTicket: 11n, dailyLimit: 22n, totalLimit: 33n, maxOpenTickets: 4n }
    const [note, lease] = [utf8('sealed'), new Uint8Array(32).fill(5)]
    const base = { appId: APP, usdcAssetId: 31n, owner: MAIN, signer, suggestedParams: params }

    it('makes a grant with its first key in one group, each call paying for what it does', () => {
        const calls = [grantCalls.create('42', terms, { usdc: 500n, deposit: 60n }), grantCalls.addKey('42', CARD, limits)]
        const atc = new algosdk.AtomicTransactionComposer()
        addGrantCalls(atc, calls, { ...base, note, lease })
        const txns = built(atc)
        expect(txns.map((t) => t.applicationCall?.appArgs[0] ?? t.payment?.amount ?? t.assetTransfer?.amount)).toEqual([
            GRANT_MBR + 60n,
            500n,
            Uint8Array.from(Buffer.from('361dec87', 'hex')),
            GRANT_KEY_MBR,
            Uint8Array.from(Buffer.from('ecf5ac4d', 'hex')),
        ])
        expect(txns.map((t) => t.fee)).toEqual([0n, 0n, 3000n, 0n, 2000n])
        expect(grantCallsFee(calls, 1000n)).toBe(5000n)
        for (const t of txns) expect(t.sender.toString()).toBe(MAIN)

        // One lease and one note mark the whole group.
        expect(txns.map((t) => t.note.length)).toEqual([note.length, 0, 0, 0, 0])
        expect(txns[0]!.note).toEqual(note)
        expect(txns.map((t) => t.lease)).toEqual([lease, undefined, undefined, undefined, undefined])
    })

    // A call without a payment carries the marks itself, and a host's leg
    // before it keeps its own.
    it("marks the first of its own transactions, after a host's", () => {
        const atc = new algosdk.AtomicTransactionComposer()
        const own = algosdk.makePaymentTxnWithSuggestedParamsFromObject({ sender: CARD, receiver: MAIN, amount: 1n, suggestedParams: params })
        atc.addTransaction({ txn: own, signer })
        addGrantCalls(atc, [grantCalls.revokeKey('42', CARD), grantCalls.withdraw('42', { usdc: 5n })], { ...base, note, lease })
        const txns = built(atc)
        expect(txns.map((t) => [t.note.length, t.lease !== undefined, t.fee])).toEqual([
            [0, false, 0n],
            [note.length, true, 1000n],
            [0, false, 3000n],
        ])
        expect(txns[2]!.applicationCall!.foreignAssets).toEqual([31n])
    })

    // Cutting the list would leave out an operator the owner approved.
    it('takes eight operators, and refuses nine', () => {
        const by = (n: number) => ({ ...terms, operators: Array.from({ length: n }, (_, i) => BigInt(i + 1)) })
        expect(grantCalls.update('42', by(8)).args.at(-1)).toEqual([1n, 2n, 3n, 4n, 5n, 6n, 7n, 8n])
        for (const make of [() => grantCalls.update('42', by(9)), () => grantCalls.create('42', by(9), {})]) expect(make).toThrow(/at most 8/)
    })
})

/** One simulated call's answer: its return, no log at all, or a raw log. */
type Answer = { value?: ABIValue; noLog?: true; log?: Uint8Array }

/** algod's simulate route, answering each call by method from `answer`. */
class FakeSimulate implements algosdk.BaseHTTPClient {
    requests: algosdk.modelsv2.SimulateRequest[] = []
    paramsReads = 0
    lastRound: number = 900
    failure: string | undefined
    /** Drops results off the end of the group's answer. */
    dropResults = 0
    rawBody: Uint8Array | undefined

    constructor(readonly answer: (method: string, args: Uint8Array[]) => Answer) {}

    async get(path: string) {
        if (path !== '/v2/transactions/params') throw new Error(`no route ${path}`)
        this.paramsReads++
        const body = {
            'consensus-version': 'future',
            fee: 0,
            'genesis-hash': Buffer.from(new Uint8Array(32)).toString('base64'),
            'genesis-id': 'dev-v1',
            'last-round': 100,
            'min-fee': 1000,
        }
        return { status: 200, body: utf8(JSON.stringify(body)), headers: { 'content-type': 'application/json' } }
    }

    async post(path: string, data: Uint8Array) {
        if (path !== '/v2/transactions/simulate') throw new Error(`no route ${path}`)
        const req = algosdk.decodeMsgpack(data, algosdk.modelsv2.SimulateRequest)
        this.requests.push(req)
        if (this.rawBody !== undefined) {
            return { status: 200, body: this.rawBody, headers: { 'content-type': 'application/msgpack' } }
        }
        const stxns = req.txnGroups[0]!.txns
        const results = stxns.slice(0, stxns.length - this.dropResults).map((stxn) => {
            const call = stxn.txn.applicationCall!
            const m = methodBySelector(call.appArgs[0]!)
            const a = this.answer(m.name, call.appArgs.slice(1))
            const logs =
                a.noLog === true
                    ? []
                    : a.log !== undefined
                      ? [a.log]
                      : [concat(RETURN_PREFIX, (m.returns.type as algosdk.ABIType).encode(a.value!))]
            return new algosdk.modelsv2.SimulateTransactionResult({
                txnResult: new algosdk.modelsv2.PendingTransactionResponse({ poolError: '', txn: stxn, logs }),
            })
        })
        const resp = new algosdk.modelsv2.SimulateResponse({
            version: 2,
            lastRound: this.lastRound,
            txnGroups: [
                new algosdk.modelsv2.SimulateTransactionGroupResult({
                    ...(this.failure === undefined ? {} : { failureMessage: this.failure }),
                    txnResults: results,
                }),
            ],
        })
        return { status: 200, body: algosdk.encodeMsgpack(resp), headers: { 'content-type': 'application/msgpack' } }
    }

    async delete(): Promise<never> {
        throw new Error('unused')
    }
}

const READ_METHODS = ['hasTombstone', 'mbrForTombstone', 'payerDeposit'].map((n) => escrowMethod(n))
function methodBySelector(sel: Uint8Array): algosdk.ABIMethod {
    const m = READ_METHODS.find((x) => Buffer.from(x.getSelector()).equals(Buffer.from(sel)))
    if (m === undefined) throw new Error('unexpected selector')
    return m
}

function concat(a: Uint8Array, b: Uint8Array): Uint8Array {
    const out = new Uint8Array(a.length + b.length)
    out.set(a)
    out.set(b, a.length)
    return out
}

const algodOf = (fake: FakeSimulate) => new algosdk.Algodv2(fake, '')

const tombstoned = new Set([addr(11)])
const honest = (method: string, args: Uint8Array[]): Answer => {
    if (method === 'mbrForTombstone') return { value: 15_700n }
    return { value: tombstoned.has(algosdk.encodeAddress(args[0]!)) }
}

describe('readTombstones', () => {
    it('reads each address and the cost in one group, from the app account, each call naming its box', async () => {
        const fake = new FakeSimulate(honest)
        const algod = algodOf(fake)
        const got = await readTombstones(algod, APP, [addr(10), addr(11)], { suggestedParams: params })
        expect(got).toEqual({ tombstoned: [false, true], mbr: 15_700n, round: 900n })

        expect(fake.requests).toHaveLength(1)
        // The caller's params, not a fresh read: a host that checked the
        // network it reads from passes them.
        expect(fake.paramsReads).toBe(0)
        const txns = fake.requests[0]!.txnGroups[0]!.txns.map((s) => s.txn)
        expect(txns).toHaveLength(3)
        for (const t of txns) {
            expect(t.sender.toString()).toBe(APP_ADDR)
            expect(t.firstValid).toBe(500n)
        }
        expect(txns[0]!.applicationCall!.boxes.map((b) => b.name)).toEqual([tombstoneBoxKey(addr(10)), ...EMPTY_REFS.slice(1)])
        expect(txns[1]!.applicationCall!.boxes.map((b) => b.name)).toEqual([tombstoneBoxKey(addr(11)), ...EMPTY_REFS.slice(1)])
        expect(txns[2]!.applicationCall!.boxes.map((b) => b.name)).toEqual(EMPTY_REFS)
    })

    it('reads the cost alone, and fetches params when given none', async () => {
        const fake = new FakeSimulate(honest)
        const got = await readTombstones(algodOf(fake), APP, [])
        expect(got).toEqual({ tombstoned: [], mbr: 15_700n, round: 900n })
        expect(fake.paramsReads).toBe(1)
    })

    it(`takes at most ${TOMBSTONE_READ_MAX} addresses, none twice`, async () => {
        const algod = algodOf(new FakeSimulate(honest))
        const many = Array.from({ length: TOMBSTONE_READ_MAX + 1 }, (_, i) => addr(i + 20))
        await expect(readTombstones(algod, APP, many, { suggestedParams: params })).rejects.toThrow(/at most 15/)
        await expect(
            readTombstones(algod, APP, many.slice(0, TOMBSTONE_READ_MAX), { suggestedParams: params }),
        ).resolves.toMatchObject({ round: 900n })
        await expect(readTombstones(algod, APP, [addr(5), addr(5)], { suggestedParams: params })).rejects.toThrow(/twice/)
    })

    // Every one of these must throw: an unread tombstone is not an absent one.
    it('reads nothing but a clean answer from the app as one', async () => {
        const cases: [string, (f: FakeSimulate) => void, RegExp | (new (...a: never[]) => Error)][] = [
            ['no round', (f) => (f.lastRound = 0), /no round/],
            ['an empty body', (f) => (f.rawBody = algosdk.msgpackRawEncode(new Map())), /results, want 2/],
            ['a short group', (f) => (f.dropResults = 1), /returned 1 results, want 2/],
            ['an eval failure', (f) => (f.failure = 'logic eval error: nope'), SimulateFailedError],
        ]
        for (const [, set, want] of cases) {
            const fake = new FakeSimulate(honest)
            set(fake)
            await expect(readTombstones(algodOf(fake), APP, [addr(10)], { suggestedParams: params })).rejects.toThrow(want)
        }
        const noLog = new FakeSimulate((m, a) => (m === 'hasTombstone' ? { noLog: true } : honest(m, a)))
        await expect(readTombstones(algodOf(noLog), APP, [addr(10)], { suggestedParams: params })).rejects.toThrow(
            /decode hasTombstone return/,
        )
        const badLog = new FakeSimulate((m, a) => (m === 'hasTombstone' ? { log: utf8('not a return') } : honest(m, a)))
        await expect(readTombstones(algodOf(badLog), APP, [addr(10)], { suggestedParams: params })).rejects.toThrow(
            /decode hasTombstone return/,
        )
        const zeroCost = new FakeSimulate((m, a) => (m === 'mbrForTombstone' ? { value: 0n } : honest(m, a)))
        await expect(readTombstones(algodOf(zeroCost), APP, [], { suggestedParams: params })).rejects.toThrow(
            /named no cost/,
        )
    })
})

describe('simulateEscrowReads', () => {
    it('takes 1 to 16 calls', async () => {
        const algod = algodOf(new FakeSimulate(honest))
        await expect(simulateEscrowReads(algod, APP, [], { suggestedParams: params })).rejects.toThrow(/1 to 16/)
        const seventeen = Array.from({ length: 17 }, (_, i) => ({ method: 'hasTombstone', args: [addr(i + 40)] }))
        await expect(simulateEscrowReads(algod, APP, seventeen, { suggestedParams: params })).rejects.toThrow(/1 to 16/)
    })

    it('refuses the same call twice, before asking algod', async () => {
        const fake = new FakeSimulate(honest)
        const twice = [{ method: 'mbrForTombstone' }, { method: 'mbrForTombstone' }]
        await expect(simulateEscrowReads(algodOf(fake), APP, twice, { suggestedParams: params })).rejects.toThrow(
            /the same call twice/,
        )
        expect(fake.requests).toHaveLength(0)
    })

    it('refuses an answer with more than one group', async () => {
        const fake = new FakeSimulate(honest)
        const group = new algosdk.modelsv2.SimulateTransactionGroupResult({ txnResults: [] })
        fake.rawBody = algosdk.encodeMsgpack(new algosdk.modelsv2.SimulateResponse({ version: 2, lastRound: 900, txnGroups: [group, group] }))
        await expect(
            simulateEscrowReads(algodOf(fake), APP, [{ method: 'mbrForTombstone' }], { suggestedParams: params }),
        ).rejects.toThrow(/2 groups, want 1/)
    })
})
