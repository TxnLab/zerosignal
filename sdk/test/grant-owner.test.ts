/*
 * Copyright (c) 2026. TxnLab Inc.
 * SPDX-License-Identifier: Apache-2.0
 */

// GrantOwner's refusals, with the rows of TestGrantOwner_Calls in go/zs
// grant_owner_test.go, and its Algorand calls over a fake algod: the twins of
// TestAlgorandGrantOwner there and of go/escrow grant_owner_test.go.

import algosdk from 'algosdk'
import {
    GRANT_KEY_RECORD_SIZE,
    GRANT_STATUS_ACTIVE,
    PENDING_BY_OPERATOR,
    STATUS_OPEN,
    STATUS_PENDING_SETTLE,
    TICKET_RECORD_SIZE,
    decodeTicketRecord,
    grantBoxKey,
    grantKeyBoxKey,
    operatorBoxKey,
    ticketBoxKey,
} from '@txnlab/zs-proto/escrow'
import type { GrantKeyLimits, GrantTerms } from '@txnlab/zs-proto/grant'
import { beforeEach, describe, expect, it, vi } from 'vitest'

import { nextGrantId } from '../src/escrow/grant-calls.js'
import { OPEN_FROM_GRANT_SIGNATURE } from '../src/escrow/open.js'
import { GrantOwner, type GrantOwnerChain, type OwnedGrantTicket } from '../src/grant-owner.js'
import {
    ApprovalError,
    type FeePayer,
    GrantCallSentError,
    GrantHasTicketsError,
    GrantNotFoundError,
    NoGrantsError,
    NoOwnerKeyError,
    NotGrantOwnerError,
    RetryingAlgodClient,
    SignerAddressError,
    algorandGrantOwner,
    approvalErrorMessages,
} from '../src/index.js'
import { knownProgram } from './escrow-program.js'

const U64_MAX = (1n << 64n) - 1n

/** One grant, and what it is asked to send. */
function fakeChain(canSign: boolean) {
    const key = { active: true, expiresAt: 0n, maxPerTicket: 0n, dailyLimit: 0n, windowStart: 0n, windowSpent: 0n, totalLimit: 0n, totalSpent: 0n, maxOpenTickets: 0n }
    const f = {
        grant: {
            id: '9',
            owner: 'OWNER',
            active: true,
            expiresAt: 0n,
            dailyLimit: 0n,
            windowStart: 0n,
            windowSpent: 0n,
            operators: [] as bigint[],
            balance: 100n,
            freeSlots: 0n,
            openTickets: 2n,
            freeDeposit: 50n,
            keys: [
                { ...key, agent: 'A', openTickets: 0n },
                { ...key, agent: 'B', openTickets: 2n },
            ],
        },
        gone: false,
        sent: [] as string[],
        /** The call that is sent, and fails. */
        fail: '',
        /** The call the chain refuses, so that nothing goes out. */
        refuse: '',
        onSend: undefined as (() => void) | undefined,
        listed: [] as OwnedGrantTicket[],
        /** Gives the grant n idle keys, K01 on. */
        manyKeys(n: number) {
            f.grant.openTickets = 0n
            f.grant.keys = Array.from({ length: n }, (_, i) => ({ ...key, agent: `K${String(i + 1).padStart(2, '0')}`, openTickets: 0n }))
        },
    }
    const send = async (...what: (string | bigint)[]) => {
        const line = what.join(' ')
        f.sent.push(line)
        f.onSend?.()
        if (f.fail !== '' && line.startsWith(f.fail)) throw new GrantCallSentError('FAILEDTX', 'refused')
        if (f.refuse !== '' && line.startsWith(f.refuse)) throw new Error('refused')
        return 'TX'
    }
    const unused = () => {
        throw new Error('unused')
    }
    const chain: GrantOwnerChain = {
        owner: 'OWNER',
        canSign,
        costs: unused,
        list: unused,
        tickets: async () => f.listed,
        read: async () => (f.gone ? null : f.grant),
        checkAgent: (a) => {
            if (a === 'bad') throw new Error('bad address')
        },
        create: async (t, a) => ({ id: '9', txid: await send('create', t.dailyLimit, a.usdc, a.deposit) }),
        fund: (id, a) => send('fund', id, a.usdc, a.deposit),
        update: (id, t) => send('update', id, t.dailyLimit),
        withdraw: (id, a) => send('withdraw', id, a.usdc, a.deposit),
        revoke: (id) => send('revoke', id),
        close: (id, agents) => send('close', id, ...agents),
        addKey: (id, agent, l) => send('addKey', id, agent, l.totalLimit),
        updateKey: (id, agent, l) => send('updateKey', id, agent, l.totalLimit),
        revokeKey: (id, agent) => send('revokeKey', id, agent),
        deleteKey: (id, agent) => send('deleteKey', id, agent),
        end: (t) => send('end', t.id),
    }
    return { f, chain }
}

type Fake = ReturnType<typeof fakeChain>['f']

// Each call sends one thing, and one the contract would revert is refused by
// name before anything is signed.
describe('GrantOwner', () => {
    const now = 1_800_000_000
    const terms: GrantTerms = { expiresAt: 1_800_000_001n, dailyLimit: 5n, operators: [] }
    const limits: GrantKeyLimits = { expiresAt: 1_800_000_001n, maxPerTicket: 1n, dailyLimit: 2n, totalLimit: 3n, maxOpenTickets: 4n }
    const both = { usdc: 7n, deposit: 8n }
    const ticket = (verdict: OwnedGrantTicket['verdict']) => ({ id: 'T', verdict }) as OwnedGrantTicket
    const revoked = (f: Fake) => void (f.grant.active = false)
    const close = (o: GrantOwner) => o.close('9')
    const fifteen = 'K02 K03 K04 K05 K06 K07 K08 K09 K10 K11 K12 K13 K14 K15 K16'

    interface Row {
        name: string
        call: (o: GrantOwner) => Promise<string>
        edit?: (f: Fake) => void
        /** What is sent, in order. */
        want?: string[]
        /** Part of the refusal. */
        err?: string
        is?: new (...a: never[]) => Error
    }
    const rows: Row[] = [
        { name: 'create', call: async (o) => (await o.create(terms, both)).txid, want: ['create 5 7 8'] },
        { name: 'create with no daily limit', call: async (o) => (await o.create({ ...terms, dailyLimit: 0n }, both)).txid, err: "daily limit can't be 0" },
        {
            name: 'create already expired',
            call: async (o) => (await o.create({ ...terms, expiresAt: 1_800_000_000n }, both)).txid,
            err: 'expiry, 2027-01-15T08:00:00Z, has passed',
        },
        // Go's types rule these two out.
        { name: 'create for nine operators', call: async (o) => (await o.create({ ...terms, operators: Array(9).fill(1n) }, both)).txid, err: 'at most 8' },
        { name: 'create with less than nothing', call: async (o) => (await o.create(terms, { deposit: -1n })).txid, err: 'above 0' },

        { name: 'fund', call: (o) => o.fund('9', both), want: ['fund 9 7 8'] },
        { name: 'fund with only a deposit', call: (o) => o.fund('9', { deposit: 8n }), want: ['fund 9 0 8'] },
        { name: 'fund with nothing', call: (o) => o.fund('9', {}), err: 'nothing' },
        { name: 'fund a revoked grant', call: (o) => o.fund('9', both), edit: revoked, err: 'is revoked' },
        { name: "fund another's grant", call: (o) => o.fund('9', both), edit: (f) => void (f.grant.owner = 'OTHER'), err: 'OTHER', is: NotGrantOwnerError },
        { name: 'fund no grant', call: (o) => o.fund('9', both), edit: (f) => void (f.gone = true), err: '9', is: GrantNotFoundError },

        { name: 'update', call: (o) => o.update('9', terms), want: ['update 9 5'] },
        { name: 'update a revoked grant', call: (o) => o.update('9', terms), edit: revoked, err: 'is revoked' },
        { name: 'update with no daily limit', call: (o) => o.update('9', { ...terms, dailyLimit: 0n }), err: "can't be 0" },

        { name: 'withdraw all of both', call: (o) => o.withdraw('9', { usdc: 100n, deposit: 50n }), want: ['withdraw 9 100 50'] },
        { name: 'withdraw from a revoked grant', call: (o) => o.withdraw('9', { usdc: 100n }), edit: revoked, want: ['withdraw 9 100 0'] },
        { name: 'withdraw USDC in tickets', call: (o) => o.withdraw('9', { usdc: 101n }), err: 'holds 100 micro-USDC' },
        { name: 'withdraw deposit in tickets', call: (o) => o.withdraw('9', { deposit: 51n }), err: 'has 50 of its deposit' },
        { name: 'withdraw nothing', call: (o) => o.withdraw('9', {}), err: 'nothing' },

        { name: 'revoke', call: (o) => o.revoke('9'), want: ['revoke 9'] },
        { name: 'revoke twice', call: (o) => o.revoke('9'), edit: revoked },

        { name: 'close deletes the keys with the grant', call: close, edit: (f) => void (f.grant.openTickets = 0n), want: ['close 9 A B'] },
        {
            name: 'close a revoked grant',
            call: close,
            edit: (f) => {
                f.grant.active = false
                f.grant.openTickets = 0n
            },
            want: ['close 9 A B'],
        },
        {
            name: 'close deletes a revoked key too',
            call: close,
            edit: (f) => {
                f.grant.openTickets = 0n
                f.grant.keys[0]!.active = false
            },
            want: ['close 9 A B'],
        },
        { name: 'close a grant with no keys', call: close, edit: (f) => f.manyKeys(0), want: ['close 9'] },
        { name: 'close with a ticket open', call: close, err: '2 on spending grant 9', is: GrantHasTicketsError },
        {
            name: 'close refused',
            call: close,
            edit: (f) => {
                f.grant.openTickets = 0n
                f.refuse = 'close'
            },
            want: ['close 9 A B'],
            err: 'refused',
        },
        {
            name: 'close sent and failed',
            call: close,
            edit: (f) => {
                f.grant.openTickets = 0n
                f.fail = 'close'
            },
            want: ['close 9 A B'],
            err: 'refused',
            is: GrantCallSentError,
        },

        {
            name: 'close with as many keys as fit',
            call: close,
            edit: (f) => {
                f.manyKeys(16)
                f.grant.keys.shift()
            },
            want: [`close 9 ${fifteen}`],
        },
        { name: 'close with one key too many', call: close, edit: (f) => f.manyKeys(16), want: ['revoke 9', 'deleteKey 9 K01', `close 9 ${fifteen}`] },
        {
            name: 'close a revoked grant with one key too many',
            call: close,
            edit: (f) => {
                f.manyKeys(16)
                f.grant.active = false
            },
            want: ['deleteKey 9 K01', `close 9 ${fifteen}`],
        },
        {
            name: 'close many keys goes by the ones left after the revoke',
            call: close,
            edit: (f) => {
                f.manyKeys(16)
                f.onSend = () => (f.grant = { ...f.grant, keys: f.grant.keys.slice(1) })
            },
            want: ['revoke 9', `close 9 ${fifteen}`],
        },
        {
            name: 'close many keys with a ticket opened before the revoke landed',
            call: close,
            edit: (f) => {
                f.manyKeys(16)
                f.onSend = () => (f.grant.openTickets = 1n)
            },
            want: ['revoke 9'],
            err: '1 on spending grant 9',
            is: GrantHasTicketsError,
        },
        {
            name: 'close many keys stops when the revoke fails',
            call: close,
            edit: (f) => {
                f.manyKeys(16)
                f.fail = 'revoke'
            },
            want: ['revoke 9'],
            err: 'refused',
        },
        {
            name: "close many keys stops at one it can't delete",
            call: close,
            edit: (f) => {
                f.manyKeys(17)
                f.fail = 'deleteKey 9 K02'
            },
            want: ['revoke 9', 'deleteKey 9 K01', 'deleteKey 9 K02'],
            err: 'refused',
        },

        { name: 'add a key', call: (o) => o.addKey('9', 'C', limits), want: ['addKey 9 C 3'] },
        { name: 'add a listed key', call: (o) => o.addKey('9', 'A', limits), err: 'already has agent key A' },
        { name: 'add a bad address', call: (o) => o.addKey('9', 'bad', limits), err: 'bad address' },
        { name: 'add a key to a revoked grant', call: (o) => o.addKey('9', 'C', limits), edit: revoked, err: 'is revoked' },
        { name: 'add a key with no limit per ticket', call: (o) => o.addKey('9', 'C', { ...limits, maxPerTicket: 0n }), err: "can't be 0" },
        { name: 'add a key with no daily limit', call: (o) => o.addKey('9', 'C', { ...limits, dailyLimit: 0n }), err: "can't be 0" },
        { name: 'add a key with no total limit', call: (o) => o.addKey('9', 'C', { ...limits, totalLimit: 0n }), err: "can't be 0" },
        { name: 'add a key with no ticket limit', call: (o) => o.addKey('9', 'C', { ...limits, maxOpenTickets: 0n }), err: "can't be 0" },
        { name: 'add an expired key', call: (o) => o.addKey('9', 'C', { ...limits, expiresAt: 1n }), err: "agent key's expiry" },

        { name: 'update a key', call: (o) => o.updateKey('9', 'A', limits), want: ['updateKey 9 A 3'] },
        { name: 'update a revoked key', call: (o) => o.updateKey('9', 'A', limits), edit: (f) => void (f.grant.keys[0]!.active = false), err: 'agent key A is revoked' },
        { name: 'update an unlisted key', call: (o) => o.updateKey('9', 'C', limits), err: 'has no agent key C' },

        { name: 'revoke a key', call: (o) => o.revokeKey('9', 'A'), want: ['revokeKey 9 A'] },
        { name: 'revoke a key twice', call: (o) => o.revokeKey('9', 'A'), edit: (f) => void (f.grant.keys[0]!.active = false) },
        { name: 'delete a key', call: (o) => o.deleteKey('9', 'A'), want: ['deleteKey 9 A'] },
        { name: 'delete a key with a ticket open', call: (o) => o.deleteKey('9', 'B'), err: '2 of agent key B', is: GrantHasTicketsError },

        { name: 'end a refundable ticket', call: (o) => o.endTicket(ticket('refundInactive')), want: ['end T'] },
        { name: 'end a lapsed ticket', call: (o) => o.endTicket(ticket('settleLapsed')), want: ['end T'] },
        { name: 'end a live ticket', call: (o) => o.endTicket(ticket('wait')), err: 'nothing can end ticket T now (wait)' },
        { name: 'end a frozen ticket', call: (o) => o.endTicket(ticket('arbitrate')), err: 'nothing can end ticket T now' },
    ]

    it.each(rows)('$name', async ({ call, edit, want = [], err, is }) => {
        const run = (canSign: boolean) => {
            const { f, chain } = fakeChain(canSign)
            edit?.(f)
            return { f, call: call(new GrantOwner(chain, () => now * 1000 + 999)) }
        }
        const signed = run(true)
        if (err !== undefined) {
            const got = await signed.call.then(() => undefined, (e: unknown) => e as Error)
            expect(got?.message).toContain(err)
            if (is) expect(got).toBeInstanceOf(is)
        } else {
            // Nothing sent is no transaction to look up.
            expect(await signed.call).toBe(want.length > 0 ? 'TX' : '')
        }
        expect(signed.f.sent).toEqual(want)
        // Reading needs no key, and nothing else is done without one.
        const unsigned = run(false)
        await expect(unsigned.call).rejects.toThrow()
        expect(unsigned.f.sent).toEqual([])
    })

    // The soonest deadline is first, whatever order the chain listed them in.
    it('orders the tickets', async () => {
        const { f, chain } = fakeChain(true)
        const at = (id: string, deadline: bigint) => ({ id, deadline }) as OwnedGrantTicket
        f.listed = [at('late', 30n), at('b', 20n), at('soon', 10n), at('a', 20n)]
        expect((await new GrantOwner(chain).tickets('9')).map((t) => t.id)).toEqual(['soon', 'a', 'b', 'late'])
    })
})

const APP = 1234n
const USDC = 31566704n
const TICKET_MBR = 34_100n
const RETURN_PREFIX = new Uint8Array([0x15, 0x1f, 0x7c, 0x75])
const APP_ADDR = algosdk.getApplicationAddress(APP).toString()
const b64 = (b: Uint8Array) => Buffer.from(b).toString('base64')
const hexOf = (b: Uint8Array) => Buffer.from(b).toString('hex')
const utf8 = (s: string) => new TextEncoder().encode(s)
const pk = (addr: string) => algosdk.decodeAddress(addr).publicKey
const concat = (...parts: Uint8Array[]) => new Uint8Array(Buffer.concat(parts))
const u64s = (...vs: bigint[]) => {
    const b = new Uint8Array(8 * vs.length)
    vs.forEach((v, i) => new DataView(b.buffer).setBigUint64(8 * i, v))
    return b
}

const ACCT = algosdk.generateAccount()
const OWNER = ACCT.addr.toString()
const AGENT = algosdk.generateAccount().addr.toString()
const OTHER = algosdk.generateAccount().addr.toString()
const OPERATOR = algosdk.generateAccount().addr.toString()

const json = (v: unknown) => ({ status: 200, body: utf8(JSON.stringify(v)), headers: { 'content-type': 'application/json' } })
const httpError = (status: number, message: string) =>
    Object.assign(new Error(`Network request error. Received status ${status}: ${message}`), {
        response: { status, body: utf8(JSON.stringify({ message })), headers: {} },
    })

/** The signed transactions of one submit, split from the body algod takes them in. */
function decodeSent(raw: Uint8Array): algosdk.SignedTransaction[] {
    const out: algosdk.SignedTransaction[] = []
    for (let rest = raw, n = 1; rest.length > 0; n++) {
        try {
            out.push(algosdk.decodeSignedTransaction(rest.subarray(0, n)))
        } catch {
            if (n >= rest.length) throw new Error('not a group of transactions')
            continue
        }
        rest = rest.subarray(n)
        n = 0
    }
    return out
}

/**
 * a behind the SDK's own transport, which decides what became of a call. submit
 * answers each send of one, in place of a.
 */
function overHttp(a: OwnerAlgod, submit = (send: () => Promise<Response>): Promise<Response> => send()): algosdk.Algodv2 {
    const answer = async (get: Promise<{ status: number; body: Uint8Array; headers: Record<string, string> }>) => {
        const r = await get.catch((err: { response?: { status: number; body: Uint8Array; headers: Record<string, string> } }) => {
            if (err.response === undefined) throw err
            return err.response
        })
        return new Response(Buffer.from(r.body), { status: r.status, headers: r.headers })
    }
    const fetch = (async (input: string, init: { method: string; body?: Uint8Array; signal: AbortSignal }) => {
        const u = new URL(input)
        if (a.appHangs && u.pathname === `/v2/applications/${APP}`) {
            await new Promise((_, reject) => init.signal.addEventListener('abort', () => reject(init.signal.reason), { once: true }))
        }
        if (init.method !== 'POST') return answer(a.get(u.pathname, Object.fromEntries(u.searchParams)))
        const send = () => answer(a.post(u.pathname, init.body!))
        return u.pathname === '/v2/transactions' ? submit(send) : send()
    }) as unknown as typeof globalThis.fetch
    return new algosdk.Algodv2(new RetryingAlgodClient({ endpoint: 'https://algod.example', fetch, retryWaitMinMs: 1, retryWaitMaxMs: 1 }), '')
}

/** An algod that confirms each group it is sent and keeps it. A create that lands moves the counter, as the app does. */
class OwnerAlgod implements algosdk.BaseHTTPClient {
    boxes = new Map<string, Uint8Array>()
    /** 0n: the counter isn't set. */
    nextId = 42n
    grants = true
    groups: algosdk.SignedTransaction[][] = []
    /** What refuses a submit; undefined accepts it. */
    refuse: () => string | undefined = () => undefined
    /** Leaves each transaction in the pool. */
    unconfirmed = false
    /** Too old to list box values. */
    noValues = false
    /** A box deleted between its listing and its own read. */
    closing: Uint8Array | undefined
    /** Holds a read of the app until its caller gives up. */
    appHangs = false
    #round = 100

    set(name: Uint8Array, value: Uint8Array) {
        this.boxes.set(b64(name), value)
    }

    async get(path: string, query?: Record<string, string>) {
        if (path === '/v2/transactions/params') {
            return json({ 'consensus-version': 'v42', fee: 0, 'genesis-hash': b64(new Uint8Array(32)), 'genesis-id': 'dev-v1', 'last-round': 100, 'min-fee': 1000 })
        }
        if (path.startsWith('/v2/transactions/pending/')) {
            const resp = new algosdk.modelsv2.PendingTransactionResponse({
                poolError: '',
                txn: this.groups.at(-1)!.at(-1)!,
                ...(this.unconfirmed ? {} : { confirmedRound: 101n }),
            })
            return { status: 200, body: algosdk.encodeMsgpack(resp), headers: { 'content-type': 'application/msgpack' } }
        }
        if (path.startsWith('/v2/status')) {
            return json({
                'catchup-time': 0,
                'last-round': ++this.#round,
                'last-version': '',
                'next-version': '',
                'next-version-round': 0,
                'next-version-supported': true,
                'stopped-at-unsupported-round': false,
                'time-since-last-round': 0,
            })
        }
        if (path === `/v2/applications/${APP}/box`) {
            const name = String(query?.name).replace(/^b64:/, '')
            const v = this.boxes.get(name)
            if (v === undefined || (this.closing && name === b64(this.closing))) throw httpError(404, 'box not found')
            return json({ name, round: 100, value: b64(v) })
        }
        if (path === `/v2/applications/${APP}/boxes`) {
            const prefix = Buffer.from(String(query?.prefix ?? '').replace(/^b64:/, ''), 'base64')
            const boxes = [...this.boxes]
                .filter(([name]) => Buffer.from(name, 'base64').subarray(0, prefix.length).equals(prefix))
                .map(([name, value]) => ({ name, ...(!this.noValues && { value: b64(value) }) }))
            return json({ 'application-id': Number(APP), round: 100, boxes })
        }
        if (path === `/v2/applications/${APP}`) {
            const uint = (k: string, v: bigint) => ({ key: b64(utf8(k)), value: { type: 2, bytes: '', uint: Number(v) } })
            const program = this.grants ? algosdk.ABIMethod.fromSignature(OPEN_FROM_GRANT_SIGNATURE).getSelector() : new Uint8Array()
            const state = [
                uint('usdc', USDC),
                { key: b64(utf8('trea')), value: { type: 1, bytes: b64(pk(OPERATOR)), uint: 0 } },
                ...(this.nextId > 0n ? [uint('ngid', this.nextId)] : []),
            ]
            return json({ id: Number(APP), params: { 'approval-program': b64(program), 'clear-state-program': '', creator: OTHER, 'global-state': state } })
        }
        throw httpError(404, `no route ${path}`)
    }

    async post(path: string, data: Uint8Array) {
        if (path === '/v2/transactions') {
            const group = decodeSent(data)
            const refused = this.refuse()
            if (refused !== undefined) throw httpError(400, `TransactionPool.Remember: ${refused}`)
            this.groups.push(group)
            const selector = group.at(-1)!.txn.applicationCall?.appArgs[0]
            if (selector !== undefined && hexOf(selector) === '361dec87') this.nextId = (this.nextId || 1n) + 1n
            return json({ txId: 'SENT' })
        }
        // Only mbrForTicket is simulated.
        const req = algosdk.decodeMsgpack(data, algosdk.modelsv2.SimulateRequest)
        const txn = req.txnGroups[0]!.txns[0]!
        const logs = [concat(RETURN_PREFIX, u64s(TICKET_MBR))]
        const txnResult = new algosdk.modelsv2.PendingTransactionResponse({ poolError: '', txn, logs })
        const resp = new algosdk.modelsv2.SimulateResponse({
            version: 2,
            lastRound: 100,
            txnGroups: [new algosdk.modelsv2.SimulateTransactionGroupResult({ txnResults: [new algosdk.modelsv2.SimulateTransactionResult({ txnResult })] })],
        })
        return { status: 200, body: algosdk.encodeMsgpack(resp), headers: { 'content-type': 'application/msgpack' } }
    }

    async delete(): Promise<never> {
        throw new Error('unused')
    }
}

describe('algorandGrantOwner', () => {
    const signer: FeePayer = { address: OWNER, signTransactions: algosdk.makeBasicAccountTransactionSigner(ACCT) }
    const terms: GrantTerms = { expiresAt: 1_900_000_000n, dailyLimit: 5_000_000n, operators: [7n, 0n, 9n] }
    const limits: GrantKeyLimits = { expiresAt: 1_800_000_000n, maxPerTicket: 11n, dailyLimit: 22n, totalLimit: 33n, maxOpenTickets: U64_MAX }
    let algod: OwnerAlgod
    let nowMs: number

    const grantRecord = (owner: string, balance: bigint, algo: bigint, openTickets: bigint) =>
        concat(pk(owner), new Uint8Array([GRANT_STATUS_ACTIVE]), u64s(balance, algo, openTickets, 1n, 1_900_000_000n, 77n, 0n, 0n), new Uint8Array(64 + 32))
    const keyRecord = (openTickets: bigint) =>
        concat(new Uint8Array([GRANT_STATUS_ACTIVE]), u64s(1_900_000_000n, 11n, 22n, 0n, 0n, 33n, 4n, 5n, openTickets), new Uint8Array(32))
    const owner = (over: { algod?: algosdk.Algodv2; signer?: FeePayer | undefined; owner?: string } = {}) =>
        algorandGrantOwner({ algod: overHttp(algod), appId: APP, owner: OWNER, signer, clock: () => nowMs, ...over })

    beforeEach(() => {
        algod = new OwnerAlgod()
        nowMs = 1_700_000_000_000
        // Two open tickets hold 2 of the deposit's 5 slots and a half.
        algod.set(grantBoxKey(42n), grantRecord(OWNER, 900n, 5n * TICKET_MBR + 17_000n, 2n))
        algod.set(grantKeyBoxKey(42n, AGENT), keyRecord(2n))
    })

    it('reads a grant and its keys', async () => {
        const o = await owner({ signer: undefined })
        const want = {
            id: '42',
            owner: OWNER,
            active: true,
            expiresAt: 1_900_000_000n,
            dailyLimit: 77n,
            windowStart: 0n,
            windowSpent: 0n,
            operators: Array(8).fill(0n),
            balance: 900n,
            freeSlots: 3n,
            openTickets: 2n,
            freeDeposit: 3n * TICKET_MBR + 17_000n,
            keys: [
                {
                    agent: AGENT,
                    active: true,
                    expiresAt: 1_900_000_000n,
                    maxPerTicket: 11n,
                    dailyLimit: 22n,
                    windowStart: 0n,
                    windowSpent: 0n,
                    totalLimit: 33n,
                    totalSpent: 4n,
                    maxOpenTickets: 5n,
                    openTickets: 2n,
                },
            ],
        }
        expect(o.owner).toBe(OWNER)
        expect(await o.grant('42')).toEqual(want)
        expect(await o.grants()).toEqual([want])
        await expect(o.grant('7')).rejects.toThrow(GrantNotFoundError)
        expect(await o.costs()).toEqual({ grant: 83_700n, key: 61_300n, ticket: TICKET_MBR })
        await expect(o.revoke('42')).rejects.toThrow(NoOwnerKeyError)
    })

    it.each([false, true])('lists only its own grants, by id, on an algod without values: %s', async (noValues) => {
        algod.noValues = noValues
        algod.boxes.clear()
        for (const id of [300n, 2n]) {
            algod.set(grantBoxKey(id), grantRecord(OWNER, id, 0n, 0n))
            algod.set(grantKeyBoxKey(id, AGENT), keyRecord(0n))
        }
        algod.set(grantBoxKey(1n), grantRecord(OTHER, 1n, 0n, 0n))
        // Another owner's box in a layout this build can't read.
        algod.set(grantBoxKey(4n), pk(OTHER))
        algod.set(operatorBoxKey(2n), new Uint8Array(8))
        const got = await (await owner()).grants()
        expect(got.map((g) => [g.id, g.balance, g.keys.map((k) => k.agent)])).toEqual([
            ['2', 2n, [AGENT]],
            ['300', 300n, [AGENT]],
        ])
        // The owner's own box in a layout it can't read is not skipped.
        algod.set(grantBoxKey(9n), pk(OWNER))
        await expect((await owner()).grants()).rejects.toThrow(/too short/)
    })

    it('lists the other grants when one closes during the listing', async () => {
        algod.noValues = true
        algod.set(grantBoxKey(43n), grantRecord(OWNER, 1n, 0n, 0n))
        algod.closing = grantBoxKey(43n)
        expect((await (await owner()).grants()).map((g) => g.id)).toEqual(['42'])
    })

    // Base32 writes the highest values as digits, which sort before its letters,
    // so this is not the order of the boxes' bytes.
    it('orders the keys by address', async () => {
        const [low, high] = [new Uint8Array(32), new Uint8Array(32).fill(0xff)].map((k) => algosdk.encodeAddress(k)) as [string, string]
        algod.boxes.delete(b64(grantKeyBoxKey(42n, AGENT)))
        for (const agent of [low, high]) algod.set(grantKeyBoxKey(42n, agent), keyRecord(0n))
        expect((await (await owner()).grant('42')).keys.map((k) => k.agent)).toEqual([high, low])
    })

    // Each of an owner's calls: its payments to the app, its arguments, the
    // boxes and assets it names, and one fee that covers the group and what the
    // app sends. The selectors are the compiled contract's, as literals.
    const ops = u64s(7n, 0n, 9n, 0n, 0n, 0n, 0n, 0n)
    const id = u64s(42n)
    const keyArgs = [id, pk(OTHER), u64s(limits.expiresAt), u64s(11n), u64s(22n), u64s(33n), u64s(U64_MAX)]
    const agentKeyArgs = [id, pk(AGENT), ...keyArgs.slice(2)]
    interface CallRow {
        name: string
        call: (o: GrantOwner) => Promise<string>
        pays?: ({ algo: bigint } | { usdc: bigint })[]
        selector: string
        args: Uint8Array[]
        /** The agent whose key box it names beside the grant's. */
        agent?: string
        usdc?: boolean
        fee: bigint
        edit?: () => void
    }
    const idle = () => {
        algod.set(grantBoxKey(42n), grantRecord(OWNER, 900n, 0n, 0n))
        algod.set(grantKeyBoxKey(42n, AGENT), keyRecord(0n))
    }
    const calls: CallRow[] = [
        {
            name: 'create',
            call: async (o) => {
                const made = await o.create(terms, { usdc: 9_000_000n, deposit: 200_000n })
                expect(made.id).toBe('42')
                return made.txid
            },
            pays: [{ algo: 83_700n + 200_000n }, { usdc: 9_000_000n }],
            selector: '361dec87',
            args: [u64s(terms.expiresAt), u64s(5_000_000n), ops],
            fee: 3000n,
        },
        { name: 'fund', call: (o) => o.fund('42', { usdc: 5n, deposit: 6n }), pays: [{ algo: 6n }, { usdc: 5n }], selector: '23fe8062', args: [id], fee: 3000n },
        { name: 'update', call: (o) => o.update('42', terms), selector: 'bcd7cfac', args: [id, u64s(terms.expiresAt), u64s(5_000_000n), ops], fee: 1000n },
        { name: 'withdraw', call: (o) => o.withdraw('42', { usdc: 5n, deposit: 6n }), selector: '16a5035e', args: [id, u64s(5n), u64s(6n)], usdc: true, fee: 3000n },
        { name: 'revoke', call: (o) => o.revoke('42'), selector: 'b7821288', args: [id], fee: 1000n },
        {
            name: 'close',
            call: (o) => o.close('42'),
            edit: () => {
                idle()
                algod.boxes.delete(b64(grantKeyBoxKey(42n, AGENT)))
            },
            selector: '16f02c4e',
            args: [id],
            usdc: true,
            fee: 3000n,
        },
        { name: 'add key', call: (o) => o.addKey('42', OTHER, limits), pays: [{ algo: 61_300n }], selector: 'ecf5ac4d', args: keyArgs, agent: OTHER, fee: 2000n },
        { name: 'update key', call: (o) => o.updateKey('42', AGENT, limits), selector: 'decebac4', args: agentKeyArgs, agent: AGENT, fee: 1000n },
        { name: 'revoke key', call: (o) => o.revokeKey('42', AGENT), selector: '14fecc69', args: [id, pk(AGENT)], agent: AGENT, fee: 1000n },
        { name: 'delete key', call: (o) => o.deleteKey('42', AGENT), edit: idle, selector: '8a44c310', args: [id, pk(AGENT)], agent: AGENT, fee: 2000n },
    ]
    it.each(calls)('sends $name', async ({ call, edit, pays = [], selector, args, agent, usdc, fee }) => {
        edit?.()
        const txid = await call(await owner())
        expect(algod.groups).toHaveLength(1)
        const group = algod.groups[0]!
        expect(group).toHaveLength(pays.length + 1)
        for (const { txn, sig } of group) {
            expect([txn.sender.toString(), txn.lastValid, txn.rekeyTo]).toEqual([OWNER, txn.firstValid + 20n, undefined])
            expect(sig).toBeDefined()
        }
        pays.forEach((p, i) => {
            const { txn } = group[i]!
            expect(txn.fee).toBe(0n)
            if ('algo' in p) {
                expect(txn.payment).toMatchObject({ amount: p.algo, closeRemainderTo: undefined })
                expect(txn.payment!.receiver.toString()).toBe(APP_ADDR)
            } else {
                expect(txn.assetTransfer).toMatchObject({ amount: p.usdc, assetIndex: USDC, closeRemainderTo: undefined })
                expect(txn.assetTransfer!.receiver.toString()).toBe(APP_ADDR)
            }
        })
        const { txn } = group.at(-1)!
        const app = txn.applicationCall!
        expect(txid).toBe(txn.txID())
        expect([app.appIndex, app.onComplete, txn.fee]).toEqual([APP, algosdk.OnApplicationComplete.NoOpOC, fee])
        expect(app.appArgs.map(hexOf)).toEqual([selector, ...args.map(hexOf)])
        const names = [grantBoxKey(42n), ...(agent !== undefined ? [grantKeyBoxKey(42n, agent)] : [])]
        expect(app.boxes.map((b) => hexOf(b.name))).toEqual([...names.map(hexOf), ...Array(5 - names.length).fill('')])
        expect(app.foreignAssets).toEqual(usdc ? [USDC] : [])
    })

    // A grant and as many keys as a group holds go together, each call paying
    // for what it does and naming what it touches, under the close's own id.
    it('closes a grant and its keys in one group', async () => {
        idle()
        algod.boxes.delete(b64(grantKeyBoxKey(42n, AGENT)))
        for (let i = 1; i <= 15; i++) algod.set(grantKeyBoxKey(42n, algosdk.encodeAddress(new Uint8Array(32).fill(i))), keyRecord(0n))
        const o = await owner()
        const agents = (await o.grant('42')).keys.map((k) => k.agent)
        const txid = await o.close('42')
        expect(algod.groups).toHaveLength(1)
        const sent = algod.groups[0]!.map(({ txn, sig }) => {
            expect(sig).toBeDefined()
            expect(txn.group).toEqual(algod.groups[0]![0]!.txn.group)
            const app = txn.applicationCall!
            return [txn.fee, app.appArgs.map(hexOf), app.boxes.map((b) => hexOf(b.name)).filter((n) => n !== ''), app.foreignAssets]
        })
        const box = hexOf(grantBoxKey(42n))
        expect(sent).toEqual([
            ...agents.map((a) => [2000n, ['8a44c310', hexOf(id), hexOf(pk(a))], [box, hexOf(grantKeyBoxKey(42n, a))], []]),
            [3000n, ['16f02c4e', hexOf(id)], [box], [USDC]],
        ])
        expect(sent).toHaveLength(16)
        expect(txid).toBe(algod.groups[0]!.at(-1)!.txn.txID())
    })

    // The first grant of an app gets 1, and a create that another beat to its
    // number takes the next one rather than fail.
    it("creates under the counter's number", async () => {
        const o = await owner()
        const create = () => o.create(terms, {})
        algod.nextId = 0n
        expect((await create()).id).toBe('1')

        algod.nextId = 5n
        let tries = 0
        algod.refuse = () => {
            if (++tries > 1) return undefined
            algod.nextId = 6n
            return 'logic eval error: invalid Box reference'
        }
        expect((await create()).id).toBe('6')
        expect(tries).toBe(2)
        expect(algod.groups.at(-1)!.at(-1)!.txn.applicationCall!.boxes[0]!.name).toEqual(grantBoxKey(6n))

        // A refusal that isn't the counter's is the caller's to read, once and
        // at once: it names no transaction to look for.
        for (const why of [
            'transaction ABC: overspend',
            'fee 0 below threshold 253 (1 per byte * 253 bytes)',
            'transaction pool has reached capacity',
            'txn dead: round 121 outside of 100--120',
        ]) {
            tries = 0
            algod.refuse = () => (tries++, why)
            const err = await create().catch((e: unknown) => e)
            expect(err).not.toBeInstanceOf(GrantCallSentError)
            expect((err as Error).message).toContain(why)
            expect(tries).toBe(1)
        }
    })

    // Go's TestOwnerCall_NamesTheAssertThatRefusedIt: the owner reads which of
    // the app's asserts refused a call, not the program counter algod reports.
    it('names the assert that refused a call', async () => {
        knownProgram(algosdk.ABIMethod.fromSignature(OPEN_FROM_GRANT_SIGNATURE).getSelector(), { 'over the grant daily limit': [77] })
        algod.refuse = () => 'logic eval error: assert failed pc=77'
        const err = await (await owner()).revoke('42').catch((e: unknown) => e as Error)
        expect((err as Error).message).toMatch(/^escrow: submit revokeGrant pc=77: over the grant daily limit: /)
        expect((err as Error).cause).toBeInstanceOf(ApprovalError)
        expect((err as Error).cause).toMatchObject({ method: 'revokeGrant', pc: 77, assert: 'over the grant daily limit' })
    })

    // A ticket can open after the owner's read, and the contract then refuses.
    it.each([
        ['grant has open tickets', true],
        ['key has open tickets', true],
        ['grant still has keys', false],
    ])('reads a refusal over %s', async (assert, tickets) => {
        expect(approvalErrorMessages()).toContain(assert)
        knownProgram(algosdk.ABIMethod.fromSignature(OPEN_FROM_GRANT_SIGNATURE).getSelector(), { [assert]: [77] })
        idle()
        algod.refuse = () => 'logic eval error: assert failed pc=77'
        const o = await owner()
        for (const [method, call] of [
            ['closeGrant', () => o.close('42')],
            ['deleteGrantKey', () => o.deleteKey('42', AGENT)],
        ] as const) {
            const err = await call().catch((e: unknown) => e as Error)
            expect((err as Error).cause).toMatchObject({ method, assert })
            expect(err instanceof GrantHasTicketsError).toBe(tickets)
        }
    })

    it.each<[string, (o: GrantOwner, signal: AbortSignal) => Promise<string>]>([
        ['revoke', (o, signal) => o.revoke('42', signal)],
        ['close', (o, signal) => o.close('42', signal)],
    ])('stops naming a refused %s when the caller gives up', async (_name, call) => {
        idle()
        const caller = new AbortController()
        algod.refuse = () => {
            algod.appHangs = true
            setTimeout(() => caller.abort(), 20)
            return 'logic eval error: assert failed pc=77'
        }
        // The read's own timeout never comes, so only the caller's abort ends it.
        const timeout = vi.spyOn(AbortSignal, 'timeout').mockImplementation(() => new AbortController().signal)
        try {
            const err = await call(await owner(), caller.signal).catch((e: unknown) => e as Error)
            expect((err as Error).cause).toMatchObject({ pc: 77, assert: '' })
        } finally {
            timeout.mockRestore()
        }
    })

    it('stops reading the next number when the caller gives up', async () => {
        algod.appHangs = true
        // As above: only the caller's abort ends the read.
        const timeout = vi.spyOn(AbortSignal, 'timeout').mockImplementation(() => new AbortController().signal)
        try {
            const caller = new AbortController()
            setTimeout(() => caller.abort(), 20)
            await expect(nextGrantId({ algod: overHttp(algod), appId: APP }, caller.signal)).rejects.toThrow(/get application/)
        } finally {
            timeout.mockRestore()
        }
    })

    // One that never confirms names the transaction, and isn't created twice.
    it('names a call that never confirmed', async () => {
        const o = await owner()
        algod.unconfirmed = true
        const err = await o.create(terms, {}).catch((e: unknown) => e as GrantCallSentError)
        expect(err).toBeInstanceOf(GrantCallSentError)
        expect((err as GrantCallSentError).txid).toBe(algod.groups[0]!.at(-1)!.txn.txID())
        expect(algod.groups).toHaveLength(1)
    })

    // A create whose answer was lost made its grant and moved the counter,
    // which looks like losing the race for the number. It is one grant, however
    // the transport's second send is refused, or if it is never answered.
    const bad = (status: number, message = '') => new Response(JSON.stringify({ message: `TransactionPool.Remember: ${message}` }), { status })
    const badGateway = async () => bad(502)
    const noAnswer = () => Promise.reject(new TypeError('fetch failed'))
    it.each<[string, () => Promise<Response>, (id: string) => Promise<Response>]>([
        ['a duplicate', badGateway, async (id) => bad(400, `transaction already in ledger: ${id}`)],
        ['a duplicate, after a reset', noAnswer, async (id) => bad(400, `transaction already in ledger: ${id}`)],
        ['expired', badGateway, async () => bad(400, 'txn dead: round 121 outside of 100--120')],
        ['a higher fee', badGateway, async () => bad(400, 'fee 1000 below threshold 2000 (1000 per byte * 1 bytes)')],
        ['a full pool', noAnswer, async () => bad(400, 'transaction pool has reached capacity')],
        ["another node's view of the app", badGateway, async () => bad(400, 'transaction ABC: logic eval error: invalid Box reference')],
        ['a gateway, every time', badGateway, badGateway],
        ['nothing', noAnswer, noAnswer],
    ])('creates one grant when the answer is lost, and the resend gets: %s', async (_name, lost, resent) => {
        const callId = () => algod.groups[0]!.at(-1)!.txn.txID()
        const o = await owner({
            algod: overHttp(algod, async (send) => {
                if (algod.groups.length > 0) return resent(callId())
                await send()
                return lost()
            }),
        })
        const made = await o.create(terms, { usdc: 20n })
        expect(algod.groups).toHaveLength(1)
        expect(made).toEqual({ id: '42', txid: callId() })

        algod.groups = []
        algod.unconfirmed = true
        const err = await o.create(terms, { usdc: 20n }).catch((e: unknown) => e as GrantCallSentError)
        expect(err).toBeInstanceOf(GrantCallSentError)
        expect((err as GrantCallSentError).message).toMatch(/may have been sent/)
        expect((err as GrantCallSentError).txid).toBe(callId())
        expect(algod.groups).toHaveLength(1)
    })

    // Declining to sign is the owner's answer, whatever the counter did meanwhile.
    it('asks for one signature', async () => {
        let asked = 0
        const declining: FeePayer = {
            address: OWNER,
            signTransactions: async () => {
                asked++
                algod.nextId++
                throw new Error('declined')
            },
        }
        await expect((await owner({ signer: declining })).create(terms, {})).rejects.toThrow(/declined/)
        expect(asked).toBe(1)
    })

    it('refuses an app with no grants, and a signer of another account', async () => {
        await expect(owner({ owner: OTHER })).rejects.toThrow(SignerAddressError)
        await expect(owner({ owner: 'nobody', signer: undefined })).rejects.toThrow(/not an address/)
        algod.grants = false
        await expect(owner()).rejects.toThrow(NoGrantsError)
    })

    // Only this grant's tickets, each ended with the call its state allows,
    // sent by the owner for the agent's ticket and seen to confirm.
    const EXPIRES = 1_800_000_000n
    const GRACE = 100n
    const ticketBox = (grantId: bigint, status: number) => {
        const b = new Uint8Array(TICKET_RECORD_SIZE)
        b.set(concat(pk(AGENT), u64s(7n, 3n), pk(OPERATOR), pk(OTHER), u64s(5_000n, EXPIRES - 60n, EXPIRES, GRACE), new Uint8Array([status])))
        new DataView(b.buffer).setBigUint64(241, grantId)
        if (status === STATUS_PENDING_SETTLE) b[153] = PENDING_BY_OPERATOR
        return b
    }
    it.each([
        ['refundInactive', STATUS_OPEN],
        ['settleLapsed', STATUS_PENDING_SETTLE],
    ] as const)("lists a grant's tickets and ends one by %s", async (verdict, status) => {
        const [mine, others] = [new Uint8Array(16).fill(1), new Uint8Array(16).fill(2)]
        expect(decodeTicketRecord(ticketBox(42n, status))).toMatchObject({ grantId: 42n, payerAddr: AGENT, operatorOwnerAddr: OPERATOR })
        algod.set(ticketBoxKey(mine), ticketBox(42n, status))
        algod.set(ticketBoxKey(others), ticketBox(43n, status))
        algod.set(ticketBoxKey(new Uint8Array(16).fill(3)), new Uint8Array(5))
        const o = await owner()
        const ticket = { id: b64(mine), grantId: '42', agent: AGENT, operatorId: 7n, nodeId: 3n, maxPrice: 5_000n, deadline: EXPIRES + GRACE }
        // The contract reads the chain's clock, which can trail this one.
        nowMs = Number(EXPIRES + GRACE) * 1000 + 15_000
        expect(await o.tickets('42')).toEqual([{ ...ticket, verdict: 'wait' }])
        nowMs += 1000
        expect(await o.tickets('42')).toEqual([{ ...ticket, verdict }])

        const txid = await o.endTicket({ ...ticket, verdict })
        const { txn } = algod.groups[0]![0]!
        expect([txn.txID(), txn.sender.toString()]).toEqual([txid, OWNER])
        const names = txn.applicationCall!.boxes.map((b) => hexOf(b.name))
        expect(names).toContain(hexOf(grantBoxKey(42n)))
        expect(names).toContain(hexOf(grantKeyBoxKey(42n, AGENT)))
        if (verdict === 'settleLapsed') expect(txn.applicationCall!.accounts.map(String)).toContain(OPERATOR)

        algod.unconfirmed = true
        await expect(o.endTicket({ ...ticket, verdict })).rejects.toThrow(GrantCallSentError)
    })

    it('has the sizes the box offsets here assume', () => {
        expect(keyRecord(0n)).toHaveLength(GRANT_KEY_RECORD_SIZE)
    })
})
