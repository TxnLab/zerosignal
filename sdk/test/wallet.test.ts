/*
 * Copyright (c) 2026. TxnLab Inc.
 * SPDX-License-Identifier: Apache-2.0
 */

// Wallet against a fake chain, porting go/zs wallet_pool_test.go and
// wallet_handle_test.go. The open and settle groups are the real vectors,
// so the checks that guard the payer's signature run for real.

import { readFileSync } from 'node:fs'

import algosdk from 'algosdk'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

import { PENDING_BY_OPERATOR, STATUS_OPEN, STATUS_PENDING_SETTLE, type TicketRecord, ticketView } from '@txnlab/zs-proto/escrow'
import type { Ticket, UsageReceipt } from '@txnlab/zs-proto/ticket'
import { receiptSigDigest } from '@txnlab/zs-proto/ticket'

import type { CompletedSettleGroup, SettleGroupSpec } from '../src/escrow/settle.js'

// completeSettleGroup is the real one unless a test swaps it: a vector
// group can't match an arbitrary receipt's digest, so the atomic success
// path needs a stand-in.
let completeSettle: ((b64: string, spec: SettleGroupSpec) => Promise<CompletedSettleGroup>) | undefined
vi.mock('../src/escrow/settle.js', async (importOriginal) => {
    const real = await importOriginal<typeof import('../src/escrow/settle.js')>()
    return {
        ...real,
        completeSettleGroup: (b64: string, spec: SettleGroupSpec, signer: import('../src/ports.js').Signer) =>
            completeSettle ? completeSettle(b64, spec) : real.completeSettleGroup(b64, spec, signer),
    }
})

const {
    AgentUnfundedError,
    BelowTargetError,
    DEPOSIT_OPT_IN_MBR,
    MbrDepositUnaffordableError,
    NoResolveFrozenError,
    NoSettleAckRouteError,
    OpenGroupRejectedError,
    OpenTopUpError,
    findError,
    ProtestReason,
    SettleGroupRejectedError,
    Wallet,
    completeOpenGroup,
    decodeReceiptSig,
    decodeTicketId,
    settleArgsOf,
} = await import('../src/index.js')
type EscrowChain = import('../src/index.js').EscrowChain
type Signer = import('../src/index.js').Signer
const { testOperator } = await import('./fixtures.js')
const { refundSources } = await import('../src/refund-watchdog.js')

interface GroupVectors {
    open: {
        spec: {
            app_id: number
            app_address: string
            ticket_id_b64: string
            operator_id: number
            node_id: number
            max_price: number
            usdc_asset_id: number
            node_signing_addr: string
            payer_addr: string
            expires_at: number
        }
        cases: { name: string; group_b64: string }[]
    }
    grant_open: {
        spec: {
            ticket_id_b64: string
            operator_id: number
            node_id: number
            max_price: number
            node_signing_addr: string
            payer_addr: string
            grant_id: number
            expires_at: number
        }
        cases: { name: string; group_b64: string }[]
    }
    settle: { cases: { name: string; group_b64: string }[] }
}
const vectors = JSON.parse(
    readFileSync(new URL('../../testdata/escrow_group_vectors.json', import.meta.url), 'utf8'),
) as GroupVectors
const s = vectors.open.spec
const openGroup = (name: string) => vectors.open.cases.find((c) => c.name === name)!.group_b64
const settleGroup = (name: string) => vectors.settle.cases.find((c) => c.name === name)!.group_b64

const OWNER = algosdk.generateAccount().addr.toString()

const ticket = {
    ticket_id: s.ticket_id_b64,
    operator_id: s.operator_id,
    node_id: s.node_id,
    max_price: s.max_price,
    expires_at: s.expires_at,
} as Ticket
const op = testOperator({ id: s.operator_id, nodeId: s.node_id, ownerAddr: OWNER, signingAddr: s.node_signing_addr })

function payerSigner(): Signer & { calls: number[][] } {
    const calls: number[][] = []
    return {
        address: s.payer_addr,
        calls,
        signBytes: () => Promise.reject(new Error('unused')),
        signTransactions: async (txns, idx) => {
            calls.push(idx)
            return idx.map((i) =>
                algosdk.encodeMsgpack(new algosdk.SignedTransaction({ txn: txns[i]!, sig: new Uint8Array(64).fill(7) })),
            )
        },
    }
}

const MBR = 100_000n
const FULL = 10n * MBR
/** What a new wallet needs to fund one slot and no more. */
const ONE_SLOT = MBR + 2000n + DEPOSIT_OPT_IN_MBR

/** A chain whose pool and submissions a test sets and reads. */
class FakeChain implements EscrowChain {
    deposit = { algoBalance: FULL, openTickets: 0n }
    optedIn = true
    spendable = 0n
    quotaDue = 0n
    configErr: Error | undefined
    /** Each sendGroup takes the next outcome; an empty queue succeeds. */
    sendOutcomes: (Error | undefined)[] = []
    sent: Uint8Array[] = []
    deposits: { amount: bigint; optIn: boolean }[] = []
    reads = 0
    quotaReads = 0
    calls: Record<string, unknown[]> = {}
    fail: Record<string, Error> = {}

    config = async (signal?: AbortSignal) => {
        this.signals.config = signal
        if (this.configErr) throw this.configErr
        return {
            appId: BigInt(s.app_id),
            appAddress: s.app_address,
            usdcAssetId: BigInt(s.usdc_asset_id),
            settlementGraceDefault: this.grace,
            resolvesFrozen: this.resolvesFrozen,
            hasGrants: this.hasGrants,
        }
    }
    hasGrants = true
    grace = 300n
    resolvesFrozen = true
    protocolFeeBps = async (signal?: AbortSignal) => {
        this.signals.protocolFeeBps = signal
        return 250
    }
    ticketMbr = async () => MBR
    freeQuotaMbrDue = async () => {
        this.quotaReads++
        return this.quotaDue
    }
    readPayerDeposit = async () => {
        this.reads++
        return { ...this.deposit }
    }
    /**
     * Opt-in reads after an opt-in deposit that still answer false, as algod
     * does until the deposit confirms; optInLagErr makes them throw instead,
     * and optInReadHangs makes them never settle.
     */
    optInLag = 0
    optInLagErr: Error | undefined
    optInReadHangs = false
    optInPending = 0
    optInReads = 0
    /** Keeps a deposit out of the pool's reads, as algod does until it confirms. */
    depositUnconfirmed = false
    isPayerOptedIn = async () => {
        this.optInReads++
        if (this.optInPending > 0) {
            if (this.optInReadHangs) return new Promise<boolean>(() => {})
            this.optInPending--
            if (this.optInLagErr) throw this.optInLagErr
            return false
        }
        return this.optedIn
    }
    spendableMicroAlgos = async () => this.spendable
    minTxnFee = async () => 1000n
    depositMbr = async (_payer: string, amount: bigint, optIn: boolean) => {
        this.deposits.push({ amount, optIn })
        if (!this.depositUnconfirmed) this.deposit.algoBalance += amount
        this.spendable -= amount
        if (optIn) {
            this.optedIn = true
            this.optInPending = this.optInLag
        }
        return 'DEPOSIT'
    }
    sendMethods: string[] = []
    sendGroup = async (signed: Uint8Array, method: string, signal?: AbortSignal) => {
        this.signals.sendGroup = signal
        this.sendMethods.push(method)
        this.sent.push(signed)
        const e = this.sendOutcomes.shift()
        if (e) throw e
    }
    signals: Record<string, AbortSignal | undefined> = {}
    #record = <T>(name: string, arg: unknown, out: T, signal?: AbortSignal): Promise<T> => {
        ;(this.calls[name] ??= []).push(arg)
        this.signals[name] = signal
        const e = this.fail[name]
        return e ? Promise.reject(e) : Promise.resolve(out)
    }
    settleStandalone = (c: unknown, signal?: AbortSignal) =>
        this.#record('settleStandalone', c, { txid: 'STANDALONE', payerFeeMicroalgos: 5000n }, signal)
    protest = (c: unknown, signal?: AbortSignal) => this.#record('protest', c, { txId: 'PROTEST', feeMicroalgos: 2000 }, signal)
    refundInactive = (c: unknown, signal?: AbortSignal) => this.#record('refundInactive', c, 'REFUND', signal)
    settleLapsed = (c: unknown, signal?: AbortSignal) => this.#record('settleLapsed', c, 'LAPSE', signal)
    settleOutcome = (txId: string, signal?: AbortSignal) => this.#record('settleOutcome', txId, 'landed' as const, signal)
    withdrawMbr = (payer: string, amount: bigint, signal?: AbortSignal) =>
        this.#record('withdrawMbr', [payer, amount], 'WITHDRAW', signal)
    closeDeposit = (payer: string, signal?: AbortSignal) => this.#record('closeDeposit', payer, 'CLOSE', signal)
    readTicketBox = (ticketIdRaw: Uint8Array, signal?: AbortSignal) =>
        this.#record<TicketRecord | null>('readTicketBox', ticketIdRaw, null, signal)
    readGrant = (grantId: bigint, agent: string, signal?: AbortSignal) =>
        this.#record('readGrant', [grantId, agent], { grant: null, key: null }, signal)
}

class SendRevert extends Error {}

function deferred<T = void>() {
    let resolve!: (v: T) => void
    const promise = new Promise<T>((r) => {
        resolve = r
    })
    return { promise, resolve }
}

let chain: FakeChain
let signer: ReturnType<typeof payerSigner>
let wallet: InstanceType<typeof Wallet>

beforeEach(() => {
    chain = new FakeChain()
    signer = payerSigner()
    wallet = new Wallet({ chain, signer })
    completeSettle = undefined
})

const causes = (err: unknown): unknown[] => {
    const out: unknown[] = []
    for (let e: unknown = err; e !== undefined; e = e instanceof Error ? e.cause : undefined) out.push(e)
    return out
}

// The wallet cases of go/zs grant_test.go, over the vectors' own grant open.
describe('Wallet on a spending grant', () => {
    const g = vectors.grant_open.spec
    const group = vectors.grant_open.cases.find((c) => c.name === 'valid')!.group_b64
    const grantTicket = {
        ticket_id: g.ticket_id_b64,
        operator_id: g.operator_id,
        node_id: g.node_id,
        max_price: g.max_price,
        expires_at: g.expires_at,
    } as Ticket
    const grantOp = testOperator({ id: g.operator_id, nodeId: g.node_id, ownerAddr: OWNER, signingAddr: g.node_signing_addr })
    const grantId = BigInt(g.grant_id)

    function agentWallet(id = grantId) {
        const signer = { ...payerSigner(), address: g.payer_addr }
        const c = new FakeChain()
        c.spendable = 1n
        c.optedIn = false
        c.deposit = { algoBalance: 0n, openTickets: 0n }
        return { chain: c, signer, wallet: new Wallet({ chain: c, signer, grantId: id }) }
    }

    // It deposits nothing, having no pool of its own; its endings name the
    // same grant.
    it('opens and ends from its grant', async () => {
        const { chain, signer, wallet } = agentWallet()
        expect(wallet.grantId()).toBe(String(grantId))
        await wallet.prepareDeposit()
        await expect(wallet.open(grantTicket, grantOp, group)).rejects.toThrow('opened by the node')
        expect(chain.sent).toEqual([])
        expect(signer.calls).toEqual([])
        const h = await wallet.openForNode(grantTicket, grantOp, group)
        expect(signer.calls).toEqual([[0]])
        expect(chain.deposits).toEqual([])
        expect(chain.reads).toBe(0)

        await h.ackSettle({ ...receipt, ticket_id: g.ticket_id_b64 }, '')
        await h.refundInactive()
        await h.settleLapsed()
        for (const name of ['settleStandalone', 'refundInactive', 'settleLapsed']) {
            expect(chain.calls[name], name).toEqual([expect.objectContaining({ grantId, payer: g.payer_addr })])
        }
    })

    // The node would be choosing whose money to spend.
    it("refuses another grant's open unsigned", async () => {
        const { signer, wallet } = agentWallet(grantId + 1n)
        await expect(wallet.openForNode(grantTicket, grantOp, group)).rejects.toThrow()
        expect(signer.calls).toEqual([])
        const own = new Wallet({ chain: new FakeChain(), signer })
        expect(own.grantId()).toBe('')
        await expect(own.openForNode(grantTicket, grantOp, group)).rejects.toThrow()
        expect(signer.calls).toEqual([])
    })

    it('needs an escrow that has grants', async () => {
        const { chain, signer, wallet } = agentWallet()
        chain.hasGrants = false
        await expect(wallet.openForNode(grantTicket, grantOp, group)).rejects.toThrow(`has no spending grants, so it can't pay from grant ${grantId}`)
        expect(signer.calls).toEqual([])
        const { readGrant: _r, ...without } = chain
        expect(() => new Wallet({ chain: without as unknown as EscrowChain, signer, grantId })).toThrow('no readGrant')
        expect(() => new Wallet({ chain: without as unknown as EscrowChain, signer })).not.toThrow()
    })

    it('reads its own key on the grant', async () => {
        const { chain, wallet } = agentWallet()
        const signal = new AbortController().signal
        expect(await wallet.readGrant(signal)).toEqual({ grant: null, key: null })
        expect(chain.calls.readGrant).toEqual([[grantId, g.payer_addr]])
        expect(chain.signals.readGrant).toBe(signal)
    })

    // Every call of its own carries the fee payer, and its empty balance is
    // never read.
    it('hands each call its fee payer', async () => {
        const { chain, signer } = agentWallet()
        const feePayer = { address: OWNER, signTransactions: async () => [] }
        const wallet = new Wallet({ chain, signer, grantId, feePayer })
        chain.spendableMicroAlgos = async () => Promise.reject(new Error('not read'))
        const h = await wallet.openForNode(grantTicket, grantOp, group)
        const signed = { ...receipt, ticket_id: g.ticket_id_b64 }
        expect((await h.ackSettle(signed, '')).err).toBeUndefined()
        await h.protest(signed, ProtestReason.bodyHash)
        await h.refundInactive()
        await h.settleLapsed()
        for (const name of ['settleStandalone', 'protest', 'refundInactive', 'settleLapsed']) {
            expect((chain.calls[name]![0] as { feePayer?: unknown }).feePayer, name).toBe(feePayer)
        }
    })

    // An agent with nothing to pay a fee sends nothing, and says so in a way a
    // caller can tell from a failed send. A payer with its own funds is never
    // asked for its balance first.
    it('sends nothing with nothing to pay a fee', async () => {
        const { chain, wallet } = agentWallet()
        const h = await wallet.openForNode(grantTicket, grantOp, group)
        chain.spendable = 0n
        const signed = { ...receipt, ticket_id: g.ticket_id_b64 }
        const calls: [string, () => Promise<unknown>][] = [
            // The ack reports its failure rather than reject.
            ['ack', async () => (await h.ackSettle(signed, '')).err],
            ['protest', () => h.protest(signed, ProtestReason.bodyHash)],
            ['refund', () => h.refundInactive()],
            ['lapse', () => h.settleLapsed()],
        ]
        for (const [name, call] of calls) {
            const err = await call().catch((e: unknown) => e)
            expect(findError(err, AgentUnfundedError), name).toBeDefined()
        }
        for (const name of ['settleStandalone', 'protest', 'refundInactive', 'settleLapsed']) expect(chain.calls[name], name).toBeUndefined()

        chain.spendableMicroAlgos = async () => Promise.reject(new Error('algod is down'))
        const err = await h.refundInactive().catch((e: unknown) => e)
        expect(String(err)).toContain('algod is down')
        expect(findError(err, AgentUnfundedError)).toBeUndefined()

        const own = new FakeChain()
        own.spendableMicroAlgos = chain.spendableMicroAlgos
        const mine = await new Wallet({ chain: own, signer: payerSigner() }).openForNode(ticket, op, openGroup('valid'))
        expect(await mine.refundInactive()).toBe('REFUND')
    })
})

describe('Wallet.openForNode', () => {
    const openSpec = () => ({
        appId: BigInt(s.app_id),
        appAddress: s.app_address,
        ticketIdRaw: decodeTicketId(s.ticket_id_b64),
        operatorId: BigInt(s.operator_id),
        nodeId: BigInt(s.node_id),
        maxPrice: BigInt(s.max_price),
        usdcAssetId: BigInt(s.usdc_asset_id),
        nodeSigningAddr: s.node_signing_addr,
        payerAddr: s.payer_addr,
        expiresAt: BigInt(s.expires_at),
        settlementGraceSeconds: 0n,
    })

    // TestOpenForNode_CompletesWithoutSubmitting: the point is that the
    // payer's IP never reaches an algod with the group.
    it('signs the group but broadcasts nothing, handing it back for the node', async () => {
        const want = await completeOpenGroup(openGroup('valid'), openSpec(), payerSigner())
        const h = await wallet.openForNode(ticket, op, openGroup('valid'))
        expect(chain.sent).toEqual([])
        expect(chain.sendMethods).toEqual([])
        expect(signer.calls).toEqual([[0]])
        expect(h).toMatchObject({
            appCallTxId: want.txids[1],
            groupId: want.groupId,
            ticketId: s.ticket_id_b64,
            operator: op,
            maxPrice: s.max_price,
            openFeesMicroalgos: 0,
            signedGroup: want.signedGroup,
            openGroup: want.encoded,
        })
        // The refund watchdog can track it like any open: the node may land it.
        expect(refundSources.get(h)?.graceSeconds).toBe(chain.grace)
    })

    // Nothing reached the chain, so there is no revert for a top-up to cure:
    // a refused group fails once, with no pool re-check.
    it('refuses a bad group without signing, re-checking the pool or retrying', async () => {
        await wallet.openForNode(ticket, op, openGroup('valid'))
        chain.deposit = { algoBalance: 0n, openTickets: 0n }
        chain.spendable = 10n * FULL
        signer.calls.length = 0
        const reads = chain.reads
        const err = await wallet.openForNode(ticket, { ...op, signingAddr: OWNER }, openGroup('valid')).catch((e: unknown) => e)
        expect(findError(err, OpenGroupRejectedError)).toBeDefined()
        expect(String(err)).toMatch(/^Error: wallet: complete presigned open group: escrow: /)
        expect(signer.calls).toEqual([])
        expect(chain.reads).toBe(reads)
        expect(chain.deposits).toEqual([])
        expect(chain.sent).toEqual([])
    })

    // Still funds the pool first: the node's submit draws a slot from it.
    it('funds an empty pool before completing the group', async () => {
        chain.deposit = { algoBalance: 0n, openTickets: 0n }
        chain.optedIn = false
        chain.spendable = 10n * FULL
        await wallet.openForNode(ticket, op, openGroup('valid'))
        expect(chain.deposits).toEqual([{ amount: FULL, optIn: true }])
        expect(chain.sent).toEqual([])
    })
})

describe('Wallet.open', () => {
    it('submits the payer-signed group and hands back its ids', async () => {
        const want = await completeOpenGroup(openGroup('valid'), {
            appId: BigInt(s.app_id),
            appAddress: s.app_address,
            ticketIdRaw: decodeTicketId(s.ticket_id_b64),
            operatorId: BigInt(s.operator_id),
            nodeId: BigInt(s.node_id),
            maxPrice: BigInt(s.max_price),
            usdcAssetId: BigInt(s.usdc_asset_id),
            nodeSigningAddr: s.node_signing_addr,
            payerAddr: s.payer_addr,
            expiresAt: BigInt(s.expires_at),
            settlementGraceSeconds: 0n,
        }, payerSigner())
        const h = await wallet.open(ticket, op, openGroup('valid'))
        expect(chain.sent).toEqual([want.signedGroup])
        expect(signer.calls).toEqual([[0]])
        expect(h).toMatchObject({
            appCallTxId: want.txids[1],
            groupId: want.groupId,
            ticketId: s.ticket_id_b64,
            operator: op,
            maxPrice: s.max_price,
            openFeesMicroalgos: 0,
            signedGroup: want.signedGroup,
        })
        expect(chain.deposits).toEqual([])
    })

    // TestOpen_SubmitsAndCarriesNoGroup: an older node would ignore an
    // open_group, so the submit path must not set one.
    it('carries no open group for the sealed request', async () => {
        const h = await wallet.open(ticket, op, openGroup('valid'))
        expect(chain.sent).toHaveLength(1)
        expect(h.openGroup).toBeUndefined()
    })

    // The group is checked against the operator's chain key, not its own
    // claims: a node signing as another key gets no payer signature.
    it("refuses a group the operator's signing key did not sign, before the payer signs", async () => {
        const other = { ...op, signingAddr: OWNER }
        const err = await wallet.open(ticket, other, openGroup('valid')).catch((e: unknown) => e)
        expect(findError(err, OpenGroupRejectedError)).toBeDefined()
        expect(String(err)).toMatch(/^Error: wallet: submit presigned open group: escrow: /)
        expect(signer.calls).toEqual([])
        expect(chain.sent).toEqual([])
    })

    // In Go the group is checked inside the submit, so a refused group takes
    // the pool re-check like any other failed submit, and is checked again on
    // the retry: a top-up never gets a refused group signed.
    it('re-checks the pool after a refused group, and re-checks the group on the retry', async () => {
        await wallet.open(ticket, op, openGroup('valid'))
        chain.deposit = { algoBalance: 0n, openTickets: 0n }
        chain.spendable = 10n * FULL
        signer.calls.length = 0
        const err = await wallet.open(ticket, { ...op, signingAddr: OWNER }, openGroup('valid')).catch((e: unknown) => e)
        expect(chain.deposits).toEqual([{ amount: FULL, optIn: false }])
        expect(findError(err, OpenGroupRejectedError)).toBeDefined()
        expect(signer.calls).toEqual([])
        expect(chain.sent).toHaveLength(1)
    })

    it('refuses a malformed signing address before touching the pool', async () => {
        await expect(wallet.open(ticket, { ...op, signingAddr: 'NOTANADDRESS' }, openGroup('valid'))).rejects.toThrow(
            /wallet: decode node signing addr/,
        )
        expect(chain.reads).toBe(0)
    })

    it('refuses a malformed payer address before touching the pool', async () => {
        wallet = new Wallet({ chain, signer: { ...signer, address: 'NOTANADDRESS' } })
        await expect(wallet.open(ticket, op, openGroup('valid'))).rejects.toThrow(/wallet: decode payer addr/)
        expect(chain.reads).toBe(0)
    })

    it("names the escrow config's failure", async () => {
        chain.configErr = new Error('no globals')
        await expect(wallet.open(ticket, op, openGroup('valid'))).rejects.toThrow('wallet: escrow config: no globals')
        expect(chain.reads).toBe(0)
    })

    it('pins the grace to 0, refusing a node-chosen window', async () => {
        const group = vectors.open.cases.find((c) => c.name.includes('grace'))
        expect(group, 'a grace case in the open vectors').toBeDefined()
        await expect(wallet.open(ticket, op, group!.group_b64)).rejects.toThrow()
        expect(chain.sent).toEqual([])
    })

    it('refuses incomplete inputs before touching the chain', async () => {
        await expect(wallet.open(ticket, { ...op, id: 0 }, openGroup('valid'))).rejects.toThrow(/operator id is unset/)
        await expect(wallet.open(ticket, { ...op, ownerAddr: '' }, openGroup('valid'))).rejects.toThrow(/addresses incomplete/)
        await expect(wallet.open(ticket, { ...op, signingAddr: '' }, openGroup('valid'))).rejects.toThrow(/addresses incomplete/)
        await expect(wallet.open(ticket, op, '')).rejects.toThrow(/presignedOpenGroup is empty/)
        await expect(wallet.open({ ...ticket, ticket_id: 'AAAA' }, op, openGroup('valid'))).rejects.toThrow(/decode ticket id/)
        // 16 zero bytes with a padding bit set, which Go's decoder reads; Go
        // refuses it at open too, since every receipt for it fails verifyReceipt.
        await expect(wallet.open({ ...ticket, ticket_id: 'AAAAAAAAAAAAAAAAAAAAAB==' }, op, openGroup('valid'))).rejects.toThrow(/decode ticket id/)
        expect(chain.reads).toBe(0)
        expect(chain.sent).toEqual([])
    })

    it('stops on an aborted signal before submitting', async () => {
        const ac = new AbortController()
        ac.abort()
        await expect(wallet.open(ticket, op, openGroup('valid'), ac.signal)).rejects.toBe(ac.signal.reason)
        expect('config' in chain.signals).toBe(false)
        expect(chain.sent).toEqual([])
    })

    it('reads the pool once it covers the working set, then no more', async () => {
        await wallet.open(ticket, op, openGroup('valid'))
        await wallet.open(ticket, op, openGroup('valid'))
        expect(chain.reads).toBe(1)
    })

    it('funds an empty pool before the open', async () => {
        chain.deposit = { algoBalance: 0n, openTickets: 0n }
        chain.optedIn = false
        chain.spendable = 10n * FULL
        await wallet.open(ticket, op, openGroup('valid'))
        expect(chain.deposits).toEqual([{ amount: FULL, optIn: true }])
        expect(chain.sent).toHaveLength(1)
    })

    // TestPrepareDeposit_OptsInANewPayerOnce
    it('funds an empty pool before a reserve, and the open after it reads nothing', async () => {
        chain.deposit = { algoBalance: 0n, openTickets: 0n }
        chain.optedIn = false
        chain.spendable = 10n * FULL
        await wallet.prepareDeposit()
        expect(chain.deposits).toEqual([{ amount: FULL, optIn: true }])
        expect(chain.sent).toEqual([])
        const reads = chain.reads
        chain.isPayerOptedIn = async () => {
            throw new Error('opt-in read after the pool was ready')
        }
        await wallet.prepareDeposit()
        await wallet.open(ticket, op, openGroup('valid'))
        expect(chain.reads).toBe(reads)
        expect(chain.deposits).toHaveLength(1)
    })

    // TestPrepareDeposit_LeavesAnOptedInPoolToOpen
    it('leaves an opted-in pool short of its working set to the open', async () => {
        chain.deposit = { algoBalance: MBR, openTickets: 0n }
        chain.spendable = 10n * FULL
        await wallet.prepareDeposit()
        await wallet.prepareDeposit()
        expect(chain.reads).toBe(0)
        expect(chain.deposits).toEqual([])
    })

    it('makes the first deposit again after closing the pool', async () => {
        await wallet.open(ticket, op, openGroup('valid'))
        await wallet.closeDeposit()
        chain.deposit = { algoBalance: 0n, openTickets: 0n }
        chain.optedIn = false
        chain.spendable = 10n * FULL
        await wallet.prepareDeposit()
        expect(chain.deposits).toEqual([{ amount: FULL, optIn: true }])
    })

    // TestPrepareDeposit_DepositsAgainAfterRecheck
    it('makes the first deposit again after a recheck finds the deposit closed elsewhere', async () => {
        await wallet.open(ticket, op, openGroup('valid'))
        chain.deposit = { algoBalance: 0n, openTickets: 0n }
        chain.optedIn = false
        chain.spendable = 10n * FULL
        wallet.recheckDeposit()
        await wallet.prepareDeposit()
        expect(chain.deposits).toEqual([{ amount: FULL, optIn: true }])
    })

    describe('the opt-in deposit before a reserve', () => {
        beforeEach(() => {
            vi.useFakeTimers()
            chain.deposit = { algoBalance: 0n, openTickets: 0n }
            chain.optedIn = false
            chain.spendable = 10n * FULL
        })
        afterEach(() => vi.useRealTimers())

        // TestPrepareDeposit_WaitsForTheOptInToConfirm
        it('returns once the chain shows the opt-in, as a node checks it', async () => {
            chain.optInLag = 3
            const p = wallet.prepareDeposit()
            await vi.advanceTimersByTimeAsync(10_000)
            await p
            expect(chain.deposits).toEqual([{ amount: FULL, optIn: true }])
            expect(chain.optInPending).toBe(0)
        })

        // TestPrepareDeposit_CountsAPartialDepositBeforeItConfirms
        it('counts a partial deposit the pool does not show yet', async () => {
            chain.spendable = ONE_SLOT
            chain.optInLag = 3
            chain.depositUnconfirmed = true
            const p = wallet.prepareDeposit()
            await vi.advanceTimersByTimeAsync(10_000)
            await p
            expect(chain.deposits).toEqual([{ amount: MBR, optIn: true }])
            expect(chain.optInPending).toBe(0)
        })

        // TestPrepareDeposit_GivesUpOnAnUnconfirmedOptIn, TestAwaitOptIn_PaceAndBound
        it('reads once a second and gives up at 15 s, leaving the deposit as sent', async () => {
            chain.optInLag = Number.MAX_SAFE_INTEGER
            let settled = false
            const p = wallet.prepareDeposit().then(() => (settled = true))
            await vi.advanceTimersByTimeAsync(14_999)
            expect(settled).toBe(false)
            await vi.advanceTimersByTimeAsync(1)
            await p
            expect(chain.deposits).toHaveLength(1)
            // prepareDeposit's read and the funding pass's before the deposit,
            // then one at each second from 0 to 14.
            expect(chain.optInReads).toBe(17)
        })

        // TestPrepareDeposit_ReadsAgainAfterAFailedOptInRead
        it('reads again after a failed read during the wait', async () => {
            chain.optInLag = 3
            chain.optInLagErr = new Error('algod down')
            const p = wallet.prepareDeposit()
            await vi.advanceTimersByTimeAsync(10_000)
            await p
            expect(chain.optInPending).toBe(0)
        })

        // TestPrepareDeposit_LaterRequestsWaitForTheSameDeposit
        it.each([
            { funds: 'every slot', spendable: 10n * FULL, leaves: false },
            { funds: 'every slot', spendable: 10n * FULL, leaves: true },
            { funds: 'some slots', spendable: ONE_SLOT, leaves: false },
            { funds: 'some slots', spendable: ONE_SLOT, leaves: true },
        ])('has later requests wait for the same deposit ($funds, first leaves: $leaves)', async ({ spendable, leaves }) => {
            chain.spendable = spendable
            chain.optInLag = Number.MAX_SAFE_INTEGER
            chain.depositUnconfirmed = true
            const ac = new AbortController()
            const first = wallet.prepareDeposit(ac.signal)
            await vi.advanceTimersByTimeAsync(0)
            if (leaves) {
                ac.abort()
                await first
            }
            let settled = 0
            const later = [wallet.prepareDeposit().then(() => settled++)]
            await vi.advanceTimersByTimeAsync(3_000)
            later.push(wallet.prepareDeposit().then(() => settled++))
            await vi.advanceTimersByTimeAsync(3_000)
            expect(settled).toBe(0)
            chain.optInPending = 0
            await vi.advanceTimersByTimeAsync(1_000)
            await Promise.all([first, ...later])
            expect(chain.deposits).toHaveLength(1)
        })

        // TestPrepareDeposit_SimultaneousFirstRequestsDepositOnce
        it.each([
            { funds: 'every slot', spendable: 10n * FULL },
            { funds: 'some slots', spendable: ONE_SLOT },
        ])('deposits once for requests that both read no opt-in ($funds)', async ({ spendable }) => {
            chain.spendable = spendable
            chain.optInLag = 6
            chain.depositUnconfirmed = true
            const both = Promise.all([wallet.prepareDeposit(), wallet.prepareDeposit()])
            await vi.advanceTimersByTimeAsync(10_000)
            await both
            expect(chain.deposits).toHaveLength(1)
            expect(chain.optInPending).toBe(0)
        })

        // TestPrepareDeposit_RequestDuringTheSubmitWaitsToo
        it('has a request arriving during the submit wait too', async () => {
            chain.optInLag = Number.MAX_SAFE_INTEGER
            const deposit = chain.depositMbr
            const release = deferred()
            chain.depositMbr = async (payer: string, amount: bigint, optIn: boolean) => {
                await release.promise
                return deposit(payer, amount, optIn)
            }
            const first = wallet.prepareDeposit()
            await vi.advanceTimersByTimeAsync(0)
            let settled = false
            const second = wallet.prepareDeposit().then(() => (settled = true))
            await vi.advanceTimersByTimeAsync(0)
            release.resolve()
            await vi.advanceTimersByTimeAsync(3_000)
            expect(settled).toBe(false)
            chain.optInPending = 0
            await vi.advanceTimersByTimeAsync(1_000)
            await Promise.all([first, second])
            expect(chain.deposits).toHaveLength(1)
        })

        // TestPrepareDeposit_RecheckKeepsWaitingForAPendingDeposit
        it('still waits for a pending deposit after a recheck', async () => {
            chain.optInLag = Number.MAX_SAFE_INTEGER
            const ac = new AbortController()
            const first = wallet.prepareDeposit(ac.signal)
            await vi.advanceTimersByTimeAsync(1_000)
            ac.abort()
            await first
            wallet.recheckDeposit()
            let settled = false
            const second = wallet.prepareDeposit().then(() => (settled = true))
            await vi.advanceTimersByTimeAsync(13_999)
            expect(settled).toBe(false)
            await vi.advanceTimersByTimeAsync(1)
            await second
            expect(chain.deposits).toHaveLength(1)
        })

        // TestPrepareDeposit_TheBoundRunsFromTheDeposit
        it('bounds a request that joins the wait late from the deposit', async () => {
            chain.optInLag = Number.MAX_SAFE_INTEGER
            const ac = new AbortController()
            const first = wallet.prepareDeposit(ac.signal)
            await vi.advanceTimersByTimeAsync(10_000)
            ac.abort()
            await first
            let settled = false
            const second = wallet.prepareDeposit().then(() => (settled = true))
            await vi.advanceTimersByTimeAsync(4_999)
            expect(settled).toBe(false)
            await vi.advanceTimersByTimeAsync(1)
            await second
            const reads = chain.optInReads
            await wallet.prepareDeposit()
            expect(chain.optInReads).toBe(reads)
        })

        // TestPrepareDeposit_TheSubmitOutlivesTheRequest
        it('knows of a deposit whose request left during the submit', async () => {
            chain.optInLag = 3
            const ac = new AbortController()
            const deposit = chain.depositMbr
            chain.depositMbr = async (payer: string, amount: bigint, optIn: boolean) => {
                ac.abort()
                return deposit(payer, amount, optIn)
            }
            await wallet.prepareDeposit(ac.signal)
            const second = wallet.prepareDeposit()
            await vi.advanceTimersByTimeAsync(10_000)
            await second
            expect(chain.deposits).toHaveLength(1)
            expect(chain.optInPending).toBe(0)
        })

        // TestPrepareDeposit_DepositsAgainAfterClose
        it('deposits again, not waiting for the opt-in of a pool closed since', async () => {
            chain.optInLag = Number.MAX_SAFE_INTEGER
            const ac = new AbortController()
            const first = wallet.prepareDeposit(ac.signal)
            await vi.advanceTimersByTimeAsync(0)
            ac.abort()
            await first
            await wallet.closeDeposit()
            chain.deposit = { algoBalance: 0n, openTickets: 0n }
            chain.optedIn = false
            chain.optInPending = 0
            chain.optInLag = 0
            await wallet.prepareDeposit()
            expect(chain.deposits).toHaveLength(2)
        })

        // TestPrepareDeposit_BoundCutsAHangingRead
        it('cuts a hanging read short at the bound', async () => {
            chain.optInLag = Number.MAX_SAFE_INTEGER
            chain.optInReadHangs = true
            const p = wallet.prepareDeposit()
            await vi.advanceTimersByTimeAsync(16_000)
            await p
        })

        // TestPrepareDeposit_CancelEndsTheOptInWait
        it('stops waiting when the caller leaves', async () => {
            chain.optInLag = Number.MAX_SAFE_INTEGER
            const ac = new AbortController()
            const p = wallet.prepareDeposit(ac.signal)
            await vi.advanceTimersByTimeAsync(1_500)
            ac.abort()
            await vi.advanceTimersByTimeAsync(0)
            await p
            const reads = chain.optInReads
            await vi.advanceTimersByTimeAsync(5_000)
            expect(chain.optInReads).toBe(reads)
        })
    })

    // TestOpen_DepositDoesNotWaitForTheOptIn: the open group goes to algod,
    // which evaluates it on top of the pending deposit, and a wait here would
    // eat the node's admission window for the sealed request.
    it.each([
        { when: 'before the open', sends: 1 },
        { when: 'after a revert', sends: 2 },
    ])(
        'opens straight after an opt-in deposit $when, without waiting for it to confirm',
        async ({ when, sends }) => {
            if (when === 'after a revert') {
                // Latch the pool ready before it is emptied, so the open reverts.
                await wallet.open(ticket, op, openGroup('valid'))
                chain.sendOutcomes = [new Error('insufficient MBR deposit')]
            }
            const sent = chain.sent.length
            chain.deposit = { algoBalance: 0n, openTickets: 0n }
            chain.optedIn = false
            chain.spendable = 10n * FULL
            chain.optInLag = Number.MAX_SAFE_INTEGER
            await wallet.open(ticket, op, openGroup('valid'))
            expect(chain.deposits).toEqual([{ amount: FULL, optIn: true }])
            expect(chain.optInReads).toBe(1)
            expect(chain.sent.length - sent).toBe(sends)
        },
    )

    // TestPrepareDeposit_UnaffordableWithNoPool
    it('refuses before a reserve when no pool can be funded', async () => {
        chain.deposit = { algoBalance: 0n, openTickets: 0n }
        chain.optedIn = false
        const err = await wallet.prepareDeposit().catch((e: unknown) => e)
        expect(err).toBeInstanceOf(MbrDepositUnaffordableError)
        expect(chain.deposits).toEqual([])
    })

    it('funds the configured working set', async () => {
        wallet = new Wallet({ chain, signer, depositSlots: 3 })
        chain.deposit = { algoBalance: 0n, openTickets: 0n }
        chain.spendable = 10n * FULL
        await wallet.open(ticket, op, openGroup('valid'))
        expect(chain.deposits).toEqual([{ amount: 3n * MBR, optIn: false }])
    })

    // TestOpen_UnaffordableTopUp_ProceedsOnFreeSlot
    it('serves from a free slot when the top-up is unaffordable, without latching', async () => {
        chain.deposit = { algoBalance: 2n * MBR, openTickets: 1n }
        await wallet.open(ticket, op, openGroup('valid'))
        expect(chain.sent).toHaveLength(1)
        await wallet.open(ticket, op, openGroup('valid'))
        // Not latched: the second open read the pool again.
        expect(chain.reads).toBeGreaterThan(2)
    })

    // TestOpen_UnaffordableTopUp_ZeroFreeSlots_Fatal
    it('refuses when the pool has no free slot and no top-up is affordable', async () => {
        chain.deposit = { algoBalance: MBR, openTickets: 1n }
        const err = await wallet.open(ticket, op, openGroup('valid')).catch((e: unknown) => e)
        expect(causes(err).some((e) => e instanceof MbrDepositUnaffordableError)).toBe(true)
        expect(String(err)).toMatch(/ensure MBR deposit/)
        expect(chain.sent).toEqual([])
    })

    it('serves from a below-target deposit with a free slot, without latching', async () => {
        chain.deposit = { algoBalance: 0n, openTickets: 0n }
        chain.spendable = MBR + 2000n
        await wallet.open(ticket, op, openGroup('valid'))
        expect(chain.deposits).toEqual([{ amount: MBR, optIn: false }])
        chain.spendable = 0n
        const reads = chain.reads
        await wallet.open(ticket, op, openGroup('valid'))
        expect(chain.reads).toBeGreaterThan(reads)
    })

    it('refuses a below-target deposit that leaves no free slot', async () => {
        chain.deposit = { algoBalance: 0n, openTickets: 1n }
        chain.spendable = MBR + 2000n
        const err = await wallet.open(ticket, op, openGroup('valid')).catch((e: unknown) => e)
        expect(causes(err).some((e) => e instanceof BelowTargetError)).toBe(true)
        expect(findError(err, BelowTargetError)!.deposited).toBe(MBR)
        expect(chain.sent).toEqual([])
    })

    // A pool that can't be read after an unaffordable top-up proves no free
    // slot, so the open is refused rather than sent against a full pool.
    it('refuses an unaffordable top-up when the free slots cannot be read', async () => {
        chain.deposit = { algoBalance: 2n * MBR, openTickets: 1n }
        const read = chain.readPayerDeposit
        chain.readPayerDeposit = async () => {
            if (chain.reads > 0) throw new Error('algod down')
            return read()
        }
        const err = await wallet.open(ticket, op, openGroup('valid')).catch((e: unknown) => e)
        expect(findError(err, MbrDepositUnaffordableError)).toBeDefined()
        expect(chain.sent).toEqual([])
    })

    it('fails on a pool read error', async () => {
        chain.readPayerDeposit = async () => {
            throw new Error('algod down')
        }
        await expect(wallet.open(ticket, op, openGroup('valid'))).rejects.toThrow(/ensure MBR deposit: algod down/)
    })

    // Only a top-up the payer can't afford may be served from a free slot;
    // any other funding failure stays fatal, as in Go.
    it('refuses on a funding failure other than affordability, even with free slots', async () => {
        chain.deposit = { algoBalance: 3n * MBR, openTickets: 0n }
        chain.spendable = 10n * FULL
        chain.isPayerOptedIn = async () => {
            throw new Error('account read failed')
        }
        await expect(wallet.open(ticket, op, openGroup('valid'))).rejects.toThrow(/ensure MBR deposit: account read failed/)
        chain.isPayerOptedIn = async () => true
        chain.depositMbr = async () => {
            throw new Error('overspend')
        }
        await expect(wallet.open(ticket, op, openGroup('valid'))).rejects.toThrow(/ensure MBR deposit: overspend/)
        expect(chain.sent).toEqual([])
    })

    it('stops before submitting when the signal aborts during the deposit', async () => {
        const ac = new AbortController()
        chain.deposit = { algoBalance: 0n, openTickets: 0n }
        chain.spendable = 10n * FULL
        const deposit = chain.depositMbr
        chain.depositMbr = async (...args) => {
            ac.abort()
            return deposit(...args)
        }
        await expect(wallet.open(ticket, op, openGroup('valid'), ac.signal)).rejects.toThrow()
        expect(chain.deposits).toHaveLength(1)
        expect(chain.sent).toEqual([])
        expect(signer.calls).toEqual([])
    })

    // A hung pass holds the lock. A waiter whose request is cancelled gives
    // up at once, but the one behind it still waits for the pass ahead.
    it('lets a waiter abort without releasing the lock to the next', async () => {
        const gate = deferred()
        const read = chain.readPayerDeposit
        let reads = 0
        chain.readPayerDeposit = async () => {
            reads++
            await gate.promise
            return read()
        }
        const first = wallet.open(ticket, op, openGroup('valid'))
        const ac = new AbortController()
        const second = wallet.open(ticket, op, openGroup('valid'), ac.signal)
        const third = wallet.open(ticket, op, openGroup('valid'))
        // All three past the config read and queued on the lock, the first
        // holding it inside the pool read.
        await new Promise((r) => setTimeout(r, 0))
        expect(reads).toBe(1)
        ac.abort(new Error('cancelled'))
        await expect(second).rejects.toThrow(/cancelled/)
        await new Promise((r) => setTimeout(r, 10))
        expect(reads).toBe(1)
        gate.resolve()
        await first
        await third
        expect(chain.sent).toHaveLength(2)
    })

    // TestOpen_DepositRevert_RetryFiresWhenTopUpDeposits
    it('tops up and sends the same group once more when an open reverts on a drained pool', async () => {
        await wallet.open(ticket, op, openGroup('valid'))
        chain.deposit = { algoBalance: 0n, openTickets: 0n }
        chain.spendable = 10n * FULL
        chain.sendOutcomes = [new Error('insufficient MBR deposit')]
        await wallet.open(ticket, op, openGroup('valid'))
        expect(chain.deposits).toEqual([{ amount: FULL, optIn: false }])
        expect(chain.sent).toHaveLength(3)
        expect(chain.sent[2]).toEqual(chain.sent[1])
    })

    it('tops the retry up to the configured working set', async () => {
        wallet = new Wallet({ chain, signer, depositSlots: 3 })
        chain.deposit = { algoBalance: 3n * MBR, openTickets: 0n }
        await wallet.open(ticket, op, openGroup('valid'))
        chain.deposit = { algoBalance: 0n, openTickets: 0n }
        chain.spendable = 10n * FULL
        chain.sendOutcomes = [new SendRevert('insufficient MBR deposit')]
        await wallet.open(ticket, op, openGroup('valid'))
        expect(chain.deposits).toEqual([{ amount: 3n * MBR, optIn: false }])
    })

    // After a top-up, the retry's own failure is what the payer sees, not
    // the revert the top-up answered.
    it("reports the retry's failure after a full top-up", async () => {
        await wallet.open(ticket, op, openGroup('valid'))
        chain.deposit = { algoBalance: 0n, openTickets: 0n }
        chain.spendable = 10n * FULL
        chain.sendOutcomes = [new SendRevert('insufficient MBR deposit'), new Error('second')]
        const err = await wallet.open(ticket, op, openGroup('valid')).catch((e: unknown) => e)
        expect(String(err)).toBe('Error: wallet: submit presigned open group: second')
    })

    it('does not sign the retry when the request was cancelled during its top-up', async () => {
        await wallet.open(ticket, op, openGroup('valid'))
        chain.deposit = { algoBalance: 0n, openTickets: 0n }
        chain.spendable = 10n * FULL
        chain.sendOutcomes = [new SendRevert('insufficient MBR deposit')]
        const ac = new AbortController()
        const deposit = chain.depositMbr
        chain.depositMbr = async (...args) => {
            ac.abort()
            return deposit(...args)
        }
        signer.calls.length = 0
        await expect(wallet.open(ticket, op, openGroup('valid'), ac.signal)).rejects.toThrow()
        expect(chain.deposits).toHaveLength(1)
        expect(signer.calls).toEqual([[0]])
        expect(chain.sent).toHaveLength(2)
    })

    it('serializes the top-ups of concurrent reverted opens into one deposit', async () => {
        await wallet.open(ticket, op, openGroup('valid'))
        chain.deposit = { algoBalance: 0n, openTickets: 0n }
        chain.spendable = 10n * FULL
        chain.sendOutcomes = [new SendRevert('a'), new SendRevert('b')]
        await Promise.allSettled([1, 2].map(() => wallet.open(ticket, op, openGroup('valid'))))
        expect(chain.deposits).toHaveLength(1)
    })

    // TestOpen_DepositRevert_NoTopUpSurfacesOriginal
    it('surfaces the revert alone when the pool already covers the working set', async () => {
        chain.sendOutcomes = [new Error('pool exhausted')]
        const err = await wallet.open(ticket, op, openGroup('valid')).catch((e: unknown) => e)
        expect(String(err)).toBe('Error: wallet: submit presigned open group: pool exhausted')
        expect(chain.sent).toHaveLength(1)
    })

    // TestOpen_DepositRevert_TopUpFailureRidesAlong: both stay typed, since
    // the top-up's is what tells an underfunded payer from an exhausted pool.
    it("keeps the top-up's failure and the revert both reachable, without retrying", async () => {
        await wallet.open(ticket, op, openGroup('valid'))
        chain.deposit = { algoBalance: 0n, openTickets: 0n }
        chain.sendOutcomes = [new SendRevert('insufficient MBR deposit')]
        const err = await wallet.open(ticket, op, openGroup('valid')).catch((e: unknown) => e)
        expect(String(err)).toMatch(/submit presigned open group: insufficient MBR deposit; topping up the ticket pool: insufficient ALGO/)
        expect(findError(err, MbrDepositUnaffordableError)).toBeDefined()
        expect(findError(err, SendRevert)).toBeDefined()
        expect(findError(err, OpenTopUpError)!.cause).toBeInstanceOf(SendRevert)
        expect(chain.sent).toHaveLength(2)
    })

    // The re-ensure dropped the latch and couldn't restore it, so the next
    // open must try the pool again rather than trust the stale latch.
    it('leaves the latch down after a failed re-ensure', async () => {
        await wallet.open(ticket, op, openGroup('valid'))
        chain.deposit = { algoBalance: 2n * MBR, openTickets: 1n }
        chain.sendOutcomes = [new SendRevert('insufficient MBR deposit')]
        await wallet.open(ticket, op, openGroup('valid')).catch(() => {})
        const reads = chain.reads
        await wallet.open(ticket, op, openGroup('valid'))
        expect(chain.reads).toBeGreaterThan(reads)
    })

    it('retries after a below-target top-up and reports the shortfall if it fails again', async () => {
        await wallet.open(ticket, op, openGroup('valid'))
        chain.deposit = { algoBalance: 0n, openTickets: 0n }
        chain.spendable = MBR + 2000n
        chain.sendOutcomes = [new SendRevert('insufficient MBR deposit'), new SendRevert('still reverting')]
        const err = await wallet.open(ticket, op, openGroup('valid')).catch((e: unknown) => e)
        expect(chain.sent).toHaveLength(3)
        expect(String(err)).toMatch(/still reverting; topping up the ticket pool: .*below the configured working set/)
        expect(findError(err, BelowTargetError)!.deposited).toBe(MBR)
    })

    it('does not latch after a below-target top-up whose retry succeeds', async () => {
        await wallet.open(ticket, op, openGroup('valid'))
        chain.deposit = { algoBalance: 0n, openTickets: 0n }
        chain.spendable = MBR + 2000n
        chain.sendOutcomes = [new SendRevert('insufficient MBR deposit')]
        await wallet.open(ticket, op, openGroup('valid'))
        expect(chain.sent).toHaveLength(3)
        const reads = chain.reads
        await wallet.open(ticket, op, openGroup('valid'))
        expect(chain.reads).toBeGreaterThan(reads)
    })

    it('re-reads the pool after a revert, even with the latch set', async () => {
        await wallet.open(ticket, op, openGroup('valid'))
        chain.sendOutcomes = [new Error('revert')]
        await wallet.open(ticket, op, openGroup('valid')).catch(() => {})
        expect(chain.reads).toBe(2)
        // The re-check found the pool covered, so the latch holds again.
        await wallet.open(ticket, op, openGroup('valid'))
        expect(chain.reads).toBe(2)
    })

    // TestWallet_QuotaBoxExistenceIsLatched / AbsenceIsNotLatched
    it('latches the free-quota box once it exists, never its absence', async () => {
        chain.deposit = { algoBalance: 0n, openTickets: 0n }
        chain.spendable = 0n
        chain.quotaDue = 50_000n
        await wallet.ensureDeposit().catch(() => {})
        await wallet.ensureDeposit().catch(() => {})
        expect(chain.quotaReads).toBe(2)
        chain.quotaDue = 0n
        await wallet.ensureDeposit().catch(() => {})
        await wallet.ensureDeposit().catch(() => {})
        expect(chain.quotaReads).toBe(3)
    })

    it('serializes concurrent first opens into one deposit', async () => {
        chain.deposit = { algoBalance: 0n, openTickets: 0n }
        chain.spendable = 10n * FULL
        await Promise.all([1, 2, 3].map(() => wallet.open(ticket, op, openGroup('valid'))))
        expect(chain.deposits).toHaveLength(1)
    })

    it('serializes an explicit ensureDeposit with an open', async () => {
        chain.deposit = { algoBalance: 0n, openTickets: 0n }
        chain.spendable = 10n * FULL
        await Promise.all([wallet.ensureDeposit(), wallet.open(ticket, op, openGroup('valid'))])
        expect(chain.deposits).toHaveLength(1)
    })
})

describe('Wallet deposit operations', () => {
    it('funds the default working set for 0, as Go does', async () => {
        wallet = new Wallet({ chain, signer, depositSlots: 3 })
        chain.deposit = { algoBalance: 0n, openTickets: 0n }
        chain.spendable = 10n * FULL
        await wallet.ensureDeposit()
        expect(chain.deposits).toEqual([{ amount: FULL, optIn: false }])
        await wallet.ensureDeposit(12)
        expect(chain.deposits[1]).toEqual({ amount: 2n * MBR, optIn: false })
    })

    it('funds a single slot when asked for one', async () => {
        chain.deposit = { algoBalance: 0n, openTickets: 0n }
        chain.spendable = 10n * FULL
        await wallet.ensureDeposit(1)
        expect(chain.deposits).toEqual([{ amount: MBR, optIn: false }])
    })

    it('reads a slot count that is not a positive number as the default', async () => {
        wallet = new Wallet({ chain, signer, depositSlots: Number.NaN })
        chain.deposit = { algoBalance: 0n, openTickets: 0n }
        chain.spendable = 10n * FULL
        await wallet.ensureDeposit(Number.POSITIVE_INFINITY)
        expect(chain.deposits).toEqual([{ amount: FULL, optIn: false }])
    })

    it('withdraws and closes as the payer', async () => {
        expect(await wallet.withdrawDeposit(5n)).toBe('WITHDRAW')
        expect(await wallet.closeDeposit()).toBe('CLOSE')
        expect(chain.calls.withdrawMbr).toEqual([[s.payer_addr, 5n]])
        expect(chain.calls.closeDeposit).toEqual([s.payer_addr])
        chain.fail.closeDeposit = new Error('tickets live')
        await expect(wallet.closeDeposit()).rejects.toThrow('wallet: close-deposit: tickets live')
    })

    it('names its payer and reads the fee rate', async () => {
        expect(wallet.payerAddr()).toBe(s.payer_addr)
        expect(await wallet.protocolFeeBps()).toBe(250)
    })
})

const receipt: UsageReceipt = {
    ticket_id: s.ticket_id_b64,
    actual_input_count: 250,
    actual_output_count: 750,
    amount_charged: 3030,
    ttft_ms: 1200,
    decode_ms: 300,
    body_hash: '0'.repeat(64),
    input_usage_type: 0,
    output_usage_type: 1,
    aux_output_usage_type: 2,
    aux_output_count: 1,
    cached_input_count: 0,
    sig: algosdk.bytesToBase64(new Uint8Array(64).fill(5)),
} as UsageReceipt

describe('OpenHandle', () => {
    const open = () => wallet.open(ticket, op, openGroup('valid'))
    const standaloneCall = {
        ticketIdRaw: decodeTicketId(s.ticket_id_b64),
        args: settleArgsOf(receipt),
        maxPrice: BigInt(s.max_price),
        payer: s.payer_addr,
        operatorOwnerAddr: OWNER,
        operatorId: BigInt(s.operator_id),
        nodeId: BigInt(s.node_id),
    }

    const acked = { txid: 'STANDALONE', feeMicroalgos: 5000, groupRejected: false, claim: 'none', payerSettle: true, frozen: false }

    it('acks standalone when the node sent no group', async () => {
        const r = await (await open()).ackSettle(receipt, null)
        expect(r).toEqual(acked)
        expect(chain.calls.settleStandalone).toEqual([standaloneCall])
        expect(chain.calls.readTicketBox).toEqual([decodeTicketId(s.ticket_id_b64)])
    })

    it('reads an empty group as none', async () => {
        const r = await (await open()).ackSettle(receipt, '')
        expect(r).toEqual(acked)
    })

    // The box read before a standalone ack is the operator's claim as the
    // contract holds it, judged against the receipt.
    describe('reads the operator claim on the box', () => {
        const a = settleArgsOf(receipt)
        const claimBox = (amount: bigint, digest = a.receiptDigest) =>
            ({
                status: STATUS_PENDING_SETTLE,
                pendingBy: PENDING_BY_OPERATOR,
                expiresAt: 0n,
                settlementGraceSeconds: 0n,
                pendingAmount: amount,
                pendingDigest: digest,
                pendingTtftMs: a.ttftMs,
                pendingDecodeMs: a.decodeMs,
                pendingInputCount: a.inputTokens,
                pendingOutputCount: a.outputTokens,
                pendingOutputUsageType: a.outputUsageType,
                pendingAuxOutputUsageType: a.auxOutputUsageType,
                pendingAuxOutputCount: a.auxOutputCount,
            }) as unknown as TicketRecord
        const other = new Uint8Array(32).fill(7)

        // An over-claim's ack is sized for the freeze it causes.
        it.each([
            ['matching the receipt', claimBox(a.amountCharged), 'agrees', [standaloneCall]],
            ['above the receipt', claimBox(a.amountCharged + 1n, other), 'overclaims', [{ ...standaloneCall, outerFeeOnly: true }]],
            ['below the receipt', claimBox(a.amountCharged - 1n, other), 'contradicts', undefined],
        ] as const)('%s', async (_name, box, claim, sent) => {
            chain.readTicketBox = async () => box
            const r = await (await open()).ackSettle(receipt, null)
            expect(r.claim).toBe(claim)
            expect(chain.calls.settleStandalone).toEqual(sent)
        })

        it('acks anyway when the read fails', async () => {
            chain.fail.readTicketBox = new Error('algod down')
            const r = await (await open()).ackSettle(receipt, null)
            expect(r).toMatchObject({ txid: 'STANDALONE', claim: 'unreadable' })
        })

        it('freezes only an over-claim, at the receipt', async () => {
            const h = await open()
            chain.readTicketBox = async () => claimBox(a.amountCharged - 1n, other)
            expect(await h.freezeOverclaim!(receipt)).toEqual({ claim: 'contradicts' })
            expect(chain.calls.settleStandalone).toBeUndefined()
            chain.readTicketBox = async () => claimBox(a.amountCharged + 1n, other)
            expect(await h.freezeOverclaim!(receipt)).toEqual({ claim: 'overclaims', call: { txid: 'STANDALONE', payerFeeMicroalgos: 5000n } })
            // Sized for the freeze, which fires no disbursement.
            expect(chain.calls.settleStandalone).toEqual([{ ...standaloneCall, outerFeeOnly: true }])
            chain.fail.settleStandalone = new Error('algod down')
            expect(await h.freezeOverclaim!(receipt)).toMatchObject({ claim: 'overclaims', err: expect.any(Error) })
            chain.readTicketBox = async () => {
                throw new Error('read')
            }
            expect(await h.freezeOverclaim!(receipt)).toMatchObject({ claim: 'unreadable', err: expect.any(Error) })
        })

        // Go's TestOpenHandle_AckSendsNoFreezeWithoutResolveFrozen: on an
        // escrow without resolveFrozen neither the freeze nor the half after a
        // failed group goes out, and the claim is still read and reported.
        it('sends no freeze without resolveFrozen', async () => {
            chain.resolvesFrozen = false
            const h = await open()
            chain.readTicketBox = async () => claimBox(a.amountCharged + 1n, other)
            expect(await h.ackSettle(receipt, null)).toEqual({ txid: '', feeMicroalgos: 0, groupRejected: false, claim: 'overclaims' })
            const f = await h.freezeOverclaim!(receipt)
            expect(f.claim).toBe('overclaims')
            expect(f.err).toBeInstanceOf(NoResolveFrozenError)
            expect(chain.calls.settleStandalone).toBeUndefined()
        })
    })

    // Without it the Client never sees an atomic settle land, and the journal
    // row waits for the sweep, where Go's handle drops it at once.
    it('looks up a settle through the chain', async () => {
        const h = await open()
        const signal = new AbortController().signal
        expect(await h.settleOutcome?.('SETTLETX', signal)).toBe('landed')
        expect(chain.calls.settleOutcome).toEqual(['SETTLETX'])
        expect(chain.signals.settleOutcome).toBe(signal)
    })

    it("passes the request's signal to each chain call", async () => {
        const signal = new AbortController().signal
        await wallet.open(ticket, op, openGroup('valid'), signal)
        for (const name of ['config', 'sendGroup']) expect(chain.signals[name], `open ${name}`).toBe(signal)

        completeSettle = async () => ({ signedGroup: new Uint8Array([9]), txid: 'ATOMIC', groupId: 'G', encoded: 'ENCODED', feeMicroalgos: 0n, payerFeeMicroalgos: 0n })
        const atomic = await open()
        chain.signals = {}
        await atomic.ackSettle(receipt, 'GROUP', signal)
        for (const name of ['config', 'sendGroup']) expect(chain.signals[name], `atomic ack ${name}`).toBe(signal)
        // Each group names its call, so a revert resolves against the right method.
        expect(chain.sendMethods).toEqual(['open', 'open', 'settle'])

        const h = await open()
        await h.ackSettle(receipt, null, signal)
        await h.protest(receipt, ProtestReason.bodyHash, signal)
        await h.refundInactive(signal)
        await h.settleLapsed(signal)
        await wallet.withdrawDeposit(1n, signal)
        await wallet.closeDeposit(signal)
        await wallet.protocolFeeBps(signal)
        for (const name of ['settleStandalone', 'protest', 'refundInactive', 'settleLapsed', 'withdrawMbr', 'closeDeposit', 'protocolFeeBps']) {
            expect(chain.signals[name], name).toBe(signal)
        }
    })

    it('settles through the node group when it passes', async () => {
        let seen: SettleGroupSpec | undefined
        completeSettle = async (_b64, spec) => {
            seen = spec
            return { signedGroup: new Uint8Array([9]), txid: 'ATOMIC', groupId: 'G', encoded: 'ENCODED', feeMicroalgos: 7000n, payerFeeMicroalgos: 0n }
        }
        const r = await (await open()).ackSettle(receipt, 'GROUP')
        expect(r).toEqual({ txid: 'ATOMIC', feeMicroalgos: 0, groupRejected: false })
        expect(chain.sent.at(-1)).toEqual(new Uint8Array([9]))
        expect(chain.calls.settleStandalone).toBeUndefined()
        expect(seen).toMatchObject({
            appId: BigInt(s.app_id),
            ticketIdRaw: decodeTicketId(s.ticket_id_b64),
            payerAddr: s.payer_addr,
            operatorSigningAddr: s.node_signing_addr,
            receiptDigest: receiptSigDigest(receipt),
            amountCharged: 3030n,
        })
    })

    // A vector group can't match this receipt's digest: the real verifier
    // refuses it, which is the node contradicting its own receipt.
    it('falls back to standalone and reports a group the checks refuse', async () => {
        const r = await (await open()).ackSettle(receipt, settleGroup('valid'))
        expect(r.groupRejected).toBe(true)
        expect(r.rejection).toBeInstanceOf(SettleGroupRejectedError)
        expect(r.txid).toBe('STANDALONE')
        expect(chain.calls.settleStandalone).toEqual([standaloneCall])
    })

    it('keeps groupRejected when the standalone fallback fails too', async () => {
        chain.fail.settleStandalone = new Error('algod down')
        const r = await (await open()).ackSettle(receipt, settleGroup('valid'))
        expect(r).toMatchObject({ groupRejected: true, txid: '' })
        expect(String(r.err)).toMatch(/algod down/)
    })

    it('surfaces a failed submit of a passing group without settling standalone at the payer\'s expense', async () => {
        completeSettle = async () => ({ signedGroup: new Uint8Array([9]), txid: 'ATOMIC', groupId: 'G', encoded: 'ENCODED', feeMicroalgos: 0n, payerFeeMicroalgos: 0n })
        const h = await open()
        chain.sendOutcomes = [new Error('pool eval')]
        const r = await h.ackSettle(receipt, 'GROUP')
        expect(r).toMatchObject({ groupRejected: false, txid: '' })
        expect(String(r.err)).toMatch(/pool eval/)
        expect(chain.calls.settleStandalone).toBeUndefined()
    })

    describe('handing the ack to the node', () => {
        const atomic = () => {
            completeSettle = async () => ({
                signedGroup: new Uint8Array([9]),
                txid: 'ATOMIC',
                groupId: 'G',
                encoded: 'ENCODED',
                feeMicroalgos: 0n,
                payerFeeMicroalgos: 0n,
            })
        }

        // TestOpenHandle_AckHandedToNode: the payer's broadcast is the
        // IP-to-address link the hand-off removes.
        it('gives the node the completed group and broadcasts nothing', async () => {
            atomic()
            const h = await open()
            const acks: unknown[][] = []
            h.deliverAck = async (...args) => {
                acks.push(args)
            }
            const signal = new AbortController().signal
            const r = await h.ackSettle(receipt, 'GROUP', signal)
            expect(r).toEqual({ txid: 'ATOMIC', feeMicroalgos: 0, groupRejected: false })
            expect(acks).toEqual([[{ ticket_id: s.ticket_id_b64, settle_group: 'ENCODED' }, signal]])
            expect(chain.sendMethods).toEqual(['open'])
            expect(chain.calls.settleStandalone).toBeUndefined()
        })

        // TestOpenHandle_AckDeliveryFailures
        it('broadcasts as before 9.12 when no relay can carry the ack', async () => {
            atomic()
            const h = await open()
            h.deliverAck = () => Promise.reject(new NoSettleAckRouteError())
            const r = await h.ackSettle(receipt, 'GROUP')
            expect(r).toEqual({ txid: 'ATOMIC', feeMicroalgos: 0, groupRejected: false })
            expect(chain.sendMethods).toEqual(['open', 'settle'])
            expect(chain.sent.at(-1)).toEqual(new Uint8Array([9]))
        })

        it('returns any other delivery failure and broadcasts nothing, since the node may settle it', async () => {
            atomic()
            const h = await open()
            h.deliverAck = () => Promise.reject(new Error('zs: settle ack: node answered 409 '))
            const r = await h.ackSettle(receipt, 'GROUP')
            expect(r).toMatchObject({ txid: '', groupRejected: false })
            expect(String(r.err)).toMatch(/node answered 409/)
            expect(chain.sendMethods).toEqual(['open'])
            expect(chain.calls.settleStandalone).toBeUndefined()
        })

        // A node that pre-posted its half above the receipt can only see its
        // group revert, so the failed delivery is no reason to wait: the
        // payer freezes the claim before it can lapse.
        it('freezes an operator claim above the receipt when the delivery fails', async () => {
            atomic()
            const h = await open()
            const a = settleArgsOf(receipt)
            chain.readTicketBox = async () =>
                ({
                    status: STATUS_PENDING_SETTLE,
                    pendingBy: PENDING_BY_OPERATOR,
                    expiresAt: 0n,
                    settlementGraceSeconds: 0n,
                    pendingAmount: a.amountCharged + 1n,
                    pendingDigest: new Uint8Array(32).fill(7),
                    pendingTtftMs: a.ttftMs,
                    pendingDecodeMs: a.decodeMs,
                    pendingInputCount: a.inputTokens,
                    pendingOutputCount: a.outputTokens,
                    pendingOutputUsageType: a.outputUsageType,
                    pendingAuxOutputUsageType: a.auxOutputUsageType,
                    pendingAuxOutputCount: a.auxOutputCount,
                }) as unknown as TicketRecord
            h.deliverAck = () => Promise.reject(new Error('zs: settle ack: node answered 500 '))
            const r = await h.ackSettle(receipt, 'GROUP')
            expect(r).toEqual({ txid: 'STANDALONE', feeMicroalgos: 5000, groupRejected: false, claim: 'overclaims', payerSettle: true, frozen: true })
            expect(chain.calls.settleStandalone).toEqual([{ ...standaloneCall, outerFeeOnly: true }])
            expect(chain.sendMethods).toEqual(['open'])
        })

        const openBox = { status: STATUS_OPEN, pendingBy: 0, expiresAt: 0n, settlementGraceSeconds: 0n } as unknown as TicketRecord

        // Over an open box the payer's half goes first, at the receipt and the
        // outer call's fee, so a node half at another figure then freezes the
        // ticket rather than lapsing. None goes to an escrow without
        // resolveFrozen.
        it.each([
            ['resolveFrozen', true],
            ['no resolveFrozen', false],
        ] as const)("posts the payer's half on an open box when the delivery fails: %s", async (_name, resolves) => {
            atomic()
            chain.resolvesFrozen = resolves
            const h = await open()
            chain.readTicketBox = async () => openBox
            h.deliverAck = () => Promise.reject(new Error('zs: settle ack: node answered 500 '))
            const r = await h.ackSettle(receipt, 'GROUP')
            if (resolves) {
                expect(r).toEqual({ txid: 'STANDALONE', feeMicroalgos: 5000, groupRejected: false, claim: 'open', payerSettle: true, frozen: false })
                expect(chain.calls.settleStandalone).toEqual([{ ...standaloneCall, outerFeeOnly: true }])
            } else {
                expect(r).toMatchObject({ txid: '', claim: 'open' })
                expect(String(r.err)).toMatch(/node answered 500/)
                expect(chain.calls.settleStandalone).toBeUndefined()
            }
            expect(chain.sendMethods).toEqual(['open'])
        })

        // Go's TestOpenHandle_AckAfterAStalledDeliveryStillPostsTheHalf: a
        // delivery the node holds open spends the ack's whole signal. The box
        // read after it, and the half it calls for, run on a budget of their
        // own. A caller that aborts outright stops them too.
        it.each([
            ['timeout spent', () => AbortSignal.timeout(30), true],
            [
                'caller aborted',
                () => {
                    const c = new AbortController()
                    setTimeout(() => c.abort(new Error('caller left')), 20)
                    return c.signal
                },
                false,
            ],
        ] as const)("posts the half after a stalled delivery: %s", async (_name, signalOf, posted) => {
            atomic()
            const h = await open()
            chain.readTicketBox = async (_raw: Uint8Array, signal?: AbortSignal) => {
                signal?.throwIfAborted()
                return openBox
            }
            h.deliverAck = (_ack, signal) =>
                new Promise((_resolve, reject) => signal?.addEventListener('abort', () => reject(signal.reason), { once: true }))
            const r = await h.ackSettle(receipt, 'GROUP', signalOf())
            if (posted) {
                expect(r).toMatchObject({ txid: 'STANDALONE', claim: 'open', payerSettle: true })
                expect(chain.calls.settleStandalone).toEqual([{ ...standaloneCall, outerFeeOnly: true }])
            } else {
                expect(r).toMatchObject({ txid: '', claim: 'unreadable' })
                expect(chain.calls.settleStandalone).toBeUndefined()
            }
        })

        // The checks run before any hand-off, so a node contradicting its own
        // receipt is still reported, and gets no payer signature to submit.
        it('hands over nothing for a group the checks refuse, and acks standalone', async () => {
            const h = await open()
            let delivered = 0
            h.deliverAck = async () => {
                delivered++
            }
            const r = await h.ackSettle(receipt, settleGroup('valid'))
            expect(r).toMatchObject({ groupRejected: true, txid: 'STANDALONE' })
            expect(delivered).toBe(0)
        })
    })

    it("goes standalone without blaming the node when the payer's spec can't be built", async () => {
        const h = await open()
        chain.configErr = new Error('no config')
        const r = await h.ackSettle(receipt, settleGroup('valid'))
        expect(r).toMatchObject({ groupRejected: false, txid: 'STANDALONE' })
    })

    // The excerpt is always empty: the chain is public.
    it('protests with the receipt digest, its decoded signature and no reply content', async () => {
        const r = await (await open()).protest(receipt, ProtestReason.bodyHash)
        expect(r).toEqual({ txId: 'PROTEST', feeMicroalgos: 2000 })
        expect(chain.calls.protest).toEqual([
            {
                ticketIdRaw: decodeTicketId(s.ticket_id_b64),
                amountCharged: 3030n,
                receiptDigest: receiptSigDigest(receipt),
                receiptSig: new Uint8Array(64).fill(5),
                reason: 1,
                operatorId: BigInt(s.operator_id),
                nodeId: BigInt(s.node_id),
                payer: s.payer_addr,
            },
        ])
    })

    it('refuses to protest on an undecodable receipt signature', async () => {
        const h = await open()
        await expect(h.protest({ ...receipt, sig: 'AAAA' }, ProtestReason.bodyHash)).rejects.toThrow(
            /wallet: protest: receipt sig length 3/,
        )
        const { sig: _sig, ...unsigned } = receipt
        await expect(h.protest(unsigned, ProtestReason.bodyHash)).rejects.toThrow(
            /wallet: protest/,
        )
        expect(chain.calls.protest).toBeUndefined()
    })

    it('refunds and lapses as the payer, for the dispatched node', async () => {
        const h = await open()
        expect(await h.refundInactive()).toBe('REFUND')
        expect(await h.settleLapsed()).toBe('LAPSE')
        const ids = { ticketIdRaw: decodeTicketId(s.ticket_id_b64), operatorId: BigInt(s.operator_id), nodeId: BigInt(s.node_id) }
        expect(chain.calls.refundInactive).toEqual([{ ...ids, payer: s.payer_addr }])
        expect(chain.calls.settleLapsed).toEqual([{ ...ids, operatorOwnerAddr: OWNER, payer: s.payer_addr }])
        chain.fail.refundInactive = new Error('not yet')
        await expect(h.refundInactive()).rejects.toThrow('wallet: refund-inactive: not yet')
    })

    // Go's Track reads the handle's wallet: the box read and the cached grace.
    it("hands the refund watchdog this ticket's box read and the escrow's grace", async () => {
        chain.grace = 7n
        const h = await open()
        const src = refundSources.get(h)!
        expect(src.graceSeconds).toBe(7n)
        const signal = new AbortController().signal
        expect(await src.readTicket(signal)).toBeNull()
        expect(chain.calls.readTicketBox).toEqual([decodeTicketId(s.ticket_id_b64)])
        expect(chain.signals.readTicketBox).toBe(signal)
        // A live box reads as its view and the amount of its claim.
        const box = {
            status: STATUS_PENDING_SETTLE,
            pendingBy: PENDING_BY_OPERATOR,
            pendingAmount: 42n,
            expiresAt: 1_000n,
            settlementGraceSeconds: 5n,
        } as TicketRecord
        chain.readTicketBox = async () => box
        expect(await src.readTicket(signal)).toEqual({ view: ticketView(box), pendingAmount: 42n })
        expect(ticketView(box).deadline).toBe(1_005n)
    })
})

// TestDecodeTicketID_Boundaries / TestDecodeReceiptSig_Boundaries
describe('decoders', () => {
    const b64 = (n: number) => algosdk.bytesToBase64(new Uint8Array(n).fill(1))

    it('takes exactly 16 bytes of ticket id', () => {
        expect(decodeTicketId(b64(16))).toEqual(new Uint8Array(16).fill(1))
        expect(() => decodeTicketId('')).toThrow(/empty/)
        expect(() => decodeTicketId(b64(15))).toThrow(/15 bytes, want 16/)
        expect(() => decodeTicketId(b64(17))).toThrow(/17 bytes, want 16/)
        expect(() => decodeTicketId('not base64!')).toThrow(/base64/)
    })

    it('takes exactly 64 bytes of receipt signature', () => {
        expect(decodeReceiptSig(b64(64))).toEqual(new Uint8Array(64).fill(1))
        expect(() => decodeReceiptSig(b64(63))).toThrow(/63, want 64/)
        expect(() => decodeReceiptSig(b64(65))).toThrow(/65, want 64/)
        expect(() => decodeReceiptSig('%%')).toThrow(/base64/)
    })
})
