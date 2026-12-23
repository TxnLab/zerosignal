/*
 * Copyright (c) 2026. TxnLab Inc.
 * SPDX-License-Identifier: Apache-2.0
 */

// What the doctor reads for a payer on a spending grant, on either rail. The
// twin of go/zs grant_doctor_test.go; the verdicts are in doctor_vectors.json.

import type { Grant, GrantKey } from '@txnlab/zs-proto/grant'
import { encodeBase58 } from '@txnlab/zs-proto/solana'
import type { Config as SolanaConfig } from '@txnlab/zs-proto/solana/zsescrow'
import type algosdk from 'algosdk'
import { describe, expect, it } from 'vitest'

import { type DoctorChain, type DoctorReadings, doctorBase, gatherDoctorReadings } from '../src/doctor.js'
import type { DoctorGrant } from '../src/grant-doctor.js'
import { type Config, type Operator, resolveConfig, solanaDevnet } from '../src/index.js'
import type { GrantReading } from '../src/parts.js'
import { type SolanaDoctorChain, type SolanaDoctorReadings, gatherSolanaDoctorReadings, solanaDoctorBase } from '../src/solana/doctor.js'

const OPS = [
    { id: 1, ownerAddr: 'A', reachable: false, protoVersion: '', staging: false },
    { id: 2, ownerAddr: 'B', reachable: false, protoVersion: '', staging: false },
] as Operator[]
const MINT = encodeBase58(new Uint8Array(32).fill(3))

function algorandChain(read: () => Promise<GrantReading>, escrowErr?: Error) {
    const calls: string[] = []
    const chain: DoctorChain = {
        status: async () => (calls.push('status'), { lastRound: 42n, minFee: 1_000n }),
        escrowConfig: async () => {
            calls.push('escrow')
            if (escrowErr) throw escrowErr
            return { ticketMbr: 115_000n, usdcAssetId: 777n, quotaDue: 0n, paused: false }
        },
        // Opted in, so its own pool would be read were it to pay.
        account: async () => (
            calls.push('account'),
            { amount: 0n, minBalance: 0n, assets: [], appsLocalState: [{ id: 99n }] } as unknown as algosdk.modelsv2.Account
        ),
        payerDeposit: async () => (calls.push('deposit'), { algoBalance: 5n, openTickets: 0n }),
        grant: () => (calls.push('grant'), read()),
        nodes: async () => OPS,
    }
    return { chain, calls }
}

function solanaChain(read: () => Promise<GrantReading>, configErr?: Error) {
    const calls: string[] = []
    const mints: string[] = []
    const chain: SolanaDoctorChain = {
        cluster: async () => (calls.push('cluster'), { blockHeight: 42n, genesis: MINT }),
        config: async () => {
            calls.push('config')
            if (configErr) throw configErr
            return { config: { genesisHash: MINT, usdcMint: MINT, paused: false } as SolanaConfig, ticketRent: 2n, poolRent: 1n }
        },
        balance: async () => (calls.push('balance'), 0n),
        usdcAccount: async () => (calls.push('usdc'), null),
        rentPool: async () => (calls.push('pool'), { exists: false, lamports: 0n, openTickets: 0n }),
        grant: (mint) => (calls.push('grant'), mints.push(mint), read()),
        nodes: async () => OPS,
    }
    return { chain, calls, mints }
}

const algorandBase = (grant: DoctorGrant) => ({ escrowAppId: 99n, grant, nodes: [] }) as unknown as DoctorReadings
const solanaBase = (grant: DoctorGrant) => ({ grant, nodes: [] }) as unknown as SolanaDoctorReadings
const unread = (feePayer = false): DoctorGrant => ({ id: '7', feePayer, balance: 0n, freeSlots: 0n, keySlots: 0n })

// The grant is read in place of the USDC and the pool on either rail, its
// standing judged now, and the operators it leaves out marked on their nodes.
describe('gathering readings from a grant', () => {
    const until = BigInt(Math.floor(Date.now() / 1000)) + 3_600n
    const grant = (over: Partial<Grant> = {}): Grant => ({
        active: true,
        expiresAt: until,
        dailyLimit: 1_000_000n,
        windowStart: 0n,
        windowSpent: 0n,
        operators: [1n],
        balance: 2_500_000n,
        freeSlots: 4n,
        ...over,
    })
    const key = (over: Partial<GrantKey> = {}): GrantKey => ({
        active: true,
        expiresAt: until,
        maxPerTicket: 1_000_000n,
        dailyLimit: 1_000_000n,
        windowStart: 0n,
        windowSpent: 0n,
        totalLimit: 1_000_000n,
        totalSpent: 0n,
        maxOpenTickets: 5n,
        openTickets: 2n,
        ...over,
    })
    const held = { balance: 2_500_000n, freeSlots: 4n }

    it.each<[string, GrantReading | Error, Partial<DoctorGrant>, number[]]>([
        ['in good standing', { grant: grant(), key: key() }, { ...held, keySlots: 3n }, [2]],
        ['every operator approved', { grant: grant({ operators: [] }), key: key() }, { ...held, keySlots: 3n }, []],
        ['revoked', { grant: grant({ active: false }), key: key() }, { refusal: 'grant_revoked', ...held, keySlots: 3n }, [2]],
        ['expired', { grant: grant({ expiresAt: until - 7_200n }), key: key() }, { refusal: 'grant_expired', ...held, keySlots: 3n }, [2]],
        [
            "the key's limit lowered below what is open",
            { grant: grant(), key: key({ maxOpenTickets: 1n }) },
            { refusal: 'grant_key_too_many_tickets', ...held },
            [2],
        ],
        ['no such key', { grant: grant(), key: null }, { refusal: 'grant_key_not_found', ...held }, [2]],
        ['no such grant', { grant: null, key: null }, { refusal: 'grant_not_found' }, []],
        ['unreadable', new Error('HTTP 503'), { err: 'HTTP 503' }, []],
    ])('%s', async (_, reading, over, unapproved) => {
        const read = async () => {
            if (reading instanceof Error) throw reading
            return reading
        }
        const want = { ...unread(true), ...over }
        const left = (nodes: { unapproved?: boolean | undefined }[]) => OPS.filter((_, i) => nodes[i]!.unapproved).map((o) => o.id)

        const a = algorandChain(read)
        const ar = await gatherDoctorReadings(a.chain, algorandBase(unread(true)))
        expect(ar.grant).toEqual(want)
        expect(left(ar.nodes)).toEqual(unapproved)
        expect(a.calls).toEqual(['status', 'escrow', 'account', 'grant'])

        const s = solanaChain(read)
        const sr = await gatherSolanaDoctorReadings(s.chain, solanaBase(unread(true)))
        expect(sr.grant).toEqual(want)
        expect(left(sr.nodes)).toEqual(unapproved)
        expect(s.calls).toEqual(['cluster', 'config', 'grant', 'balance'])
        expect(s.mints).toEqual([MINT])
    })

    it('reads none without the escrow', async () => {
        const read = () => Promise.reject(new Error('unused'))
        const a = algorandChain(read, new Error('no app'))
        expect((await gatherDoctorReadings(a.chain, algorandBase(unread()))).grant).toEqual(unread())
        expect(a.calls).toEqual(['status', 'escrow', 'account'])
        const s = solanaChain(read, new Error('no Config'))
        expect((await gatherSolanaDoctorReadings(s.chain, solanaBase(unread()))).grant).toEqual(unread())
        expect(s.calls).toEqual(['cluster', 'config', 'balance'])
    })
})

// The bases carry the grant and whether another account pays the agent's fees.
describe('the doctor base', () => {
    const AGENT = 'Vote111111111111111111111111111111111111111'
    const ACCOUNT = '7Rr8NZgsbqYWkKeJPQ5sPC8gBfstLGxZmEw5ePDYTSaN'
    const algorand: Config = {
        signer: { address: 'A', signBytes: async () => new Uint8Array(), signTransactions: async () => [] },
        network: { network: 'testnet' },
    }
    const solana: Config = {
        solanaSigner: { address: AGENT, signBytes: async () => new Uint8Array(), signTransactionMessage: async () => new Uint8Array() },
        network: solanaDevnet(),
    }
    const feePayer = { address: `${'A'.repeat(52)}Y5HFKQ`, signTransactions: async () => [] }
    const solanaFeePayer = { address: ACCOUNT, signTransactionMessage: async () => new Uint8Array() }

    it('carries the grant', () => {
        const a = (over: Partial<Config>) => doctorBase(resolveConfig({ ...algorand, ...over }), 'A').grant
        expect(a({})).toBeUndefined()
        expect(a({ grantId: '7' })).toEqual(unread())
        expect(a({ grantId: '7', feePayer })).toEqual(unread(true))
        const s = (over: Partial<Config>) => solanaDoctorBase(resolveConfig({ ...solana, ...over }), AGENT).grant
        expect(s({})).toBeUndefined()
        expect(s({ grantId: ACCOUNT })).toEqual({ ...unread(), id: ACCOUNT })
        expect(s({ grantId: ACCOUNT, solanaFeePayer })).toEqual({ ...unread(true), id: ACCOUNT })
    })
})
