/*
 * Copyright (c) 2026. TxnLab Inc.
 * SPDX-License-Identifier: Apache-2.0
 */

// GrantOwner on Solana over the program's own grant, agent key and grant
// ticket: the twin of TestSolanaGrantOwner in go/zs grant_owner_test.go.

import { readFileSync } from 'node:fs'

import * as ed25519 from '@noble/ed25519'
import { base64 } from '@scure/base'
import type { GrantKeyLimits, GrantTerms } from '@txnlab/zs-proto/grant'
import {
    type Instruction,
    TOKEN_PROGRAM_ID,
    type Transaction,
    compileMessage,
    createAssociatedTokenAccountIdempotent,
    encodeBase58,
    encodeMessage,
    parseTransaction,
    publicKeyBytes,
    systemTransfer,
    transferChecked,
    verifySignatures,
} from '@txnlab/zs-proto/solana'
import {
    Deployment,
    ERR_GRANT_HAS_OPEN_TICKETS,
    ERR_KEY_HAS_OPEN_TICKETS,
    ERR_PAST_DEADLINE,
    GRANT_KEY_GRANT_OFFSET,
    GRANT_KEY_SIZE,
    GRANT_OWNER_OFFSET,
    GRANT_SIZE,
    GRANT_STATUS_ACTIVE,
    TICKET_PENDING_BY_OPERATOR,
    TICKET_SIZE,
    TOKEN_ACCOUNT_SIZE,
    TOKEN_INITIALIZED,
    decodeConfig,
    decodeGrant,
    decodeTicket,
    ticketDeadline,
} from '@txnlab/zs-proto/solana/zsescrow'
import { beforeEach, describe, expect, it } from 'vitest'

import { solanaSigner } from '../src/accounts/solana.js'
import type { GrantOwner } from '../src/grant-owner.js'
import { GRANT_CLOSE_KEYS, GrantCallSentError, GrantHasTicketsError, NoOwnerKeyError, SignerAddressError, solanaGrantOwner } from '../src/index.js'
import type { SolanaFeePayer } from '../src/ports.js'
import { type Account, CODE_PREFLIGHT_FAILURE, type Filter, type SolanaRpc, SolanaRpcError } from '../src/solana/rpc.js'

const vectors = JSON.parse(readFileSync(new URL('../../testdata/solana_account_vectors.json', import.meta.url), 'utf8')) as {
    program_id: string
    accounts: { name: string; address: string; owner: string; data_base64: string }[]
}
const addressOf = (name: string) => vectors.accounts.find((a) => a.name === name)!.address
const dataOf = (name: string) => base64.decode(vectors.accounts.find((a) => a.name === name)!.data_base64)

const CONFIG = decodeConfig(dataOf('config_initialized'))
const d = new Deployment(vectors.program_id, CONFIG.usdcMint)
const GRANT = addressOf('grant')
const TICKET = decodeTicket(dataOf('ticket_from_grant'))
const AGENT = TICKET.payer
const BLOCKHASH = encodeBase58(new Uint8Array(32).fill(9))
const OTHER = encodeBase58(new Uint8Array(32).fill(42))

const seed = new Uint8Array(32).fill(0x21)
const publicKey = ed25519.getPublicKey(seed)
const OWNER = encodeBase58(publicKey)
const signer: SolanaFeePayer = solanaSigner({ seed, publicKey, address: OWNER })

const rentOf = (size: number) => (128n + BigInt(size)) * 6_960n

function matches(data: Uint8Array, f: Filter): boolean {
    if (!('memcmp' in f)) throw new Error(`filter ${JSON.stringify(f)}`)
    const { offset, bytes } = f.memcmp
    return bytes.every((b, i) => data[offset + i] === b)
}

/** The fixtures' accounts, with the grant active, OWNER's, and holding 1 USDC and two tickets' rent, landing whatever it is sent. */
function cluster() {
    const accounts = new Map<string, Account>(
        vectors.accounts.map((a) => [a.address, { lamports: 1n, owner: a.owner, data: base64.decode(a.data_base64), executable: false }]),
    )
    const grant = accounts.get(GRANT)!
    grant.data.set(publicKey, GRANT_OWNER_OFFSET)
    grant.data[10] = GRANT_STATUS_ACTIVE
    new DataView(grant.data.buffer).setBigUint64(51, 1n, true)
    expect(decodeGrant(grant.data)).toMatchObject({ owner: OWNER, status: GRANT_STATUS_ACTIVE, openTickets: 1n })
    grant.lamports = rentOf(GRANT_SIZE) + 2n * rentOf(TICKET_SIZE) + 5n
    const token = new Uint8Array(TOKEN_ACCOUNT_SIZE)
    token.set(publicKeyBytes(d.mint))
    token.set(publicKeyBytes(GRANT), 32)
    new DataView(token.buffer).setBigUint64(64, 1_000_000n, true)
    token[108] = TOKEN_INITIALIZED
    accounts.set(d.tokenAccount(GRANT), { lamports: 1n, owner: TOKEN_PROGRAM_ID, data: token, executable: false })

    const state = {
        accounts,
        sent: [] as Transaction[],
        landed: null as unknown,
        /** What a send throws once its transaction has landed. */
        sendErr: undefined as Error | undefined,
        /** The cluster is past the transaction's last height without it. */
        unseen: false,
    }
    const unused = () => {
        throw new Error('unused')
    }
    const rpc: SolanaRpc = {
        getMinimumBalanceForRentExemption: async (n) => rentOf(n),
        getAccountInfo: async (k, o) => {
            expect(o?.commitment).toBe('confirmed')
            return accounts.get(k) ?? null
        },
        getProgramAccounts: async (program, o) => {
            expect([program, o?.commitment]).toEqual([d.program, 'confirmed'])
            return [...accounts]
                .filter(([, a]) => a.owner === program && (o?.filters ?? []).every((f) => matches(a.data, f)))
                .map(([key, account]) => ({ key, account }))
        },
        getLatestBlockhash: async () => ({ blockhash: BLOCKHASH, lastValidBlockHeight: 150n }),
        sendTransaction: async (raw) => {
            const tx = parseTransaction(raw)
            verifySignatures(tx)
            state.sent.push(tx)
            if (state.sendErr !== undefined) throw state.sendErr
            return encodeBase58(tx.signatures[0]!)
        },
        getSignatureStatuses: async () => [state.unseen ? null : { slot: 5n, confirmations: 1n, err: state.landed, confirmationStatus: 'confirmed' }],
        getBlockHeight: async () => (state.unseen ? 151n : 0n),
        getBalance: unused,
        getGenesisHash: unused,
    }
    return { rpc, state }
}

describe('solanaGrantOwner', () => {
    const MADE = 1_790_000_000_123
    const terms: GrantTerms = { expiresAt: (1n << 64n) - 1n, dailyLimit: 3n, operators: [1n] }
    const kept: GrantTerms = { ...terms, expiresAt: (1n << 63n) - 1n }
    const limits: GrantKeyLimits = { expiresAt: 1_900_000_000n, maxPerTicket: 1n, dailyLimit: 2n, totalLimit: 3n, maxOpenTickets: 4n }
    let c: ReturnType<typeof cluster>
    let nowMs: number
    let o: GrantOwner

    beforeEach(() => {
        c = cluster()
        nowMs = MADE
        o = solanaGrantOwner({ rpc: c.rpc, deployment: d, owner: OWNER, signer, confirm: { pollMs: 1, heightCheckMs: 1 }, clock: () => nowMs })
    })

    /** Checks that want alone was sent, paid for by the owner. */
    function expectSent(txid: string, want: Instruction[]) {
        expect(c.state.sent).toHaveLength(1)
        expect(encodeBase58(c.state.sent[0]!.signatures[0]!)).toBe(txid)
        expect(encodeMessage(c.state.sent[0]!.message)).toEqual(encodeMessage(compileMessage(OWNER, BLOCKHASH, want, 'legacy')))
    }

    it('needs the mint, and a signer that is the owner', () => {
        const base = { rpc: c.rpc, deployment: d, owner: OWNER }
        expect(() => solanaGrantOwner({ ...base, owner: AGENT, signer })).toThrow(SignerAddressError)
        expect(() => solanaGrantOwner({ ...base, owner: '' })).toThrow(/needs its owner/)
        expect(() => solanaGrantOwner({ ...base, deployment: new Deployment(d.program, '') })).toThrow(/deployment's mint/)
    })

    it('reads a grant and its keys', async () => {
        const reader = solanaGrantOwner({ rpc: c.rpc, deployment: d, owner: OWNER })
        const g = await reader.grant(GRANT)
        expect(g).toMatchObject({
            id: GRANT,
            owner: OWNER,
            active: true,
            balance: 1_000_000n,
            freeSlots: 2n,
            freeDeposit: 2n * rentOf(TICKET_SIZE) + 5n,
            openTickets: 1n,
        })
        expect(g.keys.map((k) => k.agent)).toEqual([AGENT])
        expect(g.keys[0]!.maxPerTicket).toBeGreaterThan(0n)
        expect(await reader.grants()).toEqual([g])
        expect(await reader.costs()).toEqual({
            grant: rentOf(GRANT_SIZE) + rentOf(TOKEN_ACCOUNT_SIZE),
            key: rentOf(GRANT_KEY_SIZE),
            ticket: rentOf(TICKET_SIZE),
        })
        await expect(reader.revoke(GRANT)).rejects.toThrow(NoOwnerKeyError)
        // Not the program's account, and not an address at all.
        await expect(reader.grant(OTHER)).rejects.toThrow(/no such spending grant/)
        await expect(reader.grant('42')).rejects.toThrow(/spending grant address/)
    })

    it('orders the keys by address', async () => {
        const first = c.state.accounts.get(d.grantKey(GRANT, AGENT))!
        c.state.accounts.delete(d.grantKey(GRANT, AGENT))
        const agents = [3, 1, 2].map((n) => encodeBase58(new Uint8Array(32).fill(n)))
        for (const agent of agents) {
            const data = first.data.slice()
            data.set(publicKeyBytes(agent), GRANT_KEY_GRANT_OFFSET + 32)
            c.state.accounts.set(d.grantKey(GRANT, agent), { ...first, data })
        }
        const [three, one, two] = agents
        expect((await o.grant(GRANT)).keys.map((k) => k.agent)).toEqual([one, two, three])
    })

    const made = d.grant(OWNER, BigInt(MADE))
    const fund = (to: string) => [
        createAssociatedTokenAccountIdempotent(OWNER, to, d.mint),
        transferChecked(d.tokenAccount(OWNER), d.mint, d.tokenAccount(to), OWNER, 7n, CONFIG.usdcDecimals),
        systemTransfer(OWNER, to, 8n),
    ]
    const ownUsdc = createAssociatedTokenAccountIdempotent(OWNER, OWNER, d.mint)
    const both = { usdc: 7n, deposit: 8n }
    /** With no ticket open. */
    const idle = () => {
        new DataView(c.state.accounts.get(GRANT)!.data.buffer).setBigUint64(51, 0n, true)
        new DataView(c.state.accounts.get(d.grantKey(GRANT, AGENT))!.data.buffer).setBigUint64(KEY_OPEN_TICKETS, 0n, true)
    }
    // Past the grant, the agent and eight u64s.
    const KEY_OPEN_TICKETS = 11 + 32 + 32 + 8 * 8

    it.each<[string, (o: GrantOwner) => Promise<string>, Instruction[], (() => void)?]>([
        [
            'create',
            async (o) => {
                const got = await o.create(terms, both)
                expect(got.id).toBe(made)
                return got.txid
            },
            [d.createGrant(OWNER, BigInt(MADE), kept), ...fund(made)],
        ],
        ['fund', (o) => o.fund(GRANT, both), fund(GRANT)],
        ['fund with USDC alone', (o) => o.fund(GRANT, { usdc: 7n }), fund(GRANT).slice(0, 2)],
        ['update', (o) => o.update(GRANT, terms), [d.updateGrant(OWNER, GRANT, kept)]],
        ['withdraw', (o) => o.withdraw(GRANT, both), [ownUsdc, d.withdrawGrant(OWNER, GRANT, 7n, 8n)]],
        ['revoke', (o) => o.revoke(GRANT), [d.revokeGrant(OWNER, GRANT)]],
        ['close', (o) => o.close(GRANT), [d.deleteGrantKey(OWNER, GRANT, AGENT), ownUsdc, d.closeGrant(OWNER, GRANT)], idle],
        ['add key', (o) => o.addKey(GRANT, OTHER, limits), [d.addGrantKey(OWNER, GRANT, OTHER, limits)]],
        ['update key', (o) => o.updateKey(GRANT, AGENT, limits), [d.updateGrantKey(OWNER, GRANT, AGENT, limits)]],
        ['revoke key', (o) => o.revokeKey(GRANT, AGENT), [d.revokeGrantKey(OWNER, GRANT, AGENT)]],
        ['delete key', (o) => o.deleteKey(GRANT, AGENT), [d.deleteGrantKey(OWNER, GRANT, AGENT)], idle],
    ])('sends %s', async (_name, call, want, edit) => {
        edit?.()
        expectSent(await call(o), want)
    })

    // A transaction has a size limit, and as many keys as close puts in one must
    // stay under it.
    it('closes a grant with fifteen keys in one transaction', async () => {
        idle()
        const first = c.state.accounts.get(d.grantKey(GRANT, AGENT))!
        for (let i = 1; i < GRANT_CLOSE_KEYS; i++) {
            const agent = encodeBase58(new Uint8Array(32).fill(i))
            const data = first.data.slice()
            data.set(publicKeyBytes(agent), GRANT_KEY_GRANT_OFFSET + 32)
            c.state.accounts.set(d.grantKey(GRANT, agent), { ...first, data })
        }
        const agents = (await o.grant(GRANT)).keys.map((k) => k.agent)
        expect(agents).toHaveLength(15)
        expectSent(await o.close(GRANT), [...agents.map((a) => d.deleteGrantKey(OWNER, GRANT, a)), ownUsdc, d.closeGrant(OWNER, GRANT)])
    })

    // A ticket opened since the grant was read stops a close, or a key's
    // deletion, in the preflight, or, when that didn't see it yet, once landed.
    const deletions: [string, () => Promise<string>][] = [
        ['close', () => o.close(GRANT)],
        ["key's deletion", () => o.deleteKey(GRANT, AGENT)],
    ]
    it.each(
        deletions.flatMap(([name, call]) => [
            { name, call, code: ERR_GRANT_HAS_OPEN_TICKETS, tickets: true },
            { name, call, code: ERR_KEY_HAS_OPEN_TICKETS, tickets: true },
            { name, call, code: ERR_PAST_DEADLINE, tickets: false },
        ]),
    )('reads a $name that failed with $code', async ({ call, code, tickets }) => {
        idle()
        const txErr = { InstructionError: [1, { Custom: code }] }
        const preflight = new SolanaRpcError('sendTransaction', CODE_PREFLIGHT_FAILURE, 'm', { err: txErr })
        c.state.sendErr = preflight
        const refused = await call().catch((e: unknown) => e as Error)
        expect(refused).toBeInstanceOf(Error)
        expect(refused instanceof GrantHasTicketsError).toBe(tickets)
        expect(refused).not.toBeInstanceOf(GrantCallSentError)
        if (tickets) expect(((refused as Error).cause as Error).cause).toBe(preflight)

        c.state.sendErr = undefined
        c.state.sent = []
        c.state.landed = txErr
        const failed = await call().catch((e: unknown) => e as Error)
        expect(failed instanceof GrantHasTicketsError).toBe(tickets)
        // The transaction that failed is still named.
        const sent = tickets ? (failed as Error).cause : failed
        expect(sent).toBeInstanceOf(GrantCallSentError)
        expect((sent as GrantCallSentError).txid).toBe(encodeBase58(c.state.sent[0]!.signatures[0]!))
    })

    it('refuses the zero address as an agent', async () => {
        await expect(o.addKey(GRANT, encodeBase58(new Uint8Array(32)), limits)).rejects.toThrow(/zero address/)
        expect(c.state.sent).toEqual([])
    })

    it('names a call that landed and failed', async () => {
        c.state.landed = { InstructionError: [0, { Custom: 6000 }] }
        const err = await o.revoke(GRANT).catch((e: unknown) => e as GrantCallSentError)
        expect(err).toBeInstanceOf(GrantCallSentError)
        expect((err as GrantCallSentError).txid).toBe(encodeBase58(c.state.sent[0]!.signatures[0]!))
    })

    // A send whose answer was lost may have made the grant, and a second create
    // would make another, so it is looked for by its signature. One the RPC
    // refused has none.
    const preflight = (err: string) => new SolanaRpcError('sendTransaction', CODE_PREFLIGHT_FAILURE, 'm', { err })
    it.each([
        ['reset', new Error('fetch failed')],
        ['sent again', preflight('AlreadyProcessed')],
    ])('looks for a create whose answer was lost: %s', async (_name, lost) => {
        c.state.sendErr = lost
        const sig = (i: number) => encodeBase58(c.state.sent[i]!.signatures[0]!)
        expect(await o.create(terms, both)).toEqual({ id: made, txid: sig(0) })
        expect(c.state.sent).toHaveLength(1)

        c.state.unseen = true
        const err = await o.create(terms, both).catch((e: unknown) => e as GrantCallSentError)
        expect(err).toBeInstanceOf(GrantCallSentError)
        expect((err as GrantCallSentError).message).toMatch(/may have been sent/)
        expect((err as GrantCallSentError).txid).toBe(sig(1))
    })
    it('names no transaction for a create the RPC refused', async () => {
        c.state.sendErr = preflight('InsufficientFundsForFee')
        const err = await o.create(terms, both).catch((e: unknown) => e)
        expect(err).toBeInstanceOf(Error)
        expect(err).not.toBeInstanceOf(GrantCallSentError)
    })

    // The grant's own ticket, ended by the owner once its deadline is past.
    it.each(['refundInactive', 'settleLapsed'] as const)("lists the grant's tickets and ends one by %s", async (verdict) => {
        if (verdict === 'settleLapsed') c.state.accounts.get(addressOf('ticket_from_grant'))!.data[9] = TICKET_PENDING_BY_OPERATOR
        const ticket = {
            id: base64.encode(TICKET.ticketId),
            grantId: GRANT,
            agent: AGENT,
            maxPrice: TICKET.maxPrice,
            deadline: ticketDeadline(TICKET),
        }
        nowMs = Number(ticket.deadline) * 1000 + 15_000
        expect(await o.tickets(GRANT)).toMatchObject([{ ...ticket, verdict: 'wait' }])
        nowMs += 1000
        const got = await o.tickets(GRANT)
        expect(got).toMatchObject([{ ...ticket, verdict }])
        const { operatorId, nodeId } = got[0]!
        const e = { submitter: OWNER, operatorId, nodeId, ticketId: TICKET.ticketId, rentPayer: GRANT, payer: AGENT, grant: GRANT }
        expectSent(await o.endTicket(got[0]!), [verdict === 'settleLapsed' ? d.settleLapsed(e) : d.refundInactive(e)])
    })
})
