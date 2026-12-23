/*
 * Copyright (c) 2026. TxnLab Inc.
 * SPDX-License-Identifier: Apache-2.0
 */

// Paying from a Solana spending grant, over the program's own grant, agent key
// and grant ticket: the read of it, the twin of go/solana/rpc grant_test.go,
// and the wallet, the twin of the Solana cases of go/zs grant_test.go.

import { readFileSync } from 'node:fs'

import * as ed25519 from '@noble/ed25519'
import { base64 } from '@scure/base'
import {
    TOKEN_PROGRAM_ID,
    type Transaction,
    compileMessage,
    encodeBase58,
    encodeMessage,
    parseTransaction,
    publicKeyBytes,
    verifySignatures,
} from '@txnlab/zs-proto/solana'
import {
    Deployment,
    type Ending,
    GRANT_SIZE,
    PROGRAM_ID,
    TICKET_SIZE,
    TOKEN_ACCOUNT_SIZE,
    TOKEN_FROZEN,
    TOKEN_INITIALIZED,
    decodeConfig,
    decodeGrantKey,
} from '@txnlab/zs-proto/solana/zsescrow'
import type { Ticket, UsageReceipt } from '@txnlab/zs-proto/ticket'
import { GRANTS_MIN_VERSION } from '@txnlab/zs-proto/wire'
import { beforeEach, describe, expect, it } from 'vitest'

import { solanaSigner } from '../src/accounts/solana.js'
import { settleArgsOf } from '../src/ack.js'
import { isAgentUnfunded } from '../src/grant.js'
import { type OpenHandle, ProtestReason } from '../src/parts.js'
import type { SolanaFeePayer, SolanaSigner } from '../src/ports.js'
import { solanaClaimFields } from '../src/solana/claim.js'
import { readSolanaGrant } from '../src/solana/grant.js'
import type { Account, SolanaRpc } from '../src/solana/rpc.js'
import { SolanaWallet } from '../src/solana/wallet.js'
import { testOperator } from './fixtures.js'

type Json = Record<string, any>

const readJson = (name: string) => JSON.parse(readFileSync(new URL(`../../testdata/${name}`, import.meta.url), 'utf8')) as Json
const signVectors = readJson('solana_sign_vectors.json')
const accountVectors = readJson('solana_account_vectors.json')
const txVectors = readJson('solana_tx_vectors.json')
const accountOf = (name: string): { address: string; data: Uint8Array } => {
    const a = accountVectors.accounts.find((x: Json) => x.name === name)
    return { address: a.address, data: base64.decode(a.data_base64) }
}

const MINT: string = signVectors.usdc_mint
const d = new Deployment(PROGRAM_ID, MINT)
const OFFER = signVectors.offers.find((o: Json) => o.name === 'open_from_grant')
const GRANT = accountOf('grant')
const KEY = accountOf('grant_key')
const AGENT = decodeGrantKey(KEY.data).agent
const GRANT_TICKET = accountOf('ticket_from_grant')
const CONFIG = accountOf('config_initialized').data
const BLOCKHASH = encodeBase58(new Uint8Array(32).fill(9))
const TICKET_ID = new Uint8Array(16).fill(0x70)

const rentOf = (size: number) => (128n + BigInt(size)) * 6_960n
const TOKEN_AMOUNT_OFFSET = 64
const TOKEN_STATE_OFFSET = 108

/** An SPL token account of mint held by owner. */
function tokenAccount(mint: string, owner: string, amount: bigint, state: number = TOKEN_INITIALIZED): Account {
    const data = new Uint8Array(TOKEN_ACCOUNT_SIZE)
    data.set(publicKeyBytes(mint))
    data.set(publicKeyBytes(owner), 32)
    new DataView(data.buffer).setBigUint64(TOKEN_AMOUNT_OFFSET, amount, true)
    data[TOKEN_STATE_OFFSET] = state
    return { lamports: 1n, owner: TOKEN_PROGRAM_ID, data, executable: false }
}

const owned = (data: Uint8Array, lamports = 1n): Account => ({ lamports, owner: PROGRAM_ID, data, executable: false })

/** A cluster holding the grant, the agent's key on it, its ticket and its USDC, where the agent holds lamports. */
function cluster(lamports: bigint, usdc = 1_000_000n) {
    const state = {
        accounts: new Map<string, Account | null>([
            [d.config(), owned(CONFIG)],
            [GRANT.address, owned(GRANT.data, rentOf(GRANT_SIZE))],
            [KEY.address, owned(KEY.data)],
            [GRANT_TICKET.address, owned(GRANT_TICKET.data)],
            [d.tokenAccount(GRANT.address), tokenAccount(MINT, GRANT.address, usdc)],
        ]),
        /** The account, or 'rent', whose read fails. */
        failing: '',
        lamports,
        reads: [] as string[],
        sent: [] as Transaction[],
    }
    const unused = () => {
        throw new Error('unused')
    }
    const rpc: SolanaRpc = {
        getMinimumBalanceForRentExemption: async (n) => {
            if (state.failing === 'rent') throw new Error('rpc is down')
            return rentOf(n)
        },
        getAccountInfo: async (k, o) => {
            expect(o?.commitment).toBe('confirmed')
            state.reads.push(k)
            if (k === state.failing) throw new Error('rpc is down')
            return state.accounts.get(k) ?? null
        },
        getBalance: async (k) => {
            expect(k).toBe(AGENT)
            return state.lamports
        },
        getLatestBlockhash: async () => ({ blockhash: BLOCKHASH, lastValidBlockHeight: 150n }),
        sendTransaction: async (raw) => {
            const tx = parseTransaction(raw)
            verifySignatures(tx)
            state.sent.push(tx)
            return encodeBase58(tx.signatures[0]!)
        },
        getSignatureStatuses: async () => [{ slot: 5n, confirmations: 1n, err: null, confirmationStatus: 'confirmed' }],
        getBlockHeight: async () => 0n,
        getProgramAccounts: unused,
        getGenesisHash: unused,
    }
    return { rpc, state }
}

describe('readSolanaGrant', () => {
    const read = (rpc: SolanaRpc, agent = AGENT) => readSolanaGrant(rpc, d, GRANT.address, agent, { commitment: 'confirmed' })

    // The balance is the grant's token account's, and the tickets it can still
    // pay rent for come from its lamports above its own rent.
    it('reads the balance and deposit from the accounts that hold them', async () => {
        const { rpc, state } = cluster(0n, 1_234_567n)
        state.accounts.set(GRANT.address, owned(GRANT.data, rentOf(GRANT_SIZE) + 3n * rentOf(TICKET_SIZE) - 1n))
        const got = await read(rpc)
        expect(got.grant).toMatchObject({ active: true, balance: 1_234_567n, freeSlots: 2n })
        expect(got.key).toMatchObject({ active: true })
        expect(got.key!.maxPerTicket).toBeGreaterThan(0n)
    })

    // The token program refuses to debit each of these.
    it.each([
        ['frozen', tokenAccount(MINT, GRANT.address, 9n, TOKEN_FROZEN)],
        ['another mint', tokenAccount(AGENT, GRANT.address, 9n)],
        ['another owner', tokenAccount(MINT, AGENT, 9n)],
        ['not a token account', { ...tokenAccount(MINT, GRANT.address, 9n), owner: PROGRAM_ID }],
        ['none', null],
    ] as [string, Account | null][])('has nothing to spend from a token account that is %s', async (_name, acct) => {
        const { rpc, state } = cluster(0n)
        state.accounts.set(d.tokenAccount(GRANT.address), acct)
        expect((await read(rpc)).grant!.balance).toBe(0n)
    })

    it('backs no ticket below its own rent', async () => {
        const { rpc, state } = cluster(0n)
        state.accounts.set(GRANT.address, owned(GRANT.data, rentOf(GRANT_SIZE) - 1n))
        expect((await read(rpc)).grant!.freeSlots).toBe(0n)
    })

    // A record that isn't on chain is null, and so is an address someone only
    // sent lamports to.
    it('reads a missing record as null', async () => {
        const { rpc, state } = cluster(0n)
        const other = await read(rpc, d.config())
        expect(other.grant).not.toBeNull()
        expect(other.key).toBeNull()
        state.accounts.set(GRANT.address, { lamports: 5n, owner: '11111111111111111111111111111111', data: new Uint8Array(), executable: false })
        const got = await read(rpc)
        expect(got.grant).toBeNull()
        expect(got.key).not.toBeNull()
    })

    it.each([
        ['grant', GRANT.address],
        ['key', KEY.address],
        ['token account', d.tokenAccount(GRANT.address)],
        ['rent', 'rent'],
    ])('passes on a failed read: %s', async (_name, failing) => {
        const { rpc, state } = cluster(0n)
        state.failing = failing
        await expect(read(rpc)).rejects.toThrow('rpc is down')
    })

    it.each([
        ['grant', GRANT.address],
        ['key', KEY.address],
    ])('refuses to decode a malformed %s', async (_name, address) => {
        const { rpc, state } = cluster(0n)
        state.accounts.set(address, owned(new Uint8Array([1, 2, 3])))
        await expect(read(rpc)).rejects.toThrow(/^solana rpc: /)
    })
})

const seed = new Uint8Array(32).fill(23) // the fixtures' grant_agent key
const publicKey = ed25519.getPublicKey(seed)

const ticket = {
    ticket_id: base64.encode(TICKET_ID),
    operator_id: 1,
    node_id: 1,
    max_price: 250_000,
    expires_at: 1_790_174_363,
} as Ticket
const op = testOperator({ id: 1, nodeId: 1, signingAddr: OFFER.spec.node_signing, protoVersion: GRANTS_MIN_VERSION })

const sponsorSeed = new Uint8Array(32).fill(0x5a)
const sponsorKey = ed25519.getPublicKey(sponsorSeed)
const SPONSOR = encodeBase58(sponsorKey)
const sponsor: SolanaFeePayer = solanaSigner({ seed: sponsorSeed, publicKey: sponsorKey, address: SPONSOR })

async function fixture(lamports: bigint, grant: string = GRANT.address, feePayer?: SolanaFeePayer) {
    const c = cluster(lamports)
    const inner = solanaSigner({ seed, publicKey, address: AGENT })
    const signer: SolanaSigner & { asked: number } = {
        ...inner,
        asked: 0,
        signTransactionMessage: (address, message) => (signer.asked++, inner.signTransactionMessage(address, message)),
    }
    const wallet = await SolanaWallet.create({
        rpc: c.rpc,
        deployment: d,
        signer,
        grant,
        feePayer,
        confirm: { pollMs: 1, heightCheckMs: 1 },
        clock: () => 1_790_000_000_000,
    })
    const handle = (): OpenHandle =>
        wallet.handleFor({
            appCallTxId: '',
            groupId: '',
            ticketId: ticket.ticket_id,
            operator: op,
            maxPrice: ticket.max_price,
            openFeesMicroalgos: 0,
            signedGroup: new Uint8Array(),
        })
    return { ...c, signer, wallet, handle }
}

describe('SolanaWallet on a spending grant', () => {
    let ending: Ending
    beforeEach(() => {
        ending = {
            submitter: AGENT,
            operatorId: 1n,
            nodeId: 1n,
            ticketId: TICKET_ID,
            rentPayer: GRANT.address,
            payer: AGENT,
            grant: GRANT.address,
        }
    })

    it("is over the fixtures' own agent, grant and ticket", () => {
        expect(encodeBase58(publicKey)).toBe(AGENT)
        expect(OFFER.spec).toMatchObject({ payer: AGENT, grant: GRANT.address })
        expect(KEY.address).toBe(d.grantKey(GRANT.address, AGENT))
        expect(GRANT_TICKET.address).toBe(d.ticket(d.node(1n, 1n), TICKET_ID))
    })

    // An agent that holds nothing signs the program's own grant open, byte for
    // byte, and puts no deposit up for it.
    it("signs the grant's offer, holding nothing", async () => {
        const f = await fixture(0n)
        expect(f.wallet.grantId()).toBe(GRANT.address)
        const h = await f.wallet.openForNode(ticket, op, OFFER.offer_base64)
        expect(h.openGroup).toBe(OFFER.wire_base64)
        expect(f.state.sent).toEqual([])
        expect(f.signer.asked).toBe(1)
    })

    // One from another grant this key is on, or from a grant to a wallet that
    // pays for itself, would have the node choose whose money to spend.
    it("refuses another grant's offer unsigned", async () => {
        const f = await fixture(0n, d.config())
        await expect(f.wallet.openForNode(ticket, op, OFFER.offer_base64)).rejects.toThrow()
        expect(f.signer.asked).toBe(0)
    })

    it('reads the grant and its own key', async () => {
        const f = await fixture(0n)
        const got = await f.wallet.readGrant()
        expect(got.grant).toMatchObject({ active: true, balance: 1_000_000n })
        expect(got.key).not.toBeNull()
    })

    // An agent that has lamports ends a grant's ticket as the program does: the
    // refund and the rent to the grant, the agent's key named after them, and
    // the treasury's account only when the grant's own can't take the refund.
    it.each([false, true])("ends the grant's ticket, forfeiting the refund: %s", async (forfeit) => {
        const f = await fixture(1_000_000n)
        if (forfeit) {
            f.state.accounts.set(d.tokenAccount(GRANT.address), null)
            ending = { ...ending, treasury: decodeConfig(CONFIG).treasury, fallback: 'writable' }
        }
        await f.handle().refundInactive()
        await f.handle().settleLapsed()
        const want = [d.refundInactive(ending), d.settleLapsed(ending)].map((i) => encodeMessage(compileMessage(AGENT, BLOCKHASH, [i], 'legacy')))
        expect(f.state.sent.map((tx) => encodeMessage(tx.message))).toEqual(want)
    })

    // The fee payer takes the transaction's first signature and the agent the
    // next, over the instructions the agent alone would have sent; the cluster
    // checks both. Go's TestSolanaHandle_FeePayerPaysForAnUnfundedAgent.
    it("sends an unfunded agent's calls with a fee payer", async () => {
        const f = await fixture(0n, GRANT.address, sponsor)
        const h = f.handle()
        const receipt = { ...txVectors.transactions.find((x: Json) => x.name === 'protest').receipt_value, ticket_id: ticket.ticket_id } as UsageReceipt
        await h.refundInactive()
        await h.settleLapsed()
        const ack = await h.ackSettle(receipt, '')
        const protest = await h.protest(receipt, ProtestReason.bodyHash)
        expect(f.state.sent).toHaveLength(4)
        for (const tx of f.state.sent) {
            expect(tx.signatures).toHaveLength(2)
            expect(tx.message.accountKeys.slice(0, 2)).toEqual([SPONSOR, AGENT])
        }
        const want = [d.refundInactive(ending), d.settleLapsed(ending), d.ack(ending, solanaClaimFields(settleArgsOf(receipt)))].map((i) =>
            encodeMessage(compileMessage(SPONSOR, BLOCKHASH, [i], 'legacy')),
        )
        expect(f.state.sent.slice(0, 3).map((tx) => encodeMessage(tx.message))).toEqual(want)
        const ids = f.state.sent.map((tx) => encodeBase58(tx.signatures[0]!))
        expect(ack).toMatchObject({ txid: ids[2], feeMicroalgos: 0 })
        expect(protest).toEqual({ txId: ids[3], feeMicroalgos: 0 })
    })

    it('sends nothing the fee payer refuses to sign', async () => {
        const f = await fixture(0n, GRANT.address, { address: SPONSOR, signTransactionMessage: () => Promise.reject(new Error('over budget')) })
        const err = await f.handle().refundInactive().catch((e: unknown) => e)
        expect(String(err)).toContain('over budget')
        expect(isAgentUnfunded(err)).toBe(false)
        expect(f.state.sent).toEqual([])
    })

    // The grant's own account pays and takes the refunds, and the rent would
    // come from a key that holds nothing.
    it('creates no USDC account for the agent', async () => {
        const f = await fixture(1_000_000n, GRANT.address, sponsor)
        expect(await f.wallet.ensureUsdcAccount()).toBe('')
        expect(f.state.sent).toEqual([])
    })

    it('sends nothing with nothing to pay a fee', async () => {
        const f = await fixture(0n)
        const h = f.handle()
        const receipt = { ...txVectors.transactions.find((x: Json) => x.name === 'protest').receipt_value, ticket_id: ticket.ticket_id } as UsageReceipt
        const calls: [string, () => Promise<unknown>][] = [
            // The ack reports its failure rather than reject.
            ['ack', async () => (await h.ackSettle(receipt, '')).err],
            ['refund', () => h.refundInactive()],
            ['lapse', () => h.settleLapsed()],
            ['protest', () => h.protest(receipt, ProtestReason.bodyHash)],
        ]
        for (const [name, call] of calls) expect(isAgentUnfunded(await call().catch((e: unknown) => e)), name).toBe(true)
        expect(f.state.sent).toEqual([])
        expect(f.signer.asked).toBe(0)
    })
})
