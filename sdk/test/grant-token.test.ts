/*
 * Copyright (c) 2026. TxnLab Inc.
 * SPDX-License-Identifier: Apache-2.0
 */

// Replays testdata/grant_token_vectors.json, which go/zs grant_token_test.go
// generates, and tests the config built from a token with that file's rows.

import { readFileSync, readdirSync } from 'node:fs'
import http from 'node:http'
import type { AddressInfo } from 'node:net'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { inspect } from 'node:util'
import { verifyAsync } from '@noble/ed25519'
import { base64urlnopad } from '@scure/base'
import { publicKeyBytes } from '@txnlab/zs-proto/solana'
import algosdk from 'algosdk'
import { describe, expect, it } from 'vitest'

import { grantTokenNetwork, withGrantToken } from '../src/grant-token.js'
import { type Config, type Network, diagnose, looksLikeGrantToken, newGrantToken, parseGrantToken, resolveConfig, resolveNetwork, solanaDevnet, testnet } from '../src/index.js'

interface NetworkVector {
    /** '' for a config that names no rail. */
    rail: 'algorand' | 'solana' | ''
    network?: string
    algod_endpoint?: string
    escrow_app_id?: number
    rpc_endpoint?: string
    program?: string
}

const v = JSON.parse(readFileSync(new URL('../../testdata/grant_token_vectors.json', import.meta.url), 'utf8')) as {
    tokens: { name: string; token: string; network: string; escrow: string; grant_id: string; seed_hex: string; address: string }[]
    refused: { name: string; token: string; error: string }[]
    looks_like: { name: string; value: string; looks: boolean }[]
    networks: { name: string; token: string; configured: NetworkVector | null; want?: NetworkVector; error?: string }[]
    made: { name: string; network: NetworkVector; grant_id: string; public?: string; error?: string }[]
}

const networkOf = (n: NetworkVector): Network => ({
    ...(n.rail && { rail: n.rail }),
    ...(n.network !== undefined && { network: n.network as NonNullable<Network['network']> }),
    ...(n.algod_endpoint !== undefined && { algodEndpoint: n.algod_endpoint }),
    ...(n.escrow_app_id !== undefined && { escrowAppId: BigInt(n.escrow_app_id) }),
    ...(n.rpc_endpoint !== undefined && { rpcEndpoint: n.rpc_endpoint }),
    ...(n.program !== undefined && { program: n.program }),
})

const vectorOf = (n: Network): NetworkVector => ({
    rail: n.rail ?? 'algorand',
    ...(n.network && { network: n.network }),
    ...(n.algodEndpoint && { algod_endpoint: n.algodEndpoint }),
    ...(n.escrowAppId && { escrow_app_id: Number(n.escrowAppId) }),
    ...(n.rpcEndpoint && { rpc_endpoint: n.rpcEndpoint }),
    ...(n.program && { program: n.program }),
})

const refusal = (f: () => unknown): string => {
    try {
        f()
    } catch (err) {
        return (err as Error).message
    }
    return 'nothing refused'
}

const token = (name: string) => v.tokens.find((t) => t.name === name)!

describe('grant_token_vectors.json', () => {
    it.each(v.tokens)('reads $name', (t) => {
        const got = parseGrantToken(t.token)
        expect({ ...got, seed: Buffer.from(got.seed).toString('hex') }).toEqual({
            rail: t.network.startsWith('solana-') ? 'solana' : 'algorand',
            network: t.network,
            escrow: t.escrow,
            grantId: t.grant_id,
            seed: t.seed_hex,
            address: t.address,
        })
    })

    it.each(v.refused)('refuses $name', (r) => {
        expect(refusal(() => parseGrantToken(r.token))).toBe(r.error)
    })

    it.each(v.looks_like)('looks like one: $name', (c) => {
        expect(looksLikeGrantToken(c.value)).toBe(c.looks)
    })

    it.each(v.networks)('on $name', (c) => {
        const t = parseGrantToken(c.token)
        const n = c.configured === null ? undefined : networkOf(c.configured)
        if (c.error !== undefined) {
            expect(refusal(() => grantTokenNetwork(t, n))).toBe(c.error)
            return
        }
        const got = grantTokenNetwork(t, n)
        expect(vectorOf(got)).toEqual(c.want)
        expect(() => resolveNetwork(got)).not.toThrow()
    })

    it.each(v.made)('makes one for $name', (m) => {
        if (m.error !== undefined) {
            expect(refusal(() => newGrantToken(networkOf(m.network), m.grant_id))).toBe(m.error)
            return
        }
        const { token, agent } = newGrantToken(networkOf(m.network), m.grant_id)
        expect(token.slice(0, -43)).toBe(m.public)
        expect(parseGrantToken(token).address).toBe(agent)
    })

    // An owner that derives its agents' keys hands the same token out again. The
    // caller's array stays its own: wiping it leaves the token as it was.
    it('makes the same one again from its seed', () => {
        const seed = new Uint8Array(32).map((_, i) => 200 - i)
        const made = newGrantToken(testnet(), '42', seed)
        expect(made.token.endsWith(`:42:${base64urlnopad.encode(seed)}`)).toBe(true)
        expect(newGrantToken(testnet(), '42', seed)).toEqual(made)
        expect(newGrantToken(testnet(), '43', seed).agent).toBe(made.agent)
        expect(parseGrantToken(made.token).address).toBe(made.agent)
        for (const n of [0, 31, 33, 64]) expect(refusal(() => newGrantToken(testnet(), '42', new Uint8Array(n)))).toContain('32 bytes')
    })

    it('holds a case of each', () => {
        for (const cases of [v.tokens, v.refused, v.looks_like, v.networks, v.made]) expect(cases.length).toBeGreaterThan(5)
    })
})

/** Every way a host logs a value, the numbers a byte array prints as included. */
const printed = (x: unknown): string =>
    [
        inspect(x, { depth: 20 }),
        JSON.stringify(x, (_k, y: unknown) => (typeof y === 'bigint' ? String(y) : y)),
        inspect(Object.assign({}, x)),
    ].join('\n')

const expectNoSecret = (text: string, secret: string) => {
    const seed = base64urlnopad.decode(secret)
    expect(text).not.toContain(secret.slice(0, 12))
    // As inspect spells the bytes, in decimal and in hex, and as JSON does.
    expect(text).not.toContain([...seed.slice(0, 4)].join(', '))
    expect(text).not.toContain([...seed.slice(0, 4)].map((b, i) => `"${i}":${b}`).join(','))
    expect(text).not.toContain(Buffer.from(seed.slice(0, 4)).toString('hex'))
}

describe('a grant token', () => {
    it('prints no secret', () => {
        for (const t of v.tokens) {
            const got = parseGrantToken(t.token)
            const text = printed(got) + printed({ nested: got })
            expect(text).toContain(got.address)
            expectNoSecret(text, t.token.trim().slice(-43))
        }
    })

    // Every refusal of a grant id or an address quotes it, and a host logs that.
    it('is refused in the wrong field without being quoted', async () => {
        const signBytes = async () => new Uint8Array()
        const signer = { address: 'PAYER', signBytes, signTransactions: async () => [] }
        const solanaSigner = { address: 'Vote111111111111111111111111111111111111111', signBytes, signTransactionMessage: signBytes }
        const mainnet = token('mainnet').token
        const secret = mainnet.slice(-43) // each row's
        for (const wrong of [mainnet, `\n${token('solana devnet').token}`, `zsg2${mainnet.slice(4)}`, `"${mainnet}"`, `ZSG1${mainnet.slice(4)}`]) {
            expect(wrong).toContain(secret)
            const said = [
                refusal(() => resolveConfig({ signer, grantId: wrong })),
                refusal(() => resolveConfig({ solanaSigner, network: solanaDevnet(), grantId: wrong })),
            ]
            for (const c of [{}, { network: solanaDevnet() }, { grantToken: token('mainnet').token }]) {
                said.push(await diagnose(c, wrong).then(() => 'nothing refused', (e: Error) => e.message))
            }
            for (const s of said) {
                expect(s).toContain('holds a whole grant token')
                expectNoSecret(s, secret)
            }
        }
    })
})

// noble's sync half throws until it is handed a SHA-512. A bundler drops a
// module whose exports aren't used, and what it sets up with it, so each file
// that uses that half has to hand it one itself.
it('each user of the sync ed25519 half sets its hash', () => {
    const src = fileURLToPath(new URL('../src', import.meta.url))
    const users = readdirSync(src, { recursive: true, encoding: 'utf8' })
        .filter((f) => f.endsWith('.ts'))
        .filter((f) => /ed25519\.(sign|getPublicKey|verify)\(/.test(readFileSync(join(src, f), 'utf8')))
    expect(users).toContain('grant-token.ts')
    for (const f of users) expect(readFileSync(join(src, f), 'utf8'), f).toContain('ed25519.etc.sha512Sync ??=')
})

describe('Config.grantToken', () => {
    const TOKEN = token('mainnet').token

    it.each([
        ['algorand', testnet(), '42'],
        ['solana', solanaDevnet(), '7Rr8NZgsbqYWkKeJPQ5sPC8gBfstLGxZmEw5ePDYTSaN'],
    ])('is the grant, the network and a key of its own on %s', async (_rail, network, id) => {
        const a = newGrantToken(network, id)
        expect(newGrantToken(network, id).token).not.toBe(a.token)

        const cfg = resolveConfig({ grantToken: a.token })
        expect(cfg).toMatchObject({ grantId: id, network: { network: network.network }, payerSigner: { address: a.agent } })
        expectNoSecret(printed(cfg), a.token.slice(-43))

        const msg = new TextEncoder().encode('x')
        const key = network.rail === 'solana' ? publicKeyBytes(a.agent) : algosdk.decodeAddress(a.agent).publicKey
        expect(await verifyAsync(await cfg.payerSigner.signBytes(a.agent, msg), msg, key)).toBe(true)
        await expect(cfg.payerSigner.signBytes(token('mainnet').address, msg)).rejects.toThrow()
        if (network.rail === 'solana') {
            expect(await verifyAsync(await cfg.solanaSigner!.signTransactionMessage(a.agent, msg), msg, key)).toBe(true)
        }
    })

    it.each<[string, Partial<Config>, string]>([
        ['a grant id', { grantId: '42' }, 'leave grantId, signer and solanaSigner unset'],
        ['a signer', { signer: { address: 'PAYER', signBytes: async () => new Uint8Array(), signTransactions: async () => [] } }, 'leave grantId, signer and solanaSigner unset'],
        ['a solana signer', { solanaSigner: { address: 'P', signBytes: async () => new Uint8Array(), signTransactionMessage: async () => new Uint8Array() } }, 'leave grantId, signer and solanaSigner unset'],
        ['another network', { network: testnet() }, 'the grant token is for mainnet, and Network names testnet'],
    ])('refuses %s beside it', (_name, extra, want) => {
        expect(refusal(() => resolveConfig({ ...extra, grantToken: TOKEN }))).toContain(want)
    })

    it('says what is wrong with a cut token', () => {
        expect(refusal(() => resolveConfig({ grantToken: 'zsg1:mainnet' }))).toBe(
            'grantToken: the grant token is incomplete: copy all of it, from zsg1 to the end',
        )
    })

    // An empty one is most often an unset variable, on a host that has a signer.
    it('leaves a config without one alone', () => {
        for (const c of [{ grantId: '7' }, { grantId: '7', grantToken: '' }] satisfies Config[]) {
            expect(withGrantToken(c)).toBe(c)
        }
    })

    // What Go's types can't tell from unset.
    it('takes an empty setting beside it as unset', () => {
        const cfg = resolveConfig({ grantToken: TOKEN, grantId: '', network: { network: 'mainnet', escrowAppId: 0n } })
        expect(cfg).toMatchObject({ grantId: '42', network: { escrowAppId: 3628061142n } })
    })

    it('reads an algod token as naming the Algorand rail', () => {
        expect(refusal(() => resolveConfig({ grantToken: token('solana devnet').token, network: { algodToken: 'x' } }))).toBe(
            'the grant token is for solana-devnet, and Network is on algorand',
        )
    })

    // The doctor needs no address beside a token, and refuses one that is
    // another key's.
    it('is what the doctor checks', async () => {
        const algod = http.createServer((_req, res) => res.writeHead(403).end())
        await new Promise<void>((resolve) => algod.listen(0, '127.0.0.1', resolve))
        try {
            const network = { algodEndpoint: `http://127.0.0.1:${(algod.address() as AddressInfo).port}` }
            const c = { grantToken: TOKEN, disableTee: true, network }
            // It takes no signer, so one left in the config is no conflict.
            const signBytes = async () => new Uint8Array()
            const withSigner = { ...c, solanaSigner: { address: 'P', signBytes, signTransactionMessage: signBytes } }
            for (const [config, address] of [[c, ''], [c, token('mainnet').address], [withSigner, '']] as const) {
                expect((await diagnose(config, address)).address).toBe(token('mainnet').address)
            }
            await expect(diagnose(c, 'A7NMWS3NT3IUDMLVO26ULGXGIIOUQ3ND2TXSER6EBGRZNOBOUIQXHIBGDE')).rejects.toThrow("is not the grant token's")
        } finally {
            algod.closeAllConnections()
            algod.close()
        }
    })
})
