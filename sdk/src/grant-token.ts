/*
 * Copyright (c) 2026. TxnLab Inc.
 * SPDX-License-Identifier: Apache-2.0
 */

// All an agent needs to spend from a grant, as the one string its owner hands
// over (SPEC.md § 3a "The grant token"):
//
//	zsg1:<network>:<escrow>:<grant>:<secret>
//
// The twin of proto/go/zs/grant_token.go, pinned by
// testdata/grant_token_vectors.json.

import * as ed25519 from '@noble/ed25519'
import { sha512 } from '@noble/hashes/sha2.js'
import { base64urlnopad } from '@scure/base'
import { encodeBase58, publicKeyBytes } from '@txnlab/zs-proto/solana'
import algosdk from 'algosdk'

import { algosdkSigner } from './accounts/algosdk.js'
import type { Config } from './config.js'
import { configError } from './errors.js'
import { checkGrantId } from './grant.js'
import { type Network, type NetworkName, type Rail, type SolanaClusterName, networkNames, resolveNetwork, solanaClusterNames } from './network.js'
import { type Signer, SignerAddressError, type SolanaSigner } from './ports.js'

// As accounts/algosdk does, whose module a bundler drops from a page that only
// makes or reads a token.
ed25519.etc.sha512Sync ??= (...m) => sha512(ed25519.etc.concatBytes(...m))

const PREFIX = 'zsg1:'
/** What a token of any kind starts with. */
const KIND = /^zsg[0-9]+:/
/**
 * One anywhere and in any case, since an env file can leave quotes around it. No
 * grant id or address holds a colon.
 */
const ANYWHERE = /[Zz][Ss][Gg][0-9]+:/
/** A token's network when its owner reaches the chain by an endpoint alone, so the agent has to be given one too. */
const CUSTOM = 'custom'
const SOLANA_PREFIX = 'solana-'
const SEED_BYTES = 32
const MAX_UINT64 = (1n << 64n) - 1n

/** What a grant token says, but for its secret. */
interface Public {
    rail: Rail
    /** mainnet, testnet, localnet, solana-devnet, solana-localnet, custom or solana-custom. */
    network: string
    /** The app id, or the zs_escrow program's address. */
    escrow: string
    /** As Config.grantId. */
    grantId: string
}

/** A grant token, read. */
export interface GrantToken extends Public {
    /**
     * The agent key's, and the token's secret. Not enumerable, so that logging
     * a token or turning it into JSON leaves it out, as a copy made by spreading does.
     */
    readonly seed: Uint8Array
    /** The agent key's address, which the grant's owner lists on the grant. */
    address: string
}

/** A new grant token: the string for the agent, and the address its owner lists on the grant (GrantOwner.addKey). */
export interface NewGrantToken {
    token: string
    agent: string
}

/**
 * newGrantToken makes a new agent key for grant grantId on network. Nothing
 * else holds the key, so keep or hand over the token before listing the agent.
 * Go's NewGrantToken.
 *
 * With seed, the key is that Ed25519 seed's, for an owner that derives its
 * agents' keys and can so hand the same token out again. Go has no such owner.
 */
export function newGrantToken(network: Network, grantId: string, seed: Uint8Array = ed25519.utils.randomPrivateKey()): NewGrantToken {
    const d = resolveNetwork(network)
    // The chain the owner reaches, and only failing that the label, which
    // follows the app id.
    const p: Public =
        d.rail === 'solana'
            ? { rail: 'solana', network: SOLANA_PREFIX + d.label, escrow: d.program, grantId }
            : { rail: 'algorand', network: d.network || d.label, escrow: String(d.escrowAppId), grantId }
    checkPublic(p)
    if (seed.length !== SEED_BYTES) throw new Error(`an agent key's seed is ${SEED_BYTES} bytes, not ${seed.length}`)
    return { token: publicPart(p) + base64urlnopad.encode(seed), agent: addressOf(p.rail, seed) }
}

/**
 * parseGrantToken reads a grant token, with any white space a paste left around
 * it. No error quotes it. Go's ParseGrantToken.
 */
export function parseGrantToken(s: string): GrantToken {
    s = s.replace(/^[ \t\r\n]+|[ \t\r\n]+$/g, '')
    if (!s.startsWith(PREFIX)) {
        if (KIND.test(s)) throw new Error('this grant token is of a newer kind than this version reads')
        throw new Error(`not a grant token, which starts with ${PREFIX}`)
    }
    const f = s.slice(PREFIX.length).split(':')
    if (f.length !== 4) throw new Error('the grant token is incomplete: copy all of it, from zsg1 to the end')
    const [network, escrow, grantId, secret] = f as [string, string, string, string]
    const p: Public = { rail: network.startsWith(SOLANA_PREFIX) ? 'solana' : 'algorand', network, escrow, grantId }
    checkPublic(p)
    let seed: Uint8Array | undefined
    try {
        seed = base64urlnopad.decode(secret)
    } catch {
        // Refused below, without the decoder's words, which quote the secret.
    }
    if (seed?.length !== SEED_BYTES) {
        throw new Error("the grant token's secret is cut short or altered: copy all of it, to the end")
    }
    return Object.defineProperty({ ...p, address: addressOf(p.rail, seed) }, 'seed', { value: seed }) as GrantToken
}

/**
 * looksLikeGrantToken is whether s holds a grant token, whole or mangled, so that
 * a host can refuse it where it doesn't belong without quoting it. Go's
 * LooksLikeGrantToken.
 */
export const looksLikeGrantToken = (s: string): boolean => ANYWHERE.test(s)

/**
 * refuseMisplacedToken refuses a token put in field, whose own refusal would
 * quote it. Any other value passes. Go's misplacedGrantToken.
 */
export function refuseMisplacedToken(field: string, value: string): void {
    if (looksLikeGrantToken(value)) {
        throw configError(`${field} holds a whole grant token, which is a secret: set it as grantToken instead`)
    }
}

/** The three public fields. Each has one spelling, so two tokens for one key are the same string. */
function checkPublic(p: Public): void {
    if (networkNamed(p.network) === undefined && !isCustom(p)) {
        // Quoted only when it can't be some other part of a mangled token.
        if (/^[0-9A-Za-z-]{1,32}$/.test(p.network)) {
            throw new Error(`the grant token names a network this version doesn't know: ${p.network}`)
        }
        throw new Error('the grant token names no network')
    }
    if (p.rail === 'solana') {
        if (!isPublicKey(p.escrow)) throw new Error('the grant token names no escrow program')
    } else if (!/^[1-9][0-9]{0,19}$/.test(p.escrow) || BigInt(p.escrow) > MAX_UINT64) {
        throw new Error('the grant token names no escrow app')
    }
    try {
        checkGrantId(p.rail, p.grantId)
    } catch {
        throw new Error('the grant token names no grant')
    }
}

function isPublicKey(s: string): boolean {
    try {
        return publicKeyBytes(s).some((b) => b !== 0)
    } catch {
        return false
    }
}

const isCustom = (p: Public): boolean => p.network === CUSTOM || p.network === SOLANA_PREFIX + CUSTOM

const publicPart = (p: Public): string => `${PREFIX}${p.network}:${p.escrow}:${p.grantId}:`

/** The preset a token's network names. Go's NetworkNamed. */
function networkNamed(name: string): Network | undefined {
    if ((networkNames as readonly string[]).includes(name)) return { network: name as NetworkName }
    const cluster = name.startsWith(SOLANA_PREFIX) ? name.slice(SOLANA_PREFIX.length) : ''
    if ((solanaClusterNames as readonly string[]).includes(cluster)) return { rail: 'solana', network: cluster as SolanaClusterName }
    return undefined
}

function addressOf(rail: Rail, seed: Uint8Array): string {
    return rail === 'solana' ? encodeBase58(ed25519.getPublicKey(seed)) : algorandAccount(seed).addr.toString()
}

function algorandAccount(seed: Uint8Array): algosdk.Account {
    const publicKey = ed25519.getPublicKey(seed)
    const sk = new Uint8Array(2 * SEED_BYTES)
    sk.set(seed)
    sk.set(publicKey, SEED_BYTES)
    return { addr: new algosdk.Address(publicKey), sk }
}

/** As accounts/solana's solanaSigner, whose module needs the optional BIP-39 peer and so can't be imported here. */
function solanaSeedSigner(address: string, seed: Uint8Array): SolanaSigner {
    const sign = async (addr: string, msg: Uint8Array) => {
        if (addr !== address) throw new SignerAddressError(address, addr)
        return ed25519.sign(msg, seed)
    }
    return { address, signBytes: sign, signTransactionMessage: sign }
}

/**
 * grantTokenNetwork is n with the token's network and escrow filled in where n
 * leaves them unset, so an absent n becomes the token's and an endpoint alone is
 * taken to serve the token's network. It refuses an n that names another
 * network or escrow: the key is on no grant there. Go's GrantToken.On.
 */
export function grantTokenNetwork(t: Omit<GrantToken, 'seed' | 'address'>, n: Network = {}): Network {
    const rail = n.rail ?? (n.algodEndpoint || n.algodToken || n.escrowAppId ? 'algorand' : t.rail)
    if (rail !== t.rail) {
        throw configError(`the grant token is for ${t.network}, and Network is on ${rail}`)
    }
    let name = n.network?.toLowerCase() ?? ''
    const endpoint = (rail === 'solana' ? n.rpcEndpoint : n.algodEndpoint) ?? ''
    const want = rail === 'solana' ? t.network.slice(SOLANA_PREFIX.length) : t.network
    if (isCustom(t)) {
        if (name === '' && endpoint === '') {
            throw configError("the grant token's network has no name here: set Network to its endpoint, which the grant's owner has")
        }
    } else if (name === '') {
        name = want
    } else if (name !== want) {
        throw configError(`the grant token is for ${t.network}, and Network names ${name}`)
    }
    const named = String((rail === 'solana' ? n.program : n.escrowAppId || '') ?? '')
    if (named !== '' && named !== t.escrow) {
        throw configError(`the grant token is for escrow ${t.escrow}, and Network names ${named}`)
    }
    const out: Network = { ...n }
    if (name !== '') out.network = name as NetworkName | SolanaClusterName
    if (rail === 'solana') return { ...out, rail, program: t.escrow }
    return { ...out, escrowAppId: BigInt(t.escrow) }
}

/**
 * withGrantToken is c with grantToken read into the settings it stands for, and
 * no longer holding it. Go's Config.withGrantToken.
 */
export function withGrantToken(c: Config): Config {
    if (!c.grantToken) return c
    if (c.grantId || c.signer !== undefined || c.solanaSigner !== undefined) {
        throw configError("grantToken holds the grant and the agent's key: leave grantId, signer and solanaSigner unset")
    }
    let t: GrantToken
    try {
        t = parseGrantToken(c.grantToken)
    } catch (err) {
        throw configError(`grantToken: ${(err as Error).message}`)
    }
    const signer: { signer: Signer } | { solanaSigner: SolanaSigner } =
        t.rail === 'solana' ? { solanaSigner: solanaSeedSigner(t.address, t.seed) } : { signer: algosdkSigner(algorandAccount(t.seed)) }
    return { ...c, grantToken: undefined, grantId: t.grantId, network: grantTokenNetwork(t, c.network), ...signer }
}
