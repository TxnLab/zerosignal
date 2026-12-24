/*
 * Copyright (c) 2026. TxnLab Inc.
 * SPDX-License-Identifier: Apache-2.0
 */

// The ports: everything the SDK needs from its host, passed in through Config
// rather than reached for. The SDK reads no environment and no global
// singleton, so the same code runs in a browser tab, a worker and Node.

import type { TransactionSigner } from 'algosdk'
import type { TransactionSigner as SolanaTransactionSigner } from '@txnlab/zs-proto/solana'
import type { BytesSigner } from '@txnlab/zs-proto/ticket'

/**
 * PayerSigner is the half of the payer's key every rail uses: its address and
 * raw Ed25519 over bytes, which signs the reserve request.
 *
 * `signBytes` is raw Ed25519 over the bytes given: the SDK hands it a 32-byte
 * sha256 digest of a domain-tagged canonical body. It is NOT go-algorand-sdk's
 * `SignBytes` (which prepends "MX") and not ARC-1 `signData`; a wallet whose
 * sign-bytes flow tags or prefixes the message cannot implement it.
 */
export interface PayerSigner extends BytesSigner {
    readonly address: string
}

/**
 * Signer holds the payer's key, for one address, on the Algorand rail: the
 * PayerSigner half, plus `signTransactions`, which signs Algorand
 * transactions (escrow open, settle, refund) with algosdk's TransactionSigner
 * contract. Another rail pairs PayerSigner with its own transaction half.
 */
export interface Signer extends PayerSigner {
    signTransactions: TransactionSigner
}

/**
 * SolanaSigner holds the payer's key, for one base58 address, on the Solana
 * rail: the PayerSigner half, plus `signTransactionMessage`, raw Ed25519 over
 * a transaction's message bytes, which `signTransactionWith` puts in the
 * payer's slot. Nothing on that path needs the key: a host whose custody signs
 * in a worker forwards both methods there (`solanaSigner` is the in-memory
 * one). Like `signTransactions`, it signs any message it is handed:
 * a node's offer or a relayer's ack reaches it only through
 * `@txnlab/zs-proto/solana/zsescrow`'s `completeOpenOffer` /
 * `completeRelayedAck`, which verify it first, and the payer's own
 * transactions through `signTransactionWith`. It is not wallet-standard
 * `signMessage`, which is for off-chain messages.
 */
export interface SolanaSigner extends PayerSigner, SolanaTransactionSigner {}

/**
 * FeePayer is an account that pays the network fee of another account's
 * Algorand call, such as one a spending grant's agent sends while holding
 * nothing. Its payment of 0 to itself joins the call's group and carries the
 * fee of the whole group. `signTransactions` is handed the whole group and the
 * index of that payment alone, so one that lives elsewhere can check what it is
 * paying for. A Signer is one. Go's escrow.FeePayer.
 */
export interface FeePayer {
    readonly address: string
    signTransactions: TransactionSigner
}

/**
 * SolanaFeePayer is an account that pays for another key's Solana transaction:
 * it is the transaction's fee payer, and signs it beside that key.
 * `signTransactionMessage` is handed the whole message, so one that lives
 * elsewhere can check what it is paying for. A SolanaSigner is one. Go's
 * SolanaFeePayer.
 */
export interface SolanaFeePayer extends SolanaTransactionSigner {
    readonly address: string
}

/** Thrown when the SDK is asked to sign for an address other than the payer's. */
export class SignerAddressError extends Error {
    constructor(
        readonly want: string,
        readonly got: string,
    ) {
        super(`signer holds ${want}, asked to sign for ${got}`)
        this.name = 'SignerAddressError'
    }
}

/**
 * payerBytesSigner refuses to sign for any address but the signer's own. A
 * signer backed by several keys would otherwise sign a reserve with whichever
 * one it was asked for, and the node would bind the ticket to that account.
 */
export function payerBytesSigner(signer: PayerSigner): BytesSigner {
    return {
        signBytes(address, msg) {
            if (address !== signer.address) {
                return Promise.reject(new SignerAddressError(signer.address, address))
            }
            return signer.signBytes(address, msg)
        },
    }
}

/**
 * StorageAdapter is durable key-value storage for state that should survive a
 * reload: the operator catalog, open tickets. Values are strings the SDK
 * encodes itself. Keys are namespaced by the SDK; an adapter shared with the
 * host app needs no prefix of its own.
 */
export interface StorageAdapter {
    get(key: string): Promise<string | undefined>
    set(key: string, value: string): Promise<void>
    delete(key: string): Promise<void>
}

/**
 * CacheAdapter holds fetched values (operator details, chain reads) so that
 * concurrent and repeated asks share one fetch. Keys are arrays compared
 * element-wise. A host with its own query cache (TanStack Query, say) adapts
 * it here so the SDK's fetches show up in it; memoryCache is the default.
 */
export interface CacheAdapter {
    /**
     * fetch returns the cached value when it is younger than staleTimeMs, and
     * otherwise calls load once however many callers are waiting. A load that
     * throws caches nothing.
     */
    fetch<T>(key: readonly unknown[], load: () => Promise<T>, opts: { staleTimeMs: number }): Promise<T>
    /** peek returns a cached value of any age, without fetching. */
    peek<T>(key: readonly unknown[]): T | undefined
    /** invalidate drops every entry whose key starts with prefix. */
    invalidate(prefix: readonly unknown[]): void
}

/** Structured attributes on a log line. Never prompt or response content. */
export type LogAttrs = Record<string, unknown>

/**
 * Logger receives the SDK's diagnostics. It mirrors slog's levels; the
 * default discards everything.
 */
export interface Logger {
    debug(msg: string, attrs?: LogAttrs): void
    info(msg: string, attrs?: LogAttrs): void
    warn(msg: string, attrs?: LogAttrs): void
    error(msg: string, attrs?: LogAttrs): void
}

/** Clock returns the current time in Unix milliseconds. */
export type Clock = () => number

/**
 * Fetch is the WHATWG fetch the SDK sends node traffic through. Chain reads
 * keep their own transport, as in Go: a self-hosted algod may sit on a private
 * address the node guard refuses.
 */
export type Fetch = typeof globalThis.fetch

/**
 * How long an inference request on the default fetch waits for the node's
 * response headers, Go's httpx.ForwardHeaderBackstop. A sealed image call's
 * headers come only once the image is done, so it outlasts the slowest of
 * those. The reserve and the probes keep their own deadlines, and a fetch
 * you supply keeps its own rules, as in Go. The clock starts at the call,
 * where Go's starts once the request is written.
 */
export const RESPONSE_HEADER_BACKSTOP_MS = 5 * 60_000

export const discardLogger: Logger = {
    debug() {},
    info() {},
    warn() {},
    error() {},
}

/** consoleLogger writes to the console, for development. */
export function consoleLogger(prefix = 'zs'): Logger {
    const line = (msg: string) => `${prefix}: ${msg}`
    return {
        debug: (msg, attrs) => console.debug(line(msg), attrs ?? ''),
        info: (msg, attrs) => console.info(line(msg), attrs ?? ''),
        warn: (msg, attrs) => console.warn(line(msg), attrs ?? ''),
        error: (msg, attrs) => console.error(line(msg), attrs ?? ''),
    }
}

/** memoryStorage keeps everything in a Map: nothing survives the process. */
export function memoryStorage(): StorageAdapter {
    const m = new Map<string, string>()
    return {
        get: (k) => Promise.resolve(m.get(k)),
        set: (k, v) => {
            m.set(k, v)
            return Promise.resolve()
        },
        delete: (k) => {
            m.delete(k)
            return Promise.resolve()
        },
    }
}

// cacheKeyId encodes a cache key for Map lookup. JSON alone throws on a
// bigint (the SDK's app ids are bigints) and reads undefined as null, so both
// are tagged first.
function cacheKeyId(key: readonly unknown[]): string {
    return JSON.stringify(key, (_, v: unknown) =>
        typeof v === 'bigint' ? { $bigint: v.toString() } : v === undefined ? { $undefined: true } : v,
    )
}

/**
 * memoryCache is the default CacheAdapter: a Map with single-flight loads.
 * Keys are compared by their JSON encoding, with bigints and undefined kept
 * distinct.
 */
export function memoryCache(clock: Clock = Date.now): CacheAdapter {
    type Load = { key: readonly unknown[]; p: Promise<unknown> }
    const entries = new Map<string, { key: readonly unknown[]; value: unknown; at: number }>()
    const inflight = new Map<string, Load>()
    const id = cacheKeyId
    const under = (key: readonly unknown[], prefix: readonly unknown[]) =>
        key.length >= prefix.length && id(key.slice(0, prefix.length)) === id(prefix)
    return {
        fetch<T>(key: readonly unknown[], load: () => Promise<T>, opts: { staleTimeMs: number }) {
            const k = id(key)
            const hit = entries.get(k)
            if (hit && clock() - hit.at < opts.staleTimeMs) {
                return Promise.resolve(hit.value as T)
            }
            const pending = inflight.get(k)
            if (pending) {
                return pending.p as Promise<T>
            }
            // Registered before load runs: a load that throws synchronously
            // reaches the finally below before the async body first yields,
            // and must find itself there to clear itself.
            const self: Load = { key, p: Promise.resolve() }
            inflight.set(k, self)
            self.p = (async () => {
                try {
                    const value = await load()
                    // An invalidate during the load dropped this one: its value
                    // predates the invalidation and must not be cached.
                    if (inflight.get(k) === self) {
                        entries.set(k, { key, value, at: clock() })
                    }
                    return value
                } finally {
                    if (inflight.get(k) === self) {
                        inflight.delete(k)
                    }
                }
            })()
            return self.p as Promise<T>
        },
        peek<T>(key: readonly unknown[]) {
            return entries.get(id(key))?.value as T | undefined
        },
        invalidate(prefix: readonly unknown[]) {
            for (const [k, e] of entries) {
                if (under(e.key, prefix)) entries.delete(k)
            }
            for (const [k, l] of inflight) {
                if (under(l.key, prefix)) inflight.delete(k)
            }
        },
    }
}
