/*
 * Copyright (c) 2026. TxnLab Inc.
 * SPDX-License-Identifier: Apache-2.0
 */

// connect(): the app's side of the ZeroSignal Connect handoff (./wire). It
// opens the popup, waits for the one reply, and accepts it only once it is
// sure the reply came from that popup, for this request, with a key that is
// the account's. Funding and switching the app off happen inside the popup,
// signed by the user's own keys; nothing here builds or signs an escrow call.

import * as ed25519 from '@noble/ed25519'
import { sha512 } from '@noble/hashes/sha2.js'
import { base64urlnopad } from '@scure/base'
import algosdk from 'algosdk'

import { algosdkSigner } from '../accounts/algosdk.js'
import type { Config } from '../config.js'
import { type NetworkName, networkNames } from '../network.js'
import type { Signer } from '../ports.js'
import {
    CONNECT_MESSAGE_TYPE,
    CONNECT_TICKET_SLOTS,
    CONNECT_VERSION,
    type ConnectRail,
    connectRequestQuery,
} from './wire.js'

// The sync API hashes through this hook; see accounts/algosdk.
ed25519.etc.sha512Sync ??= (...m) => sha512(ed25519.etc.concatBytes(...m))

/** Where the popup is served. */
export const DEFAULT_CONNECT_URL = 'https://zerosignal.ai/connect'

/**
 * Spread into the Config of a Client that pays from a Connect account: its
 * pool is funded for CONNECT_TICKET_SLOTS slots, and a Client with more would
 * try to top the pool up from an account that holds only a fee float.
 */
export const CONNECT_CLIENT_CONFIG = { concurrentSlots: CONNECT_TICKET_SLOTS } as const satisfies Pick<Config, 'concurrentSlots'>

// How often the popup is checked for having been closed: the browser sends
// no event for it.
const CLOSED_POLL_MS = 300
// How long a closed popup's reply is still waited for: one posted just before
// the window closed can be delivered after the poll saw it closed.
const CLOSED_GRACE_MS = 1_000

export type ConnectResult =
    | {
          kind: 'approved'
          rail: ConnectRail
          /** From the reply: the user's ZeroSignal decides the network, not the app. */
          network: NetworkName
          generation: number
          address: string
          /** Signs as `address`. */
          signer: Signer
          /**
           * The account's 32-byte Ed25519 seed, for the app to keep between page
           * loads and rebuild the signer from (connectSigner). It controls real
           * money: where it is kept is the app's decision.
           */
          seed: Uint8Array
      }
    | { kind: 'denied' }
    /** The browser blocked the popup: call connect() from a click handler. */
    | { kind: 'blocked' }
    /** The user closed the popup without answering. */
    | { kind: 'closed' }
    /** A reply for this request that cannot be trusted or used. */
    | { kind: 'invalid'; reason: string }

/** The window connect() runs in: the page's own, unless a test hands in another. */
export interface ConnectWindow {
    location: { origin: string }
    open(url: string, target: string, features: string): ConnectPopup | null
    addEventListener(type: 'message', listener: (e: ConnectMessageEvent) => void): void
    removeEventListener(type: 'message', listener: (e: ConnectMessageEvent) => void): void
}

export interface ConnectPopup {
    readonly closed: boolean
    close(): void
}

export interface ConnectMessageEvent {
    origin: string
    source: unknown
    data: unknown
}

export interface ConnectOptions {
    /** The app's display name, shown to the user. */
    appName?: string
    /** A USDC balance to suggest for the account, in base units. The user decides. */
    cap?: bigint
    /**
     * The network the app expects. Sent to the popup, which refuses before
     * funding when the user's ZeroSignal is on another, and checked again on
     * the reply, which is `invalid` on another: an app built for mainnet must
     * not be handed a testnet key, or the reverse.
     */
    network?: NetworkName
    /** The popup's URL; its origin is the only one a reply is taken from. */
    url?: string
    /** Closes the popup and rejects with the signal's reason. */
    signal?: AbortSignal
    window?: ConnectWindow
}

/**
 * Opens the Connect popup and resolves with the user's answer.
 *
 * Call it from a click handler, and before any `await` there: the popup is
 * opened synchronously inside this call, and a browser blocks a popup opened
 * after the click's task has ended. A Cross-Origin-Opener-Policy header on the
 * app's page severs the popup from it, and the reply then has nowhere to go.
 */
export function connect(opts: ConnectOptions = {}): Promise<ConnectResult> {
    // Synchronous, not async, so the popup opens inside the click's task; a
    // failure before it opens still rejects rather than throws.
    let win: ConnectWindow
    let url: URL
    let nonce: string
    let popup: ConnectPopup | null | undefined
    try {
        const w = opts.window ?? (globalThis as { window?: ConnectWindow }).window
        if (w === undefined) throw new Error('connect: runs in a browser window')
        win = w
        opts.signal?.throwIfAborted()
        url = popupURL(opts.url ?? DEFAULT_CONNECT_URL)
        nonce = base64urlnopad.encode(crypto.getRandomValues(new Uint8Array(32)))
        // Replaces any query on opts.url: the popup reads only the request.
        url.search = connectRequestQuery({
            rail: 'algorand',
            origin: win.location.origin,
            nonce,
            ...(opts.network === undefined ? {} : { network: opts.network }),
            ...(opts.appName === undefined ? {} : { appName: opts.appName }),
            ...(opts.cap === undefined ? {} : { cap: opts.cap }),
        })
        // No 'noopener': the reply is posted to this window as the popup's opener.
        popup = win.open(url.toString(), '_blank', 'popup,width=460,height=720')
    } catch (err) {
        return Promise.reject(err)
    }
    if (popup === null || popup === undefined) return Promise.resolve({ kind: 'blocked' })
    return awaitReply(win, popup, url, nonce, opts)
}

/**
 * The popup's URL, https unless on this machine. Every check on the reply
 * rests on the popup's origin: over http anyone on the path could serve the
 * page and hand the app an account of their choosing that passes them all.
 */
function popupURL(raw: string): URL {
    const url = new URL(raw)
    const loopback = url.hostname === 'localhost' || url.hostname === '127.0.0.1' || url.hostname === '[::1]'
    if (url.protocol !== 'https:' && !(url.protocol === 'http:' && loopback)) {
        throw new Error(`connect: the popup URL must be https (got ${url.protocol}//${url.host})`)
    }
    return url
}

function awaitReply(win: ConnectWindow, popup: ConnectPopup, url: URL, nonce: string, opts: ConnectOptions): Promise<ConnectResult> {
    return new Promise<ConnectResult>((resolve, reject) => {
        let poll: ReturnType<typeof setInterval> | undefined
        let grace: ReturnType<typeof setTimeout> | undefined
        const finish = () => {
            win.removeEventListener('message', onMessage)
            clearInterval(poll)
            clearTimeout(grace)
            opts.signal?.removeEventListener('abort', onAbort)
        }
        const onMessage = (e: ConnectMessageEvent) => {
            // Any window on the page can post here: only the popup we opened, on
            // the origin we opened it at, answers this request.
            if (e.origin !== url.origin || e.source !== popup) return
            const result = readReply(e.data, nonce, opts.network)
            // Not ours, or a stale reply to an earlier attempt: skipped, so it
            // cannot cut off the real one.
            if (result === undefined) return
            finish()
            resolve(result)
        }
        const onAbort = () => {
            finish()
            popup.close()
            reject(opts.signal!.reason)
        }
        win.addEventListener('message', onMessage)
        opts.signal?.addEventListener('abort', onAbort, { once: true })
        poll = setInterval(() => {
            if (!popup.closed || grace !== undefined) return
            clearInterval(poll)
            grace = setTimeout(() => {
                finish()
                resolve({ kind: 'closed' })
            }, CLOSED_GRACE_MS)
        }, CLOSED_POLL_MS)
    })
}

/** The signer for a Connect account's seed, as connect() returned it. */
export function connectSigner(seed: Uint8Array): Signer {
    if (seed.length !== 32) throw new Error(`connect: a seed is 32 bytes (got ${seed.length})`)
    const publicKey = ed25519.getPublicKey(seed)
    const sk = new Uint8Array(64)
    sk.set(seed)
    sk.set(publicKey, 32)
    return algosdkSigner({ addr: new algosdk.Address(publicKey), sk })
}

/**
 * The result a reply to `nonce` carries, or undefined for a message that is
 * not one: another message type on the page, or another request's reply.
 */
function readReply(data: unknown, nonce: string, network: NetworkName | undefined): ConnectResult | undefined {
    if (typeof data !== 'object' || data === null) return undefined
    const d = data as Record<string, unknown>
    if (d.type !== CONNECT_MESSAGE_TYPE || d.nonce !== nonce) return undefined
    if (d.v !== CONNECT_VERSION) return { kind: 'invalid', reason: `handoff version ${String(d.v)}` }
    if (d.status === 'denied') return { kind: 'denied' }
    if (d.status !== 'approved') return { kind: 'invalid', reason: `status ${String(d.status)}` }
    if (d.rail !== 'algorand') return { kind: 'invalid', reason: `rail ${String(d.rail)}` }
    if (typeof d.network !== 'string' || !(networkNames as readonly string[]).includes(d.network)) {
        return { kind: 'invalid', reason: `network ${String(d.network)}` }
    }
    if (network !== undefined && d.network !== network) {
        return { kind: 'invalid', reason: `the account is on ${d.network}, not ${network}` }
    }
    if (typeof d.generation !== 'number' || !Number.isSafeInteger(d.generation) || d.generation < 0) {
        return { kind: 'invalid', reason: 'no generation' }
    }
    if (typeof d.address !== 'string' || !algosdk.isValidAddress(d.address)) return { kind: 'invalid', reason: 'no address' }
    let seed: Uint8Array
    try {
        seed = base64urlnopad.decode(typeof d.seed === 'string' ? d.seed : '')
    } catch {
        return { kind: 'invalid', reason: 'the seed does not decode' }
    }
    if (seed.length !== 32) return { kind: 'invalid', reason: 'the seed is not 32 bytes' }
    // Before anything is paid from it: a key that is not the address's would
    // sign for an account nobody funded.
    const signer = connectSigner(seed)
    if (signer.address !== d.address) return { kind: 'invalid', reason: 'the seed is not the address’s key' }
    return {
        kind: 'approved',
        rail: 'algorand',
        network: d.network as NetworkName,
        generation: d.generation,
        address: d.address,
        signer,
        seed,
    }
}
