/*
 * Copyright (c) 2026. TxnLab Inc.
 * SPDX-License-Identifier: Apache-2.0
 */

// connect(): the app's side of the ZeroSignal Connect handoff (./wire). It
// opens the popup, waits for the one reply, and accepts it only once it is
// sure the reply came from that popup, for this request, with a grant token it
// can read. The popup makes, funds and switches off the grant, signed by the
// user's own keys; nothing here builds or signs an escrow call.

import { base64urlnopad } from '@scure/base'

import { type GrantToken, parseGrantToken } from '../grant-token.js'
import { type NetworkName, networkNames } from '../network.js'
import { CONNECT_MESSAGE_TYPE, CONNECT_VERSION, connectRequestQuery } from './wire.js'

/** Where the popup is served. */
export const DEFAULT_CONNECT_URL = 'https://zerosignal.ai/connect'

// How often the popup is checked for having been closed: the browser sends
// no event for it.
const CLOSED_POLL_MS = 300
// How long a closed popup's reply is still waited for: one posted just before
// the window closed can be delivered after the poll saw it closed.
const CLOSED_GRACE_MS = 1_000

export type ConnectResult =
    | {
          kind: 'approved'
          /**
           * Set as Config.grantToken, it is all a Client needs. It is a secret:
           * whoever has it can spend what the user put in the grant, with the
           * operators the user picked, until the user switches the app off.
           * Where it is kept between page loads is the app's decision.
           */
          grantToken: string
          /** The token's: the user's ZeroSignal decides the network, not the app. */
          network: NetworkName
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
    /** A USDC balance to suggest for the grant, in base units. The user decides. */
    cap?: bigint
    /**
     * The network the app expects. Sent to the popup, which refuses before
     * funding when the user's ZeroSignal is on another, and checked again on
     * the reply, which is `invalid` on another: an app built for mainnet must
     * not be handed a testnet grant, or the reverse.
     */
    network?: NetworkName
    /**
     * The models the app needs, at most CONNECT_MODELS_MAX. The user picks the
     * operators the app may pay, and the popup marks one that serves none of
     * these, so that the app isn't handed a grant its requests can't use.
     */
    models?: readonly string[]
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
            ...(opts.models === undefined ? {} : { models: opts.models }),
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
 * page and hand the app a grant of their choosing that passes them all.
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
    if (typeof d.grantToken !== 'string') return { kind: 'invalid', reason: 'no grant token' }
    let token: GrantToken
    try {
        token = parseGrantToken(d.grantToken)
    } catch (err) {
        return { kind: 'invalid', reason: (err as Error).message } // which never quotes the token
    }
    // A custom network is one the app would also need an endpoint for, which
    // the reply has no place for.
    const on = networkNames.find((n) => n === token.network)
    if (on === undefined) return { kind: 'invalid', reason: `network ${token.network}` }
    if (network !== undefined && on !== network) return { kind: 'invalid', reason: `the grant is on ${on}, not ${network}` }
    return { kind: 'approved', grantToken: d.grantToken, network: on }
}
