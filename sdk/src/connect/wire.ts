/*
 * Copyright (c) 2026. TxnLab Inc.
 * SPDX-License-Identifier: Apache-2.0
 */

// The ZeroSignal Connect handoff, version 2: the query an app opens the
// Connect popup with, and the one message the popup posts back. Both sides
// read it from here: connect() (./connect) on the app's page, and the popup in
// the ZeroSignal app, so neither can drift from the other.
//
// The popup cannot read its opener's origin, so the app names it in the query
// and the popup posts the reply to exactly that origin. If the name is false,
// the browser drops the message: that delivery rule is the whole binding
// between an app and its grant.
//
// Version 1 handed over the key of an account the user had funded, which could
// send the money anywhere. No version 1 request or reply is read.

export const CONNECT_VERSION = 2
export const CONNECT_MESSAGE_TYPE = 'zerosignal/connect'

/** Named from the start, so another rail is a new value rather than a new version. */
export type ConnectRail = 'algorand'

/** Random, base64url, 128 to 512 bits: unguessable, and short enough for a URL. */
export const CONNECT_NONCE_PATTERN = /^[A-Za-z0-9_-]{22,86}$/
/** The longest app name the popup shows; it cuts a longer one. */
export const CONNECT_APP_NAME_MAX = 64
/**
 * A cap in USDC base units, digits only: no sign, no decimal point, no leading
 * zero, and under a million dollars. The popup refuses one that does not match.
 */
export const CONNECT_CAP_PATTERN = /^[1-9][0-9]{0,11}$/
/** The most models a request may name, and the longest id. The popup refuses more, or a longer one. */
export const CONNECT_MODELS_MAX = 16
export const CONNECT_MODEL_ID_MAX = 128

/**
 * The tickets a Connect grant holds a deposit for, and the most the app's key
 * may have open at once.
 *
 * Four, where a tool loop needs two: an answer cut off before its receipt (a
 * reload, a closed tab) leaves its ticket open until the ticket expires, and a
 * key allowed two stops being served after two of those.
 */
export const CONNECT_TICKET_SLOTS = 4

export interface ConnectRequest {
    rail: ConnectRail
    /** The app's own origin; the reply goes there and nowhere else. */
    origin: string
    nonce: string
    /**
     * The network the app expects, such as `mainnet`. The popup refuses before
     * anything is funded when the user's ZeroSignal is on another: the app
     * would refuse the grant anyway, after the user had paid for it. Absent,
     * the popup uses its own.
     */
    network?: string
    /** Shown to the user, never trusted. */
    appName?: string
    /** A suggested USDC balance in base units; the user decides. */
    cap?: bigint
    /**
     * The models the app needs, in the ids it sends requests under. The user
     * picks which operators the grant pays, and the popup says which of them
     * serve none of these. Absent or empty, it says nothing about models.
     */
    models?: readonly string[]
}

/** The query string the popup is opened with. Throws on a request the popup would refuse. */
export function connectRequestQuery(r: ConnectRequest): string {
    if (!CONNECT_NONCE_PATTERN.test(r.nonce)) throw new Error('connect: nonce is not 128-512 bits of base64url')
    const q = new URLSearchParams({ v: String(CONNECT_VERSION), rail: r.rail, origin: r.origin, nonce: r.nonce })
    if (r.network !== undefined) q.set('network', r.network)
    // By code point: a cut through a surrogate pair would reach the popup as U+FFFD.
    if (r.appName !== undefined && r.appName !== '') q.set('name', Array.from(r.appName).slice(0, CONNECT_APP_NAME_MAX).join(''))
    if (r.cap !== undefined) {
        const cap = r.cap.toString()
        if (!CONNECT_CAP_PATTERN.test(cap)) throw new Error(`connect: cap ${cap} is not a positive amount under $1,000,000`)
        q.set('cap', cap)
    }
    const models = r.models ?? []
    if (models.length > CONNECT_MODELS_MAX) throw new Error(`connect: names ${models.length} models, more than ${CONNECT_MODELS_MAX}`)
    for (const m of models) {
        if (m === '' || m.length > CONNECT_MODEL_ID_MAX) throw new Error(`connect: a model id is 1 to ${CONNECT_MODEL_ID_MAX} characters`)
        // One parameter each, since a model id may hold any separator.
        q.append('model', m)
    }
    return q.toString()
}

export interface ConnectApprovedReply {
    type: typeof CONNECT_MESSAGE_TYPE
    v: typeof CONNECT_VERSION
    nonce: string
    status: 'approved'
    /** The app's grant token (newGrantToken), which names the network, the grant and the app's key. */
    grantToken: string
}

export interface ConnectDeniedReply {
    type: typeof CONNECT_MESSAGE_TYPE
    v: typeof CONNECT_VERSION
    nonce: string
    status: 'denied'
}

export type ConnectReply = ConnectApprovedReply | ConnectDeniedReply
