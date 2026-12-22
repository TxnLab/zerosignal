/*
 * Copyright (c) 2026. TxnLab Inc.
 * SPDX-License-Identifier: Apache-2.0
 */

// Signed answers for the tests' fake nodes: details documents and errors. Go's
// twin is details_helpers_test.go.

import { inMemoryEd25519Signer, signDetails, signNodeError } from '@txnlab/zs-proto/ticket'
import { ERROR_SIG_HEADER, RELAY_METHOD_HEADER, RELAY_PATH_HEADER } from '@txnlab/zs-proto/wire'

import { DETAILS_PATH } from '../src/details.js'
import type { NodeRef } from '../src/types.js'

/** The key the ephemeral vectors' node signs with, and its public half. */
export const DETAILS_SEED = new Uint8Array(32).fill(7)
export const DETAILS_PUB = Uint8Array.from(
    Buffer.from('ea4a6c63e29c520abef5507b132ec5f9954776aebebe7b92421eea691446d22c', 'hex'),
)

/** The path and query a request asks the target for, relayed or not. */
export function askedOf(url: string, init: RequestInit | undefined): { path: string; rawQuery: string } {
    const inner = (init?.headers as Record<string, string> | undefined)?.[RELAY_PATH_HEADER]
    const u = new URL(url)
    const [path = '', rawQuery = ''] = (inner ?? u.pathname + u.search).split('?')
    return { path, rawQuery }
}

const signerOf = (seed: Uint8Array) => inMemoryEd25519Signer(new Map([['node', seed]]))

/**
 * signedAnswer is resp as node ref on deployment sends it: the body of a 2xx to
 * a details request goes out in the signed envelope. Any other answer, and a
 * body that breaks off, passes through: a relay's errors come this way too, so
 * a test signs the target's own with signedError.
 */
export async function signedAnswer(
    resp: Response,
    url: string,
    init: RequestInit | undefined,
    ref: NodeRef,
    seed: Uint8Array,
    deployment: Uint8Array,
): Promise<Response> {
    const { path, rawQuery } = askedOf(url, init)
    if (path !== DETAILS_PATH || !resp.ok) return resp
    let body: string
    try {
        body = await resp.clone().text()
    } catch {
        return resp
    }
    const signed = await signDetails(signerOf(seed), 'node', deployment, ref.op, ref.node, rawQuery, body)
    return new Response(JSON.stringify(signed), { status: resp.status, headers: resp.headers })
}

/** signedError is the error resp as node ref on deployment signs it for the request (url, init). */
export async function signedError(
    resp: Response,
    url: string,
    init: RequestInit | undefined,
    ref: NodeRef,
    seed: Uint8Array,
    deployment: Uint8Array,
): Promise<Response> {
    const headers = (init?.headers ?? {}) as Record<string, string>
    const body = new Uint8Array(await resp.clone().arrayBuffer())
    const sig = await signNodeError(
        {
            method: headers[RELAY_METHOD_HEADER] ?? init?.method ?? 'GET',
            ...askedOf(url, init),
            contentType: headers['Content-Type'] ?? '',
            requestBody: (init?.body as Uint8Array | null | undefined) ?? new Uint8Array(),
            status: resp.status,
            retryAfter: resp.headers.get('Retry-After') ?? '',
            body,
        },
        signerOf(seed),
        'node',
        deployment,
        ref.op,
        ref.node,
    )
    const out = new Headers(resp.headers)
    out.set(ERROR_SIG_HEADER, sig)
    return new Response(body, { status: resp.status, headers: out })
}
