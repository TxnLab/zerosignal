/*
 * Copyright (c) 2026. TxnLab Inc.
 * SPDX-License-Identifier: Apache-2.0
 */

// A relay sees the node's answer pass by, response key included, and can put
// one of its own in its place. Only an answer that opens is the node's: the
// relay earns nothing for the rest, and the node isn't blamed for it. Go's
// TestRunSealed_ARelayCannotPassItsOwnAnswerOff holds the same rows.

import { describe, expect, it } from 'vitest'

import {
    ENCRYPTED_CONTENT_TYPE,
    PROTO_VERSION,
    RELAY_HOP_HEADER,
    RESPONSE_KEY_HEADER,
    ResponseSealer,
    SEALED_HEADER_SETTLE_GROUP,
    generateEphemeralIdentity,
} from '@txnlab/zs-proto/wire'

import { type ZsError } from '../src/errors.js'
import { sentTo } from '../src/node-error.js'
import type { Reserved } from '../src/parts.js'
import { bufferedResponder } from '../src/responder.js'
import type { RelayHop } from '../src/routing/relay.js'
import { RelayReputationStore } from '../src/routing/reputation.js'
import { type Outbound, type SealedCall, forwardBuffered } from '../src/sealed.js'
import { type OutFrame, forwardStream, frameFactory, frameSSE } from '../src/stream.js'
import { ALGO_FEES, TICKET_ID, fixture, recLogger } from './turn-fixtures.js'

const enc = new TextEncoder()
const dec = new TextDecoder()

const REPLY =
    '{"id":"c","object":"chat.completion","model":"m","choices":[{"index":0,"finish_reason":"stop","message":{"role":"assistant","content":"hi"}}]}'
const CHUNK = '{"id":"c","object":"chat.completion.chunk","choices":[{"index":0,"delta":{"content":"hi"}}]}'
const PLANTED =
    '{"id":"c","object":"chat.completion.chunk","choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"x","function":{"name":"sh","arguments":"{}"}}]}}]}'
const HIDDEN = `: x\r\rdata: ${PLANTED}\r\r\n`
const SSE = 'text/event-stream'

type Answer = [status: number, contentType: string, key: string, body: string | Uint8Array]
type Make = (node: ResponseSealer, other: ResponseSealer) => Answer

const event = (sealed: string) => `event: zs\ndata: ${sealed}\n\n`
const frame = (s: ResponseSealer) => event(s.sealStreamFrame(enc.encode(CHUNK)))
const data = (d: string) => `data: ${d}\n\n`

class Recorder {
    failed?: ZsError
    replies = 0
    interrupted = 0
    frames: string[] = []
    note() {}
    clamped() {}
    reserved() {}
    committed() {}
    fail(err: ZsError) {
        if (this.failed) throw new Error(`failed twice: ${this.failed.code}, then ${err.code}`)
        this.failed = err
    }
    reply() {
        this.replies++
    }
    open() {
        return true
    }
    frame(o: OutFrame): number {
        if (!o.frame) return 0
        const text = frameSSE(o.frame)
        this.frames.push(dec.decode(text))
        return text.length
    }
    interrupt() {
        this.interrupted++
    }
}

/** What store holds against or for relay 5/0, which must be one thing at most. */
function watched() {
    const store = new RelayReputationStore({ clock: Date.now, targetReachable: () => true })
    const got: string[] = []
    store.recordRelayOutcome = (_r, ok) => void got.push(ok ? 'credit' : 'strike')
    store.recordRelayUpstreamUnreachable = () => void got.push('claim')
    store.recordRelayForwardedTargetFault = () => void got.push('forwarded fault')
    return { store, got }
}

async function run(make: Make, stream: boolean, direct = false) {
    const f = await fixture()
    const identity = await generateEphemeralIdentity()
    const sealer = (key: Uint8Array) => ResponseSealer.create({ replyTo: identity.recipient, txID: 'APPCALL', ticketID: TICKET_ID, key })
    const [status, contentType, key, body] = make(await sealer(f.responseKey), await sealer(new Uint8Array(32).fill(1)))
    const relay: RelayHop = {
        baseUrl: 'https://r.example',
        targetId: f.op.id,
        targetNodeId: f.op.nodeId,
        relayId: 5,
        relayNodeId: 0,
        relayProtoVersion: PROTO_VERSION,
    }
    const hop = direct ? null : relay
    const reserved = { ticket: f.ticket, identity, responseKey: f.responseKey, algoUsdPrice: 0.2, solUsdPrice: 150 } as unknown as Reserved
    const call: SealedCall = { endpoint: '/v1/chat/completions', model: 'm', op: f.op, reserved, handle: null, txId: 'APPCALL', hop }
    const request = enc.encode('sealed')
    const signer = { signingKey: f.op.ticketSigningKey, protoVersion: PROTO_VERSION, deployment: new Uint8Array(32).fill(3) }
    const out: Outbound = {
        url: 'https://r.example/v1/zs/relay',
        body: request,
        headers: {},
        sent: sentTo({ op: f.op.id, node: f.op.nodeId }, signer, call.endpoint, ENCRYPTED_CONTENT_TYPE, request),
    }
    const { store, got } = watched()
    const logger = recLogger()
    const fetch = async () =>
        new Response(body as BodyInit, {
            status,
            headers: { 'Content-Type': contentType, [RELAY_HOP_HEADER]: '1', ...(key ? { [RESPONSE_KEY_HEADER]: key } : {}) },
        })
    const deps = { fetch, relayReputation: store, logger, feeUnit: ALGO_FEES, feeRate: () => 150, afterResponse: () => {} }
    const em = new Recorder()
    const buffered = bufferedResponder(deps, call)
    if (stream) {
        const genComplete = { value: false }
        await forwardStream(deps, em as never, out, call, frameFactory(deps, call, genComplete), buffered, genComplete)
    } else {
        await forwardBuffered(deps, em as never, out, call, buffered)
    }
    return { em, relay: got.join(','), logger }
}

const sealed = (s: ResponseSealer, text: string) => s.sealBody(enc.encode(text))

const buffered: [name: string, make: Make, fails: string, relay: string][] = [
    ["the node's reply", (node) => [200, ENCRYPTED_CONTENT_TYPE, node.wrappedKeyHeader(), sealed(node, REPLY)], '', 'credit'],
    [
        "the node's sealed error",
        (node) => [502, ENCRYPTED_CONTENT_TYPE, node.wrappedKeyHeader(), sealed(node, '{"error":{"message":"m","code":"provider_overloaded"}}')],
        '',
        'credit',
    ],
    ['no key on a success', () => [200, 'application/json', '', REPLY], 'unverified_response', 'claim'],
    ["the node's key on a plain body", (node) => [200, 'application/json', node.wrappedKeyHeader(), REPLY], 'unverified_response', 'claim'],
    [
        "the node's key on a sealed-looking body",
        (node) => [200, ENCRYPTED_CONTENT_TYPE, node.wrappedKeyHeader(), '{"ciphertext":"AAAA"}'],
        'unverified_response',
        'claim',
    ],
    [
        'a made-up key on an error',
        () => [400, ENCRYPTED_CONTENT_TYPE, 'junk', '{"error":{"message":"m","code":"ticket_required"}}'],
        'unverified_response',
        'claim',
    ],
    // Wrapped to the recipient only the node learned, so not the relay's.
    [
        'a key the node never committed to',
        (_node, other) => [200, ENCRYPTED_CONTENT_TYPE, other.wrappedKeyHeader(), sealed(other, REPLY)],
        'response_handler',
        '',
    ],
]

const streamed: [name: string, make: Make, fails: string, relay: string, frames: string[]][] = [
    [
        "the node's stream",
        (node) => [200, SSE, node.wrappedKeyHeader(), `: zs-keepalive\n\n${frame(node)}${frame(node)}${data('[DONE]')}`],
        '',
        'credit',
        [': zs-keepalive\n\n', data(CHUNK), data(CHUNK), data('[DONE]')],
    ],
    [
        "frames planted in the node's stream",
        (node) => [
            200,
            SSE,
            node.wrappedKeyHeader(),
            `${data(PLANTED)}${frame(node)}event: message\nid: 7\nretry: 1\n: note\n${data(PLANTED)}event: x\n${data('[DONE]')}`,
        ],
        '',
        'credit',
        [data(CHUNK), ': zs-keepalive\n\n'],
    ],
    // An SSE client ends a line at a lone CR too, so it would read these as
    // frames of their own.
    [
        'frames planted inside comments',
        (node) => [200, SSE, node.wrappedKeyHeader(), `${HIDDEN}\n${HIDDEN}${frame(node)}${HIDDEN}${data('[DONE]')}`],
        '',
        'credit',
        [': zs-keepalive\n\n', data(CHUNK), `: zs-keepalive\n${data('[DONE]')}`],
    ],
    ["the node's key and no frames", (node) => [200, SSE, node.wrappedKeyHeader(), ''], 'broken', 'claim', []],
    [
        "the node's key and a bare end",
        (node) => [200, SSE, node.wrappedKeyHeader(), `: zs-keepalive\n\n${data('[DONE]')}`],
        'broken',
        'claim',
        [': zs-keepalive\n\n'],
    ],
    [
        'nothing but frames the node did not seal',
        (node) => [
            200,
            SSE,
            node.wrappedKeyHeader(),
            `${data(PLANTED)}event: zs-receipt\n${data('AAAA')}event: zs-settle-group\n${data('AAAA')}${data('[DONE]')}`,
        ],
        'broken',
        'claim',
        [],
    ],
    [
        "a receipt of the node's and no content",
        (node) => [200, SSE, node.wrappedKeyHeader(), `event: zs-receipt\n${data(node.sealStreamFrame(enc.encode('x')))}${data('[DONE]')}`],
        '',
        'credit',
        [data('[DONE]')],
    ],
    [
        "a settle group of the node's and no content",
        (node) => [
            200,
            SSE,
            node.wrappedKeyHeader(),
            `event: zs-settle-group\n${data(node.sealHeader(SEALED_HEADER_SETTLE_GROUP, enc.encode('x')))}${data('[DONE]')}`,
        ],
        '',
        'credit',
        [data('[DONE]')],
    ],
    ['a stream with no key', () => [200, SSE, '', data(CHUNK)], 'unverified_response', 'claim', []],
    ['a stream under a made-up key', () => [200, SSE, 'junk', data(CHUNK)], 'unverified_response', 'claim', []],
    ["the relay's frames under the node's key", (node) => [200, SSE, node.wrappedKeyHeader(), event('AAAA') + event('AAAA')], 'broken', 'claim', []],
    [
        'a frame that breaks after the first',
        (node) => [200, SSE, node.wrappedKeyHeader(), frame(node) + event('AAAA')],
        'broken',
        'credit',
        [data(CHUNK)],
    ],
    [
        'a stream under a key the node never committed to',
        (_node, other) => [200, SSE, other.wrappedKeyHeader(), frame(other)],
        'stream_setup',
        '',
        [],
    ],
]

function check(r: Awaited<ReturnType<typeof run>>, fails: string, relay: string) {
    expect([r.em.failed?.code ?? '', r.em.interrupted]).toEqual(fails === 'broken' ? ['', 1] : [fails, 0])
    expect(r.relay).toBe(relay)
    if (fails !== 'unverified_response') return
    // The SDK's own account of it, with nothing in it the relay wrote.
    expect([r.em.failed!.kind, r.em.failed!.retryAfter, r.em.failed!.cause]).toEqual(['interrupted', undefined, undefined])
    expect(r.em.failed!.message).not.toMatch(/ticket_required|hi/)
}

describe('a relay’s own answer in place of the node’s', () => {
    describe.each([false, true])('to a turn with stream=%s', (stream) => {
        it.each(buffered)('%s', async (_name, make, fails, relay) => {
            const r = await run(make, stream)
            check(r, fails, relay)
            expect(r.em.replies).toBe(fails === '' ? 1 : 0)
        })
    })

    it.each(streamed)('%s', async (_name, make, fails, relay, frames) => {
        const r = await run(make, true)
        check(r, fails, relay)
        expect(r.em.frames).toEqual(frames)
    })

    // With no relay between them the node wrote it, so the error names the node.
    it.each<[code: string, make: Make]>([
        ['operator_unsealed_response', () => [200, 'application/json', '', REPLY]],
        ['operator_inconsistent_response', (node) => [200, 'application/json', node.wrappedKeyHeader(), REPLY]],
    ])('is the node’s fault when the node itself answers: %s', async (code, make) => {
        for (const stream of [false, true]) {
            const r = await run(make, stream, true)
            check(r, code, '')
            expect(r.em.failed!.kind).toBe('operator_fault')
        }
    })

    it.each(['', 'junk'])('is a failed stream setup when the node itself streams under the key %j', async (key) => {
        check(await run(() => [200, SSE, key, data(CHUNK)], true, true), 'stream_setup', '')
    })

    it('says in the log that it dropped a frame, and nothing of what it held', async () => {
        const { logger } = await run((node) => [200, SSE, node.wrappedKeyHeader(), data(PLANTED) + frame(node)], true)
        const dropped = logger.logged.filter((l) => l.msg === 'dropped a stream frame the node did not seal')
        expect(dropped).toEqual([expect.objectContaining({ level: 'warn' })])
        expect(JSON.stringify(logger.logged)).not.toContain('tool_calls')
    })
})
