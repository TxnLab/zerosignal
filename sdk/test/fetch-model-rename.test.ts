/*
 * Copyright (c) 2026. TxnLab Inc.
 * SPDX-License-Identifier: Apache-2.0
 */

// A turn served under another spelling answers under the caller's: Go's
// TestRenameResponseModel and TestHTTPEmitter_AnswersUnderTheRequestedModel.

import { describe, expect, it } from 'vitest'

import type { Event } from '../src/events.js'
import { renameResponseModel } from '../src/fetch/model-rename.js'
import { serveTurn } from '../src/fetch/serve.js'

const enc = new TextEncoder()
const dec = new TextDecoder()
const parsed = (b: Uint8Array): unknown => JSON.parse(dec.decode(b))

describe('renameResponseModel', () => {
    it.each([
        ['chat chunk', '{"id":"x","model":"b","choices":[]}', 'b', { id: 'x', model: 'a', choices: [] }],
        ['responses event', '{"type":"response.created","response":{"model":"b","id":"r"}}', 'b', { type: 'response.created', response: { model: 'a', id: 'r' } }],
    ])('renames a %s', (_, input, from, want) => {
        expect(parsed(renameResponseModel(enc.encode(input), from, 'a'))).toEqual(want)
    })

    it.each([
        ['another model', '{"model":"c"}', 'b'],
        ['a nested model elsewhere', '{"metadata":{"model":"b"}}', 'b'],
        ['no rename asked', '{"model":"b"}', ''],
        ['not json', '[DONE]', 'b'],
        ['a top-level array', '[{"model":"b"}]', 'b'],
    ])('leaves %s alone', (_, input, from) => {
        const data = enc.encode(input)
        expect(renameResponseModel(data, from, 'a')).toBe(data)
    })

    it('passes a frame that is not valid UTF-8 through untouched', () => {
        const data = new Uint8Array([...enc.encode('{"x":"'), 0xff, ...enc.encode('","model":"b"}')])
        expect(renameResponseModel(data, 'b', 'a')).toBe(data)
    })

    // Go's cases of the same names, byte for byte.
    it.each([
        ['rest kept byte for byte', '{ "seed" : 12345678901234567890, "content":"<think>&", "model" : "b" }', 'a<&>', '{ "seed" : 12345678901234567890, "content":"<think>&", "model" : "a<&>" }'],
        ['both levels', '{"model":"b","response":{"model":"b"}}', 'a', '{"model":"a","response":{"model":"a"}}'],
        ['a big integer in a response event', '{"response":{"n":12345678901234567890,"model":"b"}}', 'a', '{"response":{"n":12345678901234567890,"model":"a"}}'],
        ['a model inside a string', '{"x":"\\"model\\":\\"b\\"","model":"b"}', 'a', '{"x":"\\"model\\":\\"b\\"","model":"a"}'],
    ])('keeps %s', (_, input, to, want) => {
        expect(dec.decode(renameResponseModel(enc.encode(input), 'b', to))).toBe(want)
    })

    // A rename that changes the length moves every later offset; as Go's.
    it.each([
        ['longer', '{"model":"b","response":{"model":"b"}}', 'b', 'org/a-long', '{"model":"org/a-long","response":{"model":"org/a-long"}}'],
        ['shorter', '{"model":"org/b-long","response":{"model":"org/b-long"}}', 'org/b-long', 'a', '{"model":"a","response":{"model":"a"}}'],
    ])('renames both levels to a %s id', (_, input, from, to, want) => {
        expect(dec.decode(renameResponseModel(enc.encode(input), from, to))).toBe(want)
    })
})

async function* turn(served: string, streaming: boolean, frame: string): AsyncGenerator<Event> {
    yield { type: 'reserve.succeeded', ticketId: 't', target: { op: 1, node: 1 }, model: served, maxPrice: 1, expiresAt: new Date(0) }
    yield { type: 'response.started', status: 200, header: new Headers(), streaming }
    yield { type: 'frame', event: '', id: '', data: enc.encode(frame), comment: '', retry: 0, sealed: true } as Event
    yield { type: 'done' } as Event
}

describe('serveTurn answers under the requested model', () => {
    const opts = { legacy: false, usageFrame: false, fundingHint: '', requestedModel: 'a' }

    it('in a reply', async () => {
        const res = await serveTurn(turn('b', false, '{"model":"b"}'), opts)
        expect(await res.json()).toEqual({ model: 'a' })
    })

    it('in a stream', async () => {
        const res = await serveTurn(turn('b', true, '{"model":"b"}'), opts)
        expect(await res.text()).toBe('data: {"model":"a"}\n\n')
    })

    it('not when the node served the caller’s own spelling', async () => {
        const res = await serveTurn(turn('a', false, '{"model":"a","x":1}'), opts)
        expect(await res.json()).toEqual({ model: 'a', x: 1 })
    })

    // Only the node's sealed frames are its response; a plaintext frame the
    // SDK passes through is left as it came.
    it('not in an unsealed stream frame', async () => {
        async function* events(): AsyncGenerator<Event> {
            for await (const ev of turn('b', true, '{"model":"b"}')) {
                yield ev.type === 'frame' ? ({ ...ev, sealed: false } as Event) : ev
            }
        }
        const res = await serveTurn(events(), opts)
        expect(await res.text()).toBe('data: {"model":"b"}\n\n')
    })

    // A later reserve on a node serving the caller's own id clears the rename
    // the earlier, pooled one set.
    it('not after a failover to a node serving the caller’s own spelling', async () => {
        async function* events(): AsyncGenerator<Event> {
            // The pooled node's reserve, then a failover's.
            for await (const ev of turn('b', false, '')) {
                yield ev
                break
            }
            yield* turn('a', false, '{"model":"b"}')
        }
        const res = await serveTurn(events(), opts)
        expect(await res.json()).toEqual({ model: 'b' })
    })
})
