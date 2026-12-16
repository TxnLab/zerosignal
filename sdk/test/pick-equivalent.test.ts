/*
 * Copyright (c) 2026. TxnLab Inc.
 * SPDX-License-Identifier: Apache-2.0
 */

// Pooling the nodes that serve the requested model under another wire id,
// porting go/zs equivalent_test.go's pickCandidates cases. Which ids name one
// model is pinned by equivalent_model_vectors.json; these pin what selection
// does with it.

import { extractRoutingPreferences } from '@txnlab/zs-proto/selection'
import { PROTO_VERSION } from '@txnlab/zs-proto/wire'
import { describe, expect, it } from 'vitest'

import { IDAffinity } from '../src/affinity.js'
import { type Operator, modelCapacityOf } from '../src/operator.js'
import { type PickDeps, type PickRequest, modelFor, pickCandidates, poolMaxOutput } from '../src/pick.js'
import type { RegistryProvider } from '../src/parts.js'
import type { Endpoint } from '../src/types.js'
import { testOperator } from './fixtures.js'

function spelling(id: number, model: string, source: string, rate: number, over: Partial<Operator> = {}): Operator {
    return testOperator({
        id,
        nodeId: 1,
        ownerAddr: `OWNER${id}`,
        baseUrl: `https://n${id}.example.com`,
        protoVersion: PROTO_VERSION,
        models: [model],
        modelCapacities: {
            [model]: modelCapacityOf({ id: model, input_rate_usd_per_1m: rate, output_rate_usd_per_1m: rate, source }),
        },
        ...over,
    })
}

function registryOf(ops: Operator[]): RegistryProvider {
    return {
        operators: async (model) => ops.filter((o) => o.models.includes(model)),
        resolve: async (r) => ops.find((o) => o.id === r.op && o.nodeId === r.node),
        allOperators: async () => ops,
        reprobeEphemeral: async () => null,
        recordModelDemand: () => {},
    }
}

function deps(ops: Operator[], over: Partial<PickDeps> = {}): PickDeps {
    const quiet = () => {}
    return {
        registry: registryOf(ops),
        toolAffinity: new IDAffinity(16, 60_000),
        responseAffinity: new IDAffinity(16, 60_000),
        affinityPolicy: 'none',
        allowStaging: false,
        logger: { debug: quiet, info: quiet, warn: quiet, error: quiet },
        weightsWarned: new Set(),
        ...over,
    }
}

function request(model: string, over: Partial<PickRequest> = {}): PickRequest {
    return {
        endpoint: '/v1/chat/completions',
        model,
        body: `{"model":"${model}"}`,
        sizing: { model, inputTokens: 100, maxOutputTokens: 100, inputTokensV2: 0, deriveMaxOutput: false, maxOutputCeiling: 0 },
        requireTee: 'none',
        toolBudgets: { generationMaxN: 0, editMaxN: 0 },
        prefs: extractRoutingPreferences('{}'),
        ...over,
    }
}

const ids = (ops: readonly Operator[]) => ops.map((o) => o.id)

describe('pickCandidates pools equivalent spellings', () => {
    it('ranks a node serving another spelling by price with the rest, under its own id', async () => {
        const ops = [
            spelling(1, 'deepseek-v4-1-flash', 'hf:deepseek-ai/DeepSeek-V4.1-Flash-1017', 2),
            spelling(2, 'deepseek/deepseek-v4.1-flash', 'hf:deepseek-ai/deepseek-v4.1-flash-1017@main', 1),
            spelling(3, 'deepseek/deepseek-v4.1-pro', 'hf:deepseek-ai/DeepSeek-V4.1-Pro', 0.5),
            spelling(4, 'deepseek/deepseek-v4.1-flash', 'hf:other/model', 0.1),
        ]
        const p = await pickCandidates(deps(ops), request('deepseek-v4-1-flash'))
        expect(ids(p.operators)).toEqual([2, 1])
        expect(p.operators.map((o) => modelFor(p.wireIds, o, 'deepseek-v4-1-flash'))).toEqual([
            'deepseek/deepseek-v4.1-flash',
            'deepseek-v4-1-flash',
        ])
    })

    it('pools nothing with splitEquivalentModels', async () => {
        const ops = [spelling(1, 'a', 'hf:org/m', 2), spelling(2, 'b', 'hf:org/m', 1)]
        const p = await pickCandidates(deps(ops, { splitEquivalentModels: true }), request('a'))
        expect(ids(p.operators)).toEqual([1])
        expect(p.wireIds).toBeUndefined()
    })

    // An image-edit body is multipart, whose model can't be renamed.
    it('pools nothing for an image edit', async () => {
        const edits = { imageEditRateMicroUsdc: 1000, advertisesImageEdit: true, outputModalities: ['image'] }
        const ops = [spelling(1, 'a', 'hf:org/m', 2), spelling(2, 'b', 'hf:org/m', 1)]
        for (const o of ops) Object.assign(o.modelCapacities[o.models[0]!]!, edits)
        const p = await pickCandidates(deps(ops), request('a', { endpoint: '/v1/images/edits' as Endpoint, body: '' }))
        expect(ids(p.operators)).toEqual([1])
    })

    it.each([
        ['prefer', [1, 3, 2]],
        ['strict', [1]],
    ] as const)('keeps a %s pin first', async (policy, want) => {
        const ops = [spelling(1, 'a', 'hf:org/m', 5), spelling(2, 'a', 'hf:org/m', 4), spelling(3, 'b', 'hf:org/m', 1)]
        const d = deps(ops, { affinityPolicy: policy })
        d.toolAffinity.record({ op: 1, node: 1 }, ['call_1'])
        const body = '{"model":"a","messages":[{"role":"tool","tool_call_id":"call_1","content":"x"}]}'
        const p = await pickCandidates(d, request('a', { body }))
        expect(ids(p.operators)).toEqual(want)
    })

    it.each([
        ['prefer', [3, 2, 1]],
        ['strict', [3]],
    ] as const)('keeps a %s pin on a pooled node, under its own id', async (policy, want) => {
        const ops = [spelling(1, 'a', 'hf:org/m', 5), spelling(2, 'a', 'hf:org/m', 4), spelling(3, 'b', 'hf:org/m', 9)]
        const d = deps(ops, { affinityPolicy: policy })
        d.toolAffinity.record({ op: 3, node: 1 }, ['call_1'])
        const body = '{"model":"a","messages":[{"role":"tool","tool_call_id":"call_1","content":"x"}]}'
        const p = await pickCandidates(d, request('a', { body }))
        expect(ids(p.operators)).toEqual(want)
        expect(modelFor(p.wireIds, p.operators[0]!, 'a')).toBe('b')
    })

    it("ranks by the caller's provider.order across spellings", async () => {
        const ops = [spelling(1, 'a', 'hf:org/m', 10), spelling(3, 'b', 'hf:org/m', 1)]
        const prefs = extractRoutingPreferences('{"provider":{"order":["1"]}}')
        expect(prefs.order.length).toBeGreaterThan(0)
        const p = await pickCandidates(deps(ops), request('a', { prefs }))
        expect(ids(p.operators)).toEqual([1, 3])
    })

    it.each([false, true])('continues a response begun on a pooled node (split %s)', async (split) => {
        const ops = [spelling(1, 'a', 'hf:org/m', 1), spelling(3, 'b', 'hf:org/m', 1)]
        const d = deps(ops, { splitEquivalentModels: split })
        d.responseAffinity.record({ op: 3, node: 1 }, ['resp_1'])
        const p = await pickCandidates(
            d,
            request('a', { endpoint: '/v1/responses', body: '{"model":"a","previous_response_id":"resp_1","input":[]}' }),
        )
        if (split) {
            expect(p.affinityBlocked).toBe(true)
            return
        }
        expect(ids(p.operators)).toEqual([3])
        expect(modelFor(p.wireIds, p.operators[0]!, 'a')).toBe('b')
    })

    // As Go's TestPickCandidates_ContinuationOnAPooledNodeMustFit.
    it('fit-checks a continuation on a pooled node against its own window', async () => {
        const small = spelling(3, 'b', 'hf:org/m', 1)
        small.modelCapacities.b!.contextWindow = 100
        const d = deps([spelling(1, 'a', 'hf:org/m', 1), small])
        d.responseAffinity.record({ op: 3, node: 1 }, ['resp_1'])
        const p = await pickCandidates(
            d,
            request('a', {
                endpoint: '/v1/responses',
                body: '{"model":"a","previous_response_id":"resp_1","input":[]}',
                sizing: { model: 'a', inputTokens: 1000, maxOutputTokens: 1, inputTokensV2: 0, deriveMaxOutput: false, maxOutputCeiling: 0 },
            }),
        )
        expect(p.affinityBlocked).toBe(true)
        expect(p.affinityBlockReason).toContain('cannot fit')
    })

    it.each([
        [false, 32768],
        [true, 8192],
    ])('clamps to the pooled ceilings (split %s)', async (split, want) => {
        const capped = (o: Operator, maxOut: number) => {
            Object.assign(o.modelCapacities[o.models[0]!]!, { maxOutputTokens: maxOut, contextWindow: 1_000_000 })
            return o
        }
        const ops = [capped(spelling(1, 'a', 'hf:org/m', 1), 8192), capped(spelling(3, 'b', 'hf:org/m', 1), 32768)]
        expect(await poolMaxOutput(deps(ops, { splitEquivalentModels: split }), 'a', 'none', extractRoutingPreferences('{}'))).toBe(want)
    })

    it('reaches the model when only a staging node serves the named spelling', async () => {
        const ops = [spelling(1, 'a', 'hf:org/m', 1, { staging: true }), spelling(2, 'b', 'hf:org/m', 1)]
        const p = await pickCandidates(deps(ops), request('a'))
        expect(p.operators.map((o) => modelFor(p.wireIds, o, 'a'))).toEqual(['b'])
    })
})
