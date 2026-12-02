/*
 * Copyright (c) 2026. TxnLab Inc.
 * SPDX-License-Identifier: Apache-2.0
 */

// Replays testdata/equivalent_model_vectors.json from proto/go/zs
// TestEquivalentModelVectors: which wire ids name the same model. groups is
// the catalog's one entry per model (aggregateModelGroups); matches is, per
// id, the identity matcher's verdict on every other (node, id)
// (operatorIdentityMatcher) and the nodes dispatch presents to selection under
// that id (poolSpellings).

import { readFileSync } from 'node:fs'
import type { OperatorDetailsModel } from '@txnlab/zs-proto/inject'
import { describe, expect, it } from 'vitest'

import { type Operator, modelCapacityOf } from '../src/operator.js'
import { aggregateModelGroups, aggregateModels } from '../src/registry/aggregate.js'
import { operatorIdentityMatcher, poolSpellings } from '../src/routing/equivalent.js'
import { testOperator } from './fixtures.js'

interface Node {
    id: number
    node_id: number
    owner: string
    reachable: boolean
    models: OperatorDetailsModel[]
}

interface Case {
    name: string
    nodes: Node[]
    groups: { id: string; members: string[]; details: OperatorDetailsModel | null }[]
    matches: { model: string; admitted: Admit[]; pooled: Admit[] }[]
}

type Admit = { operator: number; node: number; model: string }

const vectors = JSON.parse(readFileSync(new URL('../../testdata/equivalent_model_vectors.json', import.meta.url), 'utf8')) as {
    cases: Case[]
}

function operatorOf(n: Node): Operator {
    return testOperator({
        id: n.id,
        nodeId: n.node_id,
        ownerAddr: n.owner,
        reachable: n.reachable,
        models: n.models.map((m) => m.id),
        modelCapacities: Object.fromEntries(n.models.map((m) => [m.id, modelCapacityOf(m)])),
    })
}

describe('equivalent_model vectors', () => {
    it('has cases', () => {
        expect(vectors.cases.length).toBeGreaterThan(0)
    })

    describe.each(vectors.cases.map((c) => [c.name, c] as const))('%s', (_, c) => {
        const ops = c.nodes.map(operatorOf)

        it('groups the catalog', () => {
            const got = aggregateModelGroups(ops, (op) => op.reachable).map((g) => ({ ...g, details: g.details ?? null }))
            expect(got).toEqual(c.groups)
        })

        it('matches each id', () => {
            const got = aggregateModels(ops, () => true).map((model) => {
                const matches = operatorIdentityMatcher(ops, model)
                const admitted: Admit[] = []
                if (matches !== undefined) {
                    for (const op of ops) {
                        for (const id of op.models) {
                            if (id !== model && matches(op, id)) admitted.push({ operator: op.id, node: op.nodeId, model: id })
                        }
                    }
                }
                const pool = poolSpellings(ops, model)
                const pooled = pool.aliases.map((a) => {
                    const key = `${a.id}/${a.nodeId}`
                    const id = pool.wireIds.get(key)!
                    // The alias serves model with its own id's capacities.
                    expect(a.models).toContain(model)
                    expect(a.modelCapacities[model]).toEqual(pool.orig.get(key)!.modelCapacities[id])
                    return { operator: a.id, node: a.nodeId, model: id }
                })
                return { model, admitted, pooled }
            })
            expect(got).toEqual(c.matches)
        })
    })
})
