/*
 * Copyright (c) 2026. TxnLab Inc.
 * SPDX-License-Identifier: Apache-2.0
 */

// What a payer on a spending grant is shown: the rule replays
// testdata/grant_catalog_vectors.json from proto/go/zs TestGrantCatalogVectors,
// and the Client's part ports TestClient_CatalogIsTheGrants and
// TestClient_Grant.

import { readFileSync } from 'node:fs'
import type { OperatorDetailsModel } from '@txnlab/zs-proto/inject'
import type { Grant, GrantKey } from '@txnlab/zs-proto/grant'
import { GRANTS_MIN_VERSION } from '@txnlab/zs-proto/wire'
import { describe, expect, it } from 'vitest'

import { catalogFor } from '../src/grant-catalog.js'
// payableOperators and aggregateModelGroups from the package's entry, where a
// host that has an owner pick a grant's operators takes them from.
import { Client, type Config, type Rail, aggregateModelGroups, payableOperators, solanaDevnet, testnet } from '../src/index.js'
import { type Operator, modelCapacityOf } from '../src/operator.js'
import type { GrantReading } from '../src/parts.js'
import { aggregateModelDetails, aggregateModels } from '../src/registry/aggregate.js'
import { testOperator } from './fixtures.js'

interface CatalogNode {
    id: number
    node_id: number
    proto_version: string
    models: OperatorDetailsModel[]
    bare_models: string[]
}

const vectors = JSON.parse(readFileSync(new URL('../../testdata/grant_catalog_vectors.json', import.meta.url), 'utf8')) as {
    cases: {
        name: string
        rail: Rail
        operators: number[] | null
        nodes: CatalogNode[]
        payable: { id: number; node_id: number; models: string[] }[]
    }[]
}

const node = (n: CatalogNode): Operator =>
    testOperator({
        id: n.id,
        nodeId: n.node_id,
        protoVersion: n.proto_version,
        models: [...n.models.map((m) => m.id), ...n.bare_models],
        modelCapacities: Object.fromEntries(n.models.map((m) => [m.id, modelCapacityOf(m)])),
    })

const grantFor = (operators: number[]) => ({ operators: Array.from({ length: 8 }, (_, i) => BigInt(operators[i] ?? 0)) }) as unknown as Grant

describe('grant_catalog vectors', () => {
    it.each(vectors.cases)('$name', (c) => {
        const ops = c.nodes.map(node)
        const before = structuredClone(ops)
        const got = payableOperators(c.rail, ops, c.operators === null ? null : grantFor(c.operators))
        expect(got.map((op) => ({ id: op.id, node_id: op.nodeId, models: op.models }))).toEqual(c.payable)
        expect(ops).toEqual(before)
    })

    it('holds a case of each rail', () => {
        expect(new Set(vectors.cases.map((c) => c.rail))).toEqual(new Set(['algorand', 'solana']))
    })
})

const paid = (id: string): OperatorDetailsModel => ({ id, input_rate_usd_per_1m: 1, output_rate_usd_per_1m: 2 })
const fleet = [
    node({ id: 1, node_id: 1, proto_version: GRANTS_MIN_VERSION, models: [paid('m')], bare_models: [] }),
    node({ id: 2, node_id: 1, proto_version: GRANTS_MIN_VERSION, models: [paid('m'), paid('elsewhere')], bare_models: [] }),
]

function registry() {
    const every = () => true
    return {
        operators: async () => fleet,
        resolve: async () => undefined,
        allOperators: async () => fleet,
        reprobeEphemeral: async () => null,
        recordModelDemand: () => {},
        advertisedOperators: async () => fleet,
        allModels: async () => aggregateModels(fleet, every),
        allModelDetails: async () => aggregateModelDetails(fleet, every),
        modelGroups: async () => aggregateModelGroups(fleet, every),
    }
}

/** A Client that pays from grant 7, which approves operator 1, or from its own funds. */
async function client(over: Partial<Config> = {}, onGrant = true) {
    const until = BigInt(Math.floor(Date.now() / 1000)) + 3600n
    const reading: GrantReading = {
        grant: { ...grantFor([1]), active: true, expiresAt: until } as Grant,
        key: { active: true, expiresAt: until } as GrantKey,
    }
    const w = {
        reads: 0,
        read: async () => reading,
        payerAddr: () => over.solanaSigner?.address ?? 'PAYER',
        ...(onGrant && { grantId: () => '7', readGrant: () => (w.reads++, w.read()) }),
    }
    const c = await Client.create({
        signer: { address: 'PAYER', signBytes: async () => new Uint8Array(), signTransactions: async () => [] },
        network: testnet(),
        registry: registry(),
        reserveClient: { reserve: () => Promise.reject(new Error('unused')) },
        wallet: w as never,
        ...over,
    })
    return { c, w, reading }
}

describe('Client.catalog', () => {
    it('is the grant’s in every read, off the one read of it, and leaves the registry whole', async () => {
        const { c, w } = await client()
        expect(await c.catalog.allModels!()).toEqual(['m'])
        expect((await c.catalog.allModelDetails!()).map((d) => d.id)).toEqual(['m'])
        expect((await c.modelGroups())!.map((g) => g.id)).toEqual(['m'])
        expect(w.reads).toBe(1)
        expect(await c.registry.allModels!()).toEqual(['m', 'elsewhere'])

        const list = (await (await c.fetch('https://zerosignal.invalid/v1/models')).json()) as { data: { id: string }[] }
        expect(list.data.map((m) => m.id)).toEqual(['m'])
        await c.close()
    })

    it('is the registry’s for a payer with its own funds, and one that names no nodes', async () => {
        const own = await client({}, false)
        expect(own.c.catalog).toBe(own.c.registry)
        expect(await own.c.catalog.allModels!()).toEqual(['m', 'elsewhere'])
        expect((await own.c.modelGroups())!.map((g) => g.id)).toEqual(['m', 'elsewhere'])
        await own.c.close()

        const { advertisedOperators: _, ...older } = registry()
        const { c } = await client({ registry: older })
        expect(c.catalog).toBe(c.registry)
        await c.close()
        expect(catalogFor(older, undefined, 'algorand')).toBe(older)
    })

    // A model is shown at the price of the nodes the grant can pay, not at a
    // lower one it can't have.
    it('prices by the grant’s nodes', async () => {
        const priced = (id: number, rate: number) =>
            node({
                id,
                node_id: 1,
                proto_version: GRANTS_MIN_VERSION,
                models: [{ id: 'm', input_rate_usd_per_1m: rate, output_rate_usd_per_1m: rate * 2 }],
                bare_models: [],
            })
        const ops = [priced(1, 3), priced(2, 1)]
        const { c } = await client({
            registry: { ...registry(), advertisedOperators: async () => ops, allModelDetails: async () => aggregateModelDetails(ops, () => true) },
        })
        expect(await c.catalog.allModelDetails!()).toMatchObject([{ input_rate_usd_per_1m: 3, output_rate_usd_per_1m: 6 }])
        expect(await c.registry.allModelDetails!()).toMatchObject([{ input_rate_usd_per_1m: 1 }])
        await c.close()
    })

    it('is the same on a revoked grant, and nothing on a closed one', async () => {
        const revoked = await client()
        revoked.reading.grant!.active = false
        expect(await revoked.c.catalog.allModels!()).toEqual(['m'])
        await revoked.c.close()

        const closed = await client()
        closed.w.read = async () => ({ grant: null, key: null })
        expect(await closed.c.catalog.allModels!()).toEqual([])
        expect(await closed.c.catalog.allModelDetails!()).toEqual([])
        expect(await closed.c.modelGroups()).toEqual([])
        await closed.c.close()
    })

    // A free model costs a grant nothing on Solana, where it opens no ticket, so
    // it is listed there whoever serves it.
    it('goes by the rail', async () => {
        const model = { id: 'free', input_rate_usd_per_1m: 0, output_rate_usd_per_1m: 0 }
        const ops = [node({ id: 2, node_id: 1, proto_version: GRANTS_MIN_VERSION, models: [model], bare_models: [] })]
        const free = { registry: { ...registry(), advertisedOperators: async () => ops } }
        const algorand = await client(free)
        expect(await algorand.c.catalog.allModels!()).toEqual([])
        await algorand.c.close()

        const solanaSigner = {
            address: 'Vote111111111111111111111111111111111111111',
            signBytes: async () => new Uint8Array(),
            signTransactionMessage: async () => new Uint8Array(),
        }
        const solana = await client({ ...free, network: solanaDevnet(), signer: undefined, solanaSigner })
        expect(await solana.c.catalog.allModels!()).toEqual(['free'])
        await solana.c.close()
    })

    it('groups nothing under splitEquivalentModels', async () => {
        const { c } = await client({ splitEquivalentModels: true })
        expect(await c.modelGroups()).toBeUndefined()
        await c.close()
    })
})

describe('Client.grant', () => {
    it('reads the chain on every call, and says when it can’t', async () => {
        const { c, w, reading } = await client()
        expect(await c.grant()).toEqual(reading)
        expect(await c.grant()).toEqual(reading)
        expect(w.reads).toBe(2)
        w.read = () => Promise.reject(new Error('algod is down'))
        await expect(c.grant()).rejects.toThrow('algod is down')
        await c.close()
    })

    it('is undefined for a payer with its own funds', async () => {
        const { c } = await client({}, false)
        expect(await c.grant()).toBeUndefined()
        await c.close()
    })
})
