/*
 * Copyright (c) 2026. TxnLab Inc.
 * SPDX-License-Identifier: Apache-2.0
 */

// What a payer on a spending grant is shown. Its catalog lists only what the
// grant can pay for: an app that picks a model from the full one would pick
// some whose every request is refused. The twin of proto/go/zs grant_catalog.go.

import type { OperatorDetailsModel } from '@txnlab/zs-proto/inject'
import type { Grant } from '@txnlab/zs-proto/grant'

import { type GrantPayer, grantBars } from './grant.js'
import type { Rail } from './network.js'
import type { Operator } from './operator.js'
import type { ModelCatalog, RegistryProvider } from './parts.js'
import { type ModelGroup, aggregateModelDetails, aggregateModelGroups, aggregateModels } from './registry/aggregate.js'

/**
 * registry's catalog as the payer is shown it: registry itself, or on a
 * spending grant one that lists only the models the grant can pay for, at the
 * nodes it can pay: none once the grant is closed. A registry without
 * advertisedOperators is shown whole. Whether the grant is revoked, expired or
 * spent changes nothing here; a request then says so. Go's Client.Catalog.
 */
export function catalogFor(registry: RegistryProvider, grant: GrantPayer | undefined, rail: Rail): ModelCatalog {
    const advertised = registry.advertisedOperators?.bind(registry)
    if (grant === undefined || advertised === undefined) return registry
    const operators = async (signal?: AbortSignal) => {
        const { grant: g, gone } = await grant.listed(signal)
        return gone ? [] : payableOperators(rail, await advertised(signal), g)
    }
    const every = () => true
    return {
        allModels: async (signal): Promise<string[]> => aggregateModels(await operators(signal), every),
        allModelDetails: async (signal): Promise<OperatorDetailsModel[]> => aggregateModelDetails(await operators(signal), every),
        modelGroups: async (signal): Promise<ModelGroup[]> => aggregateModelGroups(await operators(signal), every),
    }
}

/**
 * payableOperators is ops with each one's models cut to those g can pay it for,
 * and the nodes left with none dropped. grant_catalog_vectors.json pins it.
 */
export function payableOperators(rail: Rail, ops: readonly Operator[], g: Grant | null): Operator[] {
    return ops
        .map((op) => ({ ...op, models: op.models.filter((m) => grantBars(rail, op, m, g) === undefined) }))
        .filter((op) => op.models.length > 0)
}
