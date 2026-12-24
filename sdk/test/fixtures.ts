/*
 * Copyright (c) 2026. TxnLab Inc.
 * SPDX-License-Identifier: Apache-2.0
 */

import type { DoctorGrant } from '../src/grant-doctor.js'
import type { Operator } from '../src/index.js'

/** The grant of a doctor_vectors.json reading, its quantities read from their decimal strings. */
export function doctorGrantOf(raw: Record<string, unknown>): DoctorGrant {
    const n = (k: string) => BigInt(raw[k] as string)
    return { ...raw, balance: n('balance'), freeSlots: n('freeSlots'), keySlots: n('keySlots') } as DoctorGrant
}

/** An operator with every field zero but its identity, overridden by over. */
export function testOperator(over: Partial<Operator> = {}): Operator {
    return {
        id: 7,
        nodeId: 2,
        ownerAddr: 'OWNER',
        signingAddr: 'SIGNER',
        ticketSigningKey: new Uint8Array(32),
        baseUrl: 'https://node.example.com',
        models: [],
        staging: false,
        ephemeralExpiry: 0,
        ephemeralIssuedAt: 0,
        modelCapacities: {},
        builtinTools: [],
        maxToolIters: 0,
        toolHeadroomPerIteration: 0,
        protoVersion: '',
        reachable: true,
        metrics: { latencyEwmaMs: 0, tokensPerSecEwma: 0 },
        minChargeOutputTokens: 0,
        minChargeAlgoTxns: 0,
        minChargeMicroUsdc: 0,
        ...over,
    }
}
