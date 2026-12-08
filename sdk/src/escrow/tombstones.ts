/*
 * Copyright (c) 2026. TxnLab Inc.
 * SPDX-License-Identifier: Apache-2.0
 */

// The escrow's tombstones: a permanent record, written by an account's own
// call (setTombstone, ./calls), that the account's key was retired. ZeroSignal
// Connect writes one for each app key a user switches off, and reads them to
// find an app's live key.

import type algosdk from 'algosdk'
import { tombstoneBoxKey } from '@txnlab/zs-proto/escrow'

import { type EscrowReadOptions, ESCROW_READ_MAX_CALLS, simulateEscrowReads } from './algod.js'

/** The most addresses one readTombstones takes: a group's limit, less the mbrForTombstone call. */
export const TOMBSTONE_READ_MAX = ESCROW_READ_MAX_CALLS - 1

/**
 * Whether each of `addresses` has a tombstone, in order, what writing one
 * costs (setTombstone's payment), and the round it was all read at: one
 * simulated group, so every answer is from that round.
 *
 * Simulated, not a box GET: algod answers a missing box with a 404, which a
 * gateway's error can imitate, while a simulate's answer either decodes to the
 * app's own bool or throws. So nothing short of the app's `false` reads as "no
 * tombstone". Each call names its box rather than leaving the node to fill in
 * unnamed resources, so a box name that drifted from the contract's fails the
 * read loudly.
 */
export async function readTombstones(
    algod: algosdk.Algodv2,
    appId: bigint,
    addresses: readonly string[],
    opts: EscrowReadOptions = {},
): Promise<{ tombstoned: boolean[]; mbr: bigint; round: bigint }> {
    if (addresses.length > TOMBSTONE_READ_MAX) {
        throw new Error(`escrow: one tombstone read takes at most ${TOMBSTONE_READ_MAX} addresses`)
    }
    // Two identical transactions cannot share a group: algod refuses it.
    if (new Set(addresses).size !== addresses.length) {
        throw new Error('escrow: a tombstone read names an address twice')
    }
    const { values, round } = await simulateEscrowReads(
        algod,
        appId,
        [
            ...addresses.map((a) => ({ method: 'hasTombstone', args: [a], boxes: [tombstoneBoxKey(a)] })),
            { method: 'mbrForTombstone' },
        ],
        opts,
    )
    const tombstoned = addresses.map((_, i) => {
        const v = values[i]
        if (typeof v !== 'boolean') throw new Error('escrow: hasTombstone answered with no bool')
        return v
    })
    const mbr = values[addresses.length]
    if (typeof mbr !== 'bigint' || mbr <= 0n) throw new Error('escrow: mbrForTombstone named no cost')
    return { tombstoned, mbr, round }
}
