/*
 * Copyright (c) 2026. TxnLab Inc.
 * SPDX-License-Identifier: Apache-2.0
 */

// The doctor's part for a payer on a spending grant, the same on either rail:
// the grant and the agent key's place on it are judged in place of USDC and a
// ticket pool the agent doesn't need. The twin of go/zs grant_doctor.go.

import { type Grant, type GrantReason, checkAnyGrantTicket, grantReasonText } from '@txnlab/zs-proto/grant'

import { errorKinds } from './codes.js'
import type { ResolvedConfig } from './config.js'
import { type DoctorStatus, message, micros } from './doctor.js'
import type { GrantReading } from './parts.js'

/** What the doctor reads of the spending grant that pays. */
export interface DoctorGrant {
    /** The grant as Config.grantId names it. */
    id: string
    /** Whether another account pays for what the agent sends itself. */
    feePayer: boolean

    err?: string | undefined
    /** Why the grant would pay for no ticket at all, absent when it would for one. */
    refusal?: GrantReason | undefined
    /** Its micro-USDC. */
    balance: bigint
    /** How many more tickets its deposit backs. */
    freeSlots: bigint
    /** How many more tickets the agent key may have open. */
    keySlots: bigint
}

/** doctorGrant is the grant a resolved config names, undefined for a payer with its own funds. */
export function doctorGrant(cfg: ResolvedConfig): DoctorGrant | undefined {
    if (cfg.grantId === '') return undefined
    const feePayer = cfg.feePayer !== undefined || cfg.solanaFeePayer !== undefined
    return { id: cfg.grantId, feePayer, balance: 0n, freeSlots: 0n, keySlots: 0n }
}

/**
 * readDoctorGrant fills in base from read, and returns the grant itself for the
 * operators it approves, null when it isn't on chain or couldn't be read.
 */
export async function readDoctorGrant(base: DoctorGrant, read: () => Promise<GrantReading>): Promise<{ read: DoctorGrant; grant: Grant | null }> {
    let got: GrantReading
    try {
        got = await read()
    } catch (err) {
        return { read: { ...base, err: message(err) }, grant: null }
    }
    const { grant, key } = got
    const refusal = checkAnyGrantTicket(grant, key, BigInt(Math.floor(Date.now() / 1000)))
    return {
        read: {
            ...base,
            ...(refusal === undefined ? {} : { refusal }),
            balance: grant?.balance ?? 0n,
            freeSlots: grant?.freeSlots ?? 0n,
            keySlots: key !== null && key.maxOpenTickets > key.openTickets ? key.maxOpenTickets - key.openTickets : 0n,
        },
        grant,
    }
}

/** grantVerdict is the grant check. */
export function grantVerdict(g: DoctorGrant): [DoctorStatus, string] {
    if (g.err) return ['fail', `can't read spending grant ${g.id}: ${g.err}`]
    if (!g.refusal) {
        return [
            'pass',
            `spending grant ${g.id} pays for this agent key: it holds ${micros(g.balance)} USDC and backs ${g.freeSlots} more tickets, and the key may open ${g.keySlots} more`,
        ]
    }
    // One that ends as open tickets settle is a pool in use, not a broken setup.
    const status = errorKinds.get(g.refusal) === 'busy' ? 'warn' : 'fail'
    return [status, `spending grant ${g.id} pays for no ticket now: ${grantReasonText(g.refusal)}`]
}

/**
 * agentWithoutCoin is the verdict on an agent key that holds none of the fee
 * coin, which its turns don't need.
 */
export function agentWithoutCoin(address: string, coin: string, net: string, g: DoctorGrant): [DoctorStatus, string] {
    if (g.feePayer) {
        return ['pass', `${address} holds no ${coin} on ${net} and needs none: the grant pays for its turns, and the fee payer for what it sends itself`]
    }
    return ['warn', `${address} holds no ${coin} on ${net}; the grant pays for its turns, but without a fee payer it can't dispute a receipt or end a ticket itself`]
}
