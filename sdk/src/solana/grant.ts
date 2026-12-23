/*
 * Copyright (c) 2026. TxnLab Inc.
 * SPDX-License-Identifier: Apache-2.0
 */

// Internal: a Solana spending grant as it stands, the twin of
// go/solana/rpc/grant.go.

import type { Grant, GrantKey } from '@txnlab/zs-proto/grant'
import { type PublicKey, TOKEN_PROGRAM_ID } from '@txnlab/zs-proto/solana'
import {
    type Deployment,
    GRANT_SIZE,
    TICKET_SIZE,
    TOKEN_INITIALIZED,
    decodeGrant,
    decodeGrantKey,
    decodeTokenAccount,
    grantKeyView,
    grantView,
} from '@txnlab/zs-proto/solana/zsescrow'

import type { Account, CallOptions, SolanaRpc } from './rpc.js'

/**
 * readSolanaGrant reads a spending grant and agent's key on it, as checkGrant
 * takes them, with the balance and the deposit a Solana grant holds in its
 * accounts rather than its record. A null record is one that isn't on chain.
 * The reads are separate requests, so a ticket opened between them can still
 * make an open fail that they say is allowed. Go's rpc.ReadGrant.
 */
export async function readSolanaGrant(
    rpc: SolanaRpc,
    d: Deployment,
    grant: PublicKey,
    agent: PublicKey,
    o: CallOptions,
): Promise<{ grant: Grant | null; key: GrantKey | null }> {
    const account = (what: string, key: PublicKey) => named(`read ${what} ${key}`, rpc.getAccountInfo(key, o))
    const rent = (size: number) => named(`rent of ${size} bytes`, rpc.getMinimumBalanceForRentExemption(size, o))
    const [record, key, usdc, grantRent, ticketRent] = await Promise.all([
        account('grant', grant),
        account('grant key', d.grantKey(grant, agent)),
        account('grant token account', d.tokenAccount(grant)),
        rent(GRANT_SIZE),
        rent(TICKET_SIZE),
    ])

    // An account the program doesn't own is no grant or key: anyone can send
    // lamports to either address before it exists.
    let g: Grant | null = null
    if (record !== null && record.owner === d.program) {
        const spare = record.lamports > grantRent ? record.lamports - grantRent : 0n
        const free = ticketRent > 0n ? spare / ticketRent : 0n
        g = decoded(`grant ${grant}`, () => grantView(decodeGrant(record.data), spendableUsdc(usdc, d, grant), free))
    }
    let k: GrantKey | null = null
    if (key !== null && key.owner === d.program) {
        k = decoded(`key of ${agent} on grant ${grant}`, () => grantKeyView(decodeGrantKey(key.data)))
    }
    return { grant: g, key: k }
}

/**
 * What an open can take from the grant's token account: 0 for one that doesn't
 * exist or is frozen, which the token program refuses to debit. Go's
 * rpc.SpendableUSDC.
 */
export function spendableUsdc(acct: Account | null, d: Deployment, owner: PublicKey): bigint {
    if (acct === null || acct.owner !== TOKEN_PROGRAM_ID) return 0n
    const t = decodeTokenAccount(acct.data)
    return t.mint === d.mint && t.owner === owner && t.state === TOKEN_INITIALIZED ? t.amount : 0n
}

async function named<T>(what: string, p: Promise<T>): Promise<T> {
    try {
        return await p
    } catch (err) {
        throw failed(what, err)
    }
}

function decoded<T>(what: string, read: () => T): T {
    try {
        return read()
    } catch (err) {
        throw failed(what, err)
    }
}

function failed(what: string, err: unknown): Error {
    return new Error(`solana rpc: ${what}: ${err instanceof Error ? err.message : String(err)}`, { cause: err })
}
