/*
 * Copyright (c) 2026. TxnLab Inc.
 * SPDX-License-Identifier: Apache-2.0
 */

// Internal: what the journal sweep reaches inside the SDK's Wallet, as Go's
// walletChain reads *Wallet's unexported fields.

import type { EscrowChain, SponsoredCall } from './wallet.js'

/** The escrow access behind one Wallet, and the payer it acts as. */
export interface WalletParts {
    chain: EscrowChain
    payer: string
    /** The spending grant it opens from, 0n for the payer's own funds. */
    grantId: bigint
    /** Its fee payer, spread into each call. */
    sponsored: SponsoredCall
    /** Rejects with AgentUnfundedError for an agent key that can't pay for a call. */
    canPayFee(): Promise<void>
}

/** Each Wallet's parts, set by its constructor. */
export const walletParts = new WeakMap<object, WalletParts>()
