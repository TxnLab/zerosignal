/*
 * Copyright (c) 2026. TxnLab Inc.
 * SPDX-License-Identifier: Apache-2.0
 */

// Internal: how the SDK sends a Solana transaction of its own, for the payer's
// wallet and a grant's owner alike. Go shares them as SolanaWallet's send and
// refundFallback (go/zs solana_ack.go).

import {
    type Instruction,
    type PublicKey,
    TOKEN_PROGRAM_ID,
    compileMessage,
    encodeBase58,
    encodeTransaction,
    newTransaction,
    signTransactionWith,
} from '@txnlab/zs-proto/solana'
import { type Deployment, type Ending, TOKEN_INITIALIZED, decodeConfig, decodeTokenAccount } from '@txnlab/zs-proto/solana/zsescrow'

import { SentSettleError } from '../ack.js'
import type { SolanaFeePayer } from '../ports.js'
import { type ConfirmOptions, confirmSignature } from './confirm.js'
import { type SolanaRpc, solanaSendRefused, txErrorName } from './rpc.js'

// Confirmed, as the rent pool reads and sends.
const COMMITMENT = 'confirmed'

/**
 * Bounds each transaction sendSolana sends, and so the refund watchdog's
 * refund_inactive or settle_lapsed, which waits for its transaction to confirm.
 * A blockhash lives about 150 blocks, a minute or so, and the wait ends once the
 * confirmed height passes it, so this outlasts it: cut short, a refund that
 * landed late would read as a ticket gone and the watchdog would never report it
 * refunded, where Algorand's returns once algod accepts it. Go's
 * solanaEndingTimeout.
 */
export const SOLANA_ENDING_TIMEOUT_MS = 3 * 60_000

/** The payer's own ack transaction once sent. Go's solanaAck. */
export interface SolanaAck {
    signature: string
    /** What the payer paid for it. */
    feeLamports: bigint
}

/**
 * An ack that was sent, or may have been, and didn't settle: it landed and
 * failed, having paid feeLamports, with txErr the TransactionError whose custom
 * code tells a deadline the ack lost to apart from a refund it couldn't route;
 * or it was never seen to confirm (feeLamports 0, txErr null), and unless the
 * cause is a TransactionExpiredError it may still land, so the signature lets
 * the caller look before it sends another.
 */
export class SolanaAckSendError extends SentSettleError {
    override readonly name = 'SolanaAckSendError'

    constructor(
        readonly signature: string,
        readonly feeLamports: bigint,
        readonly txErr: unknown,
        msg: string,
        cause?: unknown,
        /** Why the send failed, when the transaction may have gone out all the same. */
        readonly sendErr?: unknown,
    ) {
        super({ txid: signature, payerFeeMicroalgos: feeLamports }, msg, cause)
    }
}

/** Who sends, and over what. */
export interface SolanaSender {
    rpc: SolanaRpc
    /** Whose transaction it is. */
    signer: SolanaFeePayer
    /** Signs the same message beside the signer and pays instead. */
    feePayer?: SolanaFeePayer | undefined
    confirm?: Omit<ConfirmOptions, 'signal'> | undefined
}

/**
 * Signs ixs as the signer's own transaction, sends it and waits for it to
 * confirm. cost is what the transaction costs: it sets no priority fee, so it
 * is the signature fee for each signature the runtime verifies, its own and any
 * precompile's. With a fee payer the signer's fee is 0. A failure once it was
 * sent, or may have been, throws SolanaAckSendError. The wait ends by
 * SOLANA_ENDING_TIMEOUT_MS, since on a node whose height stands still nothing
 * else would end it.
 */
export async function sendSolana(s: SolanaSender, what: string, ixs: Instruction[], cost: bigint, caller: AbortSignal | undefined): Promise<SolanaAck> {
    const sponsor = s.feePayer
    const fee = sponsor === undefined ? cost : 0n
    let bh
    try {
        bh = await s.rpc.getLatestBlockhash({ commitment: COMMITMENT, signal: caller })
    } catch (err) {
        throw new Error(`solana wallet: ${what}: blockhash: ${message(err)}`, { cause: err })
    }
    let tx
    try {
        tx = newTransaction(compileMessage(sponsor?.address ?? s.signer.address, bh.blockhash, ixs, 'legacy'))
        await signTransactionWith(tx, s.signer.address, s.signer)
        if (sponsor !== undefined) await signTransactionWith(tx, sponsor.address, sponsor)
    } catch (err) {
        throw new Error(`solana wallet: ${what}: ${message(err)}`, { cause: err })
    }
    // The first signature names a transaction, so one whose answer was lost can
    // still be looked for.
    const signature = encodeBase58(tx.signatures[0]!)
    const timeout = AbortSignal.timeout(SOLANA_ENDING_TIMEOUT_MS)
    const signal = caller === undefined ? timeout : AbortSignal.any([caller, timeout])
    let lost: unknown
    try {
        // Preflight at the commitment the ticket was read at, which the
        // RPC's finalized default may not have reached.
        await s.rpc.sendTransaction(encodeTransaction(tx), { preflightCommitment: COMMITMENT, signal })
    } catch (err) {
        if (solanaSendRefused(err)) throw new Error(`solana wallet: send ${what}: ${message(err)}`, { cause: err })
        lost = err
    }
    let r
    try {
        r = await confirmSignature(s.rpc, signature, bh.lastValidBlockHeight, COMMITMENT, { ...s.confirm, signal })
    } catch (err) {
        const how = lost === undefined ? '' : ` may have been sent: ${message(lost)}; looking for it`
        throw new SolanaAckSendError(signature, 0n, null, `solana wallet: ${what} ${signature}${how}: ${message(err)}`, err, lost)
    }
    if (r.err !== null) {
        throw new SolanaAckSendError(signature, fee, r.err, `solana wallet: ${what} ${signature} failed: ${txErrorName(r.err)} ${JSON.stringify(r.err)}`)
    }
    return { signature, feeLamports: fee }
}

/**
 * The treasury's USDC account, writable, when the token account a refund goes
 * to, owner's, can't take one, so the refund is forfeited to it as Algorand's
 * payOrForfeit forfeits it. owner is the payer, or the grant that paid.
 * Otherwise the ending leaves it out: a write lock on the one protocol-wide
 * account would put every settle in one lane. The treasury comes from the
 * Config, which set_config can change.
 */
export async function refundFallback(
    rpc: SolanaRpc,
    d: Deployment,
    what: string,
    owner: PublicKey,
    signal: AbortSignal | undefined,
): Promise<Pick<Ending, 'treasury' | 'fallback'>> {
    let acct
    try {
        acct = await rpc.getAccountInfo(d.tokenAccount(owner), { commitment: COMMITMENT, signal })
    } catch (err) {
        throw new Error(`solana wallet: ${what}: read the token account the refund goes to: ${message(err)}`, { cause: err })
    }
    if (canReceiveRefund(acct, d.mint, owner)) return {}
    let cfg
    try {
        cfg = await rpc.getAccountInfo(d.config(), { commitment: COMMITMENT, signal })
    } catch (err) {
        throw new Error(`solana wallet: ${what}: read config: ${message(err)}`, { cause: err })
    }
    if (cfg === null || cfg.owner !== d.program) throw new Error(`solana wallet: ${what}: program ${d.program} has no Config`)
    let config
    try {
        config = decodeConfig(cfg.data)
    } catch (err) {
        throw new Error(`solana wallet: ${what}: ${message(err)}`, { cause: err })
    }
    return { treasury: config.treasury, fallback: 'writable' }
}

/** The program's can_receive: a token account of mint, owned by owner and not frozen, which the token program owns. Go's canReceiveRefund. */
export function canReceiveRefund(acct: { owner: PublicKey; data: Uint8Array } | null, mint: PublicKey, owner: PublicKey): boolean {
    if (acct === null || acct.owner !== TOKEN_PROGRAM_ID) return false
    try {
        const t = decodeTokenAccount(acct.data)
        return t.mint === mint && t.owner === owner && t.state === TOKEN_INITIALIZED
    } catch {
        return false
    }
}

function message(err: unknown): string {
    return err instanceof Error ? err.message : String(err)
}
