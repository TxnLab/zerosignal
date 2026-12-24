/*
 * Copyright (c) 2026. TxnLab Inc.
 * SPDX-License-Identifier: Apache-2.0
 */

// The payer's escrow side, mirroring proto/go/zs Wallet and OpenHandle. The
// decisions live here: the open group's checks and the payer's signature on
// it, the prepaid pool's funding and the one retry a failed open earns, and
// the ack between the node's settle group and a standalone settle. What
// reaches the chain goes through EscrowChain, so a host can bring its own
// algod access without being able to skip a check.

import { base64 } from '@scure/base'
import algosdk from 'algosdk'
import { type TicketRecord, ticketView } from '@txnlab/zs-proto/escrow'
import type { Ticket, UsageReceipt } from '@txnlab/zs-proto/ticket'
import { receiptSigDigest } from '@txnlab/zs-proto/ticket'

import {
    type AckSettleResult,
    NoResolveFrozenError,
    NoSettleAckRouteError,
    type SettleSubmission,
    ackSettle,
    settleArgsOf,
    settleGroupSpecOf,
} from './ack.js'
import { type CompletedOpenGroup, completeOpenGroup, type OpenGroupSpec } from './escrow/open.js'
import { completeSettleGroup } from './escrow/settle.js'
import { AgentUnfundedError, noGrantsError } from './grant.js'
import { type MbrDeposit, type MbrPoolChain, MbrDepositUnaffordableError, ensureMbrDeposit, mbrPoolState } from './mbr.js'
import type { Operator } from './operator.js'
import type { EscrowCall, GrantReading, OpenHandle, ProtestReasonCode, SettleOutcome, WalletOpener } from './parts.js'
import { type FeePayer, type Logger, type Signer, discardLogger } from './ports.js'
import { SETTLE_SUBMIT_TIMEOUT_MS } from './receipt-check.js'
import { type ClaimVerdict, type SettleArgs, judgeClaim } from './reconcile.js'
import { refundSources } from './refund-watchdog.js'
import { sleep } from './sleep.js'
import { walletParts } from './wallet-parts.js'

/** The escrow deployment the payer's groups must name. */
export interface EscrowChainConfig {
    appId: bigint
    /** The application account, receiver of the open's USDC transfer. */
    appAddress: string
    usdcAssetId: bigint
    /**
     * The contract's grace global: the settlement window of a ticket opened
     * with settlementGraceSeconds 0, as the payer opens every one. 0 when the
     * global is absent, a misconfigured deployment.
     */
    settlementGraceDefault: bigint
    /**
     * Whether the deployed approval program routes resolveFrozen
     * (programHasMethod), Go's EscrowChainConfig.ResolvesFrozen. Without it a
     * frozen ticket's escrow is locked for good, so the payer sends no freeze
     * of an over-claim, and no half of its own on an open box after a failed
     * group submit. The first half the standalone ack or the reconciler's
     * resettle posts on an open box is not gated. Absent is false.
     */
    resolvesFrozen?: boolean
    /** Whether the deployed app opens tickets from spending grants. Absent is false. Go's HasGrants. */
    hasGrants?: boolean
}

/**
 * What each call the payer sends of its own can carry. Go's FeePayer field on
 * its escrow args.
 */
export interface SponsoredCall {
    /**
     * Pays the call's network fee in the payer's place. An EscrowChain that
     * ignores it leaves the payer to pay, which an agent key that holds nothing
     * can't.
     */
    feePayer?: FeePayer
}

/** The payer's half of settle(); the contract freezes the ticket if any value differs from the node's. */
export interface PayerSettleCall extends SponsoredCall {
    /** The 16-byte ticket id. */
    ticketIdRaw: Uint8Array
    args: SettleArgs
    maxPrice: bigint
    payer: string
    operatorOwnerAddr: string
    operatorId: bigint
    nodeId: bigint
    /** The spending grant that paid for the ticket; absent or 0 for a wallet ticket. */
    grantId?: bigint
    /**
     * Set by a caller that read the box and expects this call not to finalize
     * the ticket: a first half on an open box, or a half that mismatches an
     * operator claim and so takes the contract's freeze branch. Neither fires
     * a disbursement or an op-up, so the fee covers the outer call alone. A
     * call that does reach finalize with it set reverts for want of fee, which
     * commits nothing. Go's escrow.SettleArgs.OuterFeeOnly.
     */
    outerFeeOnly?: boolean
}

export interface ProtestCall extends SponsoredCall {
    ticketIdRaw: Uint8Array
    amountCharged: bigint
    /** 32 bytes. */
    receiptDigest: Uint8Array
    /** 64 bytes. */
    receiptSig: Uint8Array
    // No dispute_excerpt: EscrowChain.protest always sends it empty. The chain
    // is public, so reply bytes there would be published for good, and no
    // excerpt proves a body_hash mismatch, since only the whole reply hashes
    // to it; the node's signed receipt is the evidence. Having no field for it
    // means no caller can send content. As Go's escrow.ProtestArgs.
    reason: ProtestReasonCode
    operatorId: bigint
    nodeId: bigint
    payer: string
}

export interface RefundInactiveCall extends SponsoredCall {
    /** Who sends the call, which anyone may, such as a grant's owner; absent is the payer. */
    sender?: string
    ticketIdRaw: Uint8Array
    operatorId: bigint
    nodeId: bigint
    payer: string
    /** The spending grant that paid for the ticket; absent or 0 for a wallet ticket. */
    grantId?: bigint
}

export interface SettleLapsedCall extends SponsoredCall {
    /** As RefundInactiveCall's. */
    sender?: string
    ticketIdRaw: Uint8Array
    operatorId: bigint
    nodeId: bigint
    /** A fallback: the chain prefers the owner the box snapshotted at open(). */
    operatorOwnerAddr: string
    payer: string
    /**
     * The spending grant that paid for the ticket; absent or 0 for a wallet
     * ticket. A fallback too: the chain prefers the box's.
     */
    grantId?: bigint
}

/**
 * EscrowChain is the escrow app as the wallet reaches it, Go's escrow.Client.
 * Each call that acts as the payer signs as the payer named in it. signal is
 * the request's, as Go's ctx is. The pool calls take none, so an
 * implementation bounds those itself: a pool read that never settles holds
 * every later open behind it.
 */
export interface EscrowChain extends MbrPoolChain {
    config(signal?: AbortSignal): Promise<EscrowChainConfig>
    /** The contract's protocolFeeBps global. */
    protocolFeeBps(signal?: AbortSignal): Promise<number>
    /**
     * Submits a signed group, concatenated in group order; method names the
     * escrow call it carries, for the revert's name. Rejects with algod's
     * refusal; a revert commits nothing, so the same group can be sent again.
     */
    sendGroup(signed: Uint8Array, method: 'open' | 'settle', signal?: AbortSignal): Promise<void>
    /**
     * Where a submitted settle stands (Go's EscrowChain.SettleOutcome). A
     * missing ticket box is not an answer: an open the node hasn't submitted
     * yet has none either, so this reads the transaction itself.
     */
    settleOutcome(txId: string, signal?: AbortSignal): Promise<SettleOutcome>
    settleStandalone(c: PayerSettleCall, signal?: AbortSignal): Promise<SettleSubmission>
    protest(c: ProtestCall, signal?: AbortSignal): Promise<EscrowCall>
    refundInactive(c: RefundInactiveCall, signal?: AbortSignal): Promise<string>
    settleLapsed(c: SettleLapsedCall, signal?: AbortSignal): Promise<string>
    /** The ticket's box, or null once it is gone: finalized and deleted. */
    readTicketBox(ticketIdRaw: Uint8Array, signal?: AbortSignal): Promise<TicketRecord | null>
    /** Reclaims unreserved pool balance; the contract caps it at what no ticket reserves. */
    withdrawMbr(payer: string, amount: bigint, signal?: AbortSignal): Promise<string>
    /** Closes the pool and opts out; reverts while any ticket is live. */
    closeDeposit(payer: string, signal?: AbortSignal): Promise<string>
    /**
     * A spending grant and agent's key on it, each null when it isn't on chain.
     * Optional: a Wallet that pays from a grant needs it.
     */
    readGrant?(grantId: bigint, agent: string, signal?: AbortSignal): Promise<GrantReading>
}

const TICKET_ID_LEN = 16
const RECEIPT_SIG_LEN = 64

/** decodeTicketId is the 16 raw bytes the contract keys a ticket by. */
export function decodeTicketId(b64: string): Uint8Array {
    if (!b64) throw new Error('ticket id is empty')
    let raw: Uint8Array
    try {
        raw = base64.decode(b64)
    } catch (err) {
        throw new Error(`decode ticket id base64: ${message(err)}`, { cause: err })
    }
    if (raw.length !== TICKET_ID_LEN) throw new Error(`ticket id decodes to ${raw.length} bytes, want ${TICKET_ID_LEN}`)
    return raw
}

/** decodeReceiptSig is the receipt's 64-byte signature, which protest() passes on. */
export function decodeReceiptSig(b64: string): Uint8Array {
    let raw: Uint8Array
    try {
        raw = base64.decode(b64)
    } catch (err) {
        throw new Error(`decode base64: ${message(err)}`, { cause: err })
    }
    if (raw.length !== RECEIPT_SIG_LEN) throw new Error(`receipt sig length ${raw.length}, want ${RECEIPT_SIG_LEN}`)
    return raw
}

export interface WalletOptions {
    chain: EscrowChain
    signer: Signer
    /** The pool's working set; 0 or absent is the default. */
    depositSlots?: number
    /**
     * The spending grant every ticket is opened from; absent or 0 is the
     * payer's own funds. signer is then an agent key on it, and the wallet
     * keeps no prepaid pool: the grant's deposit holds its tickets' boxes.
     */
    grantId?: bigint
    /**
     * Pays the fee of each ack, protest, refund and lapse the wallet sends of
     * its own; absent has the payer pay. Config.feePayer says when an agent
     * needs one.
     */
    feePayer?: FeePayer | undefined
    logger?: Logger
}

/**
 * Wallet is the default WalletOpener. One per payer and process: the pool's
 * funding is serialized per instance, so two Wallets for one payer can each
 * fund it.
 */
export class Wallet implements WalletOpener {
    readonly #chain: EscrowChain
    readonly #signer: Signer
    readonly #slots: bigint
    /** WalletOptions.grantId, 0n for none. */
    readonly #grantId: bigint
    /** WalletOptions.feePayer, as each call carries it. */
    readonly #sponsored: SponsoredCall
    readonly #log: Logger
    /** The chain with the free-quota box's existence latched: the contract never deletes one. */
    readonly #pool: MbrPoolChain
    #quotaBoxKnown = false
    #depositReady = false
    #depositLock: Promise<unknown> = Promise.resolve()
    /**
     * Set while a deposit of ours that opts the payer in may be unconfirmed, to
     * when prepareDeposit stops waiting for it. It belongs to the wallet and
     * not to the request that deposited, which can leave during the wait: the
     * next one must neither reserve early on #depositReady, set when the
     * deposit is only submitted, nor send a second opt-in deposit, which algod
     * refuses. Go's optInBy.
     */
    #optInBy: number | undefined

    constructor(o: WalletOptions) {
        if (!o.signer.address) throw new Error('wallet: signer has no address')
        this.#chain = o.chain
        this.#signer = o.signer
        this.#slots = slotCount(o.depositSlots)
        this.#grantId = o.grantId ?? 0n
        this.#sponsored = o.feePayer === undefined ? {} : { feePayer: o.feePayer }
        if (this.#grantId !== 0n && o.chain.readGrant === undefined) {
            throw new Error('wallet: this EscrowChain has no readGrant, so it cannot pay from a spending grant')
        }
        this.#log = o.logger ?? discardLogger
        walletParts.set(this, {
            chain: o.chain,
            payer: o.signer.address,
            grantId: this.#grantId,
            sponsored: this.#sponsored,
            canPayFee: () => this.#canPayFee(),
        })
        this.#pool = {
            ticketMbr: () => o.chain.ticketMbr(),
            freeQuotaMbrDue: async (payer) => {
                if (this.#quotaBoxKnown) return 0n
                const due = await o.chain.freeQuotaMbrDue(payer)
                if (due === 0n) this.#quotaBoxKnown = true
                return due
            },
            readPayerDeposit: (payer) => o.chain.readPayerDeposit(payer),
            isPayerOptedIn: (payer) => o.chain.isPayerOptedIn(payer),
            spendableMicroAlgos: (payer) => o.chain.spendableMicroAlgos(payer),
            minTxnFee: () => o.chain.minTxnFee(),
            depositMbr: async (payer, amount, optIn) => {
                const txid = await o.chain.depositMbr(payer, amount, optIn)
                if (optIn) this.#optInBy = Date.now() + OPT_IN_WAIT_MS
                return txid
            },
        }
    }

    payerAddr(): string {
        return this.#signer.address
    }

    protocolFeeBps(signal?: AbortSignal): Promise<number> {
        return this.#chain.protocolFeeBps(signal)
    }

    grantId(): string {
        return this.#grantId === 0n ? '' : String(this.#grantId)
    }

    async readGrant(signal?: AbortSignal): Promise<GrantReading> {
        const read = this.#chain.readGrant?.bind(this.#chain)
        if (this.#grantId === 0n || read === undefined) throw new Error('wallet: it pays from no spending grant')
        return read(this.#grantId, this.#signer.address, signal)
    }

    /**
     * Refuses, before anything is signed, a call an agent has nothing to pay
     * for. Only a balance of nothing is refused: an owner may fund the key, and
     * one short of a fee fails at algod as any payer's does.
     */
    async #canPayFee(): Promise<void> {
        if (this.#grantId === 0n || this.#sponsored.feePayer !== undefined) return
        if ((await this.#chain.spendableMicroAlgos(this.#signer.address)) === 0n) throw new AgentUnfundedError()
    }

    /**
     * Opens escrow for ticket through the node's presigned group. The group is
     * checked against the ticket and the operator's chain-resolved signing key
     * before the payer signs anything.
     */
    open(ticket: Ticket, op: Operator, presignedOpenGroup: string, signal?: AbortSignal): Promise<OpenHandle> {
        return this.#open(ticket, op, presignedOpenGroup, true, signal)
    }

    /**
     * open for a node that submits the group itself (submitsOpen): it checks
     * and signs the group but broadcasts nothing, so the payer's IP never
     * reaches an algod alongside its address. The handle's openGroup carries
     * the completed group for the sealed request.
     *
     * The open may still land after this returns, whenever the node submits
     * it, so the caller arms the refund watchdog and journals the ticket
     * exactly as after open. The contract refuses an open past the ticket's
     * expires_at, which bounds how long a node can hold it.
     */
    openForNode(ticket: Ticket, op: Operator, presignedOpenGroup: string, signal?: AbortSignal): Promise<OpenHandle> {
        return this.#open(ticket, op, presignedOpenGroup, false, signal)
    }

    async #open(ticket: Ticket, op: Operator, presignedOpenGroup: string, submit: boolean, signal?: AbortSignal): Promise<OpenHandle> {
        if (op.id === 0) throw new Error('wallet: open: operator id is unset')
        if (!op.ownerAddr || !op.signingAddr) throw new Error('wallet: open: operator addresses incomplete')
        if (!presignedOpenGroup) {
            throw new Error('wallet: open: presignedOpenGroup is empty (operator did not return a pre-signed open group on reserve)')
        }
        if (submit && this.#grantId !== 0n) {
            // Every node that opens from grants submits the open itself.
            throw new Error("wallet: open: a spending grant's ticket is opened by the node (openForNode)")
        }
        let ticketIdRaw: Uint8Array
        try {
            ticketIdRaw = decodeTicketId(ticket.ticket_id)
        } catch (err) {
            throw new Error(`wallet: decode ticket id: ${message(err)}`, { cause: err })
        }
        // Before any deposit, as Go decodes them: a bad registry entry is not
        // the node's group failing its checks.
        if (!algosdk.isValidAddress(op.signingAddr)) {
            throw new Error(`wallet: decode node signing addr: ${op.signingAddr} is not an address`)
        }
        if (!algosdk.isValidAddress(this.#signer.address)) {
            throw new Error(`wallet: decode payer addr: ${this.#signer.address} is not an address`)
        }
        signal?.throwIfAborted()
        const cfg = await wrap('escrow config', this.#chain.config(signal))
        if (this.#grantId !== 0n && cfg.hasGrants !== true) throw noGrantsError(cfg.appId, this.#grantId)
        // Every value from the signature-verified ticket and the chain, never
        // the group. A grace of 0 is what makes the refund deadline the payer
        // computes sound; a node that authored another is refused.
        const spec: OpenGroupSpec = {
            appId: cfg.appId,
            appAddress: cfg.appAddress,
            ticketIdRaw,
            operatorId: BigInt(ticket.operator_id),
            nodeId: BigInt(ticket.node_id),
            maxPrice: BigInt(ticket.max_price),
            usdcAssetId: cfg.usdcAssetId,
            nodeSigningAddr: op.signingAddr,
            payerAddr: this.#signer.address,
            expiresAt: BigInt(ticket.expires_at),
            settlementGraceSeconds: 0n,
            ...this.#grantOf(),
        }

        // open() draws its box MBR from the prepaid pool and reverts without one.
        try {
            await this.#ensureDepositForServe(signal)
        } catch (err) {
            throw new Error(`wallet: ensure MBR deposit: ${message(err)}`, { cause: err })
        }
        signal?.throwIfAborted()
        const handleOf = (group: CompletedOpenGroup) =>
            this.#handle(
                {
                    appCallTxId: group.txids[1]!,
                    groupId: group.groupId,
                    ticketId: ticket.ticket_id,
                    operator: op,
                    maxPrice: ticket.max_price,
                    openFeesMicroalgos: Number(group.payerFeeMicroalgos),
                    signedGroup: group.signedGroup,
                },
                cfg.settlementGraceDefault,
            )
        if (!submit) {
            // No retry here: nothing reached the chain, so a pool revert can
            // only surface at the node, which refuses with
            // payment_verification_failed, and the sealed run answers that
            // with recheckDeposit.
            let group: CompletedOpenGroup
            try {
                group = await completeOpenGroup(presignedOpenGroup, spec, this.#signer)
            } catch (err) {
                throw new Error(`wallet: complete presigned open group: ${message(err)}`, { cause: err })
            }
            const h = handleOf(group)
            h.openGroup = group.encoded
            return h
        }
        // Go's SubmitPresignedOpenGroup: check, sign, send. Nothing is signed
        // unless the group passes, and any failure, a refused group included,
        // takes the pool re-check below as it does in Go.
        const send = async (): Promise<CompletedOpenGroup> => {
            const g = await completeOpenGroup(presignedOpenGroup, spec, this.#signer)
            await this.#chain.sendGroup(g.signedGroup, 'open', signal)
            return g
        }
        let group: CompletedOpenGroup
        try {
            group = await send()
        } catch (sendErr) {
            const r = await this.#retryOpen(send, sendErr, signal)
            if (r.group === undefined) {
                throw new Error(`wallet: submit presigned open group: ${message(r.err)}`, { cause: r.err })
            }
            group = r.group
        }
        return handleOf(group)
    }

    /**
     * A failed open may be a prepaid-pool revert whose guard a top-up now
     * satisfies (a withdraw or a new deployment emptied a pool the latch
     * called ready), so re-check the pool whatever the revert was. If the
     * top-up deposited, send the same group once more: the revert committed
     * nothing. Resolves to the group, or to the error left standing.
     */
    async #retryOpen(
        submit: () => Promise<CompletedOpenGroup>,
        sendErr: unknown,
        signal: AbortSignal | undefined,
    ): Promise<{ group: CompletedOpenGroup; err?: never } | { group?: never; err: unknown }> {
        const { deposited, err: depositErr } = await this.#serialized(signal, async () => {
            this.#depositReady = false
            try {
                const d = await ensureMbrDeposit(this.#pool, this.#signer.address, this.#slots)
                if (!d.belowTarget) {
                    this.#depositReady = true
                    return { deposited: d.deposited, err: undefined }
                }
                // Below target: the guard may still be satisfied now, but the
                // next request re-attempts the rest.
                return { deposited: d.deposited, err: new BelowTargetError(d.deposited) }
            } catch (err) {
                // Nothing landed, so the guard is unchanged: no retry.
                return { deposited: 0n, err }
            }
        })
        let err: unknown = sendErr
        if (deposited > 0n) {
            try {
                // The top-up's submit outlives the request, so it can land
                // after the request was cancelled.
                signal?.throwIfAborted()
                return { group: await submit() }
            } catch (again) {
                err = again
            }
        }
        // The top-up's failure names the ALGO the pool needs, which is what
        // the payer can act on; with none, the pool covers the working set and
        // the revert is exhaustion that clears as tickets settle. Both stay
        // reachable (findError), as Go's two-%w wrap keeps both for errors.Is.
        if (depositErr !== undefined) return { err: new OpenTopUpError(err, depositErr) }
        return { err }
    }

    /**
     * Runs fn after every earlier deposit pass. A caller whose signal aborts
     * stops waiting, but the next caller still waits for the pass ahead of it:
     * the lock is released by the holder settling, never by a waiter leaving.
     */
    #serialized<T>(signal: AbortSignal | undefined, fn: () => Promise<T>): Promise<T> {
        const prior = this.#depositLock
        const run = (async () => {
            await untilAborted(prior, signal)
            signal?.throwIfAborted()
            return fn()
        })()
        this.#depositLock = Promise.allSettled([prior, run])
        return run
    }

    /**
     * Funds the pool the first time an open needs it, then skips the read
     * once it covers the working set. A top-up the payer can't afford, or one
     * that falls short, is fatal only when the pool has no free slot: one
     * open draws one slot, so refusing a request a free slot could serve
     * would be a false "underfunded". Neither latches, so the next request
     * tries again.
     */
    #ensureDepositForServe(signal: AbortSignal | undefined): Promise<void> {
        // The grant's own deposit holds its tickets' boxes.
        if (this.#grantId !== 0n) return Promise.resolve()
        return this.#serialized(signal, async () => {
            if (this.#depositReady || this.#optInPending()) return
            let d: MbrDeposit
            try {
                d = await ensureMbrDeposit(this.#pool, this.#signer.address, this.#slots)
            } catch (err) {
                if (!(err instanceof MbrDepositUnaffordableError)) throw err
                let free = 0n
                try {
                    free = await this.#freeSlots()
                } catch {
                    // An unreadable pool proves no headroom.
                }
                if (free >= 1n) return
                throw err
            }
            if (!d.belowTarget) {
                this.#depositReady = true
                return
            }
            // Not read back: the pool wouldn't show the deposit yet, and a new
            // wallet that could afford some slots would be told it had none.
            if ((d.freeSlots ?? 0n) < 1n) throw new BelowTargetError(d.deposited)
        })
    }

    /**
     * Makes sure the payer holds the prepaid pool's opt-in before a reserve,
     * the one thing a node checks there, depositing only for a payer who isn't
     * opted in. Topping up an opted-in pool short of its working set is left
     * to open: such a pool never latches, so doing it here too would repeat
     * the whole funding pass on every request. While a deposit that opts the
     * payer in is unconfirmed, this request's or another's, it waits for the
     * opt-in to show (#awaitOptIn). Go's PrepareDeposit.
     */
    async prepareDeposit(signal?: AbortSignal): Promise<void> {
        if (this.#grantId !== 0n) return
        if (this.#optInPending()) return this.#awaitOptIn(signal)
        if (this.#depositReady) return
        let optedIn: boolean
        try {
            optedIn = await this.#pool.isPayerOptedIn(this.#signer.address)
        } catch (err) {
            throw new Error(`wallet: prepaid pool opt-in check: ${message(err)}`, { cause: err })
        }
        if (optedIn) return
        await this.#ensureDepositForServe(signal)
        await this.#awaitOptIn(signal)
    }

    /** Whether an opt-in deposit of ours may still be unconfirmed. */
    #optInPending(): boolean {
        return this.#optInBy !== undefined && Date.now() < this.#optInBy
    }

    /**
     * Waits for the opt-in deposit #optInBy marks, if any, to confirm. The
     * deposit is only submitted, and a node checks the opt-in at reserve
     * against confirmed state, so a reserve sent straight after would be
     * refused payer_not_opted_in. Gives up quietly OPT_IN_WAIT_MS after the
     * deposit or when signal aborts, a read in flight included, leaving the
     * deposit as submitted: a refused reserve then has the wallet recheck it.
     * Open's deposits don't wait: an algod that has the pending deposit, the
     * payer's own or the node's once the deposit reaches it, evaluates the
     * open group on top of it, and a wait there would eat the node's admission
     * window for the sealed request. Go's Wallet.awaitOptIn, which cancels a
     * read cut short; MbrPoolChain's read takes no signal, so here it is
     * abandoned and finishes in the background.
     */
    async #awaitOptIn(signal: AbortSignal | undefined): Promise<void> {
        const by = this.#optInBy
        if (by === undefined) return
        const bound = new AbortController()
        const timer = setTimeout(() => bound.abort(), by - Date.now())
        const onAbort = () => bound.abort()
        signal?.addEventListener('abort', onAbort, { once: true })
        if (signal?.aborted) bound.abort()
        try {
            while (!bound.signal.aborted) {
                try {
                    if ((await untilAborted(this.#pool.isPayerOptedIn(this.#signer.address), bound.signal)) === true) {
                        // Only the deposit this waited for: a later one is still pending.
                        if (this.#optInBy === by) this.#optInBy = undefined
                        return
                    }
                } catch {
                    // A failed read is asked again until the bound.
                }
                if (!(await sleep(OPT_IN_POLL_MS, bound.signal))) return
            }
        } finally {
            clearTimeout(timer)
            signal?.removeEventListener('abort', onAbort)
        }
    }

    /**
     * Clears #depositReady, so the next prepareDeposit reads the payer's
     * escrow-app opt-in again and deposits if it's gone. A failed open does
     * the same, but a node that refuses the reserve for a missing opt-in ends
     * the request before any open. Go's RecheckDeposit, except that Go waits
     * for a funding pass in flight and this doesn't: a pass that read the
     * deposit before it closed can still set #depositReady, and the next
     * refusal clears it again.
     */
    recheckDeposit(): void {
        this.#depositReady = false
    }

    async #freeSlots(): Promise<bigint> {
        const ticketMbr = await this.#chain.ticketMbr()
        if (ticketMbr <= 0n) throw new Error('wallet: free-deposit-slots: ticket MBR not loaded')
        const dep = await this.#chain.readPayerDeposit(this.#signer.address)
        return mbrPoolState(ticketMbr, dep).availableMicroalgos / ticketMbr
    }

    /** Funds the pool toward slots tickets; 0 is the default working set, as Go's EnsureDeposit has it. */
    ensureDeposit(slots = 0, signal?: AbortSignal): Promise<MbrDeposit> {
        return this.#serialized(signal, () => ensureMbrDeposit(this.#pool, this.#signer.address, slotCount(slots)))
    }

    withdrawDeposit(amount: bigint, signal?: AbortSignal): Promise<string> {
        return wrap('withdraw-deposit', this.#chain.withdrawMbr(this.#signer.address, amount, signal))
    }

    async closeDeposit(signal?: AbortSignal): Promise<string> {
        const txid = await wrap('close-deposit', this.#chain.closeDeposit(this.#signer.address, signal))
        // The payer is opted out now, and a node may refuse its next reserve
        // for that, so the next request must not skip the deposit, or wait for
        // the opt-in of the one just closed.
        this.#depositReady = false
        this.#optInBy = undefined
        return txid
    }

    // The grant a ticket of this wallet's names in its open and its endings,
    // which pay the payer's share back to it.
    #grantOf(): { grantId?: bigint } {
        return this.#grantId === 0n ? {} : { grantId: this.#grantId }
    }

    // graceSeconds is the grace global the open was checked against, which
    // the refund watchdog times its first read by.
    #handle(
        fields: Omit<OpenHandle, 'ackSettle' | 'protest' | 'freezeOverclaim' | 'refundInactive' | 'settleLapsed' | 'settleOutcome'>,
        graceSeconds: bigint,
    ): OpenHandle {
        const chain = this.#chain
        const signer = this.#signer
        const payer = signer.address
        const log = this.#log
        const grant = this.#grantOf()
        const sponsored = this.#sponsored
        const canPayFee = () => this.#canPayFee()
        const ids = () => ({
            ticketIdRaw: decodeTicketId(fields.ticketId),
            operatorId: BigInt(fields.operator.id),
            nodeId: BigInt(fields.operator.nodeId),
        })
        const readClaim = async (a: SettleArgs, signal?: AbortSignal): Promise<ClaimVerdict> =>
            judgeClaim(a, await chain.readTicketBox(decodeTicketId(fields.ticketId), signal))
        // outerFeeOnly: the payer read the box and expects the call not to finalize.
        const settleAt = async (a: SettleArgs, signal?: AbortSignal, outerFeeOnly = false) => {
            const ticketIdRaw = decodeTicketId(fields.ticketId)
            await canPayFee()
            return chain.settleStandalone(
                {
                    ticketIdRaw,
                    args: a,
                    maxPrice: BigInt(fields.maxPrice),
                    payer,
                    operatorOwnerAddr: fields.operator.ownerAddr,
                    operatorId: BigInt(fields.operator.id),
                    nodeId: BigInt(fields.operator.nodeId),
                    ...grant,
                    ...sponsored,
                    ...(outerFeeOnly ? { outerFeeOnly } : {}),
                },
                signal,
            )
        }
        // A config that can't be read is no evidence of resolveFrozen, and a
        // freeze on an escrow without it is locked for good.
        const resolvesFrozen = async (signal?: AbortSignal): Promise<boolean> => {
            try {
                return (await chain.config(signal)).resolvesFrozen === true
            } catch {
                return false
            }
        }
        const h: OpenHandle = {
            ...fields,
            ackSettle(receipt: UsageReceipt, settleGroup: string | null, signal?: AbortSignal): Promise<AckSettleResult> {
                const group = settleGroup ?? ''
                // Whatever runs after the node's group failed runs on follow:
                // the box read, and the freeze or the payer's half it may call
                // for. An ack delivery the node held open until signal's
                // timeout would otherwise leave them nothing. Go's followCtx.
                let follow = signal
                return ackSettle({
                    // An empty group is none, as Go's len(group) > 0 reads it.
                    atomic: group !== '',
                    log,
                    // A spec that can't be built is the payer's failure, not the
                    // node's: the ack goes standalone and the node is not barred.
                    spec: async () => {
                        const cfg = await chain.config(signal)
                        return settleGroupSpecOf(receipt, {
                            appId: cfg.appId,
                            ticketIdRaw: decodeTicketId(fields.ticketId),
                            payerAddr: payer,
                            operatorSigningAddr: fields.operator.signingAddr,
                        })
                    },
                    submitGroup: async (spec) => {
                        try {
                            // Checked and signed either way, so a refused group
                            // still takes ackSettle's standalone path.
                            const g = await completeSettleGroup(group, spec, signer)
                            const done = { txid: g.txid, payerFeeMicroalgos: g.payerFeeMicroalgos }
                            const deliver = h.deliverAck
                            if (deliver) {
                                try {
                                    await deliver({ ticket_id: fields.ticketId, settle_group: g.encoded }, signal)
                                    return done
                                } catch (err) {
                                    // Anything but "no route" may have reached the
                                    // node, whose driver settles on its own; a
                                    // broadcast now would only race it.
                                    if (!(err instanceof NoSettleAckRouteError)) throw err
                                }
                            }
                            await chain.sendGroup(g.signedGroup, 'settle', signal)
                            return done
                        } catch (err) {
                            follow = followUpSignal(signal)
                            throw err
                        }
                    },
                    claim: () => readClaim(settleArgsOf(receipt), follow),
                    standalone: () => settleAt(settleArgsOf(receipt), follow),
                    freeze: () => settleAt(settleArgsOf(receipt), follow, true),
                    half: () => settleAt(settleArgsOf(receipt), follow, true),
                    resolvesFrozen: () => resolvesFrozen(follow),
                })
            },
            async freezeOverclaim(receipt, signal) {
                const a = settleArgsOf(receipt)
                let claim: ClaimVerdict
                try {
                    claim = await readClaim(a, signal)
                } catch (err) {
                    return { claim: 'unreadable', err }
                }
                if (claim !== 'overclaims') return { claim }
                if (!(await resolvesFrozen(signal))) return { claim, err: new NoResolveFrozenError() }
                try {
                    return { claim, call: await wrap('freeze', settleAt(a, signal, true)) }
                } catch (err) {
                    return { claim, err }
                }
            },
            async protest(receipt, reason, signal) {
                let call: ProtestCall
                try {
                    call = {
                        ...ids(),
                        amountCharged: BigInt(receipt.amount_charged),
                        receiptDigest: receiptSigDigest(receipt),
                        receiptSig: decodeReceiptSig(receipt.sig ?? ''),
                        reason,
                        payer,
                        ...sponsored,
                    }
                } catch (err) {
                    throw new Error(`wallet: protest: ${message(err)}`, { cause: err })
                }
                return wrap('protest', canPayFee().then(() => chain.protest(call, signal)))
            },
            async refundInactive(signal) {
                return wrap(
                    'refund-inactive',
                    (async () => {
                        const call: RefundInactiveCall = { ...ids(), payer, ...grant, ...sponsored }
                        await canPayFee()
                        return chain.refundInactive(call, signal)
                    })(),
                )
            },
            async settleLapsed(signal) {
                return wrap(
                    'settle-lapsed',
                    (async () => {
                        const call: SettleLapsedCall = { ...ids(), operatorOwnerAddr: fields.operator.ownerAddr, payer, ...grant, ...sponsored }
                        await canPayFee()
                        return chain.settleLapsed(call, signal)
                    })(),
                )
            },
            // Lets the Client see an atomic settle land and drop the journal
            // row then, as Go's handle does, rather than leave it to the sweep.
            settleOutcome: (txId, signal) => chain.settleOutcome(txId, signal),
        }
        refundSources.set(h, {
            graceSeconds,
            readTicket: async (signal) => {
                const rec = await chain.readTicketBox(decodeTicketId(fields.ticketId), signal)
                return rec === null ? null : { view: ticketView(rec), pendingAmount: rec.pendingAmount }
            },
        })
        return h
    }
}

/**
 * followUpSignal is a budget of SETTLE_SUBMIT_TIMEOUT_MS of its own for the
 * calls an ack makes after the node's group failed, Go's followUpCtx. Only an
 * abort of signal carries over, not its timeout, which the failed attempt may
 * have spent.
 */
export function followUpSignal(signal: AbortSignal | undefined): AbortSignal {
    const fresh = AbortSignal.timeout(SETTLE_SUBMIT_TIMEOUT_MS)
    if (signal === undefined) return fresh
    const cancelled = new AbortController()
    const onAbort = () => {
        const reason: unknown = signal.reason
        if (!(reason instanceof DOMException && reason.name === 'TimeoutError')) cancelled.abort(reason)
    }
    if (signal.aborted) onAbort()
    else signal.addEventListener('abort', onAbort, { once: true })
    return AbortSignal.any([fresh, cancelled.signal])
}

/**
 * BelowTargetError: a deposit landed but left the pool short of the working
 * set, Go's ErrDepositBelowTarget. Not a failed deposit: the funds are in the
 * pool.
 */
export class BelowTargetError extends Error {
    override readonly name: string = 'BelowTargetError'

    constructor(readonly deposited: bigint) {
        super(`wallet: prepaid MBR pool funded below the configured working set (deposited ${deposited} µALGO)`)
    }
}

export { NoSettleAckRouteError }

/**
 * OpenTopUpError: an open that failed, and the pool top-up its retry needed
 * that failed too. Both are reachable through findError, as Go's two-%w wrap
 * keeps both for errors.Is: the top-up's is what tells an underfunded payer
 * from a pool that is only exhausted for now.
 */
export class OpenTopUpError extends AggregateError {
    override readonly name = 'OpenTopUpError'

    constructor(
        readonly open: unknown,
        readonly topUp: unknown,
    ) {
        super([open, topUp], `${message(open)}; topping up the ticket pool: ${message(topUp)}`, { cause: open })
    }
}

/**
 * A slot count from a number: anything but a positive finite count is 0, the
 * default working set.
 */
export function slotCount(n: number | undefined): bigint {
    return n !== undefined && Number.isFinite(n) && n >= 1 ? BigInt(Math.floor(n)) : 0n
}

// Pace and bound Wallet's wait for its opt-in deposit. Go's optInPoll and
// optInWait.
const OPT_IN_POLL_MS = 1_000
const OPT_IN_WAIT_MS = 15_000

// Resolves once p settles, or rejects with signal's reason if it aborts first.
function untilAborted(p: Promise<unknown>, signal: AbortSignal | undefined): Promise<unknown> {
    if (!signal) return p
    signal.throwIfAborted()
    return new Promise((resolve, reject) => {
        const onAbort = () => reject(signal.reason)
        signal.addEventListener('abort', onAbort, { once: true })
        p.then(
            (v) => {
                signal.removeEventListener('abort', onAbort)
                resolve(v)
            },
            (e: unknown) => {
                signal.removeEventListener('abort', onAbort)
                reject(e)
            },
        )
    })
}

async function wrap<T>(what: string, p: Promise<T>): Promise<T> {
    try {
        return await p
    } catch (err) {
        throw new Error(`wallet: ${what}: ${message(err)}`, { cause: err })
    }
}

function message(err: unknown): string {
    return err instanceof Error ? err.message : String(err)
}
