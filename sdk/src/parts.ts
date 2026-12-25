/*
 * Copyright (c) 2026. TxnLab Inc.
 * SPDX-License-Identifier: Apache-2.0
 */

// The Client's network-facing parts, mirroring proto/go/zs: operator
// discovery (RegistryProvider), the reserve call (ReserveClient), escrow
// (WalletOpener), and the ticket journal. A host supplies any it builds
// itself; the Client builds the rest from Config.

import type { Grant, GrantKey } from '@txnlab/zs-proto/grant'
import type { OperatorDetailsModel } from '@txnlab/zs-proto/inject'
import {
    type BytesSigner,
    type ReserveRequest,
    type Ticket,
    type UsageReceipt,
    encodeDeploymentId,
    knownDeployment,
} from '@txnlab/zs-proto/ticket'
import type { SettleAck } from '@txnlab/zs-proto/wire'

import type { AckSettleResult, SettleSubmission } from './ack.js'
import type { AffinityStore } from './affinity.js'
import { type Rail, type ResolvedNetwork, ownsRecord } from './network.js'
import { type Operator, refOf, sealRecipientOf } from './operator.js'
import type { Clock, Fetch } from './ports.js'
import { checkOpenOffer, requestTicketId } from './rail.js'
import type { ClaimVerdict, SettleArgs, TicketRecord } from './reconcile.js'
import type { ModelGroup } from './registry/aggregate.js'
import { type ReserveCall, type Reservation, reserve } from './reserve.js'
import type { TargetBackoffStore } from './routing/backoff.js'
import type { NodeExclusionStore } from './routing/exclusion.js'
import type { RelayLatencyStore } from './routing/latency.js'
import type { RelayHop } from './routing/relay.js'
import type { RelayReputationStore } from './routing/reputation.js'
import type { NodeRef } from './types.js'
import { verifyTicketSignature } from './verify.js'

/** RegistryProvider is operator discovery, as dispatch reads it. */
export interface RegistryProvider extends ModelCatalog {
    /** The operators to consider for model. */
    operators(model: string, signal?: AbortSignal): Promise<Operator[]>
    /**
     * One node by its ref, or undefined when the registry has none. Dispatch
     * reads a rejection the same way, as Go reads any Resolve error.
     */
    resolve(ref: NodeRef, signal?: AbortSignal): Promise<Operator | undefined>
    /** Every operator, for the relay pool. */
    allOperators(signal?: AbortSignal): Promise<Operator[]>
    /**
     * Re-probes op live to refresh its ephemeral recipient, returning the
     * refreshed operator if it can now seal, else null. Dispatch calls it to
     * self-heal a candidate skipped for a stale ephemeral, typically a node
     * that just restarted. A registry with no live probe re-checks op as is.
     */
    reprobeEphemeral(op: Operator, signal?: AbortSignal): Promise<Operator | null>
    /** Notes that model was just requested, so a refresh can probe its servers first. Advisory. */
    recordModelDemand(model: string): void
    /**
     * The nodes allModels lists the models of, each with its whole model list.
     * Optional: a payer on a spending grant is shown only what the grant can
     * pay for by it, and without it the registry's own catalog. Go's
     * AdvertisedOperatorsProvider.
     */
    advertisedOperators?(signal?: AbortSignal): Promise<Operator[]>
}

/** ModelCatalog is the models a registry lists, as the payer is shown them. */
export interface ModelCatalog {
    /**
     * The models dispatch can route to now. Optional: without it zs.fetch
     * has no catalog to list, and answers its GET /v1/models routes 501.
     */
    allModels?(signal?: AbortSignal): Promise<string[]>
    /**
     * Each listed model's capabilities, unioned across the nodes that serve
     * it. Optional: without it each model is listed by id alone.
     */
    allModelDetails?(signal?: AbortSignal): Promise<OperatorDetailsModel[]>
    /**
     * allModels grouped by identity, one entry per model however many wire
     * ids its nodes spell it with. Optional: without it zs.fetch lists one
     * entry per id. Go's ModelGroupsProvider.
     */
    modelGroups?(signal?: AbortSignal): Promise<ModelGroup[]>
}

/** Reserved is a reservation and the recipient its body was sealed to. */
export interface Reserved extends Reservation {
    /**
     * The inference request must be sealed to this, not to op's recipient at
     * the time: a refresh can rotate or expire that between reserve and
     * inference, and the node only promises to open what reserve committed to.
     */
    sealRecipient: string
}

/** ReserveClient is the reserve call, sealed to op's ephemeral recipient. */
export interface ReserveClient {
    /**
     * Reserves on op, through hop when one is given. A result has passed every
     * check that needs only the node's answer: the ticket's signature under
     * op.ticketSigningKey, its terms against the request, commit_k, and that
     * any presigned open decodes as the rail's. Dispatch escrows on it without
     * checking again, so a failure here moves on to the next candidate.
     * Rejects with NoEphemeralError when op has no recipient to seal to,
     * which dispatch reads as "skip this candidate".
     */
    reserve(op: Operator, request: ReserveCall['request'], hop: RelayHop | null, signal?: AbortSignal): Promise<Reserved>
}

export interface HttpReserveClientOptions {
    fetch: Fetch
    /**
     * Signs each request under its payer_addr. Without one the request goes
     * unsigned, which a node accepts under verify-if-present.
     */
    signer?: BytesSigner | undefined
    timeoutMs?: number | undefined
    clock?: Clock | undefined
    /**
     * The payer's own deployment id. Every reserve names it, and the ticket
     * must come back bound to it. Absent refuses to reserve: no node issues an
     * unbound ticket, and no payer accepts one. Required as a key, so a
     * caller can't leave it out by accident and build a client that never
     * reserves.
     */
    deployment: Uint8Array | undefined
    /**
     * The payer's rail; absent is Algorand. It decides how the open payload
     * is checked and whether the payer chooses the ticket id.
     */
    rail?: Rail | undefined
}

/**
 * NoPayerDeploymentError is a reserve client that doesn't know its own
 * deployment, so it can't bind the reserve or check the ticket. Go:
 * errNoPayerDeployment.
 */
export class NoPayerDeploymentError extends Error {
    constructor() {
        super("reserve: the payer's escrow deployment is unknown")
        this.name = 'NoPayerDeploymentError'
    }
}

/** httpReserveClient is the default ReserveClient, Go's HTTPReserveClient. */
export function httpReserveClient(o: HttpReserveClientOptions): ReserveClient {
    const clock = o.clock ?? Date.now
    const deployment = knownDeployment(o.deployment)
    return {
        // async, so a missing recipient rejects like every other failure.
        async reserve(op, request, hop, signal) {
            const ref = refOf(op)
            // Before the recipient check, as in Go: a payer with no deployment
            // can reserve at no node, so that, not one node's ephemeral, is
            // the cause to report. Set before signing: a signed deployment
            // selects the bound reserve layout, and the node binds the ticket
            // to it.
            if (deployment === undefined) throw new NoPayerDeploymentError()
            const sealRecipient = sealRecipientOf(op, clock())
            let sent: ReserveRequest = { ...request, deployment: encodeDeploymentId(deployment) }
            const ticketId = requestTicketId(o.rail)
            if (ticketId !== undefined) sent = { ...sent, ticket_id: ticketId }
            else if (sent.ticket_id !== undefined) {
                const { ticket_id: _stale, ...fields } = sent
                sent = fields
            }
            const call: ReserveCall = {
                target: {
                    operatorId: ref.op,
                    nodeId: ref.node,
                    baseUrl: op.baseUrl,
                    sealRecipient,
                    errorSigner: { signingKey: op.ticketSigningKey, protoVersion: op.protoVersion, deployment },
                },
                request: sent,
                hop,
                fetch: o.fetch,
                clock,
            }
            if (o.signer) call.signer = o.signer
            // A non-positive or non-finite timeout is unset, as in resolveConfig
            // and Go's zero value, rather than one that aborts every reserve.
            if (o.timeoutMs !== undefined && Number.isFinite(o.timeoutMs) && o.timeoutMs > 0) call.timeoutMs = o.timeoutMs
            if (signal) call.signal = signal
            const r = await reserve(call)
            // reserve() leaves these to its caller; Go's Reserve runs both, and
            // its dispatch trusts the result.
            verifyTicketSignature(r.ticket, op.ticketSigningKey, deployment)
            if (r.presignedOpenTxn) checkOpenOffer(o.rail, r.presignedOpenTxn)
            return { ...r, sealRecipient }
        },
    }
}

/** Escrow-contract protest reasons; the contract rejects unspecified. */
export const ProtestReason = {
    unspecified: 0,
    bodyHash: 1,
    receiptSig: 2,
    amount: 3,
    sealing: 4,
    receiptMissing: 5,
} as const

export type ProtestReasonCode = (typeof ProtestReason)[keyof typeof ProtestReason]

/** One submitted escrow call and the fee the payer's own transactions paid. */
export interface EscrowCall {
    txId: string
    feeMicroalgos: number
}

/** Where a submitted settle stands in the transaction pool. */
export type SettleOutcome = 'pending' | 'landed' | 'dropped'

/**
 * OpenHandle is one opened escrow, for the rest of the request: the ack, a
 * protest, and the deadline paths.
 */
export interface OpenHandle {
    /** The open() app call's txid, which the envelope carries so the node can find it. */
    appCallTxId: string
    /** The open group's id. Kept for audit; algod cannot look a group up. */
    groupId: string
    ticketId: string
    /** The operator dispatched to. */
    operator: Operator
    /** The ceiling the contract enforces on settle. */
    maxPrice: number
    /** The payer's own share of the open group's fees; 0 when the operator pays the group. */
    openFeesMicroalgos: number
    /** The submitted group's signed transactions, concatenated in group order: dispute evidence. */
    signedGroup: Uint8Array
    /**
     * The completed group in Go's EncodeOpenGroup form, set only by
     * openForNode: nothing was broadcast, and the sealed request carries it
     * for the node to submit. Absent when the payer submitted the open.
     */
    openGroup?: string
    /**
     * Hands the completed settle group to the node instead of broadcasting it
     * (takesSettleAck); absent keeps the broadcast. The sealed run sets it,
     * since it owns the transport the request took. It rejects with
     * NoSettleAckRouteError when it sent nothing, which ackSettle answers by
     * broadcasting, or on Solana by acking standalone; any other rejection may
     * have reached the node, so nothing is broadcast after it. A host's own
     * handle may ignore it and broadcast.
     */
    deliverAck?: (ack: SettleAck, signal?: AbortSignal) => Promise<void>
    /**
     * Settles on the receipt: through the node's presigned settle group when
     * settleGroup carries one (base64), else standalone at the payer's fee.
     * settleGroup is null (or '') when the node sent none or it doesn't decode
     * (decodeSettleGroup), as Go's caller passes only a decoded group.
     *
     * It never rejects: a failed ack is result.err, so that groupRejected,
     * which proves the node handed a fraudulent group and gets it excluded,
     * survives a standalone fallback that also failed.
     */
    ackSettle(receipt: UsageReceipt, settleGroup: string | null, signal?: AbortSignal): Promise<AckSettleResult>
    /**
     * Freezes the ticket. The payer signs and pays for it. It takes no reply
     * content: the protest goes on a public chain.
     */
    protest(receipt: UsageReceipt, reason: ProtestReasonCode, signal?: AbortSignal): Promise<EscrowCall>
    /**
     * The protest's fallback, Go's freezeOverclaim: reads the operator's claim
     * on the box and, only when it takes more than the receipt charges, sends
     * the payer's settle at the receipt's values, which freezes the ticket. A
     * contract that binds a protest to the operator's pending claim refuses one
     * whose receipt digest differs from it, which is exactly the receipt a node
     * over-claiming against its own receipt has handed out. Optional: without
     * it a refused protest has no fallback.
     *
     * It never rejects, as ackSettle doesn't: call is the settle when one was
     * sent, and err the failure, a read's (claim 'unreadable') or a send's
     * (claim 'overclaims'), so the claim survives a send that failed. On an
     * escrow without resolveFrozen it sends nothing, and err is a
     * NoResolveFrozenError beside claim 'overclaims'.
     */
    freezeOverclaim?(receipt: UsageReceipt, signal?: AbortSignal): Promise<OverclaimFreeze>
    refundInactive(signal?: AbortSignal): Promise<string>
    settleLapsed(signal?: AbortSignal): Promise<string>
    /**
     * Looks up a submitted settle. Optional: without it the Client cannot
     * confirm an atomic settle landed, and leaves the journal row to the sweep.
     */
    settleOutcome?(txId: string, signal?: AbortSignal): Promise<SettleOutcome>
    /**
     * Set when settleOutcome looks the settle up by its ticket and needs no
     * txId, watched for up to timeoutMs: a Solana node builds and sends its
     * own settle, so the payer never learns its signature. Absent, a settle
     * with no txId is not watched, and the Client's budget applies. Go's
     * settleWatch.
     */
    settleByTicket?: { timeoutMs: number }
}

/** What OpenHandle.freezeOverclaim found and did. */
export interface OverclaimFreeze {
    claim: ClaimVerdict
    /** The settle sent to freeze the ticket; only with claim 'overclaims'. */
    call?: SettleSubmission
    err?: unknown
}

/** WalletOpener is the escrow side of the payer. */
export interface WalletOpener {
    /**
     * Completes and submits the node's presigned open group (base64) for
     * ticket. The ticket box's MBR comes from the payer's prepaid pool, not
     * this group.
     */
    open(ticket: Ticket, op: Operator, presignedOpenGroup: string, signal?: AbortSignal): Promise<OpenHandle>
    /**
     * open for a target that submits the open itself (submitsOpen): the same
     * checks and signature, but nothing is broadcast, and the handle's
     * openGroup carries the group for the sealed request. Optional: a wallet
     * without it keeps submitting, which every node still accepts. Go's
     * NodeOpener.
     */
    openForNode?(ticket: Ticket, op: Operator, presignedOpenGroup: string, signal?: AbortSignal): Promise<OpenHandle>
    /** The address reserve requests name as the payer. */
    payerAddr(): string
    /**
     * Funds the payer's prepaid pool before the first reserve. Optional. A node
     * may refuse a reserve from a payer with no pool (403 payer_not_opted_in),
     * and open funds the pool only after a reserve has succeeded, so without
     * this a new payer never gets past the reserve. The node reads confirmed
     * state, so resolve once the opt-in has confirmed, not once it is sent.
     * Go's DepositPreparer.
     */
    prepareDeposit?(signal?: AbortSignal): Promise<void>
    /**
     * Called when a node refuses a reserve with payer_not_opted_in. The node
     * saw no escrow-app opt-in for the payer: its MBR deposit was closed
     * outside this wallet (another process, or another tab of the same payer),
     * its first deposit hasn't confirmed yet, or the node's cache is stale.
     * Only the first is lasting, and a wallet that has already checked the
     * deposit skips the opt-in on later requests, so every one would be
     * refused the same way. Rechecking is safe in the other cases: it costs
     * one opt-in read. Optional. Go's DepositRechecker.
     */
    recheckDeposit?(): void
    /**
     * The live protocol fee in basis points. Optional: without it responses
     * carry no fee breakdown.
     */
    protocolFeeBps?(signal?: AbortSignal): Promise<number>
    /**
     * The spending grant this wallet opens its tickets from, as a reserve names
     * it; '' when it pays with its own funds. Optional, with readGrant: dispatch
     * names the grant on each reserve, and reads it to pass over nodes it can't
     * pay. Go's GrantSpender.
     */
    grantId?(): string
    /** The grant and this wallet's key on it. */
    readGrant?(signal?: AbortSignal): Promise<GrantReading>
}

/** A spending grant and an agent's key on it, each null when it isn't on chain. */
export interface GrantReading {
    grant: Grant | null
    key: GrantKey | null
}

/**
 * TicketJournal persists open tickets so a restarted process can still settle
 * or refund them. Without a durable one, a restart strands every open ticket
 * until someone calls refundInactive by hand.
 */
export interface TicketJournal {
    /** Inserts or replaces the record for rec.ticketId. */
    put(rec: TicketRecord): Promise<void>
    /** Removes a ticket that reached a terminal state; an unknown id is not an error. */
    delete(ticketId: string): Promise<void>
    /** The records for payer that deployment d owns (ownsRecord) only, oldest first. */
    list(payer: string, d: ResolvedNetwork): Promise<TicketRecord[]>
}

function cloneRecord(r: TicketRecord): TicketRecord {
    const out: TicketRecord = { ...r, target: { ...r.target } }
    if (r.settle) out.settle = cloneArgs(r.settle)
    if (r.signed) out.signed = cloneArgs(r.signed)
    return out
}

function cloneArgs(a: SettleArgs): SettleArgs {
    return { ...a, receiptDigest: a.receiptDigest.slice() }
}

/**
 * memoryJournal is the default TicketJournal: it outlives a request but not
 * the process. Records are copied in and out, as Go's are values.
 */
export function memoryJournal(): TicketJournal {
    const recs = new Map<string, TicketRecord>()
    const j: TicketJournal = {
        put(rec) {
            recs.set(rec.ticketId, cloneRecord(rec))
            return Promise.resolve()
        },
        delete(ticketId) {
            recs.delete(ticketId)
            return Promise.resolve()
        },
        list(payer, d) {
            const out = [...recs.values()]
                .filter((r) => r.payer === payer && ownsRecord(d, r))
                .map(cloneRecord)
            // Oldest first, so a sweep finishes the longest-stranded ticket first.
            out.sort((a, b) => {
                if (a.createdAt !== b.createdAt) return a.createdAt - b.createdAt
                return a.ticketId < b.ticketId ? -1 : a.ticketId > b.ticketId ? 1 : 0
            })
            return Promise.resolve(out)
        },
    }
    memoryJournals.add(j)
    return j
}

const memoryJournals = new WeakSet<TicketJournal>()

/** Whether j came from memoryJournal, and so dies with the process. */
export function isMemoryJournal(j: TicketJournal): boolean {
    return memoryJournals.has(j)
}

/**
 * Stores are the Client's state that can outlive it or be shared. When the
 * Client builds its registry, an absent routing store is a new one, and every
 * routing store, supplied or not, is shared by the registry's probes and the
 * Client's requests. With Config.registry an absent routing store keeps no
 * such signal.
 */
export interface Stores {
    /**
     * Records open tickets. When the wallet is one of the SDK's own types,
     * Wallet or SolanaWallet, whoever built it, absent is memoryJournal(),
     * which a restart loses. With any other wallet there is no default: only
     * the SDK's own wallets run the sweep that deletes rows, so a supplied
     * journal is the host's to drain.
     */
    journal?: TicketJournal
    /**
     * Pins tool-call continuations to the node that issued the call ids.
     * Absent is a new IDAffinity from Config.affinity, unlike the routing
     * stores: a continuation sent elsewhere loses its node's KV cache.
     */
    toolAffinity?: AffinityStore
    /**
     * Pins previous_response_id continuations to the node that issued the
     * response. Absent is a new IDAffinity from Config.affinity.
     */
    responseAffinity?: AffinityStore
    /**
     * A supplied store judges a relay's claim that its target is down by its
     * own targetReachable. The one a Client builds asks its registry's last
     * probe of the target.
     */
    relayReputation?: RelayReputationStore
    relayLatency?: RelayLatencyStore
    targetBackoff?: TargetBackoffStore
    nodeExclusions?: NodeExclusionStore
}
