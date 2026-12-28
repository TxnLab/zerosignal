/*
 * Copyright (c) 2026. TxnLab Inc.
 * SPDX-License-Identifier: Apache-2.0
 */

// Client configuration, mirroring proto/go/zs Config. Durations are
// milliseconds; the defaults are pinned against Go's by
// testdata/sdk_vocabulary_vectors.json.

import { defaultFetch } from '#default-fetch'
import { publicKeyBytes } from '@txnlab/zs-proto/solana'
import { isValidAddress } from 'algosdk'

import { configError } from './errors.js'
import { refuseMisplacedToken, withGrantToken } from './grant-token.js'
import { checkGrantId } from './grant.js'
import { withHeaderBackstop } from './header-backstop.js'
import { DEFAULT_STREAM_IDLE, type StreamIdle } from './idle.js'
import type { Network, ResolvedNetwork } from './network.js'
import { isLocal, resolveNetwork } from './network.js'
import type { RegistryProvider, ReserveClient, Stores, WalletOpener } from './parts.js'
import { type FreeCredits, checkFreeCredits } from './solana/credits.js'
import {
    type CacheAdapter,
    type Clock,
    type FeePayer,
    type Fetch,
    type Logger,
    type PayerSigner,
    RESPONSE_HEADER_BACKSTOP_MS,
    type Signer,
    type SolanaFeePayer,
    type SolanaSigner,
    type StorageAdapter,
    discardLogger,
    memoryCache,
    memoryStorage,
} from './ports.js'
import { MAX_TIMER_MS } from './sleep.js'
import { defaultVerifier } from './tee/defaults.js'
import type { Verifier } from './tee/types.js'
import type { AffinityPolicy, Privacy } from './types.js'

/** Affinity configures continuation pinning. */
export interface Affinity {
    policy: AffinityPolicy
    /** How long a pin lives, in milliseconds. */
    ttl: number
    max: number
}

/**
 * Discovery tunes operator discovery and the details probes behind routing.
 * Only the registry the Client builds reads it.
 */
export interface Discovery {
    refreshInterval: number
    /** One refresh cycle. */
    refreshTimeout: number
    /** Details probes per cycle. */
    probeBudget: number
    /** Targets probed in full per model. */
    targetTopK: number
    maxCacheAge: number
    /** How long a node missing from a cycle stays routable. */
    maxCarryAge: number
    latencyStateMax: number
    detailsTimeout: number
    detailsConcurrency: number
    /**
     * When set, limits discovery to these operators. Each must be a
     * non-negative integer no larger than Number.MAX_SAFE_INTEGER, where Go's
     * are uint64: an id is a routing key, so it may not round.
     */
    operatorIds?: number[]
}

/**
 * Remedies are the instructions an error or log line ends with when the fix
 * is the payer's, in the host's own terms: a settings page, a CLI command.
 * Each is a clause that reads after "to fix it, ".
 */
export interface Remedies {
    /** Ends wallet_unfunded and mbr_pool_underfunded. */
    fund: string
    raiseSlots: string
    raiseSpendCap: string
    /** Finishes a ticket the SDK gave up settling or refunding. */
    recoverTicket: string
}

/**
 * SpendGuard is the caller's spending policy, consulted at two checkpoints.
 * Amounts are microUSDC. See proto/go/zs SpendGuard for the full contract:
 * settle and release can arrive more than once for a ticket, so a guard
 * keyed by ticket id counts only the first. A free Solana turn (maxPrice 0,
 * nothing opened) is released at once, and its receipt check may resolve it
 * again, settle at 0 or release.
 *
 * Every method answers synchronously: an async one doesn't compile against
 * SpendGuardResult, and an async admit or reserve is refused at run time
 * whatever it resolves to. A settle or release that throws is logged.
 */
export interface SpendGuard {
    /**
     * Before any reserve, with the lowest max_price any candidate is expected
     * to sign. Advisory: throwing refuses the request with kind spend_cap.
     */
    admit(estimate: number): SpendGuardResult
    /**
     * After a node signs a ticket and before escrow opens, with its maxPrice.
     * Throwing moves on to the next candidate; returning records the exposure.
     * Throwing a DuplicateTicketError, or an error whose cause chain holds
     * one, instead ends the request with kind operator_fault.
     */
    reserve(ticketId: string, maxPrice: number): SpendGuardResult
    settle(ticketId: string, charged: number): SpendGuardResult
    /** Drops a reservation that never became a charge. */
    release(ticketId: string): SpendGuardResult
}

/**
 * SpendGuardResult is anything but a Promise or another object. The SDK
 * ignores the value; the type exists so an async method is a compile error,
 * where a void return would accept one.
 */
export type SpendGuardResult = void | undefined | null | boolean | number | string | bigint | symbol

/**
 * DuplicateTicketError is a SpendGuard reserve refusal for a ticket id that
 * already has an open reservation. Nodes mint ticket ids, so a repeat is the
 * node's misbehaviour, not the payer's cap. Go's ErrDuplicateTicket: matched
 * by class, so an error that merely reads the same is a spend_cap refusal.
 */
export class DuplicateTicketError extends Error {
    constructor(message = 'ticket id already has an open reservation', options?: ErrorOptions) {
        super(message, options)
        this.name = 'DuplicateTicketError'
    }
}

/**
 * Config configures a Client. The payer's key on the network's rail is
 * required: signer on Algorand, solanaSigner on Solana, and never the other
 * rail's.
 */
export interface Config {
    signer?: Signer | undefined
    solanaSigner?: SolanaSigner | undefined
    /** Mainnet when absent. */
    network?: Network
    /**
     * The one string a grant's owner gives an agent (SPEC.md § 3a "The grant
     * token"). It stands for grantId and the payer's key, which are then left
     * unset, and for network, which need name only an endpoint of the agent's
     * own.
     */
    grantToken?: string | undefined
    /**
     * The spending grant that pays for every ticket and takes every refund
     * (SPEC.md § 3a "Spending grants"): its number on Algorand, its account's
     * address on Solana. The payer's key is then an agent key the grant's owner
     * listed on it. It needs no funds, no USDC account and no prepaid pool, and
     * concurrentSlots is not used.
     */
    grantId?: string | undefined
    /**
     * feePayer, or solanaFeePayer on Solana, pays the network fee of the
     * transactions an agent key sends itself: a standalone ack, a protest, a
     * refund and a lapse. Without one, an agent that holds nothing sends none
     * of them (AgentUnfundedError): the node or the grant's owner ends the
     * ticket, and a dispute goes unfiled. It needs grantId. It signs whatever
     * this process asks, so give it a small balance, or a signer that checks
     * what it is handed.
     */
    feePayer?: FeePayer | undefined
    solanaFeePayer?: SolanaFeePayer | undefined

    /**
     * relay_required when absent, or direct on a local chain (isLocal), whose
     * one node has no relay owned by someone else.
     */
    privacy?: Privacy
    /**
     * Lets a request's relay preference turn relaying off; without it such an
     * opt-out is ignored. Asking for a relay is always honored.
     */
    allowPrivacyOverride?: boolean
    /** These models route only to attested nodes. */
    requireTeeModels?: string[]
    /**
     * These models route only to attested nodes on whose inference route only
     * attested enclaves read the prompt: the node's own, or model enclaves it
     * seals to (isTeeEnclaveOnly). A model in both lists routes on this, the
     * stricter level. An egress tool a request lists still sends what it sends
     * (SPEC § 3e).
     */
    requireEnclaveModels?: string[]
    /**
     * Checks the attestation evidence nodes publish, in the discovery the
     * Client builds; defaultVerifier() when absent, built once per Client
     * since its Intel collateral cache is what an outage falls back on. With
     * Config.registry the Client never calls it: the host's registry does, a
     * DiscoveryRegistry through its ChainOperatorSource's teeVerifier, a
     * registry of the host's own through probeAttestation, so hand that this
     * same verifier. A custom verifier must report detail.measurementChecks,
     * or no node it passes counts as attested.
     */
    teeVerifier?: Verifier
    /** Checks no attestation evidence: every node counts as unattested. Overrides teeVerifier. */
    disableTee?: boolean

    affinity?: Partial<Affinity>

    /**
     * Caps the output reservation when the request omits max_output_tokens
     * and the node declares none. Any other value than the default routes
     * differently from the Go SDK and zs-proxy for the same request.
     */
    maxOutputCeiling?: number
    maxOutputByModel?: Record<string, number>
    /** Refuses a request that omits max_output_tokens. */
    requireMaxOutput?: boolean

    /** How many tickets the prepaid MBR pool is funded for. */
    concurrentSlots?: number

    discovery?: Partial<Discovery>

    /** Per reserve attempt. */
    reserveTimeout?: number
    /** Bounds one request's retrying of transient failures, all before payment. */
    retryBudget?: number
    /**
     * How long a streamed answer may go without a byte before the turn ends
     * stream_interrupted, caused by a StreamIdleTimeoutError; false for no
     * bound. A browser's fetch has no read timeout and the SDK's Node fetch
     * sets none, so without one a node or relay that stops sending without
     * closing holds the turn until the caller gives up. A whole reply's body
     * is held to midStream, and ends read_upstream. Go's is
     * Config.StreamIdle. A budget past setTimeout's limit, about 24.8 days,
     * is held to it.
     */
    streamIdle?: Partial<StreamIdle> | false
    /**
     * The wait in ms before the given retry sweep over the candidate list.
     * Set, it also replaces the wait before a busy re-sweep, the node's
     * Retry-After included.
     */
    sweepDelay?: (sweep: number) => number

    /**
     * Admits the nodes their operators flagged staging on chain. Without it
     * they are not probed, relayed through or routed to. Development only.
     */
    allowStaging?: boolean
    /**
     * Keep every wire id its own model. By default the catalog lists one model
     * for the ids nodes serve as the same model (one weights digest, else one
     * declared HuggingFace source, else one frontier canonical id), and a
     * request for any of them can go to a node serving another, under that
     * node's own id.
     */
    splitEquivalentModels?: boolean
    /**
     * Let the default fetch reach a node at a private, loopback or link-local
     * address, in Node and in a browser alike. Absent allows it only on a
     * local chain (isLocal), whose nodes are on this machine; anywhere else
     * any operator can register any URL, so a private one is refused.
     */
    allowPrivateHosts?: boolean

    spendGuard?: SpendGuard
    /**
     * The issuers a free Solana turn fetches a credit from, which a node that
     * trusts one may require of a payer before spending its free budget on it
     * (SPEC.md § 3a "Free credits"). None by default. Only on Solana: an
     * Algorand free ticket is rationed by the contract.
     */
    freeCredits?: FreeCredits
    remedies?: Partial<Remedies>
    stores?: Stores

    /**
     * The network-facing parts: operator discovery, the reserve call, and
     * escrow. The Client builds each absent one; a supplied part is used as
     * is, so the settings only a built part reads (discovery, teeVerifier,
     * storage, reserveTimeout, allowPrivateHosts) do not reach it. A built
     * registry is the Client's, which close stops; a supplied one is the
     * caller's, which may share it across Clients and stops it itself. A
     * supplied registry, and the source it probes with, must apply the same
     * staging gate as allowStaging: allOperators lists staging nodes, as Go's
     * does, and routing uses them as targets or relays only under it.
     */
    registry?: RegistryProvider
    reserveClient?: ReserveClient
    wallet?: WalletOpener

    storage?: StorageAdapter
    cache?: CacheAdapter
    logger?: Logger
    clock?: Clock
    /**
     * Carries every request to a node. Unset, a fetch that refuses a private
     * node unless allowPrivateHosts: in Node, nodeFetch from
     * `@txnlab/zerosignal/node`, which judges every address it dials;
     * elsewhere the runtime's own behind a check of the URL's host
     * (isBlockedOperatorUrl). On either, an
     * inference request gives up on a node whose response headers take
     * RESPONSE_HEADER_BACKSTOP_MS. One supplied here is used as is, guard,
     * backstop or none.
     */
    fetch?: Fetch
}

/** ResolvedConfig is a Config with every default applied. */
export interface ResolvedConfig {
    /** Set on Algorand, and solanaSigner on Solana. */
    signer: Signer | undefined
    solanaSigner: SolanaSigner | undefined
    /** The one of the two the network's rail signs with. */
    payerSigner: PayerSigner
    network: ResolvedNetwork
    /** '' for a payer with its own funds. */
    grantId: string
    feePayer: FeePayer | undefined
    solanaFeePayer: SolanaFeePayer | undefined
    privacy: Privacy
    allowPrivacyOverride: boolean
    requireTeeModels: string[]
    requireEnclaveModels: string[]
    disableTee: boolean
    /** undefined exactly when disableTee. */
    teeVerifier: Verifier | undefined
    affinity: Affinity
    maxOutputCeiling: number
    maxOutputByModel: Record<string, number>
    requireMaxOutput: boolean
    concurrentSlots: number
    discovery: Discovery
    reserveTimeout: number
    retryBudget: number
    /** null for no bound. */
    streamIdle: StreamIdle | null
    sweepDelay: ((sweep: number) => number) | undefined
    allowStaging: boolean
    splitEquivalentModels: boolean
    allowPrivateHosts: boolean
    /**
     * Whether the local defaults loosened privacy or allowPrivateHosts, so
     * create and diagnose check the chain's genesis before they act on them
     * (checkLocalChain): Go's Config.localDefaults.
     */
    localDefaults: boolean
    spendGuard: SpendGuard | undefined
    /** As given; the batch default is applied where it is read. */
    freeCredits: FreeCredits | undefined
    remedies: Remedies
    /**
     * As given: the defaults depend on which parts the Client builds. A
     * Client's config fills in the ones it built.
     */
    stores: Stores
    registry: RegistryProvider | undefined
    reserveClient: ReserveClient | undefined
    wallet: WalletOpener | undefined
    storage: StorageAdapter
    cache: CacheAdapter
    logger: Logger
    clock: Clock
    fetch: Fetch
    /**
     * Carries inference, Go's Config.HTTPClient: fetch, with the header
     * backstop when fetch is the default.
     */
    inferenceFetch: Fetch
    /** Settings that work but are probably mistakes; the Client logs them. */
    warnings: string[]
}

export const defaults = {
    affinity: { policy: 'prefer', ttl: 600_000, max: 1024 } satisfies Affinity,
    maxOutputCeiling: 32768,
    concurrentSlots: 10,
    reserveTimeout: 5_000,
    retryBudget: 60_000,
    discovery: {
        refreshInterval: 300_000,
        refreshTimeout: 30_000,
        probeBudget: 96,
        targetTopK: 8,
        maxCacheAge: 900_000,
        maxCarryAge: 5_400_000,
        latencyStateMax: 4096,
        detailsTimeout: 2_000,
        detailsConcurrency: 24,
    } satisfies Discovery,
} as const

const defaultRemedies: Remedies = {
    fund: 'fund the payer address: ALGO for fees and the ticket pool, and USDC for requests once the address has opted in to the USDC asset',
    raiseSlots: 'raise Config.concurrentSlots and rebuild the Client; the next request funds the larger pool',
    raiseSpendCap: "raise the SpendGuard's limits",
    recoverTicket:
        "read its box from the escrow and, once the deadline passes, call refundInactive on an open ticket or settleLapsed on an operator's claim",
}

// Solana has no USDC opt-in, and its pool holds ticket rent, not MBR. Go's
// solanaFundRemedy and solanaRecoverTicketRemedy, word for word.
const solanaRemedies: Remedies = {
    ...defaultRemedies,
    fund: 'fund the payer address: SOL for fees and the ticket rent pool, and USDC for requests',
    recoverTicket:
        "read its ticket account from the escrow program and, once the deadline passes, send refund_inactive on an open ticket or settle_lapsed on an operator's claim",
}

// orDefault treats any non-positive value as unset: a negative timeout or
// count is never a meaningful request. NaN and Infinity are unset too, since
// a timer handed Infinity fires at once.
function orDefault(v: number | undefined, def: number): number {
    return v !== undefined && Number.isFinite(v) && v > 0 ? v : def
}

// A budget meant as "never" would otherwise fire at once, as setTimeout does
// past its limit.
function idleBudget(v: number | undefined, def: number): number {
    return Math.min(orDefault(v, def), MAX_TIMER_MS)
}

/**
 * checkSigner returns the payer's key on the network's rail. The other rail's
 * signer is refused rather than ignored: a host that sets it has most likely
 * left the rail unset.
 */
function checkSigner(c: Config): PayerSigner {
    if (c.network?.rail === 'solana') {
        if (c.signer) throw configError("signer is the Algorand rail's; a Solana Network takes solanaSigner")
        if (!c.solanaSigner) throw configError('solanaSigner is required on the Solana rail')
        const addr = c.solanaSigner.address
        if (!addr) throw configError('solanaSigner has no address')
        try {
            publicKeyBytes(addr)
        } catch {
            throw configError(`solanaSigner's address ${JSON.stringify(addr)} is not a Solana public key`)
        }
        return c.solanaSigner
    }
    if (c.solanaSigner)
        throw configError("solanaSigner is the Solana rail's; set Network.rail to solana, or pass signer")
    if (!c.signer) throw configError('signer is required')
    if (!c.signer.address) throw configError('signer has no address')
    return c.signer
}

/**
 * checkFeePayer checks the account that pays an agent's fees. One that would go
 * unused is refused rather than ignored: the host would find out only when a
 * dispute could not be filed. It runs after the checks of the signer and the
 * grant id. Go's validateFeePayer.
 */
function checkFeePayer(c: Config, agent: string): void {
    if (c.feePayer === undefined && c.solanaFeePayer === undefined) return
    let addr = ''
    let signs = false
    if (c.network?.rail === 'solana') {
        if (c.feePayer) throw configError("feePayer is the Algorand rail's; a Solana Network takes solanaFeePayer")
        const p = c.solanaFeePayer!
        try {
            if (publicKeyBytes(p.address).some((b) => b !== 0)) addr = p.address
        } catch {
            // No address.
        }
        signs = typeof p.signTransactionMessage === 'function'
    } else {
        if (c.solanaFeePayer) throw configError("solanaFeePayer is the Solana rail's; an Algorand Network takes feePayer")
        const p = c.feePayer!
        if (isValidAddress(p.address)) addr = p.address
        signs = typeof p.signTransactions === 'function'
    }
    if (!c.grantId) throw configError('a fee payer is for an agent key: set grantId')
    if (c.wallet !== undefined) {
        throw configError('a fee payer goes on the wallet you build: set WalletOptions.feePayer or SolanaWalletOptions.feePayer')
    }
    if (addr === '') throw configError('the fee payer has no valid address')
    if (!signs) throw configError('the fee payer has no signer')
    if (addr === agent) throw configError('the fee payer is the agent key itself')
}

/** resolveConfig applies the defaults and validates, or throws a ZsError. */
export function resolveConfig(c: Config): ResolvedConfig {
    c = withGrantToken(c)
    const payerSigner = checkSigner(c)
    // A privacy Go refuses before resolving the network is refused first here too.
    if (c.privacy && c.privacy !== 'relay_required' && c.privacy !== 'direct') {
        throw configError(`unknown privacy ${JSON.stringify(c.privacy)}`)
    }
    const policy = c.affinity?.policy || defaults.affinity.policy
    if (policy !== 'prefer' && policy !== 'strict' && policy !== 'none') {
        throw configError(`unknown affinity.policy ${JSON.stringify(policy)}`)
    }
    checkFreeCredits(c.freeCredits)
    const network = resolveNetwork(c.network)
    const grantId = c.grantId ?? ''
    if (grantId !== '') {
        refuseMisplacedToken('grantId', grantId)
        try {
            checkGrantId(network.rail, grantId)
        } catch (err) {
            throw configError(
                `grantId ${JSON.stringify(grantId)} names no grant on this rail: ${err instanceof Error ? err.message : String(err)}`,
            )
        }
        // Without readGrant it would name no grant on a reserve either.
        if (c.wallet !== undefined && (c.wallet.grantId?.() !== grantId || c.wallet.readGrant === undefined)) {
            throw configError(
                `wallet does not pay from grantId ${grantId}: set WalletOptions.grantId or SolanaWalletOptions.grant on the wallet you build`,
            )
        }
    }
    checkFeePayer(c, payerSigner.address)
    const local = isLocal(network)
    // || rather than ??: an empty string is unset in Go, where it is the zero value.
    const privacy: Privacy = c.privacy || (local ? 'direct' : 'relay_required')
    const warnings = [...network.warnings]
    if (Object.keys(c.freeCredits?.issuers ?? {}).length > 0 && network.rail !== 'solana') {
        warnings.push("freeCredits are used on the Solana rail only; this network's free tickets are rationed on chain")
    }
    const railRemedies = network.rail === 'solana' ? solanaRemedies : defaultRemedies

    const requireMaxOutput = c.requireMaxOutput ?? false
    const maxOutputCeiling = orDefault(c.maxOutputCeiling, defaults.maxOutputCeiling)
    if (!requireMaxOutput && maxOutputCeiling !== defaults.maxOutputCeiling) {
        warnings.push(
            `maxOutputCeiling ${maxOutputCeiling} differs from the shared default ${defaults.maxOutputCeiling}: requests that omit max_output_tokens route differently from other payers`,
        )
    }
    const disableTee = c.disableTee ?? false
    const requireTeeModels = c.requireTeeModels ?? []
    const requireEnclaveModels = c.requireEnclaveModels ?? []
    const logger = c.logger ?? discardLogger
    // As Go's DefaultVerifier, on the wall clock rather than Config.clock.
    const teeVerifier = disableTee ? undefined : (c.teeVerifier ?? defaultVerifier({ log: logger }))
    if (teeVerifier === undefined && requireTeeModels.length > 0) {
        warnings.push(
            `requireTeeModels ${JSON.stringify(requireTeeModels)} have no route: TEE verification is off, so no node counts as attested`,
        )
    }
    if (teeVerifier === undefined && requireEnclaveModels.length > 0) {
        warnings.push(
            `requireEnclaveModels ${JSON.stringify(requireEnclaveModels)} have no route: TEE verification is off, so no node counts as attested`,
        )
    }

    const d = c.discovery ?? {}
    const dd = defaults.discovery
    const clock = c.clock ?? Date.now
    const discovery: Discovery = {
        refreshInterval: orDefault(d.refreshInterval, dd.refreshInterval),
        refreshTimeout: orDefault(d.refreshTimeout, dd.refreshTimeout),
        probeBudget: orDefault(d.probeBudget, dd.probeBudget),
        targetTopK: orDefault(d.targetTopK, dd.targetTopK),
        maxCacheAge: orDefault(d.maxCacheAge, dd.maxCacheAge),
        maxCarryAge: orDefault(d.maxCarryAge, dd.maxCarryAge),
        latencyStateMax: orDefault(d.latencyStateMax, dd.latencyStateMax),
        detailsTimeout: orDefault(d.detailsTimeout, dd.detailsTimeout),
        detailsConcurrency: orDefault(d.detailsConcurrency, dd.detailsConcurrency),
    }
    // Empty is no limit, as in Go, not a limit to no operators.
    if (d.operatorIds?.length) {
        // Go's are uint64; checked here so a bad one fails as config, not
        // as a RangeError from the chain read.
        for (const id of d.operatorIds) {
            if (!Number.isSafeInteger(id) || id < 0)
                throw configError(`discovery.operatorIds: ${id} is not an operator id`)
        }
        discovery.operatorIds = d.operatorIds
    }

    const allowPrivateHosts = c.allowPrivateHosts ?? local
    const fetch = c.fetch ?? defaultFetch(allowPrivateHosts)
    if (!fetch) {
        throw configError('this runtime has no global fetch: set Config.fetch')
    }
    const inferenceFetch = c.fetch ?? withHeaderBackstop(fetch, RESPONSE_HEADER_BACKSTOP_MS)

    const r = c.remedies ?? {}
    return {
        signer: c.signer,
        solanaSigner: c.solanaSigner,
        payerSigner,
        network,
        grantId,
        feePayer: c.feePayer,
        solanaFeePayer: c.solanaFeePayer,
        privacy,
        allowPrivacyOverride: c.allowPrivacyOverride ?? false,
        requireTeeModels,
        requireEnclaveModels,
        disableTee,
        teeVerifier,
        affinity: {
            policy,
            ttl: orDefault(c.affinity?.ttl, defaults.affinity.ttl),
            max: orDefault(c.affinity?.max, defaults.affinity.max),
        },
        maxOutputCeiling,
        maxOutputByModel: c.maxOutputByModel ?? {},
        requireMaxOutput,
        concurrentSlots: orDefault(c.concurrentSlots, defaults.concurrentSlots),
        discovery,
        reserveTimeout: orDefault(c.reserveTimeout, defaults.reserveTimeout),
        retryBudget: orDefault(c.retryBudget, defaults.retryBudget),
        streamIdle:
            c.streamIdle === false
                ? null
                : {
                      preStream: idleBudget(c.streamIdle?.preStream, DEFAULT_STREAM_IDLE.preStream),
                      midStream: idleBudget(c.streamIdle?.midStream, DEFAULT_STREAM_IDLE.midStream),
                      toolActive: idleBudget(c.streamIdle?.toolActive, DEFAULT_STREAM_IDLE.toolActive),
                  },
        sweepDelay: c.sweepDelay,
        allowStaging: c.allowStaging ?? false,
        splitEquivalentModels: c.splitEquivalentModels ?? false,
        allowPrivateHosts,
        localDefaults: local && (!c.privacy || c.allowPrivateHosts === undefined),
        spendGuard: c.spendGuard,
        freeCredits: c.freeCredits,
        stores: { ...c.stores },
        registry: c.registry,
        reserveClient: c.reserveClient,
        wallet: c.wallet,
        remedies: {
            fund: r.fund || railRemedies.fund,
            raiseSlots: r.raiseSlots || railRemedies.raiseSlots,
            raiseSpendCap: r.raiseSpendCap || railRemedies.raiseSpendCap,
            recoverTicket: r.recoverTicket || railRemedies.recoverTicket,
        },
        storage: c.storage ?? memoryStorage(),
        cache: c.cache ?? memoryCache(clock),
        logger,
        clock,
        fetch,
        inferenceFetch,
        warnings,
    }
}
