/*
 * Copyright (c) 2026. TxnLab Inc.
 * SPDX-License-Identifier: Apache-2.0
 */

import { afterEach, describe, expect, it, vi } from 'vitest'

import {
    type Config,
    type Fetch,
    type RegistryProvider,
    type ReserveClient,
    type Signer,
    type SolanaSigner,
    type SpendGuard,
    type Stores,
    type WalletOpener,
    ZsError,
    consoleLogger,
    defaults,
    discardLogger,
    memoryCache,
    memoryJournal,
    memoryStorage,
    resolveConfig,
    solanaDevnet,
    testnet,
} from '../src/index.js'
import { TargetBackoffStore } from '../src/routing/backoff.js'
import { BundleVerifier, type Verifier } from '../src/tee/index.js'
import { defaultFetch as browserDefaultFetch } from '../src/default-fetch.js'
import { PrivateTargetError } from '../src/hostguard.js'

const signer: Signer = {
    address: 'PAYER',
    signBytes: async () => new Uint8Array(),
    signTransactions: async () => [],
}

const base: Config = { signer, network: testnet() }

// A void return would accept an async method, whose refusal lands after the
// money it was meant to stop. The @ts-expect-error lines are the assertions:
// `make typecheck` fails if any of them compiles.
describe('SpendGuard', () => {
    it('takes a synchronous method returning anything but an object, and no async one', () => {
        const held = new Map<string, number>()
        const sync: SpendGuard = {
            admit() {},
            reserve: (id, max) => void held.set(id, max),
            settle: () => held.size,
            release: (id) => held.delete(id),
        }
        // @ts-expect-error an async admit
        const admit: SpendGuard = { async admit() {}, reserve() {}, settle() {}, release() {} }
        // @ts-expect-error an async reserve
        const reserve: SpendGuard = { admit() {}, reserve: async () => {}, settle() {}, release() {} }
        // @ts-expect-error an async settle
        const settle: SpendGuard = { admit() {}, reserve() {}, async settle() {}, release() {} }
        // @ts-expect-error an async release
        const release: SpendGuard = { admit() {}, reserve() {}, settle() {}, release: async () => {} }
        expect([sync, admit, reserve, settle, release]).toHaveLength(5)
    })
})

describe('resolveConfig', () => {
    it('requires a signer with an address', () => {
        expect(() => resolveConfig({} as Config)).toThrow(ZsError)
        expect(() => resolveConfig({ signer: { ...signer, address: '' } })).toThrow(ZsError)
    })

    // Each refusal names its own message fragment, as Go's TestConfigValidate.
    it("takes the network rail's signer and refuses the other's", () => {
        const sol: SolanaSigner = {
            address: 'Vote111111111111111111111111111111111111111',
            signBytes: async () => new Uint8Array(),
            signTransactionMessage: async () => new Uint8Array(),
        }
        const c = resolveConfig({ solanaSigner: sol, network: solanaDevnet() })
        expect(c.payerSigner).toBe(sol)
        expect(c.signer).toBeUndefined()
        expect(resolveConfig(base).payerSigner).toBe(signer)
        const refusals: [Config, string][] = [
            [{ signer, network: solanaDevnet() }, "signer is the Algorand rail's"],
            [{ network: solanaDevnet() }, 'solanaSigner is required'],
            [{ solanaSigner: { ...sol, address: 'PAYER' }, network: solanaDevnet() }, 'is not a Solana public key'],
            [{ solanaSigner: { ...sol, address: '' }, network: solanaDevnet() }, 'solanaSigner has no address'],
            [{ signer, solanaSigner: sol, network: testnet() }, "solanaSigner is the Solana rail's"],
            [{ solanaSigner: sol, network: { ...solanaDevnet(), algodToken: 't' } }, "the Algorand rail's"],
            [{ signer, network: { network: 'testnet', rpcEndpoint: 'http://127.0.0.1:8899' } }, 'set Network.rail to solana'],
            [{ signer, network: { rail: 'tron' as 'solana' } }, 'Network.rail tron is not supported'],
        ]
        for (const [cfg, want] of refusals) {
            let err: unknown
            try {
                resolveConfig(cfg)
            } catch (e) {
                err = e
            }
            expect(err, want).toBeInstanceOf(ZsError)
            expect((err as ZsError).message, want).toContain(want)
        }
    })

    // Go's TestNew_RefusesAGrantItCannotPayFrom: refused here, rather than
    // paying from the signer's own funds or failing at the first request.
    it('refuses a grant id it cannot pay from', () => {
        const account = '7Rr8NZgsbqYWkKeJPQ5sPC8gBfstLGxZmEw5ePDYTSaN'
        const readGrant = async () => ({ grant: null, key: null })
        const paying = (id?: string) =>
            ({ payerAddr: () => 'PAYER', ...(id === undefined ? {} : { grantId: () => id, readGrant }) }) as unknown as WalletOpener
        const solana = {
            solanaSigner: { address: account, signBytes: async () => new Uint8Array(), signTransactionMessage: async () => new Uint8Array() },
            network: solanaDevnet(),
        }
        const refusals: [string, Config, string][] = [
            ['not a number', { ...base, grantId: 'grant-7' }, 'names no grant'],
            ['zero, which a ticket reads as no grant', { ...base, grantId: '0' }, 'names no grant'],
            ['a Solana account on Algorand', { ...base, grantId: account }, 'names no grant'],
            ['a number on Solana', { ...solana, grantId: '7' }, 'names no grant'],
            ['the zero address', { ...solana, grantId: '1'.repeat(32) }, 'names no grant'],
            ['a wallet that pays for itself', { ...base, grantId: '7', wallet: paying() }, 'does not pay from grantId'],
            ['a wallet with no grant set', { ...base, grantId: '7', wallet: paying('') }, 'does not pay from grantId'],
            ['a wallet on another grant', { ...base, grantId: '7', wallet: paying('8') }, 'does not pay from grantId'],
            ['a wallet that cannot read the grant', { ...base, grantId: '7', wallet: { ...paying('7'), readGrant: undefined } as never }, 'does not pay from grantId'],
        ]
        for (const [name, cfg, want] of refusals) {
            let err: unknown
            try {
                resolveConfig(cfg)
            } catch (e) {
                err = e
            }
            expect(err, name).toMatchObject({ code: 'invalid_config', message: expect.stringContaining(want) })
        }
        expect(resolveConfig({ ...base, grantId: '7', wallet: paying('7') }).grantId).toBe('7')
        expect(resolveConfig({ ...solana, grantId: account }).grantId).toBe(account)
        for (const unset of ['', undefined]) expect(resolveConfig({ ...base, grantId: unset }).grantId).toBe('')
    })

    // Go's TestNew_RefusesAFeePayerThatCannotPay: one that would go unused or
    // could never sign is refused here, rather than found out when a dispute
    // can't be filed.
    it('refuses a fee payer that cannot pay', () => {
        const account = '7Rr8NZgsbqYWkKeJPQ5sPC8gBfstLGxZmEw5ePDYTSaN'
        const agent = 'Vote111111111111111111111111111111111111111'
        const feePayer = { address: 'A'.repeat(52) + 'Y5HFKQ', signTransactions: async () => [] }
        const solanaFeePayer = { address: account, signTransactionMessage: async () => new Uint8Array() }
        const algorand: Config = { ...base, grantId: '7', feePayer }
        const solana: Config = {
            solanaSigner: { address: agent, signBytes: async () => new Uint8Array(), signTransactionMessage: async () => new Uint8Array() },
            network: solanaDevnet(),
            grantId: account,
            solanaFeePayer,
        }
        const wallet = { payerAddr: () => 'PAYER', grantId: () => '7', readGrant: async () => ({ grant: null, key: null }) } as unknown as WalletOpener
        const refusals: [string, Config, string][] = [
            ['for a payer with its own funds', { ...algorand, grantId: undefined }, 'set grantId'],
            ['beside a supplied wallet', { ...algorand, wallet }, 'goes on the wallet you build'],
            ['with no address', { ...algorand, feePayer: { ...feePayer, address: '' } }, 'no valid address'],
            ['with a Solana address', { ...algorand, feePayer: { ...feePayer, address: account } }, 'no valid address'],
            ['with no signer', { ...algorand, feePayer: { address: feePayer.address } as never }, 'no signer'],
            ['that is the agent', { ...algorand, signer: { ...signer, address: feePayer.address } }, 'agent key itself'],
            ['of the other rail, on Algorand', { ...algorand, feePayer: undefined, solanaFeePayer }, 'takes feePayer'],
            ['of the other rail, on Solana', { ...solana, solanaFeePayer: undefined, feePayer }, 'takes solanaFeePayer'],
            ['on Solana with no key', { ...solana, solanaFeePayer: { ...solanaFeePayer, address: '1'.repeat(32) } }, 'no valid address'],
            ['on Solana with no address', { ...solana, solanaFeePayer: { ...solanaFeePayer, address: '' } }, 'no valid address'],
            ['on Solana with no signer', { ...solana, solanaFeePayer: { address: account } as never }, 'no signer'],
            ['that is the agent, on Solana', { ...solana, solanaFeePayer: { ...solanaFeePayer, address: agent } }, 'agent key itself'],
        ]
        for (const [name, cfg, want] of refusals) {
            let err: unknown
            try {
                resolveConfig(cfg)
            } catch (e) {
                err = e
            }
            expect(err, name).toMatchObject({ code: 'invalid_config', message: expect.stringContaining(want) })
        }
        expect(resolveConfig(algorand).feePayer).toBe(feePayer)
        expect(resolveConfig(solana).solanaFeePayer).toBe(solanaFeePayer)
    })

    it('fills every default', () => {
        const c = resolveConfig(base)
        expect(c.privacy).toBe('relay_required')
        expect(c.affinity).toEqual(defaults.affinity)
        expect(c.discovery).toEqual(defaults.discovery)
        expect(c.concurrentSlots).toBe(defaults.concurrentSlots)
        expect(c.reserveTimeout).toBe(defaults.reserveTimeout)
        expect(c.retryBudget).toBe(defaults.retryBudget)
        expect(c.maxOutputCeiling).toBe(defaults.maxOutputCeiling)
        expect(c.streamIdle).toEqual({ preStream: 300_000, midStream: 60_000, toolActive: 300_000 })
        expect(c.logger).toBe(discardLogger)
        expect(c.warnings).toEqual([])
        expect(c.remedies.fund).not.toBe('')
        // The Client builds these, so they stay unset here.
        expect(c.stores).toEqual({})
        expect([c.sweepDelay, c.registry, c.reserveClient, c.wallet]).toEqual([undefined, undefined, undefined, undefined])
        // Each of these widens what the SDK will do when on.
        expect([c.allowPrivacyOverride, c.allowStaging, c.allowPrivateHosts, c.disableTee, c.requireMaxOutput]).toEqual(
            [false, false, false, false, false],
        )
    })

    it('fills each stream idle budget left unset, and turns the watchdog off with false', () => {
        expect(resolveConfig({ ...base, streamIdle: { midStream: 5, toolActive: -1 } }).streamIdle).toEqual({
            preStream: 300_000,
            midStream: 5,
            toolActive: 300_000,
        })
        expect(resolveConfig({ ...base, streamIdle: { preStream: 7 } }).streamIdle?.preStream).toBe(7)
        expect(resolveConfig({ ...base, streamIdle: false }).streamIdle).toBeNull()
    })

    it('holds a stream idle budget to the longest a timer can wait', () => {
        const max = 2 ** 31 - 1
        expect(resolveConfig({ ...base, streamIdle: { preStream: max, midStream: max + 1, toolActive: Number.MAX_SAFE_INTEGER } }).streamIdle).toEqual({
            preStream: max,
            midStream: max,
            toolActive: max,
        })
    })

    // The build of #default-fetch outside Node; these tests run the Node one,
    // whose behaviour node-fetch.test.ts covers.
    describe('outside Node', () => {
        it('binds the global fetch, which a browser refuses to call unbound', async () => {
            const f = vi.fn(function (this: unknown) {
                expect(this).toBe(globalThis)
                return Promise.resolve(new Response())
            })
            vi.stubGlobal('fetch', f)
            try {
                await browserDefaultFetch(false)!('http://x.example')
                await browserDefaultFetch(true)!('http://127.0.0.1/x')
                expect(f).toHaveBeenCalledTimes(2)
            } finally {
                vi.unstubAllGlobals()
            }
        })

        // Go refuses these at the dial; a browser has no dial to hook, so the
        // fetch refuses them before the runtime sees the request.
        it('refuses a private or loopback node unless allowPrivateHosts', async () => {
            const f = vi.fn(() => Promise.resolve(new Response()))
            vi.stubGlobal('fetch', f)
            try {
                const guarded = browserDefaultFetch(false)!
                for (const input of [
                    'http://127.0.0.1:8080/v1/zs/details',
                    new URL('http://[::1]/v1/models'),
                    new Request('http://node.local/v1/chat/completions', { method: 'POST' }),
                    'http://localhost./x',
                    'not a url',
                    // A URL from another realm, which fails instanceof URL.
                    { href: 'http://192.168.0.2/x', toString: () => 'http://192.168.0.2/x' } as unknown as URL,
                ]) {
                    const err = await guarded(input).catch((e: unknown) => e)
                    expect(err).toBeInstanceOf(PrivateTargetError)
                }
                // The refusal names the host as Node's does: no port, the
                // address it refused, and no repeat of the host in the message.
                const refused = (await guarded('http://10.1.2.3:8080/x').catch((e: unknown) => e)) as PrivateTargetError
                expect(refused).toMatchObject({ name: 'PrivateTargetError', host: '10.1.2.3', addresses: ['10.1.2.3'] })
                expect(refused.message).not.toContain('(')
                await expect(guarded('not a url')).rejects.toMatchObject({ host: 'not a url' })
                expect(f).not.toHaveBeenCalled()

                // A public node gets the request as asked, init and all.
                const signal = new AbortController().signal
                const init = { method: 'POST', body: 'b', headers: { 'content-type': 'application/json' }, signal }
                await guarded('https://node.example/v1/chat/completions', init)
                expect(f).toHaveBeenLastCalledWith('https://node.example/v1/chat/completions', init)
                const publicRequest = new Request('https://node.example/x')
                await guarded(publicRequest)
                expect(f).toHaveBeenLastCalledWith(publicRequest, undefined)
                await guarded({ toString: () => 'https://node.example/x' } as unknown as URL)
                const open = browserDefaultFetch(true)!
                await open('http://127.0.0.1:8080/x')
                await open(new Request('http://node.local/x'))
                expect(f).toHaveBeenCalledTimes(5)
            } finally {
                vi.unstubAllGlobals()
            }
        })

        it('has none in a runtime with no fetch', () => {
            vi.stubGlobal('fetch', undefined)
            try {
                expect(browserDefaultFetch(false)).toBeUndefined()
            } finally {
                vi.unstubAllGlobals()
            }
        })
    })

    it('refuses a runtime with no default fetch unless one is given', async () => {
        vi.resetModules()
        vi.doMock('#default-fetch', () => ({ defaultFetch: () => undefined }))
        try {
            // Fresh modules, so the error class is the one this config throws.
            const [{ resolveConfig: resolve }, { ZsError: Err }] = await Promise.all([
                import('../src/config.js'),
                import('../src/errors.js'),
            ])
            expect(() => resolve(base)).toThrow(Err)
            const mine = vi.fn()
            expect(resolve({ ...base, fetch: mine }).fetch).toBe(mine)
        } finally {
            vi.doUnmock('#default-fetch')
            vi.resetModules()
        }
    })

    // Go's default HTTPClient carries inference with a header backstop; the
    // reserve and the probes ride clients without one.
    describe('inferenceFetch', () => {
        // A fetch that never answers, rejecting with its signal's reason as a
        // runtime's fetch does.
        const silent = vi.fn(
            (_: RequestInfo | URL, init?: RequestInit) =>
                new Promise<Response>((_, reject) => init!.signal!.addEventListener('abort', () => reject(init!.signal!.reason), { once: true })),
        )

        async function withDefault(f: Fetch) {
            vi.resetModules()
            vi.doMock('#default-fetch', () => ({ defaultFetch: () => f }))
            try {
                const { resolveConfig: resolve } = await import('../src/config.js')
                return resolve(base)
            } finally {
                vi.doUnmock('#default-fetch')
                vi.resetModules()
            }
        }

        afterEach(() => {
            vi.useRealTimers()
        })

        it('gives up on the default fetch after Go’s 5 minutes; the plain fetch waits on', async () => {
            const c = await withDefault(silent)
            vi.useFakeTimers()
            const inference = c.inferenceFetch('http://x.example')
            const plain = c.fetch('http://x.example', { signal: new AbortController().signal })
            const settled = vi.fn()
            inference.then(settled, settled)
            plain.then(settled, settled)
            await vi.advanceTimersByTimeAsync(299_999)
            expect(settled).not.toHaveBeenCalled()
            await vi.advanceTimersByTimeAsync(1)
            expect(await inference.catch((e: unknown) => e)).toMatchObject({ name: 'TimeoutError' })
            await vi.advanceTimersByTimeAsync(60 * 60_000)
            expect(settled).toHaveBeenCalledOnce()
        })

        it('is a supplied fetch as is', () => {
            const mine = vi.fn()
            const c = resolveConfig({ ...base, fetch: mine })
            expect([c.fetch, c.inferenceFetch]).toEqual([mine, mine])
        })
    })

    it('gives the default cache the injected clock', async () => {
        let t = 0
        const c = resolveConfig({ ...base, clock: () => t })
        await c.cache.fetch(['k'], async () => 'old', { staleTimeMs: 10 })
        t = 10
        expect(await c.cache.fetch(['k'], async () => 'new', { staleTimeMs: 10 })).toBe('new')
    })

    // Every setting a caller gives comes back, each in its own field: a
    // dropped one fails open (requireTeeModels, spendGuard) or is silently
    // ignored, and two cross-wired ones read as plausible values.
    it('returns every value the caller set, each in its own field', () => {
        const spendGuard: SpendGuard = { admit() {}, reserve() {}, settle() {}, release() {} }
        const storage = memoryStorage()
        const cache = memoryCache()
        const logger = consoleLogger()
        const clock = () => 1
        const fetch = vi.fn()
        const discovery = {
            refreshInterval: 1,
            refreshTimeout: 2,
            probeBudget: 3,
            targetTopK: 4,
            maxCacheAge: 5,
            maxCarryAge: 6,
            latencyStateMax: 7,
            detailsTimeout: 8,
            detailsConcurrency: 9,
            operatorIds: [3, 5],
        }
        const remedies = { fund: 'f', raiseSlots: 's', raiseSpendCap: 'c', recoverTicket: 'r' }
        const sweepDelay = () => 16
        const stores: Stores = { journal: memoryJournal(), targetBackoff: new TargetBackoffStore(clock) }
        const registry = {} as RegistryProvider
        const reserveClient = {} as ReserveClient
        const wallet = {} as WalletOpener
        const c = resolveConfig({
            signer,
            network: testnet(),
            privacy: 'direct',
            allowPrivacyOverride: true,
            requireTeeModels: ['m'],
            requireEnclaveModels: ['e'],
            affinity: { policy: 'none', ttl: 11, max: 12 },
            maxOutputCeiling: 4096,
            maxOutputByModel: { m: 7 },
            requireMaxOutput: true,
            concurrentSlots: 13,
            discovery,
            reserveTimeout: 14,
            retryBudget: 15,
            sweepDelay,
            allowStaging: true,
            allowPrivateHosts: true,
            spendGuard,
            remedies,
            stores,
            registry,
            reserveClient,
            wallet,
            storage,
            cache,
            logger,
            clock,
            fetch,
        })
        expect(c).toMatchObject({
            privacy: 'direct',
            allowPrivacyOverride: true,
            requireTeeModels: ['m'],
            requireEnclaveModels: ['e'],
            disableTee: false,
            affinity: { policy: 'none', ttl: 11, max: 12 },
            maxOutputCeiling: 4096,
            maxOutputByModel: { m: 7 },
            requireMaxOutput: true,
            concurrentSlots: 13,
            reserveTimeout: 14,
            retryBudget: 15,
            allowStaging: true,
            allowPrivateHosts: true,
            remedies,
        })
        expect(c.discovery).toEqual(discovery)
        expect(c.signer).toBe(signer)
        expect(c.spendGuard).toBe(spendGuard)
        expect([c.storage, c.cache, c.logger, c.clock, c.fetch]).toEqual([storage, cache, logger, clock, fetch])
        expect(c.sweepDelay).toBe(sweepDelay)
        expect(c.registry).toBe(registry)
        expect(c.reserveClient).toBe(reserveClient)
        expect(c.wallet).toBe(wallet)
        expect(c.stores).toEqual(stores)
        expect(c.stores.journal).toBe(stores.journal)
        expect(c.stores.targetBackoff).toBe(stores.targetBackoff)
        // A copy: the Client fills defaults in without touching the caller's.
        expect(c.stores).not.toBe(stores)
        expect(c.network.network).toBe('testnet')
    })

    // Go reads an empty list as no limit; a set but empty one would discover nothing.
    it('reads an empty operatorIds as unset', () => {
        expect(resolveConfig({ ...base, discovery: { operatorIds: [] } }).discovery.operatorIds).toBeUndefined()
    })

    // Go's cmp.Or: an empty remedy is unset, or an error would end with nothing.
    it('fills an empty remedy with the default', () => {
        const d = resolveConfig(base).remedies
        expect(resolveConfig({ ...base, remedies: { fund: '', raiseSlots: '', raiseSpendCap: '', recoverTicket: '' } }).remedies).toEqual(d)
    })

    it('treats a non-positive or non-finite number as unset', () => {
        const c = resolveConfig({
            ...base,
            concurrentSlots: 0,
            reserveTimeout: -1,
            retryBudget: Infinity,
            discovery: { probeBudget: -5, refreshInterval: NaN },
        })
        expect(c.concurrentSlots).toBe(defaults.concurrentSlots)
        expect(c.reserveTimeout).toBe(defaults.reserveTimeout)
        expect(c.retryBudget).toBe(defaults.retryBudget)
        expect(c.discovery.probeBudget).toBe(defaults.discovery.probeBudget)
        expect(c.discovery.refreshInterval).toBe(defaults.discovery.refreshInterval)
    })

    // Go's zero value for these is the empty string, which means the default.
    it('treats an empty privacy or affinity policy as unset', () => {
        const c = resolveConfig({ ...base, privacy: '' as 'direct', affinity: { policy: '' as 'strict' } })
        expect([c.privacy, c.affinity.policy]).toEqual(['relay_required', 'prefer'])
    })

    it('keeps what the caller set', () => {
        const c = resolveConfig({
            ...base,
            privacy: 'direct',
            affinity: { policy: 'strict', ttl: 5 },
            discovery: { operatorIds: [3, 5] },
            remedies: { fund: 'open Settings > Funding' },
        })
        expect(c.privacy).toBe('direct')
        expect(c.affinity).toEqual({ policy: 'strict', ttl: 5, max: defaults.affinity.max })
        expect(c.discovery.operatorIds).toEqual([3, 5])
        expect(c.remedies.fund).toBe('open Settings > Funding')
    })

    it('refuses an unknown privacy or affinity policy', () => {
        expect(() => resolveConfig({ ...base, privacy: 'off' as 'direct' })).toThrow(ZsError)
        expect(() => resolveConfig({ ...base, affinity: { policy: 'sticky' as 'strict' } })).toThrow(ZsError)
    })

    it('warns about settings that work but are probably mistakes', () => {
        expect(resolveConfig({ ...base, maxOutputCeiling: 4096 }).warnings).toHaveLength(1)
        expect(resolveConfig({ ...base, maxOutputCeiling: 4096, requireMaxOutput: true }).warnings).toEqual([])
        expect(resolveConfig({ ...base, disableTee: true, requireTeeModels: ['m'] }).warnings).toHaveLength(1)
        expect(resolveConfig({ ...base, disableTee: true }).warnings).toEqual([])
        expect(resolveConfig({ ...base, requireTeeModels: ['m'] }).warnings).toEqual([])
        const enclaveOff = resolveConfig({ ...base, disableTee: true, requireEnclaveModels: ['e'] }).warnings
        expect(enclaveOff).toHaveLength(1)
        expect(enclaveOff[0]).toContain('requireEnclaveModels ["e"] have no route')
        expect(resolveConfig({ ...base, requireEnclaveModels: ['e'] }).warnings).toEqual([])
    })

    // Go's resolution: DisableTEE wins, an unset verifier is the default one.
    describe('the TEE verifier', () => {
        const supplied: Verifier = { verify: async () => ({ pass: true, failureTag: '', verifierId: 'x', attestedAt: 0 }) }

        it('is the default verifier when none is given', () => {
            const a = resolveConfig(base).teeVerifier
            expect(a).toBeInstanceOf(BundleVerifier)
            // One per resolution: its collateral cache is the Client's own.
            expect(resolveConfig(base).teeVerifier).not.toBe(a)
        })

        it('is the one given', () => {
            expect(resolveConfig({ ...base, teeVerifier: supplied }).teeVerifier).toBe(supplied)
        })

        it('is none when TEE is disabled, whatever was given', () => {
            expect(resolveConfig({ ...base, disableTee: true }).teeVerifier).toBeUndefined()
            expect(resolveConfig({ ...base, disableTee: true, teeVerifier: supplied }).teeVerifier).toBeUndefined()
        })
    })
})
