/*
 * Copyright (c) 2026. TxnLab Inc.
 * SPDX-License-Identifier: Apache-2.0
 */

// connect() against a fake window: which replies it takes, which it skips,
// and which it refuses.

import * as ed25519 from '@noble/ed25519'
import { base64urlnopad } from '@scure/base'
import algosdk from 'algosdk'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

import {
    CONNECT_CLIENT_CONFIG,
    CONNECT_MESSAGE_TYPE,
    CONNECT_TICKET_SLOTS,
    type ConnectMessageEvent,
    type ConnectResult,
    type ConnectWindow,
    connect,
    connectRequestQuery,
    connectSigner,
} from '../src/connect/index.js'
import type { NetworkName } from '../src/index.js'
import { planMbrDeposit } from '../src/mbr.js'

const APP_ORIGIN = 'https://app.example'
const ZS_URL = 'https://zerosignal.test/connect'
const ZS_ORIGIN = 'https://zerosignal.test'

const SEED = new Uint8Array(32).map((_, i) => i + 1)
const ADDRESS = algosdk.encodeAddress(ed25519.getPublicKey(SEED))

class FakePopup {
    closed = false
    close() {
        this.closed = true
    }
}

class FakeWindow implements ConnectWindow {
    location = { origin: APP_ORIGIN }
    opened: { url: URL; target: string; features: string }[] = []
    popup: FakePopup | null = new FakePopup()
    listeners = new Set<(e: ConnectMessageEvent) => void>()

    open(url: string, target: string, features: string) {
        this.opened.push({ url: new URL(url), target, features })
        return this.popup
    }
    addEventListener(_: 'message', l: (e: ConnectMessageEvent) => void) {
        this.listeners.add(l)
    }
    removeEventListener(_: 'message', l: (e: ConnectMessageEvent) => void) {
        this.listeners.delete(l)
    }
    post(data: unknown, from: { origin?: string; source?: unknown } = {}) {
        for (const l of [...this.listeners]) l({ origin: from.origin ?? ZS_ORIGIN, source: from.source ?? this.popup, data })
    }
    get nonce(): string {
        return this.opened[0]!.url.searchParams.get('nonce')!
    }
}

function approved(nonce: string, over: Record<string, unknown> = {}) {
    return {
        type: CONNECT_MESSAGE_TYPE,
        v: 1,
        nonce,
        status: 'approved',
        rail: 'algorand',
        network: 'mainnet',
        generation: 2,
        address: ADDRESS,
        seed: base64urlnopad.encode(SEED),
        ...over,
    }
}

/** Runs connect() and records when it settles. */
function start(win: FakeWindow, opts: Parameters<typeof connect>[0] = {}) {
    const state: { result?: ConnectResult; error?: unknown } = {}
    const p = connect({ url: ZS_URL, window: win, ...opts }).then(
        (r) => (state.result = r),
        (e) => (state.error = e),
    )
    return { state, p }
}

beforeEach(() => vi.useFakeTimers())
afterEach(() => vi.useRealTimers())

describe('connect', () => {
    it('opens the popup synchronously, with the request in its query', () => {
        const win = new FakeWindow()
        void connect({ url: ZS_URL, window: win, appName: 'Acme Notes', cap: 500_000n })
        // Opened inside the call, before any await: a popup opened later is
        // blocked as unprompted.
        expect(win.opened).toHaveLength(1)
        const { url, target, features } = win.opened[0]!
        expect(url.origin + url.pathname).toBe(ZS_URL)
        expect(Object.fromEntries(url.searchParams)).toMatchObject({
            v: '1',
            rail: 'algorand',
            origin: APP_ORIGIN,
            name: 'Acme Notes',
            cap: '500000',
        })
        expect(win.nonce).toMatch(/^[A-Za-z0-9_-]{43}$/)
        expect(target).toBe('_blank')
        // noopener would sever the popup from this window: the reply needs it.
        expect(features).not.toMatch(/noopener|noreferrer/)
    })

    it('sends the expected network, and replaces any query on the URL', () => {
        const win = new FakeWindow()
        void connect({ url: `${ZS_URL}?stale=1`, window: win, network: 'testnet' })
        const q = win.opened[0]!.url.searchParams
        expect(q.get('network')).toBe('testnet')
        expect(q.get('stale')).toBeNull()
    })

    it('rejects rather than throws, opening nothing, when it cannot start', async () => {
        const win = new FakeWindow()
        const aborted = AbortSignal.abort(new Error('already'))
        const cases: [Parameters<typeof connect>[0], RegExp][] = [
            [{ url: ZS_URL, window: win, cap: 0n }, /cap/],
            [{ url: 'not a url', window: win }, /Invalid URL/i],
            [{ url: 'http://zerosignal.test/connect', window: win }, /must be https/],
            [{ url: 'javascript:alert(1)', window: win }, /must be https/],
            [{ url: ZS_URL, window: win, signal: aborted }, /already/],
            [{ url: ZS_URL }, /browser window/],
        ]
        for (const [opts, want] of cases) {
            let p: Promise<ConnectResult> | undefined
            expect(() => (p = connect(opts))).not.toThrow()
            await expect(p).rejects.toThrow(want)
        }
        expect(win.opened).toHaveLength(0)
        // http on this machine is allowed, for a local ZeroSignal.
        void connect({ url: 'http://localhost:3000/connect', window: win })
        expect(win.opened).toHaveLength(1)
    })

    it('reports a blocked popup', async () => {
        const win = new FakeWindow()
        win.popup = null
        await expect(connect({ url: ZS_URL, window: win })).resolves.toEqual({ kind: 'blocked' })
    })

    it('takes an approval whose key is the address’s, and signs as that address', async () => {
        const win = new FakeWindow()
        const { state, p } = start(win)
        win.post(approved(win.nonce))
        await p
        const r = state.result!
        if (r.kind !== 'approved') throw new Error(`got ${r.kind}`)
        expect(r).toMatchObject({ rail: 'algorand', network: 'mainnet', generation: 2, address: ADDRESS })
        expect(r.seed).toEqual(SEED)
        expect(r.signer.address).toBe(ADDRESS)
        const msg = new TextEncoder().encode('hello')
        const sig = await r.signer.signBytes(ADDRESS, msg)
        expect(ed25519.verify(sig, msg, algosdk.decodeAddress(ADDRESS).publicKey)).toBe(true)
        expect(win.listeners.size).toBe(0)
        // The closed-popup poll stops with the answer.
        expect(vi.getTimerCount()).toBe(0)
    })

    it('takes a denial', async () => {
        const win = new FakeWindow()
        const { state, p } = start(win)
        win.post({ type: CONNECT_MESSAGE_TYPE, v: 1, nonce: win.nonce, status: 'denied' })
        await p
        expect(state.result).toEqual({ kind: 'denied' })
    })

    it('skips a reply from another origin, another window, another request, or another sender on the page', async () => {
        const win = new FakeWindow()
        const { state, p } = start(win)
        win.post(approved(win.nonce), { origin: 'https://evil.example' })
        win.post(approved(win.nonce), { source: new FakePopup() })
        win.post(approved('A'.repeat(43)))
        win.post({ type: 'something-else', nonce: win.nonce })
        win.post('a string')
        await vi.advanceTimersByTimeAsync(0)
        expect(state.result).toBeUndefined()
        // None of them cut off the real reply.
        win.post({ type: CONNECT_MESSAGE_TYPE, v: 1, nonce: win.nonce, status: 'denied' })
        await p
        expect(state.result).toEqual({ kind: 'denied' })
    })

    it('refuses a reply for this request that cannot be used', async () => {
        const otherKey = algosdk.encodeAddress(new Uint8Array(32).fill(9))
        const cases: [Record<string, unknown>, RegExp, { network: NetworkName }?][] = [
            [{ v: 2 }, /version 2/],
            [{ status: 'maybe' }, /status maybe/],
            [{ rail: 'solana' }, /rail solana/],
            [{ network: '' }, /network $/],
            [{ network: 'betanet' }, /network betanet/],
            [{ network: 'testnet' }, /on testnet, not mainnet/, { network: 'mainnet' as const }],
            [{ generation: -1 }, /generation/],
            [{ generation: 1.5 }, /generation/],
            [{ address: 'nope' }, /no address/],
            [{ seed: '!!!' }, /does not decode/],
            [{ seed: base64urlnopad.encode(new Uint8Array(31)) }, /32 bytes/],
            [{ address: otherKey }, /not the address’s key/],
        ]
        for (const [over, reason, opts] of cases) {
            const win = new FakeWindow()
            const { state, p } = start(win, opts)
            win.post(approved(win.nonce, over))
            await p
            expect(state.result).toEqual({ kind: 'invalid', reason: expect.stringMatching(reason) })
        }
    })

    it('reports a closed popup, after waiting out a reply posted as it closed', async () => {
        const win = new FakeWindow()
        const { state, p } = start(win)
        win.popup!.closed = true
        await vi.advanceTimersByTimeAsync(500)
        expect(state.result).toBeUndefined()
        await vi.advanceTimersByTimeAsync(1_000)
        await p
        expect(state.result).toEqual({ kind: 'closed' })
        expect(win.listeners.size).toBe(0)

        const late = new FakeWindow()
        const second = start(late)
        late.popup!.closed = true
        await vi.advanceTimersByTimeAsync(500)
        late.post({ type: CONNECT_MESSAGE_TYPE, v: 1, nonce: late.nonce, status: 'denied' })
        await second.p
        expect(second.state.result).toEqual({ kind: 'denied' })
    })

    it('closes the popup and rejects on abort', async () => {
        const win = new FakeWindow()
        const ac = new AbortController()
        const { state, p } = start(win, { signal: ac.signal })
        ac.abort(new Error('gone'))
        await p
        expect((state.error as Error).message).toBe('gone')
        expect(win.popup!.closed).toBe(true)
        expect(win.listeners.size).toBe(0)
        expect(vi.getTimerCount()).toBe(0)
    })

    it('rejects on an abort during the closed popup’s grace, and stops waiting', async () => {
        const win = new FakeWindow()
        const ac = new AbortController()
        const { state, p } = start(win, { signal: ac.signal })
        win.popup!.closed = true
        await vi.advanceTimersByTimeAsync(500)
        expect(vi.getTimerCount()).toBe(1)
        ac.abort(new Error('gone'))
        await p
        expect((state.error as Error).message).toBe('gone')
        expect(state.result).toBeUndefined()
        expect(vi.getTimerCount()).toBe(0)
    })
})

describe('the handoff', () => {
    it('refuses a request the popup would refuse', () => {
        const base = { rail: 'algorand' as const, origin: APP_ORIGIN, nonce: 'A'.repeat(43) }
        expect(() => connectRequestQuery({ ...base, nonce: 'short' })).toThrow(/nonce/)
        expect(() => connectRequestQuery({ ...base, cap: 0n })).toThrow(/cap/)
        expect(() => connectRequestQuery({ ...base, cap: 1_000_000_000_000n })).toThrow(/cap/)
        expect(new URLSearchParams(connectRequestQuery({ ...base, appName: 'x'.repeat(80) })).get('name')).toHaveLength(64)
        // Cut by code point: 63 'x' and a whole emoji, not half of one.
        const name = new URLSearchParams(connectRequestQuery({ ...base, appName: 'x'.repeat(63) + '😀😀' })).get('name')!
        expect(name).toBe('x'.repeat(63) + '😀')
    })

    it('rebuilds the signer from a kept seed', () => {
        expect(connectSigner(SEED).address).toBe(ADDRESS)
        expect(() => connectSigner(new Uint8Array(31))).toThrow(/32 bytes/)
    })

    it('sizes a Client for the pool the popup funds', () => {
        expect(CONNECT_TICKET_SLOTS).toBe(4)
        expect(CONNECT_CLIENT_CONFIG).toEqual({ concurrentSlots: 4 })
    })

    it('plans no deposit and no refusal for an account funded for two slots', () => {
        // An account connected when the popup funded two slots holds those
        // and too little ALGO for a third. Below target is served from the
        // slots the pool backs; unaffordable would refuse every request.
        const ticketMbr = 115_300n
        const plan = planMbrDeposit({
            slots: BigInt(CONNECT_TICKET_SLOTS),
            ticketMbr,
            quotaDue: 0n,
            deposit: { algoBalance: 2n * ticketMbr, openTickets: 0n },
            optedIn: true,
            spendable: 30_000n,
            minFee: 1_000n,
        })
        expect(plan).toMatchObject({ amount: 0n, belowTarget: true, unaffordable: false })
    })
})
