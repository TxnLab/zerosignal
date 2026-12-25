/*
 * Copyright (c) 2026. TxnLab Inc.
 * SPDX-License-Identifier: Apache-2.0
 */

// GrantPayer and GrantTurn alone, porting the cases of go/zs grant_test.go
// that need no Client. What dispatch does with them is in dispatch.test.ts,
// and each wallet's part in wallet.test.ts and solana-grant.test.ts.

import type { Grant, GrantKey, GrantReason } from '@txnlab/zs-proto/grant'
import { GRANTS_MIN_VERSION, submitsOpen } from '@txnlab/zs-proto/wire'
import { describe, expect, it, vi } from 'vitest'

import { retryable } from '../src/codes.js'
import {
    AgentUnfundedError,
    GRANT_LIST_RETRY_MS,
    GRANT_MAX_AGE_MS,
    GrantPayer,
    GrantTurn,
    grantError,
    isAgentUnfunded,
} from '../src/grant.js'
import type { ModelCapacity } from '../src/operator.js'
import type { GrantReading } from '../src/parts.js'
import { testOperator } from './fixtures.js'
import { recLogger } from './turn-fixtures.js'

const MODEL = 'gpt-test'
const NOW = 1_800_000_000_000
const UNTIL = BigInt(NOW / 1000) + 3600n

const standing = (): GrantReading => ({
    grant: { active: true, expiresAt: UNTIL, operators: [] } as unknown as Grant,
    key: { active: true, expiresAt: UNTIL } as GrantKey,
})

function payer() {
    const w = {
        reads: 0,
        read: async (_signal?: AbortSignal) => standing(),
        grantId: () => '7',
        readGrant: (signal?: AbortSignal) => (w.reads++, w.read(signal)),
    }
    const now = { ms: NOW }
    const log = recLogger()
    return { w, now, log, p: GrantPayer.of(w, () => now.ms, log)! }
}

describe('GrantPayer', () => {
    it('is absent for a payer with its own funds', () => {
        const log = recLogger()
        const readGrant = async () => standing()
        expect(GrantPayer.of({}, () => NOW, log)).toBeUndefined()
        expect(GrantPayer.of({ grantId: () => '', readGrant }, () => NOW, log)).toBeUndefined()
        expect(GrantPayer.of({ grantId: () => '7', readGrant }, () => NOW, log)?.id).toBe('7')
    })

    // A good read steers requests for GRANT_MAX_AGE_MS; a node's answer that
    // contradicts it drops it. A failed read leaves the request to the nodes,
    // which read the grant themselves.
    it('reads again when stale', async () => {
        const { w, now, log, p } = payer()
        const read = async (what: string, want: number) => {
            const got = await p.standing()
            expect(got.refusal, what).toBeUndefined()
            expect(got.grant, what).not.toBeNull()
            expect(w.reads, what).toBe(want)
        }
        await read('first', 1)
        now.ms += GRANT_MAX_AGE_MS - 1
        await read('still fresh', 1)
        now.ms += 1
        await read('stale', 2)
        p.forget()
        await read("after a node's refusal", 3)

        w.read = () => Promise.reject(new Error('algod is down'))
        now.ms += GRANT_MAX_AGE_MS
        expect(await p.standing()).toEqual({ grant: null, refusal: undefined })
        expect(log.logged).toEqual([
            { level: 'warn', msg: expect.stringContaining('could not be read'), attrs: { grant: '7', err: 'algod is down' } },
        ])
    })

    // A grant that expires while its read is fresh is read again, and refused
    // from that read.
    it('never refuses from an old read', async () => {
        const { w, now, p } = payer()
        await p.standing()
        now.ms = Number(UNTIL) * 1000
        w.read = async () => ({ ...standing(), grant: { ...standing().grant!, expiresAt: UNTIL + 60n }, key: { ...standing().key!, expiresAt: UNTIL + 60n } })
        // Within the read's life only for a grant that ends so soon.
        const soon = payer()
        soon.w.read = async () => ({ ...standing(), grant: { ...standing().grant!, expiresAt: BigInt(NOW / 1000) + 5n } })
        expect((await soon.p.standing()).refusal).toBeUndefined()
        soon.now.ms += 5_000
        expect((await soon.p.standing()).refusal).toBe('grant_expired')
        expect(soon.w.reads).toBe(2)
        expect((await p.standing()).refusal).toBeUndefined()
        expect(w.reads).toBe(2)
    })

    // What a catalog lists for as the grant changes and the chain comes and
    // goes. The rows run in order over one grant; Go's
    // TestClient_CatalogFollowsTheGrant.
    it('lists by its last read, and waits after a failed one', async () => {
        const { w, now, log, p } = payer()
        const down = () => Promise.reject(new Error('algod is down'))
        const good = async () => standing()
        const revoked = async () => ({ ...standing(), grant: { ...standing().grant!, active: false } })
        const never = { grant: null, gone: false }
        const gone = { grant: null, gone: true }
        const on = (r: GrantReading) => ({ grant: r.grant, gone: false })
        const forget = () => p.forget()
        const reads = (read: typeof w.read) => () => void (w.read = read)

        w.read = down
        for (const [name, after, act, want, n] of [
            ['never read', 0, undefined, never, 1],
            ['a failed read is not repeated at once', GRANT_LIST_RETRY_MS - 1, undefined, never, 1],
            ['but is after a while', 1, reads(good), on(standing()), 2],
            ['a good read lasts', GRANT_MAX_AGE_MS - 1, undefined, on(standing()), 2],
            ['revoked', 1, reads(revoked), on(await revoked()), 3],
            ["a revoked grant isn't read each time either", GRANT_MAX_AGE_MS - 1, undefined, on(await revoked()), 3],
            ["the chain can't be read", 1, reads(down), on(await revoked()), 4],
            ['nor after a request forgot the grant', GRANT_LIST_RETRY_MS, forget, on(await revoked()), 5],
            ['active again', GRANT_LIST_RETRY_MS, reads(good), on(standing()), 6],
            ['a request forgot the grant', 0, forget, on(standing()), 7],
            ['closed', GRANT_MAX_AGE_MS, reads(async () => ({ grant: null, key: null })), gone, 8],
            ['still closed', GRANT_MAX_AGE_MS, reads(down), gone, 9],
            ['and after a request forgot it', GRANT_LIST_RETRY_MS, forget, gone, 10],
        ] as const) {
            now.ms += after
            act?.()
            expect(await p.listed(), name).toEqual(want)
            expect(w.reads, name).toBe(n)
        }
        expect(log.logged).toHaveLength(5)
        expect(log.logged[0]).toEqual({
            level: 'warn',
            msg: expect.stringContaining('listing models by its last read'),
            attrs: { grant: '7', err: 'algod is down' },
        })
    })

    // Go's TestGrantPayer_ReadsAreTimed.
    it('dates a read from when it was asked for', async () => {
        const { w, now, p } = payer()
        w.read = async () => ((now.ms += 1_000), standing())
        await p.standing()
        now.ms = NOW + GRANT_MAX_AGE_MS
        await p.standing()
        expect(w.reads).toBe(2)
    })

    it('holds off a listing from when the last one failed, until the grant is next read', async () => {
        const { w, now, p } = payer()
        w.read = () => ((now.ms += 2_000), Promise.reject(new Error('algod is down')))
        await p.listed()
        now.ms += GRANT_LIST_RETRY_MS - 1
        await p.listed()
        expect(w.reads).toBe(1)
        w.read = async () => standing()
        await p.standing()
        p.forget()
        await p.listed()
        expect(w.reads).toBe(3)
    })

    // A node contradicted the last read, so no request goes by it, even when it
    // can't be read again now.
    it('forgets the read a node contradicted when the recheck fails', async () => {
        const { w, p } = payer()
        await p.standing()
        w.read = () => Promise.reject(new Error('algod is down'))
        expect(await p.recheck()).toBeUndefined()
        await p.standing()
        expect(w.reads).toBe(3)
    })

    it('gives a catalog’s read less time than a request’s', async () => {
        const timeout = vi.spyOn(AbortSignal, 'timeout')
        try {
            const { p } = payer()
            await p.listed()
            await p.fetch()
            expect(timeout.mock.calls).toEqual([[2_000], [5_000]])
        } finally {
            timeout.mockRestore()
        }
    })

    // A listing whose caller hung up says nothing about the chain.
    it("doesn't take a caller hanging up for a failed read", async () => {
        const { w, log, p } = payer()
        w.read = () => new Promise(() => {})
        const ac = new AbortController()
        const got = p.listed(ac.signal)
        ac.abort()
        await expect(got).rejects.toThrow()
        w.read = async () => standing()
        expect((await p.listed()).grant).not.toBeNull()
        expect(w.reads).toBe(2)
        expect(log.logged).toEqual([])
    })

    // A host that read the grant for itself has routing go by that read, and can
    // do what it likes with its copy.
    it('hands a host its own copy of the read routing goes by', async () => {
        const { w, p } = payer()
        const mine = await p.fetch()
        mine.grant!.active = false
        expect(await p.standing()).toEqual({ grant: standing().grant, refusal: undefined })
        expect(w.reads).toBe(1)
    })

    // The caller hanging up is no fault of the read's, and is not logged as one.
    it("stops waiting on the caller's signal", async () => {
        const { w, log, p } = payer()
        w.read = () => new Promise(() => {})
        const ac = new AbortController()
        const got = p.standing(ac.signal)
        ac.abort()
        expect(await got).toEqual({ grant: null, refusal: undefined })
        expect(log.logged).toEqual([])
    })
})

describe('GrantTurn', () => {
    const nothing = {
        inputUsdPer1m: 0,
        outputUsdPer1m: 0,
        imageToolRateMicroUsdc: 0,
        imageEditToolRateMicroUsdc: 0,
        imageRateMicroUsdc: 0,
        imageEditRateMicroUsdc: 0,
        advertisesImageGen: false,
        advertisesImageEdit: false,
        vendorToolCatchAllMicroUsdc: 0,
    } as ModelCapacity
    const op = testOperator({ protoVersion: GRANTS_MIN_VERSION, modelCapacities: { [MODEL]: nothing } })

    // A free Solana turn opens no ticket, so a grant doesn't keep it from a
    // node, whoever its operator is.
    it('passes over a free offer on Algorand alone', () => {
        for (const operators of [[], [99n]]) {
            for (const [rail, want] of [
                ['algorand', true],
                [undefined, true],
                ['solana', false],
            ] as const) {
                const turn = new GrantTurn('7', { ...standing().grant!, operators })
                expect(turn.passOver(rail, op, MODEL), `${rail} ${operators}`).toBe(want)
                const why = operators.length > 0 ? 'grant_operator_not_approved' : 'grant_free_ticket'
                expect(turn.failure(MODEL)?.code).toBe(want ? why : undefined)
            }
        }
    })

    // With no read, only what the node itself says is known.
    it('approves every operator for a grant it could not read', () => {
        const priced = { ...op, modelCapacities: { [MODEL]: { ...nothing, inputUsdPer1m: 1, outputUsdPer1m: 2 } } }
        const turn = new GrantTurn('7', null)
        expect(turn.passOver('algorand', priced, MODEL)).toBe(false)
        expect(turn.passOver('algorand', { ...priced, modelCapacities: {} }, MODEL)).toBe(false)
        expect(turn.failure(MODEL)).toBeUndefined()
        expect(turn.passOver('algorand', { ...priced, protoVersion: '9.15' }, MODEL)).toBe(true)
        expect(turn.failure(MODEL)).toMatchObject({ code: 'no_grant_capacity', message: expect.stringContaining(GRANTS_MIN_VERSION) })
    })

    // The first node passed over names the reason, whatever kept it from the rest.
    it('reports the first reason', () => {
        const unapproved = { ...op, id: 2, modelCapacities: { [MODEL]: { ...nothing, inputUsdPer1m: 1 } } }
        const free = { ...op, id: 1 }
        for (const [want, ops] of [
            ['grant_operator_not_approved', [unapproved, free]],
            ['grant_free_ticket', [free, unapproved]],
        ] as const) {
            const turn = new GrantTurn('7', { ...standing().grant!, operators: [1n] })
            for (const o of ops) turn.passOver('algorand', o, MODEL)
            expect(turn.failure(MODEL)?.code).toBe(want)
        }
    })

    it("reports a node's own refusal over one it was never asked for", () => {
        const turn = new GrantTurn('7', { ...standing().grant!, operators: [99n] })
        expect(turn.passOver('algorand', op, MODEL)).toBe(true)
        expect(turn.failure(MODEL)?.code).toBe('grant_operator_not_approved')
        turn.refuse('grant_daily_limit')
        turn.refuse('grant_key_ticket_limit')
        expect(turn.failure(MODEL)?.code).toBe('grant_daily_limit')
    })
})

// Every reason a node can give has a kind, or the request it ends reads as the
// SDK's own failure.
describe('grantError', () => {
    const reasons = {
        grant_ticket_too_long: 'funds',
        grant_free_ticket: 'funds',
        grant_not_found: 'funds',
        grant_revoked: 'funds',
        grant_expired: 'funds',
        grant_key_not_found: 'funds',
        grant_key_revoked: 'funds',
        grant_key_expired: 'funds',
        grant_key_ticket_limit: 'funds',
        grant_operator_not_approved: 'funds',
        grant_daily_limit: 'funds',
        grant_key_daily_limit: 'funds',
        grant_key_total_limit: 'funds',
        grant_key_too_many_tickets: 'busy',
        grant_balance_too_low: 'funds',
        grant_deposit_too_low: 'busy',
    } satisfies Record<GrantReason, string>
    it.each(Object.entries(reasons) as [GrantReason, string][])('%s is %s', (reason, kind) => {
        const e = grantError('7', MODEL, reason)
        expect(e).toMatchObject({ code: reason, kind })
        expect(retryable(e)).toBe(kind === 'busy')
        expect(e.message).toMatch(/^spending grant 7 won't pay for gpt-test: ./)
        expect(e.retryAfter).toBe(kind === 'busy' ? 2_000 : undefined)
    })
})

describe('AgentUnfundedError', () => {
    it('is found under the wallet error that carries it', () => {
        expect(isAgentUnfunded(new Error('wallet: ack settle', { cause: new AgentUnfundedError() }))).toBe(true)
        expect(isAgentUnfunded(new Error('overspend'))).toBe(false)
    })
})

// Every node that reads grant_id also submits the open itself, which is why a
// grant's open has no path that broadcasts.
it('grant nodes submit the open', () => {
    expect(submitsOpen(GRANTS_MIN_VERSION)).toBe(true)
})
