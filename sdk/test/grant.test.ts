/*
 * Copyright (c) 2026. TxnLab Inc.
 * SPDX-License-Identifier: Apache-2.0
 */

// GrantPayer and GrantTurn alone, porting the cases of go/zs grant_test.go
// that need no Client. What dispatch does with them is in dispatch.test.ts,
// and each wallet's part in wallet.test.ts and solana-grant.test.ts.

import type { Grant, GrantKey, GrantReason } from '@txnlab/zs-proto/grant'
import { GRANTS_MIN_VERSION, submitsOpen } from '@txnlab/zs-proto/wire'
import { describe, expect, it } from 'vitest'

import { retryable } from '../src/codes.js'
import { AgentUnfundedError, GRANT_MAX_AGE_MS, GrantPayer, GrantTurn, grantError, isAgentUnfunded } from '../src/grant.js'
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
