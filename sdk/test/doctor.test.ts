/*
 * Copyright (c) 2026. TxnLab Inc.
 * SPDX-License-Identifier: Apache-2.0
 */

import { readFileSync } from 'node:fs'
import { type Server, createServer } from 'node:http'
import type { AddressInfo } from 'node:net'

import { afterAll, beforeAll, describe, expect, it } from 'vitest'

import { PROTO_VERSION } from '@txnlab/zs-proto/wire'

import algosdk from 'algosdk'

import { type DoctorChain, doctorBase, gatherDoctorReadings } from '../src/doctor.js'
import { ESCROW_METHOD_SIGNATURES } from '../src/escrow/generated/abi.js'
import {
    type Config,
    type DoctorCheck,
    type DoctorReadings,
    type DoctorReport,
    type Operator,
    ZsError,
    diagnose,
    doctorChecks,
    newGrantToken,
    resolveConfig,
} from '../src/index.js'
import { main } from '../src/node/cli.js'
import { NoOperatorsError } from '../src/registry/chain.js'
import { doctorGrantOf } from './fixtures.js'

type Raw = Record<string, unknown> & { nodes: (Record<string, unknown> | null)[] | null }

const vectors = JSON.parse(readFileSync(new URL('../../testdata/doctor_vectors.json', import.meta.url), 'utf8')) as {
    protoVersion: string
    cases: { name: string; readings: Raw; checks: DoctorCheck[] }[]
}

const BIGINTS = [
    'slots',
    'lastRound',
    'minFee',
    'escrowAppId',
    'ticketMbr',
    'quotaDue',
    'usdcAssetId',
    'amount',
    'minBalance',
    'usdcBalance',
    'algoBalance',
    'openTickets',
] as const

function readings(raw: Raw): DoctorReadings {
    const r = { ...raw } as Record<string, unknown>
    for (const k of BIGINTS) r[k] = BigInt(raw[k] as string)
    r.nodes = (raw.nodes ?? []).map((n) => {
        const { signerSpendable, ...rest } = n as Record<string, unknown>
        return signerSpendable === undefined ? rest : { ...rest, signerSpendable: BigInt(signerSpendable as string) }
    })
    if (raw.grant !== undefined) r.grant = doctorGrantOf(raw.grant as Record<string, unknown>)
    return r as unknown as DoctorReadings
}

const ADDR = 'AEBAGBAFAYDQQCIKBMGA2DQPCAIREEYUCULBOGAZDINRYHI6D4QDTYK3BA'

describe('doctorChecks', () => {
    // The vectors judge nodes against Go's build; another version would
    // judge their compatibility differently.
    it('judges against this build', () => expect(vectors.protoVersion).toBe(PROTO_VERSION))
    it('has vectors', () => expect(vectors.cases.length).toBeGreaterThan(20))

    it.each(vectors.cases.map((c) => [c.name, c] as const))('%s judges as Go does', (_, c) => {
        expect(doctorChecks(readings(c.readings))).toEqual(c.checks)
    })
})

// TestDoctorBase
describe('doctorBase', () => {
    const signer = { address: 'A', signBytes: async () => new Uint8Array(), signTransactions: async () => [] }
    it.each([
        [{}, true, false, 10n],
        [{ privacy: 'relay_required', concurrentSlots: 3 }, true, false, 3n],
        [{ privacy: 'direct', allowStaging: true }, false, true, 10n],
    ] as const)('maps %j', (c, relayRequired, allowStaging, slots) => {
        const cfg = resolveConfig({ ...(c as Partial<Config>), signer, network: { network: 'testnet' } })
        expect(doctorBase(cfg, ADDR)).toMatchObject({
            network: 'testnet',
            address: ADDR,
            escrowAppId: 765860477n,
            relayRequired,
            allowStaging,
            slots,
        })
    })
})

// TestGatherDoctorReadings_*
describe('gatherDoctorReadings', () => {
    const APP = 99n
    const base: DoctorReadings = {
        network: '',
        address: '',
        slots: 0n,
        relayRequired: false,
        allowStaging: false,
        lastRound: 0n,
        minFee: 0n,
        escrowAppId: APP,
        ticketMbr: 0n,
        quotaDue: 0n,
        usdcAssetId: 0n,
        escrowPaused: false,
        amount: 0n,
        minBalance: 0n,
        usdcOptedIn: false,
        usdcBalance: 0n,
        poolOptedIn: false,
        algoBalance: 0n,
        openTickets: 0n,
        nodes: [],
    }
    const optedIn = {
        amount: 5_000_000n,
        minBalance: 400_000n,
        assets: [
            { assetId: 1n, amount: 9n },
            { assetId: 777n, amount: 2_500_000n },
        ],
        appsLocalState: [{ id: APP + 1n }, { id: APP }],
    } as unknown as algosdk.modelsv2.Account

    function fake(o: { status?: Error; escrow?: Error; account?: algosdk.modelsv2.Account | Error; pool?: Error; nodes?: Operator[] | Error }) {
        const calls: string[] = []
        const fail = <T>(v: T | Error | undefined, ok: T): Promise<T> =>
            v instanceof Error ? Promise.reject(v) : Promise.resolve(v === undefined ? ok : v)
        const chain: DoctorChain = {
            status: () => (calls.push('status'), fail(o.status, { lastRound: 42n, minFee: 1_000n })),
            escrowConfig: () => (calls.push('escrow'), fail(o.escrow, { ticketMbr: 115_000n, usdcAssetId: 777n, quotaDue: 22_500n, paused: true })),
            account: () => (calls.push('account'), fail(o.account, { amount: 1n } as unknown as algosdk.modelsv2.Account)),
            payerDeposit: () => (calls.push('deposit'), fail(o.pool, { algoBalance: 345_000n, openTickets: 1n })),
            grant: () => (calls.push('grant'), Promise.reject(new Error('unused'))),
            nodes: () => fail(o.nodes, []),
        }
        return { chain, calls }
    }

    it('maps each read', async () => {
        const ops = [
            { ownerAddr: 'A', reachable: true, protoVersion: '9.11', staging: true, signerSpendableMicroAlgos: 6_000_000 },
            { ownerAddr: 'B', reachable: false, protoVersion: '', staging: false },
        ] as Operator[]
        const { chain } = fake({ account: optedIn, nodes: ops })
        expect(await gatherDoctorReadings(chain, base)).toEqual({
            ...base,
            lastRound: 42n,
            minFee: 1_000n,
            ticketMbr: 115_000n,
            usdcAssetId: 777n,
            quotaDue: 22_500n,
            escrowPaused: true,
            amount: 5_000_000n,
            minBalance: 400_000n,
            usdcOptedIn: true,
            usdcBalance: 2_500_000n,
            poolOptedIn: true,
            algoBalance: 345_000n,
            openTickets: 1n,
            nodes: [
                { owner: 'A', reachable: true, protoVersion: '9.11', staging: true, signerSpendable: 6_000_000n },
                { owner: 'B', reachable: false, protoVersion: '', staging: false, signerSpendable: undefined },
            ],
        })
    })

    it('reads nothing else with algod down', async () => {
        const { chain, calls } = fake({ status: new Error('refused') })
        const r = await gatherDoctorReadings(chain, base)
        expect(calls).toEqual(['status'])
        expect(r.algodErr).toBe('refused')
    })

    it('reads no pool for a payer not opted in', async () => {
        const { chain, calls } = fake({})
        await gatherDoctorReadings(chain, base)
        expect(calls).toEqual(['status', 'escrow', 'account'])
    })

    it('reads no pool without the escrow, and matches no USDC', async () => {
        const { chain, calls } = fake({ escrow: new Error('no app'), account: optedIn })
        const r = await gatherDoctorReadings(chain, base)
        expect(calls).toEqual(['status', 'escrow', 'account'])
        expect(r).toMatchObject({ escrowErr: 'no app', ticketMbr: 0n, usdcAssetId: 0n, escrowPaused: false, usdcOptedIn: false, poolOptedIn: true })
    })

    it('keeps no balance from a failed pool read', async () => {
        const { chain } = fake({ account: optedIn, pool: new Error('simulate') })
        expect(await gatherDoctorReadings(chain, base)).toMatchObject({ poolErr: 'simulate', algoBalance: 0n })
    })

    it('reads an empty fleet as no nodes, not as a failed read', async () => {
        const { chain } = fake({ nodes: new NoOperatorsError(APP) })
        const r = await gatherDoctorReadings(chain, base)
        expect(r.operatorsErr).toBeUndefined()
        expect(r.nodes).toEqual([])
    })

    it('reports a failed fleet read', async () => {
        const { chain } = fake({ nodes: new Error('boxes: 503') })
        expect((await gatherDoctorReadings(chain, base)).operatorsErr).toBe('boxes: 503')
    })
})

// An algod that answers every request 404, so the first read fails.
let server: Server
let algodUrl: string
beforeAll(async () => {
    server = createServer((_, res) => {
        res.statusCode = 404
        res.end('{"message":"not found"}')
    })
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve))
    algodUrl = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
})
afterAll(() => new Promise<void>((resolve) => server.close(() => resolve())))

describe('diagnose', () => {
    it('refuses an address it cannot read', async () => {
        const err = await diagnose({ network: { network: 'testnet' } }, 'not-an-address').catch((e: unknown) => e)
        expect(err).toBeInstanceOf(ZsError)
        expect(err).toMatchObject({ code: 'invalid_config' })
    })

    // As Go's TestDiagnose_IgnoresAStraySolanaSigner.
    it('ignores a stray solanaSigner', async () => {
        const solanaSigner = {
            address: 'Vote111111111111111111111111111111111111111',
            signBytes: async () => new Uint8Array(),
            signTransactionMessage: async () => new Uint8Array(),
        }
        await expect(diagnose({ solanaSigner, network: { algodEndpoint: algodUrl, escrowAppId: 1n } }, ADDR)).resolves.toBeDefined()
    })

    // With algod down every check that needs it is skipped, so the report
    // names the one cause.
    it('skips what needs an algod it cannot reach', async () => {
        const rep = await diagnose({ network: { algodEndpoint: algodUrl, escrowAppId: 1n } }, ADDR)
        expect(rep.failed).toBe(true)
        expect(rep.address).toBe(ADDR)
        expect(rep.checks.map((c) => c.id)).toEqual(['algod', 'escrow', 'algo', 'usdc_opt_in', 'usdc_balance', 'prepaid_pool', 'operators'])
        expect(rep.checks.map((c) => c.status)).toEqual(['fail', 'skip', 'skip', 'skip', 'skip', 'skip', 'skip'])
    })

    it('carries the config warnings', async () => {
        const rep = await diagnose({ network: { network: 'testnet', algodEndpoint: algodUrl } }, ADDR)
        expect(rep.warnings).toHaveLength(1)
        expect(rep.warnings[0]).toContain('escrow app id')
    })
})

// As Go's TestAlgodDoctorChain_ReadsThePause: the escrow check reads the
// pause through the app fetch, and the account checks still run.
describe('diagnose on a paused escrow', () => {
    let escrowAlgod: Server
    let url: string
    let paus = 0
    const mbrForTicket = algosdk.ABIMethod.fromSignature(ESCROW_METHOD_SIGNATURES.mbrForTicket!)
    const b64 = (b: Uint8Array) => Buffer.from(b).toString('base64')
    const global = (key: string, value: Record<string, unknown>) => ({ key: b64(new TextEncoder().encode(key)), value })

    function simulate(body: Uint8Array): Uint8Array {
        const stxn = algosdk.decodeMsgpack(body, algosdk.modelsv2.SimulateRequest).txnGroups[0]!.txns[0]!
        const isMbr = b64(stxn.txn.applicationCall!.appArgs[0]!) === b64(mbrForTicket.getSelector())
        const ret = new Uint8Array([0x15, 0x1f, 0x7c, 0x75, ...new algosdk.ABIUintType(64).encode(115_000n)])
        const resp = new algosdk.modelsv2.SimulateResponse({
            version: 2,
            lastRound: 100,
            txnGroups: [
                new algosdk.modelsv2.SimulateTransactionGroupResult({
                    ...(isMbr ? {} : { failureMessage: 'logic eval error: err opcode executed' }),
                    txnResults: [
                        new algosdk.modelsv2.SimulateTransactionResult({
                            txnResult: new algosdk.modelsv2.PendingTransactionResponse({ poolError: '', txn: stxn, logs: isMbr ? [ret] : [] }),
                        }),
                    ],
                }),
            ],
        })
        return algosdk.encodeMsgpack(resp)
    }

    function answer(path: string, body: Uint8Array): { type: string; body: Uint8Array | string } | undefined {
        const json = (v: unknown) => ({ type: 'application/json', body: JSON.stringify(v) })
        switch (path) {
            case '/v2/status':
                return json({
                    'catchup-time': 0,
                    'last-round': 100,
                    'last-version': 'future',
                    'next-version': 'future',
                    'next-version-round': 101,
                    'next-version-supported': true,
                    'stopped-at-unsupported-round': false,
                    'time-since-last-round': 0,
                })
            case '/v2/transactions/params':
                return json({
                    'consensus-version': 'future',
                    fee: 0,
                    'genesis-hash': b64(new Uint8Array(32)),
                    'genesis-id': 'dev-v1',
                    'last-round': 100,
                    'min-fee': 1000,
                })
            case '/v2/applications/1':
                return json({
                    id: 1,
                    params: {
                        'approval-program': '',
                        'clear-state-program': '',
                        creator: ADDR,
                        'global-state': [
                            global('usdc', { type: 2, bytes: '', uint: 31566704 }),
                            global('trea', { type: 1, bytes: b64(new Uint8Array(32)), uint: 0 }),
                            global('paus', { type: 2, bytes: '', uint: paus }),
                        ],
                    },
                })
            case '/v2/transactions/simulate':
                return { type: 'application/msgpack', body: simulate(body) }
        }
        return undefined
    }

    beforeAll(async () => {
        escrowAlgod = createServer((req, res) => {
            const chunks: Buffer[] = []
            req.on('data', (c: Buffer) => chunks.push(c))
            req.on('end', () => {
                const a = answer(new URL(req.url ?? '/', 'http://algod').pathname, new Uint8Array(Buffer.concat(chunks)))
                if (a === undefined) {
                    res.statusCode = 404
                    res.end('{"message":"not found"}')
                    return
                }
                res.setHeader('content-type', a.type)
                res.end(a.body)
            })
        })
        await new Promise<void>((resolve) => escrowAlgod.listen(0, '127.0.0.1', resolve))
        url = `http://127.0.0.1:${(escrowAlgod.address() as AddressInfo).port}`
    })
    afterAll(() => new Promise<void>((resolve) => escrowAlgod.close(() => resolve())))

    const check = (rep: DoctorReport, id: string) => rep.checks.find((c) => c.id === id)

    it('fails the escrow check on a paused app', async () => {
        paus = 1
        const rep = await diagnose({ network: { algodEndpoint: url, escrowAppId: 1n } }, ADDR)
        expect(check(rep, 'escrow')).toMatchObject({ status: 'fail', message: 'escrow app 1 is paused; no ticket can open until its admin unpauses it' })
        expect(check(rep, 'algo')?.status).not.toBe('skip')
    })

    it('passes it on an unpaused one', async () => {
        paus = 0
        const rep = await diagnose({ network: { algodEndpoint: url, escrowAppId: 1n } }, ADDR)
        expect(check(rep, 'escrow')?.status).toBe('pass')
    })

    // An app without grants has no box to look for, which is not the same as a
    // grant that was never created.
    it('says when the app has no grants', async () => {
        paus = 0
        const rep = await diagnose({ network: { algodEndpoint: url, escrowAppId: 1n }, grantId: '7' }, ADDR)
        expect(check(rep, 'grant')).toMatchObject({ status: 'fail', message: "can't read spending grant 7: escrow app 1 has no spending grants" })
        expect(rep.checks.map((c) => c.id)).toEqual(['algod', 'escrow', 'algo', 'grant', 'operators'])
    })
})

describe('zerosignal doctor', () => {
    function sink() {
        let text = ''
        return { write: (s: string) => (text += s), get text() { return text } }
    }

    it('prints its usage on --help', async () => {
        const out = sink()
        expect(await main(['--help'], out, sink())).toBe(0)
        expect(out.text).toContain('usage: zerosignal doctor')
    })

    it.each([
        [[]],
        [['doctor']],
        [['other', '--address', ADDR]],
        [['doctor', '--address', ADDR, '--escrow-app-id', 'x']],
        [['doctor', '--address', ADDR, '--escrow-app-id', '0']],
        [['doctor', '--address', ADDR, '--network', '']],
        [['doctor', '--address', '']],
        [['doctor', '--address', ADDR, '--rail', 'ethereum']],
        [['doctor', '--address', ADDR, '--rail', '']],
        [['doctor', '--address', ADDR, '--rail', 'solana', '--rpc-url', '']],
        [['doctor', '--address', ADDR, '--rail', 'solana', '--program', '']],
        [['doctor', '--address', ADDR, '--grant', '']],
        [['doctor', '--address', ADDR, '--network', 'testnet', '--grant', 'mine']],
        [['doctor', '--bogus']],
    ])(
        'refuses %j',
        async (argv) => {
            const err = sink()
            expect(await main(argv, sink(), err)).toBe(2)
            expect(err.text).toContain('zerosignal:')
        },
    )

    it('refuses a config diagnose cannot run on', async () => {
        const err = sink()
        expect(await main(['doctor', '--address', 'nope', '--network', 'testnet'], sink(), err)).toBe(2)
        expect(err.text).toContain('is not an Algorand address')
    })

    it('exits 1 on a failed check, naming it', async () => {
        const out = sink()
        expect(await main(['doctor', '--address', ADDR, '--algod-url', algodUrl, '--escrow-app-id', '1'], out, sink())).toBe(1)
        expect(out.text).toMatch(/FAIL {2}algod/)
        expect(out.text).toContain('a private network')
    })

    // What main hands diagnose, captured rather than run.
    async function configFor(argv: string[]) {
        let got: [Omit<Config, 'signer'>, string] | undefined
        const run = async (config: Omit<Config, 'signer'>, address: string): Promise<DoctorReport> => {
            got = [config, address]
            return { network: '', address, checks: [], failed: false, warnings: [] }
        }
        expect(await main(['doctor', '--address', ADDR, ...argv], sink(), sink(), run)).toBe(0)
        return got!
    }

    // Absent flags leave privacy and allowPrivateHosts unset, so diagnose takes
    // a Client's defaults for the network rather than the strict ones on a
    // localnet a Client would reach directly.
    it('leaves the network defaults unset and probes directly with --direct', async () => {
        const [config] = await configFor([])
        expect(config).toMatchObject({ allowStaging: false })
        expect('privacy' in config || 'allowPrivateHosts' in config || 'grantId' in config, JSON.stringify(config)).toBe(false)
        expect((await configFor(['--direct']))[0].privacy).toBe('direct')
    })

    it('passes each flag to its setting', async () => {
        const [config, address] = await configFor([
            '--network',
            'localnet',
            '--algod-url',
            'http://algod.test',
            '--algod-token',
            'tok',
            '--escrow-app-id',
            '42',
            '--allow-staging',
            '--allow-private-hosts',
            '--grant',
            '7',
        ])
        expect(address).toBe(ADDR)
        expect(config.grantId).toBe('7')
        expect(config.network).toEqual({ network: 'localnet', algodEndpoint: 'http://algod.test', algodToken: 'tok', escrowAppId: 42n })
        expect(config).toMatchObject({ allowStaging: true, allowPrivateHosts: true })
    })

    it('checks the grant token in ZS_GRANT_TOKEN when no address is given', async () => {
        const { token, agent } = newGrantToken({ network: 'testnet' }, '42')
        let got: [Omit<Config, 'signer'>, string] | undefined
        const run = async (config: Omit<Config, 'signer'>, address: string): Promise<DoctorReport> => {
            got = [config, address]
            return { network: '', address: agent, checks: [], failed: false, warnings: [] }
        }
        const env = { ZS_GRANT_TOKEN: ` ${token}\n` }
        expect(await main(['doctor', '--algod-url', 'http://algod.test'], sink(), sink(), run, env)).toBe(0)
        expect(got).toEqual([{ grantToken: token, network: { algodEndpoint: 'http://algod.test' }, allowStaging: false }, ''])

        // An address asks about that account instead.
        expect(await main(['doctor', '--address', ADDR], sink(), sink(), run, env)).toBe(0)
        expect(got![1]).toBe(ADDR)
        expect('grantToken' in got![0]).toBe(false)

        const err = sink()
        expect(await main(['doctor'], sink(), err, run, { ZS_GRANT_TOKEN: ' ' })).toBe(2)
        expect(err.text).toContain('--address is required, or a grant token in ZS_GRANT_TOKEN')

        // Through the real diagnose: no rail hint for a token, which names its own.
        const cut = sink()
        expect(await main(['doctor'], sink(), cut, undefined, { ZS_GRANT_TOKEN: token.slice(0, -5) })).toBe(2)
        expect(cut.text).toContain("the grant token's secret is cut short")
        expect(cut.text).not.toContain('--rail solana')
        expect(cut.text).not.toContain(token.slice(-43, -30))

        // Given to a flag instead, which would quote it.
        for (const argv of [
            ['--address', token],
            ['--address', ADDR, '--grant', `"${token}"`],
        ]) {
            const wrong = sink()
            expect(await main(['doctor', ...argv], sink(), wrong)).toBe(2)
            expect(wrong.text).toContain('holds a whole grant token')
            expect(wrong.text).not.toContain(token.slice(-43, -30))
        }
    })

    it('passes the Solana flags to the network', async () => {
        const program = 'Vote111111111111111111111111111111111111111'
        const [config] = await configFor(['--rail', 'solana', '--network', 'devnet', '--rpc-url', 'http://rpc.test', '--program', program])
        expect(config.network).toEqual({ rail: 'solana', network: 'devnet', rpcEndpoint: 'http://rpc.test', program })
        expect((await configFor(['--rail', 'algorand']))[0].network).toEqual({ rail: 'algorand' })
    })

    // resolveNetwork's refusals, through the real diagnose: a usage error, not
    // a report.
    it.each([
        [['--rail', 'solana', '--network', 'devnet', '--escrow-app-id', '1'], "are the Algorand rail's"],
        [['--rail', 'solana', '--network', 'devnet', '--algod-url', 'http://algod.test'], "are the Algorand rail's"],
        [['--rail', 'solana', '--network', 'devnet', '--algod-token', 'tok'], "are the Algorand rail's"],
        [['--rpc-url', 'http://rpc.test'], 'set Network.rail to solana'],
        [['--network', 'testnet', '--program', 'Vote111111111111111111111111111111111111111'], 'set Network.rail to solana'],
        [['--rail', 'solana'], 'Network.network or rpcEndpoint is required on the Solana rail'],
        [['--rail', 'solana', '--network', 'mainnet'], 'on the Solana rail, got "mainnet"'],
        [['--rail', 'solana', '--rpc-url', 'http://rpc.test'], 'Network.program is required'],
    ])('refuses the mix %j', async (argv, want) => {
        const err = sink()
        const address = argv.includes('solana') ? 'Vote111111111111111111111111111111111111111' : ADDR
        expect(await main(['doctor', '--address', address, ...argv], sink(), err)).toBe(2)
        expect(err.text).toContain(want)
        expect(err.text).not.toContain('--rail solana')
    })

    // A Solana address or cluster without --rail solana is refused as
    // Algorand's; the refusal says which flag was missing.
    it.each([
        [['--address', 'Vote111111111111111111111111111111111111111'], 'not an Algorand address'],
        [['--address', ADDR, '--network', 'devnet'], 'network must be one of'],
        [['--address', ADDR, '--network', 'DevNet'], 'network must be one of'],
    ])('points %j at --rail solana', async (argv, want) => {
        const err = sink()
        expect(await main(['doctor', ...argv], sink(), err)).toBe(2)
        expect(err.text).toContain(want)
        expect(err.text).toContain('(pass --rail solana for the Solana rail)')
    })

    it('exits 3 when the doctor itself fails', async () => {
        const err = sink()
        const run = async (): Promise<DoctorReport> => {
            throw new TypeError('boom')
        }
        expect(await main(['doctor', '--address', ADDR], sink(), err, run)).toBe(3)
        expect(err.text).toContain('the doctor failed')
    })

    it('prints the config warnings', async () => {
        const err = sink()
        await main(['doctor', '--address', ADDR, '--network', 'testnet', '--algod-url', algodUrl], sink(), err)
        expect(err.text).toContain('zerosignal: warning:')
    })

    it('prints the report as JSON', async () => {
        const out = sink()
        await main(['doctor', '--address', ADDR, '--algod-url', algodUrl, '--escrow-app-id', '1', '--json'], out, sink())
        const rep = JSON.parse(out.text) as { failed: boolean; checks: DoctorCheck[] }
        expect(rep.failed).toBe(true)
        expect(rep.checks[0]).toMatchObject({ id: 'algod', status: 'fail' })
    })
})
