/*
 * Copyright (c) 2026. TxnLab Inc.
 * SPDX-License-Identifier: Apache-2.0
 */

// The zerosignal command's own file, which the CLI tests go around by calling
// main. It is the one place the environment, and so the grant token, gets in.

import { afterEach, expect, it, vi } from 'vitest'

const main = vi.hoisted(() => vi.fn(async (..._args: unknown[]) => 2))
vi.mock('../src/node/cli.js', () => ({ main }))

const before = process.exitCode
afterEach(() => {
    process.exitCode = before
})

it('hands main the arguments and the environment, and exits with its code', async () => {
    await import('../src/node/bin.js')
    expect(main).toHaveBeenCalledOnce()
    const [argv, out, err, run, env] = main.mock.calls[0]!
    expect(argv).toEqual(process.argv.slice(2))
    expect([out, err, run]).toEqual([process.stdout, process.stderr, undefined])
    expect(env).toBe(process.env)
    expect(process.exitCode).toBe(2)
})
