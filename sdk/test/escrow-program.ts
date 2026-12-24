/*
 * Copyright (c) 2026. TxnLab Inc.
 * SPDX-License-Identifier: Apache-2.0
 */

// The approval programs a fake algod's escrow app can run.

import { createHash } from 'node:crypto'
import { readFileSync } from 'node:fs'

import { onTestFinished } from 'vitest'

import { APPROVAL_ERROR_PCS } from '../src/escrow/generated/abi.js'

const arc56 = JSON.parse(readFileSync(new URL('../../go/escrow/ZeroSignalEscrow.arc56.json', import.meta.url), 'utf8')) as {
    byteCode: { approval: string }
}

/** The bytecode the in-repo ARC-56 describes. */
export const EMBEDDED_PROGRAM = new Uint8Array(Buffer.from(arc56.byteCode.approval, 'base64'))

const hashOf = (program: Uint8Array) => createHash('sha256').update(program).digest('hex')

/** The pcs at which the embedded program raises assert. */
export function pcsOf(assert: string): readonly number[] {
    const pcs = APPROVAL_ERROR_PCS[hashOf(EMBEDDED_PROGRAM)]?.[assert]
    if (!pcs?.length) throw new Error(`no source-info entry for ${JSON.stringify(assert)} in the ARC-56`)
    return pcs
}

/** Another program the SDK knows until the test ends, with the asserts it raises. */
export function knownProgram(bytecode: string | Uint8Array, errors: Record<string, number[]>): Uint8Array {
    const program = typeof bytecode === 'string' ? new TextEncoder().encode(bytecode) : bytecode
    const tables = APPROVAL_ERROR_PCS as Record<string, Record<string, readonly number[]>>
    tables[hashOf(program)] = errors
    onTestFinished(() => {
        delete tables[hashOf(program)]
    })
    return program
}
