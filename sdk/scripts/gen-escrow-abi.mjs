// Writes the escrow app's ABI method signatures, from the in-repo ARC-56, and
// the assert messages by program counter of every approval program Go knows,
// from the ARC-56 and approval_errors.json, into $1. Go's escrow/embed.go reads
// the same things from the same files at run time; the SDK takes them as a
// generated module so the algod chain needs no algokit at run time and no
// 450 KB JSON in a consumer's bundle.
//
// `pnpm gen:client` writes the committed copy; `make check-escrow-client`
// regenerates to a scratch file and compares.

import { writeFileSync } from 'node:fs'

import { APPROVAL_ERRORS, EMBEDDED_ARC56, approvalErrors, readJSON } from './arc56.mjs'

const out = process.argv[2]
if (!out) {
    console.error('usage: gen-escrow-abi.mjs <output.ts>')
    process.exit(1)
}

const arc56 = readJSON(EMBEDDED_ARC56)

// Go's methodSignature: the ARC-56 arg types verbatim, "void" for none.
const signatures = arc56.methods
    .map((m) => [m.name, `${m.name}(${m.args.map((a) => a.type).join(',')})${m.returns.type || 'void'}`])
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))

// A listed program becomes the embedded one when its ARC-56 is synced.
const embedded = approvalErrors(arc56)
const programs = [embedded, ...readJSON(APPROVAL_ERRORS).filter((p) => p.program !== embedded.program)]

const lines = [
    '/*',
    ' * Copyright (c) 2026. TxnLab Inc.',
    ' * SPDX-License-Identifier: Apache-2.0',
    ' */',
    '',
    `// Generated from go/escrow/ZeroSignalEscrow.arc56.json (${arc56.name}) and`,
    '// go/escrow/approval_errors.json by scripts/gen-escrow-abi.mjs. Do not edit;',
    '// run `pnpm gen:client`.',
    '',
    '/** Each ABI method\'s canonical signature, by name. */',
    'export const ESCROW_METHOD_SIGNATURES: Readonly<Record<string, string>> = {',
    ...signatures.map(([name, sig]) => `    ${JSON.stringify(name)}: ${JSON.stringify(sig)},`),
    '}',
    '',
    '/**',
    ' * Each known approval program\'s assert messages with the program counters that',
    ' * raise them, by the sha256 of its bytecode.',
    ' */',
    'export const APPROVAL_ERROR_PCS: Readonly<Record<string, Readonly<Record<string, readonly number[]>>>> = {',
    ...programs.flatMap(({ program, errors }) => [
        `    ${JSON.stringify(program)}: {`,
        ...Object.entries(errors).map(([msg, pcs]) => `        ${JSON.stringify(msg)}: [${pcs.join(', ')}],`),
        '    },',
    ]),
    '}',
    '',
]
writeFileSync(out, lines.join('\n'))
