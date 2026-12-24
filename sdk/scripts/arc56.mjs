// What the generators here read from an ARC-56.

import { createHash } from 'node:crypto'
import { readFileSync } from 'node:fs'

export const EMBEDDED_ARC56 = new URL('../../go/escrow/ZeroSignalEscrow.arc56.json', import.meta.url)
export const APPROVAL_ERRORS = new URL('../../go/escrow/approval_errors.json', import.meta.url)

export const readJSON = (path) => JSON.parse(readFileSync(path, 'utf8'))

const byName = ([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)

/** An approval program's sha256, and its assert messages with the program counters that raise each. */
export function approvalErrors(arc56) {
    const bytecode = arc56.byteCode?.approval
    if (!bytecode) throw new Error(`${arc56.name}: the ARC-56 carries no approval bytecode`)
    const errors = {}
    for (const e of arc56.sourceInfo.approval.sourceInfo) {
        if (e.errorMessage) (errors[e.errorMessage] ??= []).push(...e.pc)
    }
    return {
        program: createHash('sha256').update(Buffer.from(bytecode, 'base64')).digest('hex'),
        errors: Object.fromEntries(
            Object.entries(errors)
                .map(([msg, pcs]) => [msg, [...new Set(pcs)].sort((a, b) => a - b)])
                .sort(byName),
        ),
    }
}
