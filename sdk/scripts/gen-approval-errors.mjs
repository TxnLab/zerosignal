// Writes go/escrow/approval_errors.json: the assert messages of escrow programs
// other than the embedded ARC-56's, from the ARC-56 files named. A release that
// is out while an app update is on its way carries the next program's here, so
// it can name a revert from either. The file holds exactly the programs named,
// so one that no app runs any more goes by leaving it out.
//
// Run it as `make update-approval-errors ARC56=<file>`, which regenerates the
// SDK's copy too.

import { readFileSync, writeFileSync } from 'node:fs'

import { APPROVAL_ERRORS, EMBEDDED_ARC56, approvalErrors, readJSON } from './arc56.mjs'

const embedded = approvalErrors(readJSON(EMBEDDED_ARC56)).program
const tables = process.argv
    .slice(2)
    .map((path) => approvalErrors(JSON.parse(readFileSync(path, 'utf8'))))
    .filter((t) => t.program !== embedded)

// One message a line, so a contract change reads as a diff.
const table = ({ program, errors }) =>
    [
        '  {',
        `    "program": ${JSON.stringify(program)},`,
        '    "errors": {',
        Object.entries(errors)
            .map(([msg, pcs]) => `      ${JSON.stringify(msg)}: [${pcs.join(', ')}]`)
            .join(',\n'),
        '    }',
        '  }',
    ].join('\n')

writeFileSync(APPROVAL_ERRORS, tables.length === 0 ? '[]\n' : `[\n${tables.map(table).join(',\n')}\n]\n`)
