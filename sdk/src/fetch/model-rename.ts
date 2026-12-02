/*
 * Copyright (c) 2026. TxnLab Inc.
 * SPDX-License-Identifier: Apache-2.0
 */

// Go's renameResponseModel (proto/go/zs/handler/model_rename.go): a request
// served by a node that spells the model differently answers under the
// caller's spelling, since a client comparing the response's model with its
// request's would otherwise read another model. Only the value's bytes change,
// as in Go, so both SDKs answer with the same frame. It edits the caller's
// copy: the receipt's body_hash is computed over the node's bytes.

// Fatal: a frame that isn't valid UTF-8 passes unrenamed rather than come back
// with its bad bytes replaced, which Go's byte splice would keep.
const dec = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true })
const enc = new TextEncoder()

/**
 * renameResponseModel rewrites the top-level "model" and "response"."model"
 * of one response body or stream frame from `from` to `to`, only where the
 * value is `from`. Anything else, non-JSON frames included, comes back as is.
 */
export function renameResponseModel(data: Uint8Array, from: string, to: string): Uint8Array {
    if (from === '' || from === to) return data
    let text: string
    try {
        text = dec.decode(data)
        if (!text.includes('"model"')) return data
        JSON.parse(text)
    } catch {
        return data
    }
    const out = renameIn(text, from, to)
    return out === undefined ? data : enc.encode(out)
}

// obj with its "model", and its "response" object's, renamed; undefined when
// obj isn't an object or nothing matched. obj is valid JSON.
function renameIn(obj: string, from: string, to: string): string | undefined {
    const ms = members(obj)
    if (ms === undefined) return undefined
    const edits: { start: number; end: number; with: string }[] = []
    for (const m of ms) {
        const val = obj.slice(m.start, m.end)
        if (m.key === 'model' && JSON.parse(val) === from) edits.push({ ...m, with: JSON.stringify(to) })
        if (m.key === 'response') {
            const inner = renameIn(val, from, to)
            if (inner !== undefined) edits.push({ ...m, with: inner })
        }
    }
    if (edits.length === 0) return undefined
    // A repeated key is spliced at each occurrence, as in Go.
    let out = obj
    for (const e of edits.reverse()) out = out.slice(0, e.start) + e.with + out.slice(e.end)
    return out
}

// The top-level members of s, a valid JSON text: each key and its value's
// range. Undefined when s isn't an object.
function members(s: string): { key: string; start: number; end: number }[] | undefined {
    let i = ws(s, 0)
    if (s[i] !== '{') return undefined
    const out: { key: string; start: number; end: number }[] = []
    i = ws(s, i + 1)
    while (s[i] === '"') {
        const keyEnd = skip(s, i)
        const key = JSON.parse(s.slice(i, keyEnd)) as string
        const start = ws(s, ws(s, keyEnd) + 1)
        const end = skip(s, start)
        out.push({ key, start, end })
        i = ws(s, end)
        if (s[i] === ',') i = ws(s, i + 1)
    }
    return out
}

function ws(s: string, i: number): number {
    while (i < s.length && (s[i] === ' ' || s[i] === '\t' || s[i] === '\n' || s[i] === '\r')) i++
    return i
}

// Index just past the value at i.
function skip(s: string, i: number): number {
    if (s[i] === '"') {
        for (i++; i < s.length; i++) {
            if (s[i] === '\\') i++
            else if (s[i] === '"') return i + 1
        }
        return i
    }
    if (s[i] === '{' || s[i] === '[') {
        let depth = 0
        for (; i < s.length; i++) {
            const c = s[i]
            if (c === '"') i = skip(s, i) - 1
            else if (c === '{' || c === '[') depth++
            else if (c === '}' || c === ']') {
                if (--depth === 0) return i + 1
            }
        }
        return i
    }
    while (i < s.length && !/[\s,}\]]/.test(s[i]!)) i++
    return i
}
