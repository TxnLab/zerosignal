/*
 * Copyright (c) 2026. TxnLab Inc.
 * SPDX-License-Identifier: Apache-2.0
 */

// Cross-impl byte-parity test. Loads proto/testdata/vectors.json (the
// fixture produced by proto/go/ticket/vectors_test.go) and asserts
// every primitive — AAD, admission tag, body hash, canonical bytes,
// sig digests, address codec — produces byte-identical output to the
// Go reference. If this fails, the TS port has drifted from the Go
// source; update only after intentionally syncing both sides.

import { describe, it, expect } from 'vitest'
import * as fs from 'node:fs'
import * as path from 'node:path'
import { fileURLToPath } from 'node:url'
import { bytesToHex, hexToBytes } from '@noble/hashes/utils.js'

import {
    bodyHashFromFrames,
    bodyHashOfBody,
    buildBodyAAD,
    buildFrameAAD,
    buildHeaderAAD,
    computeAdmissionTag,
} from '../src/wire/index.js'
import {
    commitResponseKey,
    parseTicketJSON,
    ticketCanonicalBytes,
    ticketSigDigest,
    type Ticket,
} from '../src/ticket/ticket.js'
import {
    parseReceiptJSON,
    receiptCanonicalBytes,
    receiptSigDigest,
    type UsageReceipt,
} from '../src/ticket/receipt.js'
import {
    ephemeralCanonicalBytes,
    ephemeralCanonicalBytesV2,
    ephemeralSigDigest,
    ephemeralSigDigestV2,
    type EphemeralAdvertisement,
} from '../src/ticket/ephemeral.js'
import {
    RAIL_ALGORAND,
    RAIL_SOLANA,
    algorandDeploymentId,
    decodeDeploymentId,
    encodeDeploymentId,
    newDeploymentId,
    solanaDeploymentId,
} from '../src/ticket/deployment.js'
import {
    reserveCanonicalBytes,
    reserveSigDigest,
    type ReserveRequest,
} from '../src/ticket/reserve.js'
import {
    DetailsUnsignedError,
    type SignedDetails,
    detailsCanonicalBytes,
    detailsSigDigest,
    signDetails,
    verifyDetailsFor,
} from '../src/ticket/details.js'
import {
    type NodeError,
    NodeErrorUnsignedError,
    nodeErrorCanonicalBytes,
    nodeErrorSigDigest,
    signNodeError,
    verifyNodeErrorFor,
} from '../src/ticket/nodeerror.js'
import { encodeAlgorandAddress, inMemoryEd25519Signer } from '../src/ticket/signing.js'

interface VectorsFile {
    version: number
    comment: string
    aad_body_with_ticket: { tx_id: string; ticket_id: string; expected_hex: string }
    aad_body_no_ticket: { tx_id: string; ticket_id: string; expected_hex: string }
    aad_frame: { tx_id: string; ticket_id: string; frame_index: number; expected_hex: string }
    aad_header_receipt: { tx_id: string; ticket_id: string; name: string; expected_hex: string }
    aad_header_settle_group: { tx_id: string; ticket_id: string; name: string; expected_hex: string }
    admission_tag: {
        k_hex: string
        ticket_id: string
        tx_id: string
        body_hex: string
        expected_hex: string
    }
    body_hash_single: { body_hex: string; expected_hex: string }
    body_hash_frames: { frames_hex: string[]; expected_hex: string }
    commit_response_key: { k_hex: string; expected_hex: string }
    ticket: { value: Ticket; canonical_bytes_hex: string; sig_digest_hex: string }
    ticket_edge: { value: Ticket; canonical_bytes_hex: string; sig_digest_hex: string }
    receipt: { value: UsageReceipt; canonical_bytes_hex: string; sig_digest_hex: string }
    ephemeral_advertisement: {
        operator_id: number
        node_id: number
        value: EphemeralAdvertisement
        canonical_bytes_hex: string
        sig_digest_hex: string
    }
    reserve_request: {
        operator_id: number
        node_id: number
        value: ReserveRequest
        canonical_bytes_hex: string
        sig_digest_hex: string
    }
    algorand_address: { pubkey_hex: string; expected_address: string }
    deployment_algorand: DeploymentVector
    deployment_solana: DeploymentVector
    ticket_v3: { value: Ticket; canonical_bytes_hex: string; sig_digest_hex: string }
    receipt_v3: { value: UsageReceipt; canonical_bytes_hex: string; sig_digest_hex: string }
    reserve_request_v2: {
        operator_id: number
        node_id: number
        value: ReserveRequest
        canonical_bytes_hex: string
        sig_digest_hex: string
    }
    ephemeral_advertisement_v2: {
        operator_id: number
        node_id: number
        value: EphemeralAdvertisement
        canonical_bytes_hex: string
        sig_digest_hex: string
    }
    signed_details: {
        operator_id: number
        node_id: number
        deployment: string
        raw_query: string
        seed_hex: string
        pubkey_hex: string
        value: SignedDetails
        canonical_bytes_hex: string
        sig_digest_hex: string
    }
    node_error: {
        operator_id: number
        node_id: number
        deployment: string
        seed_hex: string
        pubkey_hex: string
        method: string
        path: string
        raw_query: string
        content_type: string
        request_body: string
        status: number
        retry_after: string
        body: string
        canonical_bytes_hex: string
        sig_digest_hex: string
        sig: string
    }
    deployment_malformed: string[]
}

interface DeploymentVector {
    rail: number
    genesis_hash_hex: string
    escrow_hex: string
    expected_hex: string
}

const here = path.dirname(fileURLToPath(import.meta.url))
const vectorsPath = path.resolve(here, '..', '..', 'testdata', 'vectors.json')
const raw = fs.readFileSync(vectorsPath, 'utf-8')
const vectors = JSON.parse(raw) as VectorsFile

describe('cross-impl golden vectors (proto/testdata/vectors.json)', () => {
    it('vectors file is current schema', () => {
        expect(vectors.version).toBe(7)
    })

    it('AAD body (with ticket)', () => {
        const v = vectors.aad_body_with_ticket
        expect(bytesToHex(buildBodyAAD(v.tx_id, v.ticket_id))).toBe(v.expected_hex)
    })

    it('AAD body (empty ticket)', () => {
        const v = vectors.aad_body_no_ticket
        expect(bytesToHex(buildBodyAAD(v.tx_id, v.ticket_id))).toBe(v.expected_hex)
    })

    it('AAD frame (with frame index)', () => {
        const v = vectors.aad_frame
        expect(bytesToHex(buildFrameAAD(v.tx_id, v.ticket_id, v.frame_index))).toBe(v.expected_hex)
    })

    it('AAD header (receipt)', () => {
        const v = vectors.aad_header_receipt
        expect(bytesToHex(buildHeaderAAD(v.tx_id, v.ticket_id, v.name))).toBe(v.expected_hex)
    })

    it('AAD header (settle group)', () => {
        const v = vectors.aad_header_settle_group
        expect(bytesToHex(buildHeaderAAD(v.tx_id, v.ticket_id, v.name))).toBe(v.expected_hex)
    })

    it('admission tag HMAC', () => {
        const v = vectors.admission_tag
        const tag = computeAdmissionTag(
            hexToBytes(v.k_hex),
            v.ticket_id,
            v.tx_id,
            hexToBytes(v.body_hex),
        )
        expect(bytesToHex(tag)).toBe(v.expected_hex)
    })

    it('body hash (single body)', () => {
        const v = vectors.body_hash_single
        expect(bytesToHex(bodyHashOfBody(hexToBytes(v.body_hex)))).toBe(v.expected_hex)
    })

    it('body hash (concatenated frames)', () => {
        const v = vectors.body_hash_frames
        const frames = v.frames_hex.map(hexToBytes)
        expect(bytesToHex(bodyHashFromFrames(frames))).toBe(v.expected_hex)
    })

    it('commitResponseKey = sha256(K)', () => {
        const v = vectors.commit_response_key
        expect(bytesToHex(commitResponseKey(hexToBytes(v.k_hex)))).toBe(v.expected_hex)
    })

    it('ticket canonicalBytes', () => {
        const v = vectors.ticket
        expect(bytesToHex(ticketCanonicalBytes(v.value))).toBe(v.canonical_bytes_hex)
    })

    it('ticket sig digest = sha256(canonical)', () => {
        const v = vectors.ticket
        expect(bytesToHex(ticketSigDigest(v.value))).toBe(v.sig_digest_hex)
    })

    // stream false, empty strings and a negative expires_at.
    it('edge ticket canonicalBytes and sig digest', () => {
        const v = vectors.ticket_edge
        expect([v.value.stream, v.value.model, v.value.expires_at]).toEqual([false, '', -1])
        expect(bytesToHex(ticketCanonicalBytes(v.value))).toBe(v.canonical_bytes_hex)
        expect(bytesToHex(ticketSigDigest(v.value))).toBe(v.sig_digest_hex)
    })

    it('receipt canonicalBytes', () => {
        const v = vectors.receipt
        expect(bytesToHex(receiptCanonicalBytes(v.value))).toBe(v.canonical_bytes_hex)
    })

    it('receipt sig digest = sha256(canonical)', () => {
        const v = vectors.receipt
        expect(bytesToHex(receiptSigDigest(v.value))).toBe(v.sig_digest_hex)
    })

    it('ephemeral advertisement canonicalBytes', () => {
        const v = vectors.ephemeral_advertisement
        expect(bytesToHex(ephemeralCanonicalBytes(v.operator_id, v.node_id, v.value))).toBe(
            v.canonical_bytes_hex,
        )
    })

    it('ephemeral advertisement sig digest = sha256(canonical)', () => {
        const v = vectors.ephemeral_advertisement
        expect(bytesToHex(ephemeralSigDigest(v.operator_id, v.node_id, v.value))).toBe(v.sig_digest_hex)
    })

    it('reserve request canonicalBytes', () => {
        const v = vectors.reserve_request
        expect(bytesToHex(reserveCanonicalBytes(v.operator_id, v.node_id, v.value))).toBe(
            v.canonical_bytes_hex,
        )
    })

    it('reserve request sig digest = sha256(canonical)', () => {
        const v = vectors.reserve_request
        expect(bytesToHex(reserveSigDigest(v.operator_id, v.node_id, v.value))).toBe(v.sig_digest_hex)
    })

    it('Algorand address encode (pubkey → 58-char base32)', () => {
        const v = vectors.algorand_address
        expect(encodeAlgorandAddress(hexToBytes(v.pubkey_hex))).toBe(v.expected_address)
    })

    it('deployment ids (Algorand and Solana)', () => {
        const a = vectors.deployment_algorand
        expect(a.rail).toBe(RAIL_ALGORAND)
        expect(bytesToHex(algorandDeploymentId(hexToBytes(a.genesis_hash_hex), BigInt('0x' + a.escrow_hex)))).toBe(
            a.expected_hex,
        )
        expect(bytesToHex(newDeploymentId(a.rail, hexToBytes(a.genesis_hash_hex), hexToBytes(a.escrow_hex)))).toBe(
            a.expected_hex,
        )
        const s = vectors.deployment_solana
        expect(s.rail).toBe(RAIL_SOLANA)
        expect(bytesToHex(solanaDeploymentId(hexToBytes(s.genesis_hash_hex), hexToBytes(s.escrow_hex)))).toBe(
            s.expected_hex,
        )
    })

    // The bound values are the unbound ones plus the Algorand deployment id.
    it('bound layouts carry the vector deployment id', () => {
        const id = encodeDeploymentId(hexToBytes(vectors.deployment_algorand.expected_hex))
        expect(vectors.ticket_v3.value.deployment).toBe(id)
        expect(vectors.receipt_v3.value.deployment).toBe(id)
        expect(vectors.reserve_request_v2.value.deployment).toBe(id)
        expect(vectors.ephemeral_advertisement_v2.value.ephemeral_deployment).toBe(id)
    })

    // Go refuses each of these in the JSON decode; so must the strict readers,
    // the empty string included.
    it('malformed deployment ids are refused', () => {
        expect(vectors.deployment_malformed).toContain('')
        const enc = new TextEncoder()
        for (const v of vectors.deployment_malformed) {
            expect(() => decodeDeploymentId(v), JSON.stringify(v)).toThrow()
            const ticket = enc.encode(JSON.stringify({ ...vectors.ticket.value, deployment: v }))
            expect(() => parseTicketJSON(ticket), `ticket ${JSON.stringify(v)}`).toThrow()
            const receipt = enc.encode(JSON.stringify({ ...vectors.receipt.value, deployment: v }))
            expect(() => parseReceiptJSON(receipt), `receipt ${JSON.stringify(v)}`).toThrow()
        }
    })

    it('ticket v3 canonicalBytes and sig digest', () => {
        const v = vectors.ticket_v3
        expect(bytesToHex(ticketCanonicalBytes(v.value))).toBe(v.canonical_bytes_hex)
        expect(bytesToHex(ticketSigDigest(v.value))).toBe(v.sig_digest_hex)
    })

    it('receipt v3 canonicalBytes and sig digest', () => {
        const v = vectors.receipt_v3
        expect(bytesToHex(receiptCanonicalBytes(v.value))).toBe(v.canonical_bytes_hex)
        expect(bytesToHex(receiptSigDigest(v.value))).toBe(v.sig_digest_hex)
    })

    it('reserve request v2 canonicalBytes and sig digest', () => {
        const v = vectors.reserve_request_v2
        expect(bytesToHex(reserveCanonicalBytes(v.operator_id, v.node_id, v.value))).toBe(v.canonical_bytes_hex)
        expect(bytesToHex(reserveSigDigest(v.operator_id, v.node_id, v.value))).toBe(v.sig_digest_hex)
    })

    it('signed details canonicalBytes, sig digest and signature', async () => {
        const v = vectors.signed_details
        const dep = decodeDeploymentId(v.deployment)
        const args = [dep, v.operator_id, v.node_id, v.raw_query, v.value.details] as const
        expect(bytesToHex(detailsCanonicalBytes(...args))).toBe(v.canonical_bytes_hex)
        expect(bytesToHex(detailsSigDigest(...args))).toBe(v.sig_digest_hex)
        const signer = inMemoryEd25519Signer(new Map([['node', hexToBytes(v.seed_hex)]]))
        expect(await signDetails(signer, 'node', ...args)).toEqual(v.value)
    })

    // Moves one input at a time away from the answer Go signed.
    it('verifies signed details against the verifier-held values only', () => {
        const v = vectors.signed_details
        const dep = decodeDeploymentId(v.deployment)
        const pub = hexToBytes(v.pubkey_hex)
        const check = (over: { s?: SignedDetails; pub?: Uint8Array; op?: number; node?: number; dep?: Uint8Array | undefined; q?: string }) => () => {
            const a = { s: v.value, pub, op: v.operator_id, node: v.node_id, dep, q: v.raw_query, ...over }
            verifyDetailsFor(a.s, a.pub, a.op, a.node, a.dep, a.q)
        }
        expect(check({})).not.toThrow()
        // Go's base64 skips line breaks, so it takes this one.
        expect(check({ s: { ...v.value, sig: v.value.sig.replace(/^.{8}/, '$&\r\n') } })).not.toThrow()
        expect(check({ s: { ...v.value, details: `${v.value.details} ` } })).toThrow(/verification failed/)
        expect(check({ s: { ...v.value, sig: '!' } })).toThrow(/verification failed/)
        expect(check({ s: { ...v.value, sig: 'AAAA' } })).toThrow(/verification failed/)
        expect(check({ s: { ...v.value, sig: '' } })).toThrow(DetailsUnsignedError)
        expect(check({ op: v.operator_id + 1 })).toThrow(/verification failed/)
        expect(check({ node: v.node_id + 1 })).toThrow(/verification failed/)
        expect(check({ q: v.raw_query.replace('digest', 'coordinates') })).toThrow(/verification failed/)
        expect(check({ dep: new Uint8Array(32).fill(1) })).toThrow(/verification failed/)
        expect(check({ dep: undefined })).toThrow(/different deployment/)
        expect(check({ dep: new Uint8Array(32) })).toThrow(/different deployment/)
        expect(check({ pub: pub.slice(1) })).toThrow(/public key length/)
    })

    const nodeError = (): NodeError => {
        const v = vectors.node_error
        const utf8 = new TextEncoder()
        return {
            method: v.method,
            path: v.path,
            rawQuery: v.raw_query,
            contentType: v.content_type,
            requestBody: utf8.encode(v.request_body),
            status: v.status,
            retryAfter: v.retry_after,
            body: utf8.encode(v.body),
        }
    }

    it('node error canonicalBytes, sig digest and signature', async () => {
        const v = vectors.node_error
        const at = [decodeDeploymentId(v.deployment), v.operator_id, v.node_id] as const
        expect(bytesToHex(nodeErrorCanonicalBytes(nodeError(), ...at))).toBe(v.canonical_bytes_hex)
        expect(bytesToHex(nodeErrorSigDigest(nodeError(), ...at))).toBe(v.sig_digest_hex)
        const signer = inMemoryEd25519Signer(new Map([['node', hexToBytes(v.seed_hex)]]))
        expect(await signNodeError(nodeError(), signer, 'node', ...at)).toBe(v.sig)
    })

    // Moves one input at a time away from the error Go signed.
    it('verifies a node error against the verifier-held values only', () => {
        const v = vectors.node_error
        const dep = decodeDeploymentId(v.deployment)
        const pub = hexToBytes(v.pubkey_hex)
        type Over = Partial<NodeError> & { sig?: string | null; pub?: Uint8Array; op?: number; node?: number; dep?: Uint8Array | undefined }
        const check = (over: Over) => () => {
            const a = { ...nodeError(), sig: v.sig, pub, op: v.operator_id, node: v.node_id, dep, ...over }
            verifyNodeErrorFor(a, a.sig, a.pub, a.op, a.node, a.dep)
        }
        expect(check({})).not.toThrow()
        const forged: Over[] = [
            { method: 'GET' },
            { path: '/v1/responses' },
            { rawQuery: '' },
            { contentType: 'text/plain' },
            { requestBody: new Uint8Array() },
            { status: 429 },
            { retryAfter: '' },
            { body: new Uint8Array() },
            { path: `${v.path}n`, rawQuery: v.raw_query.slice(1) },
            { sig: '!' },
            { sig: 'AAAA' },
            { op: v.operator_id + 1 },
            { node: v.node_id + 1 },
            { dep: new Uint8Array(32).fill(1) },
        ]
        for (const over of forged) expect(check(over), JSON.stringify(over)).toThrow(/verification failed/)
        expect(check({ sig: '' })).toThrow(NodeErrorUnsignedError)
        expect(check({ sig: null })).toThrow(NodeErrorUnsignedError)
        expect(check({ dep: undefined })).toThrow(/different deployment/)
        expect(check({ dep: new Uint8Array(32) })).toThrow(/different deployment/)
        expect(check({ pub: pub.slice(1) })).toThrow(/public key length/)
    })

    it('ephemeral advertisement v2 canonicalBytes and sig digest', () => {
        const v = vectors.ephemeral_advertisement_v2
        expect(bytesToHex(ephemeralCanonicalBytesV2(v.operator_id, v.node_id, v.value))).toBe(v.canonical_bytes_hex)
        expect(bytesToHex(ephemeralSigDigestV2(v.operator_id, v.node_id, v.value))).toBe(v.sig_digest_hex)
        // The legacy layout ignores the binding.
        expect(bytesToHex(ephemeralCanonicalBytes(v.operator_id, v.node_id, v.value))).toBe(
            vectors.ephemeral_advertisement.canonical_bytes_hex,
        )
    })
})
