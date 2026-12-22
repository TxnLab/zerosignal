/*
 * Copyright (c) 2026. TxnLab Inc.
 * SPDX-License-Identifier: Apache-2.0
 */

// The signed answer to a GET /v1/zs/details that carried a nonce (SPEC.md § 3c
// "Signed details"). Mirrors proto/go/ticket/details.go byte-for-byte, whose
// godoc says why the advertisement travels as text inside the body.

import { sha256 } from '@noble/hashes/sha2.js'
import { base64 } from '@scure/base'

import { decodeGoStdBase64 } from '../util/base64.js'
import { CanonicalWriter } from '../util/canonical.js'
import { ed25519 } from '../util/ed25519.js'
import { DeploymentMismatchError, knownDeployment } from './deployment.js'
import type { BytesSigner } from './signing.js'

const utf8 = new TextEncoder()

/** The body of a signed details response. */
export interface SignedDetails {
    /** The advertisement as the exact JSON text the node signed. */
    details: string
    /** base64(Ed25519 over detailsSigDigest). */
    sig: string
}

/** Domain-separates details signatures from every other the node's key makes. */
export const DETAILS_SIGNING_TAG = 'zs-details-v1\x00'

/**
 * An answer with no signature: a node older than 9.15, or a relay that
 * stripped it. A payer cannot tell which. Mirrors Go's ErrDetailsUnsigned.
 */
export class DetailsUnsignedError extends Error {
    constructor(message = 'details response is not signed (the node may predate protocol 9.15)') {
        super(message)
        this.name = 'DetailsUnsignedError'
    }
}

/**
 * detailsCanonicalBytes is what detailsSigDigest hashes. LOCKED layout:
 *
 *     DETAILS_SIGNING_TAG ‖ deployment[32] ‖ u64(operatorId) ‖ u64(nodeId) ‖
 *     lenStr(rawQuery) ‖ sha256(details)[32]
 *
 * rawQuery is the request's query string, without the "?", exactly as sent. It
 * holds the caller's nonce, which makes the answer fresh, and the model and
 * expand parameters, so an answer about one model cannot stand in for another.
 */
export function detailsCanonicalBytes(
    deployment: Uint8Array,
    operatorId: number | bigint,
    nodeId: number | bigint,
    rawQuery: string,
    details: string,
): Uint8Array {
    if (deployment.length !== 32) {
        throw new Error(`details: deployment id is ${deployment.length} bytes, want 32`)
    }
    return new CanonicalWriter()
        .str(DETAILS_SIGNING_TAG)
        .bytes(deployment)
        .u64(operatorId)
        .u64(nodeId)
        .lenStr(rawQuery)
        .bytes(sha256(utf8.encode(details)))
        .finish()
}

/** detailsSigDigest is sha256(detailsCanonicalBytes), the digest sig signs. */
export function detailsSigDigest(
    deployment: Uint8Array,
    operatorId: number | bigint,
    nodeId: number | bigint,
    rawQuery: string,
    details: string,
): Uint8Array {
    return sha256(detailsCanonicalBytes(deployment, operatorId, nodeId, rawQuery, details))
}

/**
 * signDetails signs details, a JSON document, as the answer to a request whose
 * query string was rawQuery. Nothing in TypeScript serves details; test nodes do.
 */
export async function signDetails(
    signer: BytesSigner,
    signingAddr: string,
    deployment: Uint8Array,
    operatorId: number | bigint,
    nodeId: number | bigint,
    rawQuery: string,
    details: string,
): Promise<SignedDetails> {
    const digest = detailsSigDigest(deployment, operatorId, nodeId, rawQuery, details)
    const sig = await signer.signBytes(signingAddr, digest)
    if (sig.length !== 64) {
        throw new Error(`details sign: signer returned ${sig.length}-byte signature, want 64`)
    }
    return { details, sig: base64.encode(sig) }
}

/**
 * verifyDetailsFor checks that s.details is what the node (operatorId, nodeId)
 * of deployment want, holding pub, answered to a request whose query string was
 * rawQuery, and throws otherwise. Every other argument is the verifier's own:
 * the ids and key from the chain, the query it sent, never values read off the
 * response.
 */
export function verifyDetailsFor(
    s: SignedDetails,
    pub: Uint8Array,
    operatorId: number | bigint,
    nodeId: number | bigint,
    want: Uint8Array | undefined,
    rawQuery: string,
): void {
    if (pub.length !== 32) throw new Error(`invalid ed25519 public key length ${pub.length}`)
    const deployment = knownDeployment(want)
    if (deployment === undefined) throw new DeploymentMismatchError('details')
    if (s.sig === '') throw new DetailsUnsignedError()
    let sig: Uint8Array | undefined
    try {
        sig = decodeGoStdBase64(s.sig)
    } catch {
        // Not base64: refused below like any other bad signature.
    }
    if (
        sig?.length !== 64 ||
        !ed25519.verify(sig, detailsSigDigest(deployment, operatorId, nodeId, rawQuery, s.details), pub)
    ) {
        throw new Error('details signature verification failed')
    }
}
