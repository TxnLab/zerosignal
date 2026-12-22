/*
 * Copyright (c) 2026. TxnLab Inc.
 * SPDX-License-Identifier: Apache-2.0
 */

// A plaintext error a node signs for the request it answers (SPEC.md § 10
// "Signed errors"). Mirrors proto/go/ticket/nodeerror.go byte-for-byte.

import { sha256 } from '@noble/hashes/sha2.js'
import { base64 } from '@scure/base'

import { decodeGoStdBase64 } from '../util/base64.js'
import { CanonicalWriter } from '../util/canonical.js'
import { ed25519 } from '../util/ed25519.js'
import { DeploymentMismatchError, knownDeployment } from './deployment.js'
import type { BytesSigner } from './signing.js'

/**
 * A plaintext error a node answered and the request it answered. The request
 * half is what a verifier sent, not what the response says: a sealed body
 * differs on every send and a details query carries a nonce, so a signature is
 * good for one request and a relay cannot answer with an error the node gave to
 * another. method and contentType are bound because a relay chooses the ones it
 * forwards, and a node refuses a wrong one with an error it would otherwise
 * sign for the caller's request.
 */
export interface NodeError {
    method: string
    /** The node's route, without any prefix of its base URL. */
    path: string
    /** The query string without the "?", exactly as sent. */
    rawQuery: string
    contentType: string
    requestBody: Uint8Array
    status: number
    /** The Retry-After header's text, '' when absent. */
    retryAfter: string
    body: Uint8Array
}

/** Domain-separates error signatures from every other the node's key makes. */
export const NODE_ERROR_SIGNING_TAG = 'zs-error-v1\x00'

/**
 * An error response with no signature: sent from a place that cannot sign, or
 * written or stripped by a relay. Mirrors Go's ErrNodeErrorUnsigned.
 */
export class NodeErrorUnsignedError extends Error {
    constructor(message = 'error response is not signed by the node') {
        super(message)
        this.name = 'NodeErrorUnsignedError'
    }
}

/**
 * nodeErrorCanonicalBytes is what nodeErrorSigDigest hashes. LOCKED layout:
 *
 *     NODE_ERROR_SIGNING_TAG ‖ deployment[32] ‖ u64(operatorId) ‖ u64(nodeId) ‖
 *     lenStr(method) ‖ lenStr(path) ‖ lenStr(rawQuery) ‖ lenStr(contentType) ‖
 *     sha256(requestBody)[32] ‖ u64(status) ‖ lenStr(retryAfter) ‖
 *     sha256(body)[32]
 */
export function nodeErrorCanonicalBytes(
    e: NodeError,
    deployment: Uint8Array,
    operatorId: number | bigint,
    nodeId: number | bigint,
): Uint8Array {
    if (deployment.length !== 32) {
        throw new Error(`node error: deployment id is ${deployment.length} bytes, want 32`)
    }
    return new CanonicalWriter()
        .str(NODE_ERROR_SIGNING_TAG)
        .bytes(deployment)
        .u64(operatorId)
        .u64(nodeId)
        .lenStr(e.method)
        .lenStr(e.path)
        .lenStr(e.rawQuery)
        .lenStr(e.contentType)
        .bytes(sha256(e.requestBody))
        .u64(e.status)
        .lenStr(e.retryAfter)
        .bytes(sha256(e.body))
        .finish()
}

/** nodeErrorSigDigest is sha256(nodeErrorCanonicalBytes), the digest signed. */
export function nodeErrorSigDigest(
    e: NodeError,
    deployment: Uint8Array,
    operatorId: number | bigint,
    nodeId: number | bigint,
): Uint8Array {
    return sha256(nodeErrorCanonicalBytes(e, deployment, operatorId, nodeId))
}

/**
 * signNodeError returns the ERROR_SIG_HEADER value for e. Nothing in TypeScript
 * serves errors; test nodes do.
 */
export async function signNodeError(
    e: NodeError,
    signer: BytesSigner,
    signingAddr: string,
    deployment: Uint8Array,
    operatorId: number | bigint,
    nodeId: number | bigint,
): Promise<string> {
    const sig = await signer.signBytes(signingAddr, nodeErrorSigDigest(e, deployment, operatorId, nodeId))
    if (sig.length !== 64) {
        throw new Error(`node error sign: signer returned ${sig.length}-byte signature, want 64`)
    }
    return base64.encode(sig)
}

/**
 * verifyNodeErrorFor checks that sigHeader is the signature of the node
 * (operatorId, nodeId) of deployment want, holding pub, over e, and throws
 * otherwise. The ids, the key and e's request half are the verifier's own,
 * never values read off the response. null is an absent header.
 */
export function verifyNodeErrorFor(
    e: NodeError,
    sigHeader: string | null,
    pub: Uint8Array,
    operatorId: number | bigint,
    nodeId: number | bigint,
    want: Uint8Array | undefined,
): void {
    if (pub.length !== 32) throw new Error(`invalid ed25519 public key length ${pub.length}`)
    const deployment = knownDeployment(want)
    if (deployment === undefined) throw new DeploymentMismatchError('node error')
    if (!sigHeader) throw new NodeErrorUnsignedError()
    let sig: Uint8Array | undefined
    try {
        sig = decodeGoStdBase64(sigHeader)
    } catch {
        // Not base64: refused below like any other bad signature.
    }
    if (sig?.length !== 64 || !ed25519.verify(sig, nodeErrorSigDigest(e, deployment, operatorId, nodeId), pub)) {
        throw new Error('error response signature verification failed')
    }
}
