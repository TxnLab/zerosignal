/*
 * Copyright (c) 2026. TxnLab Inc.
 * SPDX-License-Identifier: Apache-2.0
 */

// Whether a plaintext error that came through a relay is the node's own
// (SPEC.md § 10 "Signed errors"). Mirrors proto/go/zs/node_error.go; the
// signature is @txnlab/zs-proto's verifyNodeErrorFor and the code an unsigned
// error is judged by is its relayedCode, both golden-vectored.

import { RelayErrorCode } from '@txnlab/zs-proto/relay'
import { knownDeployment, verifyNodeErrorFor } from '@txnlab/zs-proto/ticket'
import { relayedCode } from '@txnlab/zs-proto/transient'
import { ERROR_SIG_HEADER, signsErrors } from '@txnlab/zs-proto/wire'

import type { ZsError } from './errors.js'
import { openAIError } from './http.js'
import type { RelayHop } from './routing/relay.js'
import type { NodeRef } from './types.js'

/**
 * What a node's signed errors are checked against, besides the request. The key
 * comes from the chain, the version from the node's signed details, and the
 * deployment is the payer's own, never the node's word for it.
 */
export interface ErrorSigner {
    /** The node's on-chain signing key, Operator.ticketSigningKey. */
    signingKey: Uint8Array
    /** A node older than 9.15 signs no errors. '' is unknown, and reads as older. */
    protoVersion: string
    /** Undefined when the payer never read its deployment id. */
    deployment: Uint8Array | undefined
}

/**
 * One request to a node as the payer sent it, which a signed error is checked
 * against. All of it is the payer's own, never read off the response.
 */
export interface SentRequest extends ErrorSigner {
    node: NodeRef
    method: string
    path: string
    rawQuery: string
    contentType: string
    body: Uint8Array
}

/** sentTo is a POST of body to node's route path. */
export function sentTo(node: NodeRef, signer: ErrorSigner, path: string, contentType: string, body: Uint8Array): SentRequest {
    const { signingKey, protoVersion, deployment } = signer
    return { node, signingKey, protoVersion, deployment, method: 'POST', path, rawQuery: '', contentType, body }
}

type ErrorHead = Pick<Response, 'status' | 'headers'>

/** verifySentError throws unless resp, whose body is body, is an error the node signed for sent. */
export function verifySentError(sent: Omit<SentRequest, 'protoVersion'>, resp: ErrorHead, body: Uint8Array): void {
    verifyNodeErrorFor(
        {
            method: sent.method,
            path: sent.path,
            rawQuery: sent.rawQuery,
            contentType: sent.contentType,
            requestBody: sent.body,
            status: resp.status,
            retryAfter: resp.headers.get('Retry-After') ?? '',
            body,
        },
        resp.headers.get(ERROR_SIG_HEADER),
        sent.signingKey,
        sent.node.op,
        sent.node.node,
        sent.deployment,
    )
}

/**
 * judgeError returns the error.code to act on for resp, a response other than
 * the one asked for, and whether the rest of it may be acted on as the node's.
 *
 * Only a relayed response is doubted. Asked directly, the node is whoever holds
 * its TLS certificate, and its own load balancer's errors are its to answer
 * for. A node too old to sign, and a payer that never read its deployment id (a
 * host that supplied its own registry, wallet and reserve client), leave
 * nothing to check, so the response is taken as it stands.
 */
export function judgeError(
    sent: SentRequest,
    hop: RelayHop | null,
    resp: ErrorHead,
    body: Uint8Array,
): { code: string; believed: boolean } {
    // ignoreBOM: a body led by one is no JSON to Go, so its code reads as none.
    const { code } = openAIError(new TextDecoder('utf-8', { ignoreBOM: true }).decode(body))
    if (hop === null || !signsErrors(sent.protoVersion) || knownDeployment(sent.deployment) === undefined) {
        return { code, believed: true }
    }
    let signed = true
    try {
        verifySentError(sent, resp, body)
    } catch {
        signed = false
    }
    const judged = relayedCode(resp.status, code, signed)
    // The node signs its refusal of a request the relay sent it twice, and that
    // refusal isn't its answer to the payer.
    return { code: judged, believed: signed && judged !== RelayErrorCode.UpstreamUnreachable }
}

/**
 * The error of an answer that isn't what a node seals: a success with no
 * response key, or a key or body that doesn't open, Go's unopenedReply. direct
 * is what the turn ends with when the node itself answered. A key that opens but
 * isn't the one the ticket committed to is not one of these: only the node
 * learned the recipient it is wrapped to, so that is the node's doing.
 */
export class UnopenedReplyError extends Error {
    constructor(
        readonly direct: ZsError,
        why: string,
        options?: ErrorOptions,
    ) {
        super(why, options)
        this.name = 'UnopenedReplyError'
    }
}
