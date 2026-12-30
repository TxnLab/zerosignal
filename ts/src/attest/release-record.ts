/*
 * Copyright (c) 2026. TxnLab Inc.
 * SPDX-License-Identifier: Apache-2.0
 */

// Verifies a zs-node release record: the Sigstore bundle zs-node's release
// workflow signs for each image it publishes, by which a payer recognizes a
// release its SDK predates. Mirrors proto/go/attest/release_record.go, whose
// godoc carries the reasoning for each check. Both replay
// testdata/release_record_vectors.json, which pins the refusal code of every
// case, so the ORDER of the checks is Go's. The certificate parser reads only
// the fields the checks need, so a certificate Go's parser refuses can get past
// it here and fail a later check instead.
//
// @noble/curves rather than WebCrypto, which a page on plain http lacks: a
// record that could not be checked there would de-route every new release.

import { p256, p384 } from '@noble/curves/nist.js'
import { sha256, sha384 } from '@noble/hashes/sha2.js'
import { bytesToHex, utf8ToBytes } from '@noble/hashes/utils.js'
import { base64 } from '@scure/base'

import { withinGoNestingDepth } from '../inject/json-depth.js'
import { trimAscii } from '../util/ascii.js'
import { decodeGoStdBase64 } from '../util/base64.js'
import { concatBytes, equalBytes } from '../util/bytes.js'
import { derTime, type Element, readElement, TAG_BIT_STRING, TAG_INTEGER, TAG_SEQUENCE } from './collateral.js'

export const RELEASE_RECORD_PREDICATE_TYPE = 'https://zerosignal.ai/attestation/node-release/v1'

/** Caps a record, in UTF-8 bytes, before anything parses it. */
export const RELEASE_RECORD_MAX_BYTES = 64 * 1024

const MAX_SKELETONS = 16

const SIGSTORE_BUNDLE_V03 = 'application/vnd.dev.sigstore.bundle.v0.3+json'
const DSSE_PAYLOAD_TYPE = 'application/vnd.in-toto+json'
const IN_TOTO_STATEMENT_V1 = 'https://in-toto.io/Statement/v1'
const GITHUB_ACTIONS_ISSUER = 'https://token.actions.githubusercontent.com'
const REKOR_NOTE_NAME = 'rekor.sigstore.dev'

/** Which check refused a record. Mirrors Go's ReleaseRecordCode. */
export type ReleaseRecordCode =
    | 'record_malformed'
    | 'log_entry_invalid'
    | 'certificate_untrusted'
    | 'signature_invalid'
    | 'signer_mismatch'
    | 'version_refused'
    | 'statement_mismatch'
    | 'image_revoked'

/** Bounds a refusal's text. The values it quotes are the node's, and callers log it. */
const MAX_DETAIL = 300

export class ReleaseRecordError extends Error {
    readonly code: ReleaseRecordCode
    constructor(code: ReleaseRecordCode, detail: string) {
        // One line, so a quoted value can't pass for a log line of its own. Go
        // escapes these with %q.
        const line = detail.slice(0, MAX_DETAIL).replace(/[\p{Cc}\p{Zl}\p{Zp}]/gu, ' ')
        super(`attest: release record refused (${code}): ${line}${detail.length > MAX_DETAIL ? '…' : ''}`)
        this.name = 'ReleaseRecordError'
        this.code = code
    }
}

/** The Sigstore instance a record must come from. Mirrors Go's SigstoreTrust. */
export interface SigstoreTrust {
    /** DER certificate of the CA that issues signing certificates directly. */
    fulcioCA: Uint8Array
    /** The transparency log's public key, DER SubjectPublicKeyInfo. */
    rekorKey: Uint8Array
}

/**
 * What a release record must show. Every field but revokedImages is required,
 * and an empty one refuses. Mirrors Go's ReleasePolicy, which documents each.
 */
export interface ReleasePolicy {
    trust: SigstoreTrust
    image: string
    repo: string
    repoId: string
    ownerId: string
    workflow: string
    environment: string
    minVersion: string
    revokedImages: readonly string[]
}

/** What a verified record says. */
export interface NodeRelease {
    tag: string
    image: string
    composeSkeletons: string[]
}

/** Mirrors Go's MinSignedNodeVersion. */
export const MIN_SIGNED_NODE_VERSION = 'v0.46.0'

/** Mirrors Go's RevokedNodeImages. */
export function revokedNodeImages(): string[] {
    return []
}

/** Mirrors Go's PublicGoodSigstore. */
export function publicGoodSigstore(): SigstoreTrust {
    return {
        fulcioCA: base64.decode(
            'MIICGjCCAaGgAwIBAgIUALnViVfnU0brJasmRkHrn/UnfaQwCgYIKoZIzj0EAwMw' +
                'KjEVMBMGA1UEChMMc2lnc3RvcmUuZGV2MREwDwYDVQQDEwhzaWdzdG9yZTAeFw0y' +
                'MjA0MTMyMDA2MTVaFw0zMTEwMDUxMzU2NThaMDcxFTATBgNVBAoTDHNpZ3N0b3Jl' +
                'LmRldjEeMBwGA1UEAxMVc2lnc3RvcmUtaW50ZXJtZWRpYXRlMHYwEAYHKoZIzj0C' +
                'AQYFK4EEACIDYgAE8RVS/ysH+NOvuDZyPIZtilgUF9NlarYpAd9HP1vBBH1U5CV7' +
                '7LSS7s0ZiH4nE7Hv7ptS6LvvR/STk798LVgMzLlJ4HeIfF3tHSaexLcYpSASr1kS' +
                '0N/RgBJz/9jWCiXno3sweTAOBgNVHQ8BAf8EBAMCAQYwEwYDVR0lBAwwCgYIKwYB' +
                'BQUHAwMwEgYDVR0TAQH/BAgwBgEB/wIBADAdBgNVHQ4EFgQU39Ppz1YkEZb5qNjp' +
                'KFWixi4YZD8wHwYDVR0jBBgwFoAUWMAeX5FFpWapesyQoZMi0CrFxfowCgYIKoZI' +
                'zj0EAwMDZwAwZAIwPCsQK4DYiZYDPIaDi5HFKnfxXx6ASSVmERfsynYBiX2X6SJR' +
                'nZU84/9DZdnFvvxmAjBOt6QpBlc4J/0DxvkTCqpclvziL6BCCPnjdlIB3Pu3BxsP' +
                'mygUY7Ii2zbdCdliiow=',
        ),
        rekorKey: base64.decode(
            'MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE2G2Y+2tabdTV5BcGiBIx0a9fAFwr' +
                'kBbmLSGtks4L3qX6yYY0zufBnhC8Ur/iy55GhWP/9A/bY2LhC30M9+RYtw==',
        ),
    }
}

/** The policy for our own zs-node releases. Mirrors Go's NodeReleasePolicy. */
export function nodeReleasePolicy(): ReleasePolicy {
    return {
        trust: publicGoodSigstore(),
        image: 'ghcr.io/txnlab/zs-node',
        repo: 'TxnLab/zs-node',
        repoId: '1287671151',
        ownerId: '89664202',
        workflow: 'release-docker.yml',
        environment: 'trusted-release',
        minVersion: MIN_SIGNED_NODE_VERSION,
        revokedImages: revokedNodeImages(),
    }
}

// Fulcio's certificate extensions, 1.3.6.1.4.1.57264.1.N, as DER OID contents.
const FULCIO_ARC = '2b0601040183bf3001'
const EXT_ISSUER = `${FULCIO_ARC}08`
const EXT_RUNNER = `${FULCIO_ARC}0b`
const EXT_REPO_URI = `${FULCIO_ARC}0c`
const EXT_REPO_REF = `${FULCIO_ARC}0e`
const EXT_REPO_ID = `${FULCIO_ARC}0f`
const EXT_OWNER_ID = `${FULCIO_ARC}11`
const EXT_ENVIRONMENT = `${FULCIO_ARC}17`

const EXT_KEY_USAGE = '551d0f'
const EXT_SAN = '551d11'
const EXT_BASIC_CONSTRAINTS = '551d13'
const EXT_EXT_KEY_USAGE = '551d25'
const EKU_CODE_SIGNING = '2b06010505070303'

const OID_EC_PUBLIC_KEY = '2a8648ce3d0201'
const OID_P256 = '2a8648ce3d030107'
const OID_P384 = '2b81040022'
const OID_ECDSA_SHA384 = '2a8648ce3d040303'

const TAG_BOOLEAN = 0x01
const TAG_OCTET_STRING = 0x04
const TAG_OID = 0x06
const TAG_UTF8_STRING = 0x0c
/** GeneralName's [6] uniformResourceIdentifier. */
const TAG_SAN_URI = 0x86
/** TBSCertificate's [3] extensions. */
const TAG_EXTENSIONS = 0xa3
/** TBSCertificate's [0] version. */
const TAG_VERSION = 0xa0

const RELEASE_TAG_RE = /^v(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,5})$/
const RECORD_INT_RE = /^(0|[1-9][0-9]{0,17})$/
const DIGEST_RE = /^[0-9a-f]{64}$/

/**
 * Checks a release record against policy and the image reference read from the
 * MEASURED compose, and returns what it says. Reaches no network, and throws
 * only ReleaseRecordError. Mirrors Go's VerifyReleaseRecord.
 */
export function verifyReleaseRecord(record: string, imageRef: string, policy: ReleasePolicy): NodeRelease {
    const b = parseBundle(record)
    const signedAt = verifyRekorEntry(b, policy.trust)
    verifyFulcioLeaf(b.leaf, policy.trust, signedAt)
    if (b.leaf.curve !== OID_P256) {
        throw new ReleaseRecordError('certificate_untrusted', "the certificate's key is not ECDSA P-256")
    }
    const pae = concatBytes(
        utf8ToBytes(`DSSEv1 ${DSSE_PAYLOAD_TYPE.length} ${DSSE_PAYLOAD_TYPE} ${b.payload.length} `),
        b.payload,
    )
    if (!verifyP256(b.leaf.publicKey, pae, b.sig)) {
        throw new ReleaseRecordError('signature_invalid', "the statement is not signed by the certificate's key")
    }
    const tag = verifySigner(b.leaf, policy)
    if (!tagAtLeast(tag, policy.minVersion)) {
        throw new ReleaseRecordError(
            'version_refused',
            `signed at tag "${tag}", want a vX.Y.Z release from "${policy.minVersion}" on`,
        )
    }
    const composeSkeletons = checkStatement(b.payload, imageRef, policy.image)
    const digest = imageRef.slice(imageRef.indexOf('@') + 1)
    // Trimmed as Go does: a stray space must not undo a revocation.
    if (policy.revokedImages.some((r) => trimAscii(r) === digest)) {
        throw new ReleaseRecordError('image_revoked', `${imageRef} (${tag}) is revoked`)
    }
    return { tag, image: imageRef, composeSkeletons }
}

interface Bundle {
    leaf: Certificate
    payload: Uint8Array
    sig: Uint8Array
    entries: readonly unknown[]
}

function parseBundle(record: string): Bundle {
    const malformed = (detail: string) => new ReleaseRecordError('record_malformed', detail)
    // A string's length never exceeds its UTF-8 length, so this bounds the
    // encoding below too.
    if (record.length > RELEASE_RECORD_MAX_BYTES || utf8ToBytes(record).length > RELEASE_RECORD_MAX_BYTES) {
        throw malformed(`over the ${RELEASE_RECORD_MAX_BYTES} byte cap`)
    }
    const doc = parseJSONObject(record)
    if (doc === null) throw malformed('not a JSON object')
    if (str(doc, 'mediaType') !== SIGSTORE_BUNDLE_V03) throw malformed(`media type "${str(doc, 'mediaType')}"`)
    if (str(doc, 'dsseEnvelope', 'payloadType') !== DSSE_PAYLOAD_TYPE) {
        throw malformed(`payload type "${str(doc, 'dsseEnvelope', 'payloadType')}"`)
    }
    const payload = bytes(doc, 'dsseEnvelope', 'payload')
    if (payload === null) throw malformed('no payload')
    const sigs = array(doc, 'dsseEnvelope', 'signatures')
    if (sigs.length !== 1) throw malformed(`${sigs.length} signatures, want 1`)
    const sig = bytes(sigs[0], 'sig')
    if (sig === null) throw malformed('no signature')
    const der = bytes(doc, 'verificationMaterial', 'certificate', 'rawBytes')
    if (der === null) throw malformed('no certificate')
    const leaf = parseCertificate(der)
    if (leaf === null) throw malformed('certificate does not parse')
    return { leaf, payload, sig, entries: array(doc, 'verificationMaterial', 'tlogEntries') }
}

/** Mirrors Go's verifyRekorEntry; returns the logged time in unix nanoseconds. */
function verifyRekorEntry(b: Bundle, trust: SigstoreTrust): bigint {
    const refuse = (detail: string) => new ReleaseRecordError('log_entry_invalid', detail)
    const key = parseSPKI(trust.rekorKey)
    if (key === null || key.curve !== OID_P256) throw refuse("the policy's log key is not ECDSA P-256")
    const logId = sha256(trust.rekorKey)

    const entry = b.entries.find((e) => {
        const id = bytes(e, 'logId', 'keyId')
        return id !== null && equalBytes(id, logId)
    })
    if (entry === undefined) throw refuse('no entry from the pinned log')
    const kind = `${str(entry, 'kindVersion', 'kind')}/${str(entry, 'kindVersion', 'version')}`
    if (kind !== 'dsse/0.0.1') throw refuse(`entry is ${kind}, want dsse/0.0.1`)
    const body = bytes(entry, 'canonicalizedBody')
    const index = int(entry, 'logIndex')
    const integrated = int(entry, 'integratedTime')
    const set = bytes(entry, 'inclusionPromise', 'signedEntryTimestamp')
    if (body === null || index === null || integrated === null || set === null) {
        throw refuse('entry is missing its body, index, time or signature')
    }

    // The canonical JSON the log signs. No value in it needs escaping.
    const signed = utf8ToBytes(
        `{"body":"${base64.encode(body)}","integratedTime":${integrated},"logID":"${bytesToHex(logId)}","logIndex":${index}}`,
    )
    if (!verifyP256(key.publicKey, signed, set)) throw refuse("the log's signature over the entry does not verify")

    const proofIndex = int(entry, 'inclusionProof', 'logIndex')
    const treeSize = int(entry, 'inclusionProof', 'treeSize')
    const root = bytes(entry, 'inclusionProof', 'rootHash')
    if (proofIndex === null || treeSize === null || root === null) throw refuse('no inclusion proof')
    const path: Uint8Array[] = []
    for (const h of array(entry, 'inclusionProof', 'hashes')) {
        const p = bytes(h)
        if (p === null) throw refuse('inclusion proof hash is not base64')
        path.push(p)
    }
    if (!merkleIncludes(proofIndex, treeSize, body, path, root)) {
        throw refuse('the inclusion proof does not reach its root')
    }
    const envelope = str(entry, 'inclusionProof', 'checkpoint', 'envelope')
    if (!checkpointSigns(envelope, key.publicKey, logId.subarray(0, 4), treeSize, root)) {
        throw refuse("no checkpoint the log signed commits to the proof's root")
    }

    // The entry is the log's. Now that it is this bundle's.
    const text = decodeUTF8(body)
    const doc = text === null ? null : parseJSONObject(text)
    if (doc === null || str(doc, 'kind') !== 'dsse' || str(doc, 'apiVersion') !== '0.0.1') {
        throw refuse('entry body is not a dsse/0.0.1 record')
    }
    if (
        str(doc, 'spec', 'payloadHash', 'algorithm') !== 'sha256' ||
        str(doc, 'spec', 'payloadHash', 'value') !== bytesToHex(sha256(b.payload))
    ) {
        throw refuse('entry is for another statement')
    }
    const sigs = array(doc, 'spec', 'signatures')
    if (sigs.length !== 1) throw refuse(`entry holds ${sigs.length} signatures, want 1`)
    const sig = bytes(sigs[0], 'signature')
    if (sig === null || !equalBytes(sig, b.sig)) throw refuse('entry is for another signature')
    const verifier = bytes(sigs[0], 'verifier')
    if (verifier === null || !equalBytes(verifier, certificatePEM(b.leaf.raw))) {
        throw refuse('entry is for another certificate')
    }
    return integrated * 1_000_000_000n
}

/** Mirrors Go's verifyFulcioLeaf over the few x509.Verify rules that apply to one pinned issuer. */
function verifyFulcioLeaf(leaf: Certificate, trust: SigstoreTrust, at: bigint): void {
    const refuse = (detail: string) => new ReleaseRecordError('certificate_untrusted', detail)
    const ca = parseCertificate(trust.fulcioCA)
    if (ca === null || ca.curve !== OID_P384) throw refuse("the policy's CA is not an ECDSA P-384 certificate")
    if (leaf.signatureAlgorithm !== OID_ECDSA_SHA384) throw refuse('not signed with ECDSA-SHA384')
    if (!verifyDER(p384, ca.publicKey, sha384(leaf.tbs), leaf.signature)) throw refuse('not issued by the pinned CA')
    for (const c of [leaf, ca]) {
        if (at < c.notBefore || at > c.notAfter) throw refuse('not valid when the log recorded it')
    }
    for (const e of leaf.extensions) {
        if (e.critical && ![EXT_KEY_USAGE, EXT_SAN, EXT_BASIC_CONSTRAINTS, EXT_EXT_KEY_USAGE].includes(e.oid)) {
            throw refuse(`unknown critical extension ${e.oid}`)
        }
    }
    if (!extendedKeyUsages(leaf).includes(EKU_CODE_SIGNING)) throw refuse('not a code signing certificate')
}

/** Mirrors Go's verifyReleaseSigner; returns the tag the job ran at. */
function verifySigner(leaf: Certificate, policy: ReleasePolicy): string {
    const refuse = (detail: string) => new ReleaseRecordError('signer_mismatch', detail)
    const ref = fulcioString(leaf, EXT_REPO_REF)
    const prefix = 'refs/tags/'
    if (!ref.startsWith(prefix) || ref === prefix) throw refuse(`signed at "${ref}", not a tag`)
    const identity = onlyURI(leaf)
    if (identity === null) throw refuse('the certificate does not carry exactly one URI identity')
    const repoURI = `https://github.com/${policy.repo}`
    const checks: ReadonlyArray<readonly [name: string, pin: string, got: string, want: string]> = [
        ['workflow', policy.workflow, identity, `${repoURI}/.github/workflows/${policy.workflow}@${ref}`],
        ['issuer', GITHUB_ACTIONS_ISSUER, fulcioString(leaf, EXT_ISSUER), GITHUB_ACTIONS_ISSUER],
        ['repository', policy.repo, fulcioString(leaf, EXT_REPO_URI), repoURI],
        ['repository id', policy.repoId, fulcioString(leaf, EXT_REPO_ID), policy.repoId],
        ['owner id', policy.ownerId, fulcioString(leaf, EXT_OWNER_ID), policy.ownerId],
        ['runner', 'github-hosted', fulcioString(leaf, EXT_RUNNER), 'github-hosted'],
        ['environment', policy.environment, fulcioString(leaf, EXT_ENVIRONMENT), policy.environment],
    ]
    for (const [name, pin, got, want] of checks) {
        if (!pin) throw refuse(`the policy names no ${name}`)
        if (got !== want) throw refuse(`${name} is "${got}", want "${want}"`)
    }
    return ref.slice(prefix.length)
}

/** Mirrors Go's checkReleaseStatement; returns the skeletons the statement names. */
function checkStatement(payload: Uint8Array, imageRef: string, repository: string): string[] {
    const refuse = (detail: string) => new ReleaseRecordError('statement_mismatch', detail)
    const text = decodeUTF8(payload)
    const doc = text === null ? null : parseJSONObject(text)
    if (doc === null || str(doc, '_type') !== IN_TOTO_STATEMENT_V1) throw refuse('not an in-toto v1 statement')
    if (str(doc, 'predicateType') !== RELEASE_RECORD_PREDICATE_TYPE) {
        throw refuse(`predicate type "${str(doc, 'predicateType')}"`)
    }
    const subjects = array(doc, 'subject')
    if (subjects.length !== 1) throw refuse(`names ${subjects.length} subjects, want 1`)
    const name = str(subjects[0], 'name')
    const digest = str(subjects[0], 'digest', 'sha256')
    if (!repository || name !== repository || !DIGEST_RE.test(digest)) {
        throw refuse(`is about "${name}", not a digest of "${repository}"`)
    }
    const published = `${name}@sha256:${digest}`
    if (published !== imageRef) throw refuse(`is about ${published}, and the node runs ${imageRef}`)
    const listed = array(doc, 'predicate', 'compose_skeletons')
    if (listed.length === 0 || listed.length > MAX_SKELETONS) {
        throw refuse(`names ${listed.length} compose skeletons, want 1 to ${MAX_SKELETONS}`)
    }
    return listed.map((s) => {
        if (typeof s !== 'string' || !DIGEST_RE.test(s)) throw refuse('a compose skeleton is not a sha256 digest')
        return s
    })
}

/** False when either is not vX.Y.Z, which is how a prerelease is refused. */
export function tagAtLeast(tag: string, floor: string): boolean {
    const t = RELEASE_TAG_RE.exec(tag)
    const f = RELEASE_TAG_RE.exec(floor)
    if (t === null || f === null) return false
    for (let i = 1; i <= 3; i++) {
        const a = Number(t[i])
        const b = Number(f[i])
        if (a !== b) return a > b
    }
    return true
}

/** RFC 9162 §2.1.3.2 over RFC 6962 hashes. */
export function merkleIncludes(
    index: bigint,
    size: bigint,
    leaf: Uint8Array,
    path: readonly Uint8Array[],
    root: Uint8Array,
): boolean {
    if (index >= size) return false
    const node = (prefix: number, ...parts: Uint8Array[]) => sha256(concatBytes(Uint8Array.of(prefix), ...parts))
    let fn = index
    let sn = size - 1n
    let r = node(0, leaf)
    for (const p of path) {
        if (p.length !== 32 || sn === 0n) return false
        if ((fn & 1n) === 1n || fn === sn) {
            r = node(1, p, r)
            while ((fn & 1n) === 0n && fn !== 0n) {
                fn >>= 1n
                sn >>= 1n
            }
        } else {
            r = node(1, r, p)
        }
        fn >>= 1n
        sn >>= 1n
    }
    return sn === 0n && equalBytes(r, root)
}

/** Mirrors Go's rekorCheckpointSigns, which documents the note format. */
function checkpointSigns(
    envelope: string,
    key: Uint8Array,
    hint: Uint8Array,
    size: bigint,
    root: Uint8Array,
): boolean {
    const cut = envelope.indexOf('\n\n')
    if (cut < 0) return false
    const text = envelope.slice(0, cut)
    const lines = text.split('\n')
    if (lines.length < 3) return false
    const origin = `${REKOR_NOTE_NAME} - `
    if (!lines[0]!.startsWith(origin) || !/^[0-9]+$/.test(lines[0]!.slice(origin.length))) return false
    if (lines[1] !== String(size) || lines[2] !== base64.encode(root)) return false
    const signed = utf8ToBytes(`${text}\n`)
    const prefix = `— ${REKOR_NOTE_NAME} `
    for (const line of envelope.slice(cut + 2).split('\n')) {
        if (!line.startsWith(prefix)) continue
        const raw = decodeBase64(line.slice(prefix.length))
        if (raw === null || raw.length < 5 || !equalBytes(raw.subarray(0, 4), hint)) continue
        // The first one decides, however many follow: see Go.
        return verifyP256(key, signed, raw.subarray(4))
    }
    return false
}

// ---------------------------------------------------------------------------
// ECDSA
// ---------------------------------------------------------------------------

function verifyP256(publicKey: Uint8Array, message: Uint8Array, sig: Uint8Array): boolean {
    return verifyDER(p256, publicKey, sha256(message), sig)
}

// lowS off because Go and Sigstore accept either form of s; with noble's
// default, half of all genuine signatures would be refused here alone.
function verifyDER(curve: typeof p256, publicKey: Uint8Array, hash: Uint8Array, sig: Uint8Array): boolean {
    try {
        return curve.verify(sig, hash, publicKey, { prehash: false, lowS: false, format: 'der' })
    } catch {
        return false
    }
}

// ---------------------------------------------------------------------------
// X.509
// ---------------------------------------------------------------------------

interface Extension {
    /** DER OID contents, hex. */
    oid: string
    critical: boolean
    value: Uint8Array
}

/** The fields of a certificate the checks read. Times are unix nanoseconds. */
interface Certificate {
    raw: Uint8Array
    tbs: Uint8Array
    signatureAlgorithm: string
    signature: Uint8Array
    notBefore: bigint
    notAfter: bigint
    curve: string
    publicKey: Uint8Array
    extensions: Extension[]
}

/** The elements inside el, or null when they do not fill it exactly. */
function children(der: Uint8Array, el: Element): Element[] | null {
    const out: Element[] = []
    for (let off = el.start; off < el.end; ) {
        const c = readElement(der, off, el.end)
        if (c === null) return null
        out.push(c)
        off = c.next
    }
    return out
}

/** The one element der holds, of the given tag, with nothing after it. */
function whole(der: Uint8Array, tag: number): Element | null {
    const el = readElement(der, 0, der.length, tag)
    return el !== null && el.next === der.length ? el : null
}

function parseCertificate(der: Uint8Array): Certificate | null {
    const outer = whole(der, TAG_SEQUENCE)
    const top = outer && children(der, outer)
    if (!top || top.length !== 3) return null
    const [tbs, alg, sig] = top as [Element, Element, Element]
    if (tbs.tag !== TAG_SEQUENCE || alg.tag !== TAG_SEQUENCE || sig.tag !== TAG_BIT_STRING) return null
    if (der[sig.start] !== 0) return null
    const algOID = readElement(der, alg.start, alg.end, TAG_OID)
    // [0] version, serial, signature, issuer, validity, subject, key, then the
    // optional unique ids and [3] extensions.
    const f = children(der, tbs)
    if (algOID === null || f === null || f.length < 8) return null
    if (f[0]!.tag !== TAG_VERSION || f[1]!.tag !== TAG_INTEGER) return null
    if (f.slice(2, 7).some((e) => e.tag !== TAG_SEQUENCE)) return null
    const dates = children(der, f[4]!)
    if (dates === null || dates.length !== 2) return null
    const notBefore = derTime(der, dates[0]!)
    const notAfter = derTime(der, dates[1]!)
    const key = parseSPKI(der.subarray(elementOffset(f, 6, tbs), f[6]!.end))
    const exts = f.find((e) => e.tag === TAG_EXTENSIONS)
    const extensions = exts === undefined ? null : parseExtensions(der, exts)
    if (notBefore === null || notAfter === null || key === null || extensions === null) return null
    return {
        raw: der,
        tbs: der.subarray(outer!.start, tbs.end),
        signatureAlgorithm: hex(der, algOID),
        signature: der.subarray(sig.start + 1, sig.end),
        notBefore,
        notAfter,
        curve: key.curve,
        publicKey: key.publicKey,
        extensions,
    }
}

/** Where sibling i starts, header included: where the one before it ended. */
function elementOffset(siblings: readonly Element[], i: number, parent: Element): number {
    return i === 0 ? parent.start : siblings[i - 1]!.next
}

function parseExtensions(der: Uint8Array, wrapper: Element): Extension[] | null {
    const list = readElement(der, wrapper.start, wrapper.end, TAG_SEQUENCE)
    const items = list && list.next === wrapper.end ? children(der, list) : null
    if (!items) return null
    const out: Extension[] = []
    for (const item of items) {
        const parts = item.tag === TAG_SEQUENCE ? children(der, item) : null
        if (parts === null || parts.length < 2 || parts.length > 3) return null
        const oid = parts[0]!
        const value = parts[parts.length - 1]!
        if (oid.tag !== TAG_OID || value.tag !== TAG_OCTET_STRING) return null
        if (parts.length === 3 && parts[1]!.tag !== TAG_BOOLEAN) return null
        const id = hex(der, oid)
        // As Go's parser refuses it: which of two was meant is undefined.
        if (out.some((e) => e.oid === id)) return null
        out.push({
            oid: id,
            critical: parts.length === 3 && der[parts[1]!.start] !== 0,
            value: der.subarray(value.start, value.end),
        })
    }
    return out
}

/**
 * A SubjectPublicKeyInfo: the EC curve's OID and the encoded point. A key of
 * another kind parses, as it does in Go, with a curve no check accepts.
 */
function parseSPKI(der: Uint8Array): { curve: string; publicKey: Uint8Array } | null {
    const outer = whole(der, TAG_SEQUENCE)
    const parts = outer && children(der, outer)
    if (!parts || parts.length !== 2 || parts[0]!.tag !== TAG_SEQUENCE || parts[1]!.tag !== TAG_BIT_STRING) return null
    const alg = children(der, parts[0]!)
    if (alg === null || alg.length === 0 || alg[0]!.tag !== TAG_OID) return null
    if (hex(der, alg[0]!) !== OID_EC_PUBLIC_KEY) return { curve: '', publicKey: new Uint8Array() }
    if (alg.length !== 2 || alg[1]!.tag !== TAG_OID || der[parts[1]!.start] !== 0) return null
    return { curve: hex(der, alg[1]!), publicKey: der.subarray(parts[1]!.start + 1, parts[1]!.end) }
}

/** The value of the extension with this OID, which parseExtensions holds to one. */
function extension(cert: Certificate, oid: string): Uint8Array | null {
    return cert.extensions.find((e) => e.oid === oid)?.value ?? null
}

/** One Fulcio extension's UTF8String, or '' when it is absent or anything else. */
function fulcioString(cert: Certificate, oid: string): string {
    const v = extension(cert, oid)
    const el = v && whole(v, TAG_UTF8_STRING)
    return el ? (decodeUTF8(v.subarray(el.start, el.end)) ?? '') : ''
}

function extendedKeyUsages(cert: Certificate): string[] {
    const v = extension(cert, EXT_EXT_KEY_USAGE)
    const el = v && whole(v, TAG_SEQUENCE)
    return el ? (children(v, el) ?? []).map((e) => hex(v, e)) : []
}

/** The certificate's subject alternative name when it is exactly one URI. */
function onlyURI(cert: Certificate): string | null {
    const v = extension(cert, EXT_SAN)
    const el = v && whole(v, TAG_SEQUENCE)
    const names = el ? children(v, el) : null
    if (!v || !names || names.length !== 1 || names[0]!.tag !== TAG_SAN_URI) return null
    return decodeUTF8(v.subarray(names[0]!.start, names[0]!.end))
}

/** Go's pem.EncodeToMemory of a certificate: 64-column base64. */
function certificatePEM(der: Uint8Array): Uint8Array {
    const lines = base64.encode(der).match(/.{1,64}/g) ?? []
    return utf8ToBytes(`-----BEGIN CERTIFICATE-----\n${lines.join('\n')}\n-----END CERTIFICATE-----\n`)
}

function hex(der: Uint8Array, el: Element): string {
    return bytesToHex(der.subarray(el.start, el.end))
}

// ---------------------------------------------------------------------------
// JSON
// ---------------------------------------------------------------------------

// A missing or wrongly typed value reads as absent, as Go's accessors do.

function parseJSONObject(text: string): Record<string, unknown> | null {
    if (!withinGoNestingDepth(text)) return null
    try {
        const v: unknown = JSON.parse(text)
        return isObject(v) ? v : null
    } catch {
        return null
    }
}

function isObject(v: unknown): v is Record<string, unknown> {
    return typeof v === 'object' && v !== null && !Array.isArray(v)
}

function at(v: unknown, path: readonly string[]): unknown {
    for (const k of path) {
        // Own properties only: a path must not read through to Object.prototype.
        if (!isObject(v) || !Object.prototype.hasOwnProperty.call(v, k)) return undefined
        v = v[k]
    }
    return v
}

function str(v: unknown, ...path: string[]): string {
    const s = at(v, path)
    return typeof s === 'string' ? s : ''
}

function array(v: unknown, ...path: string[]): readonly unknown[] {
    const a = at(v, path)
    return Array.isArray(a) ? a : []
}

/** Non-empty standard base64, or null. */
function bytes(v: unknown, ...path: string[]): Uint8Array | null {
    const b = decodeBase64(str(v, ...path))
    return b !== null && b.length > 0 ? b : null
}

/** A non-negative int64 in protobuf JSON's string form, or null. */
function int(v: unknown, ...path: string[]): bigint | null {
    const s = str(v, ...path)
    return RECORD_INT_RE.test(s) ? BigInt(s) : null
}

function decodeBase64(s: string): Uint8Array | null {
    try {
        return decodeGoStdBase64(s)
    } catch {
        return null
    }
}

function decodeUTF8(b: Uint8Array): string | null {
    try {
        return new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(b)
    } catch {
        return null
    }
}
