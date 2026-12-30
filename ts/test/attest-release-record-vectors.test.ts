/*
 * Copyright (c) 2026. TxnLab Inc.
 * SPDX-License-Identifier: Apache-2.0
 */

// Replays testdata/release_record_vectors.json, which Go generates
// (go/attest/release_record_vectors_test.go), through the TypeScript twin.

import { readFileSync } from 'node:fs'
import { join } from 'node:path'

import { sha256 } from '@noble/hashes/sha2.js'
import { bytesToHex, hexToBytes, utf8ToBytes } from '@noble/hashes/utils.js'
import { base64 } from '@scure/base'
import { describe, expect, it } from 'vitest'

import { admitRelease, type ComposePolicy } from '../src/attest/compose.js'
import {
    merkleIncludes,
    nodeReleasePolicy,
    RELEASE_RECORD_MAX_BYTES,
    RELEASE_RECORD_PREDICATE_TYPE,
    type ReleasePolicy,
    ReleaseRecordError,
    tagAtLeast,
    verifyReleaseRecord,
} from '../src/attest/release-record.js'

interface PolicyVector {
    fulcio_ca: string
    rekor_key: string
    image: string
    repo: string
    repo_id: string
    owner_id: string
    workflow: string
    environment: string
    min_version: string
    revoked_images: string[]
}

interface Vectors {
    pinned: PolicyVector
    predicate_type: string
    max_bytes: number
    test_policy: PolicyVector
    cases: {
        name: string
        policy: 'test' | 'pinned'
        policy_patch?: Partial<PolicyVector>
        record?: string
        record_file?: string
        image_ref: string
        code?: string
        tag?: string
        compose_skeletons?: string[]
    }[]
    tags: { tag: string; floor: string; at_least: boolean }[]
    inclusion: { index: number; size: number; path: string[]; root: string; ok: boolean }[]
}

const TESTDATA = join(__dirname, '../../testdata')
const vectors = JSON.parse(readFileSync(join(TESTDATA, 'release_record_vectors.json'), 'utf8')) as Vectors

function policy(v: PolicyVector): ReleasePolicy {
    return {
        trust: { fulcioCA: base64.decode(v.fulcio_ca), rekorKey: base64.decode(v.rekor_key) },
        image: v.image,
        repo: v.repo,
        repoId: v.repo_id,
        ownerId: v.owner_id,
        workflow: v.workflow,
        environment: v.environment,
        minVersion: v.min_version,
        revokedImages: v.revoked_images,
    }
}

function codeOf(fn: () => unknown): string {
    try {
        fn()
    } catch (err) {
        if (err instanceof ReleaseRecordError) return err.code
        throw err
    }
    return ''
}

describe('release record vectors', () => {
    it('ships the policy Go ships', () => {
        const mine = nodeReleasePolicy()
        const want = policy(vectors.pinned)
        expect({ ...mine, trust: hexTrust(mine) }).toEqual({ ...want, trust: hexTrust(want) })
        expect(RELEASE_RECORD_PREDICATE_TYPE).toBe(vectors.predicate_type)
        expect(RELEASE_RECORD_MAX_BYTES).toBe(vectors.max_bytes)
    })

    it.each(vectors.cases.map((c) => [c.name, c] as const))('%s', (_, c) => {
        const base = c.policy === 'pinned' ? vectors.pinned : vectors.test_policy
        const p = policy({ ...base, ...c.policy_patch })
        const record = c.record_file ? readFileSync(join(TESTDATA, c.record_file), 'utf8') : (c.record ?? '')
        if (c.code) {
            expect(codeOf(() => verifyReleaseRecord(record, c.image_ref, p))).toBe(c.code)
        } else {
            expect(verifyReleaseRecord(record, c.image_ref, p)).toEqual({
                tag: c.tag,
                image: c.image_ref,
                composeSkeletons: c.compose_skeletons,
            })
        }
    })

    it('caps a record by its UTF-8 size', () => {
        const valid = vectors.cases.find((c) => c.name === 'valid')!
        const p = policy(vectors.test_policy)
        const size = utf8ToBytes(valid.record!).length
        const full = valid.record! + ' '.repeat(vectors.max_bytes - size)
        expect(codeOf(() => verifyReleaseRecord(full, valid.image_ref, p))).toBe('')
        expect(codeOf(() => verifyReleaseRecord(`${full} `, valid.image_ref, p))).toBe('record_malformed')
    })

    // The values a refusal quotes are the node's, and every caller logs it.
    it('keeps a refusal to one short line', () => {
        const record = JSON.stringify({ mediaType: 'a\nb'.repeat(10_000) })
        try {
            verifyReleaseRecord(record, 'x', nodeReleasePolicy())
            expect.unreachable()
        } catch (err) {
            expect(err).toBeInstanceOf(ReleaseRecordError)
            expect((err as Error).message.length).toBeLessThan(400)
            expect((err as Error).message).not.toContain('\n')
            // Else the record was refused for something that quotes nothing.
            expect((err as Error).message).toContain('media type')
        }
    })

    it.each(vectors.tags)('tag $tag against $floor', ({ tag, floor, at_least }) => {
        expect(tagAtLeast(tag, floor)).toBe(at_least)
    })

    it('walks an audit path as Go does', () => {
        for (const v of vectors.inclusion) {
            const got = merkleIncludes(
                BigInt(v.index),
                BigInt(v.size),
                utf8ToBytes(String(v.index)),
                v.path.map(hexToBytes),
                hexToBytes(v.root),
            )
            expect(got, `${v.index} of ${v.size}, ${v.path.length} hashes`).toBe(v.ok)
        }
    })
})

// The cases of Go's TestAdmitRelease.
describe('admitRelease', () => {
    const named = (name: string) => vectors.cases.find((c) => c.name === name)!
    const good = named('measured_workload')
    const unapproved = named('measured_workload_signed_without_approval').record!
    const image = good.image_ref
    const doc = JSON.stringify({
        docker_compose_file:
            `services:\n  zs-node:\n    image: ${image}\n    environment:\n` +
            '      NODE_CONFIG_YAML: |\n        zs: {}\n    restart: always\n',
    })
    const sealed = (d: string) => ({ 'compose-hash': bytesToHex(sha256(utf8ToBytes(d))) })
    const base: ComposePolicy = {
        enforceComposeSkeleton: true,
        trustedNodeImages: Object.freeze(['listed-image']),
        trustedComposeSkeletons: Object.freeze(['listed-skeleton']),
        keyProviderIds: ['a-kms'],
    }
    const listed = { ...base, trustedNodeImages: [image] }
    const off = { ...base, enforceComposeSkeleton: false }

    it('adds the image and skeletons of an unlisted release', () => {
        expect(admitRelease(base, doc, sealed(doc), good.record!, policy(vectors.test_policy))).toEqual({
            policy: {
                ...base,
                trustedNodeImages: ['listed-image', image],
                trustedComposeSkeletons: ['listed-skeleton', ...good.compose_skeletons!],
            },
        })
    })

    it.each([
        ['no record', base, doc, sealed(doc), '', undefined],
        ['a refused record', base, doc, sealed(doc), unapproved, 'signer_mismatch'],
        ['a listed release beside a refused record', listed, doc, sealed(doc), unapproved, undefined],
        ['no release match', off, doc, sealed(doc), good.record!, undefined],
        // Refused by verifyAppCompose, which says why; the record isn't read.
        ["a document the quote didn't measure", base, doc, sealed(`${doc} `), unapproved, undefined],
        ["a document that isn't JSON", base, 'x', sealed('x'), unapproved, undefined],
        ['a compose with no image', base, '{}', sealed('{}'), unapproved, undefined],
    ])('%s: the same policy', (_, p, d, measurements, record, code) => {
        const got = admitRelease(p, d, measurements, record, policy(vectors.test_policy))
        expect(got.policy).toBe(p)
        expect(got.refused?.code).toBe(code)
    })
})

function hexTrust(p: ReleasePolicy) {
    return { fulcioCA: bytesToHex(p.trust.fulcioCA), rekorKey: bytesToHex(p.trust.rekorKey) }
}
