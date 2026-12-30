/*
 * Copyright (c) 2026. TxnLab Inc.
 * SPDX-License-Identifier: Apache-2.0
 */

package attest

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// A zs-node release record is a Sigstore bundle zs-node's release workflow
// signs for each image it publishes. It names the image digest and the compose
// skeletons that release ships. With it a payer recognizes a release its SDK
// predates, which TrustedNodeImages alone cannot do.
//
// THE NODE CARRIES IT AND IS NOT BELIEVED. A served list would let whoever
// serves it decide what counts as attested. A record can't be made or altered
// by the node: Sigstore issues the certificate that signs it only to a run of
// our workflow, and the image it names must be the one the quote measured.
//
// The TypeScript twin is ts/src/attest/release-record.ts. Both replay
// testdata/release_record_vectors.json, which pins the refusal code of every
// case, so the ORDER of the checks below is part of the contract.
//
// Our own verifier rather than sigstore-go, whose module graph would raise
// half of this module's dependencies for every consumer, and which has no
// counterpart the browser could be held to.

// ReleaseRecordPredicateType is the in-toto predicate type of a release
// record. GitHub also holds a build-provenance statement for the same digest;
// this is what tells them apart.
const ReleaseRecordPredicateType = "https://zerosignal.ai/attestation/node-release/v1"

// ReleaseRecordMaxBytes caps a record before anything parses it. A real one is
// about 11 KB.
const ReleaseRecordMaxBytes = 64 << 10

// releaseRecordMaxSkeletons caps the skeletons one record may name. A release
// ships one per deployment shape, two today.
const releaseRecordMaxSkeletons = 16

const (
	sigstoreBundleV03     = "application/vnd.dev.sigstore.bundle.v0.3+json"
	dssePayloadTypeInToto = "application/vnd.in-toto+json"
	inTotoStatementV1     = "https://in-toto.io/Statement/v1"
	githubActionsIssuer   = "https://token.actions.githubusercontent.com"
	rekorNoteName         = "rekor.sigstore.dev"
)

// ReleaseRecordCode says which check refused a record. The codes are shared
// with TypeScript; the detail beside one is prose.
type ReleaseRecordCode string

const (
	// RecordMalformed: not a v0.3 bundle holding one signed statement.
	RecordMalformed ReleaseRecordCode = "record_malformed"
	// RecordLogEntryInvalid: the pinned transparency log did not record this
	// statement, signature and certificate.
	RecordLogEntryInvalid ReleaseRecordCode = "log_entry_invalid"
	// RecordCertificateUntrusted: the certificate is not Sigstore's, or was
	// not valid when the log recorded it.
	RecordCertificateUntrusted ReleaseRecordCode = "certificate_untrusted"
	// RecordSignatureInvalid: the statement is not signed by the certificate.
	RecordSignatureInvalid ReleaseRecordCode = "signature_invalid"
	// RecordSignerMismatch: signed, by something other than our release job.
	RecordSignerMismatch ReleaseRecordCode = "signer_mismatch"
	// RecordVersionRefused: a prerelease tag, or one below the minimum.
	RecordVersionRefused ReleaseRecordCode = "version_refused"
	// RecordStatementMismatch: our release job signed it, about another image
	// or in another shape.
	RecordStatementMismatch ReleaseRecordCode = "statement_mismatch"
	// RecordImageRevoked: a genuine release this build refuses by name.
	RecordImageRevoked ReleaseRecordCode = "image_revoked"
)

// ReleaseRecordError is a refused record.
type ReleaseRecordError struct {
	Code   ReleaseRecordCode
	Detail string
}

func (e *ReleaseRecordError) Error() string {
	return fmt.Sprintf("attest: release record refused (%s): %s", e.Code, e.Detail)
}

// releaseRecordMaxDetail bounds a refusal's text. The values it quotes are the
// node's, and callers log it.
const releaseRecordMaxDetail = 300

func refuseRecord(code ReleaseRecordCode, format string, args ...any) error {
	detail := fmt.Sprintf(format, args...)
	if len(detail) > releaseRecordMaxDetail {
		detail = strings.ToValidUTF8(detail[:releaseRecordMaxDetail], "") + "…"
	}
	return &ReleaseRecordError{Code: code, Detail: detail}
}

// SigstoreTrust is the Sigstore instance a record must come from. Pinned rather
// than fetched over TUF, because a root read from a URL is one more party whose
// answer decides the verdict. After Sigstore rotates either value, new records
// are refused until a release here carries the new one.
type SigstoreTrust struct {
	// FulcioCA is the DER certificate of the CA that issues signing
	// certificates directly, trusted as the anchor.
	FulcioCA []byte
	// RekorKey is the transparency log's public key, DER SubjectPublicKeyInfo.
	RekorKey []byte
}

// ReleasePolicy is what a release record must show. Every field is required: an
// empty one refuses, so a policy built by hand can't skip a check by omission.
type ReleasePolicy struct {
	Trust SigstoreTrust
	// Image is the repository releases are published to, without a digest.
	Image string
	// Repo is the GitHub repository, spelled as GitHub spells it. RepoID and
	// OwnerID are GitHub's numeric ids for it and its owner, which a
	// repository re-created under the same name does not inherit.
	Repo    string
	RepoID  string
	OwnerID string
	// Workflow is the file, under .github/workflows, whose run must have
	// signed.
	Workflow string
	// Environment is the GitHub deployment environment the signing job must
	// have run in. Its approval rules are what stop a pushed tag alone from
	// becoming a trusted release, and requiring the name is what stops a
	// workflow edited to skip them.
	Environment string
	// MinVersion is the oldest release tag accepted, "vX.Y.Z". A record never
	// expires, so without it a node could run any old signed release.
	MinVersion string
	// RevokedImages are image digests ("sha256:…") refused though their
	// record is genuine. Unlike the rest it may be empty.
	RevokedImages []string
}

// NodeReleasePolicy is the policy for our own zs-node releases.
func NodeReleasePolicy() ReleasePolicy {
	return ReleasePolicy{
		Trust:         PublicGoodSigstore(),
		Image:         "ghcr.io/txnlab/zs-node",
		Repo:          "TxnLab/zs-node",
		RepoID:        "1287671151",
		OwnerID:       "89664202",
		Workflow:      "release-docker.yml",
		Environment:   "trusted-release",
		MinVersion:    MinSignedNodeVersion,
		RevokedImages: RevokedNodeImages(),
	}
}

// MinSignedNodeVersion is the oldest zs-node release accepted on its record.
// Older ones are recognized only by TrustedNodeImages. Raise it to stop
// accepting releases with a known flaw; like any change here it reaches a
// payer only with an SDK release.
const MinSignedNodeVersion = "v0.46.0"

// RevokedNodeImages are published zs-node images refused by digest. For a
// single bad release; MinSignedNodeVersion retires everything before a fix.
// It has no effect on an image TrustedNodeImages lists: remove that entry too.
func RevokedNodeImages() []string {
	return []string{}
}

// PublicGoodSigstore is the public Sigstore instance GitHub signs with for
// public repositories: the Fulcio intermediate valid from 2022-04-13 to
// 2031-10-05 and the Rekor v1 key (log id c0d23d6a…), from Sigstore's
// trusted_root.json on 2026-11-29.
func PublicGoodSigstore() SigstoreTrust {
	return SigstoreTrust{
		FulcioCA: mustBase64("MIICGjCCAaGgAwIBAgIUALnViVfnU0brJasmRkHrn/UnfaQwCgYIKoZIzj0EAwMw" +
			"KjEVMBMGA1UEChMMc2lnc3RvcmUuZGV2MREwDwYDVQQDEwhzaWdzdG9yZTAeFw0y" +
			"MjA0MTMyMDA2MTVaFw0zMTEwMDUxMzU2NThaMDcxFTATBgNVBAoTDHNpZ3N0b3Jl" +
			"LmRldjEeMBwGA1UEAxMVc2lnc3RvcmUtaW50ZXJtZWRpYXRlMHYwEAYHKoZIzj0C" +
			"AQYFK4EEACIDYgAE8RVS/ysH+NOvuDZyPIZtilgUF9NlarYpAd9HP1vBBH1U5CV7" +
			"7LSS7s0ZiH4nE7Hv7ptS6LvvR/STk798LVgMzLlJ4HeIfF3tHSaexLcYpSASr1kS" +
			"0N/RgBJz/9jWCiXno3sweTAOBgNVHQ8BAf8EBAMCAQYwEwYDVR0lBAwwCgYIKwYB" +
			"BQUHAwMwEgYDVR0TAQH/BAgwBgEB/wIBADAdBgNVHQ4EFgQU39Ppz1YkEZb5qNjp" +
			"KFWixi4YZD8wHwYDVR0jBBgwFoAUWMAeX5FFpWapesyQoZMi0CrFxfowCgYIKoZI" +
			"zj0EAwMDZwAwZAIwPCsQK4DYiZYDPIaDi5HFKnfxXx6ASSVmERfsynYBiX2X6SJR" +
			"nZU84/9DZdnFvvxmAjBOt6QpBlc4J/0DxvkTCqpclvziL6BCCPnjdlIB3Pu3BxsP" +
			"mygUY7Ii2zbdCdliiow="),
		RekorKey: mustBase64("MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE2G2Y+2tabdTV5BcGiBIx0a9fAFwr" +
			"kBbmLSGtks4L3qX6yYY0zufBnhC8Ur/iy55GhWP/9A/bY2LhC30M9+RYtw=="),
	}
}

func mustBase64(s string) []byte {
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

// NodeRelease is what a verified record says.
type NodeRelease struct {
	// Tag is the release tag the workflow ran at, "vX.Y.Z".
	Tag string
	// Image is the published reference, repository and digest.
	Image string
	// ComposeSkeletons are the skeleton digests that release ships, one per
	// deployment shape, lowercase hex.
	ComposeSkeletons []string
}

// Fulcio's certificate extensions, each a DER UTF8String. The ids are
// Sigstore's (fulcio docs/oid-info.md).
var (
	oidFulcioIssuer      = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 8}
	oidFulcioRunner      = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 11}
	oidFulcioRepoURI     = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 12}
	oidFulcioRepoRef     = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 14}
	oidFulcioRepoID      = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 15}
	oidFulcioOwnerID     = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 17}
	oidFulcioEnvironment = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 23}
)

var oidSubjectAltName = asn1.ObjectIdentifier{2, 5, 29, 17}

// sanTagURI is GeneralName's [6] uniformResourceIdentifier.
const sanTagURI = 6

// Bounded so both languages compare the parts as exact small integers.
var releaseTagRE = regexp.MustCompile(`^v(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,5})$`)

var recordIntRE = regexp.MustCompile(`^(0|[1-9][0-9]{0,17})$`)

var skeletonDigestRE = regexp.MustCompile(`^[0-9a-f]{64}$`)

// VerifyReleaseRecord checks a release record against policy and the image
// reference read from the MEASURED compose, and returns what it says. It
// reaches no network. Every error is a *ReleaseRecordError.
//
// The image must come from a document the quote measured. A record is public, so
// one that is genuine says nothing about the node that handed it over until its
// digest is matched with what that node runs.
func VerifyReleaseRecord(record, imageRef string, policy ReleasePolicy) (NodeRelease, error) {
	b, err := parseReleaseBundle(record)
	if err != nil {
		return NodeRelease{}, err
	}
	signedAt, err := verifyRekorEntry(b, policy.Trust)
	if err != nil {
		return NodeRelease{}, err
	}
	if err := verifyFulcioLeaf(b.leaf, policy.Trust, signedAt); err != nil {
		return NodeRelease{}, err
	}
	pub, ok := b.leaf.PublicKey.(*ecdsa.PublicKey)
	if !ok || pub.Curve != elliptic.P256() {
		return NodeRelease{}, refuseRecord(RecordCertificateUntrusted, "the certificate's key is not ECDSA P-256")
	}
	pae := sha256.Sum256(dssePAE(dssePayloadTypeInToto, b.payload))
	if !ecdsa.VerifyASN1(pub, pae[:], b.sig) {
		return NodeRelease{}, refuseRecord(RecordSignatureInvalid, "the statement is not signed by the certificate's key")
	}
	tag, err := verifyReleaseSigner(b.leaf, policy)
	if err != nil {
		return NodeRelease{}, err
	}
	if !releaseTagAtLeast(tag, policy.MinVersion) {
		return NodeRelease{}, refuseRecord(RecordVersionRefused, "signed at tag %q, want a vX.Y.Z release from %q on", tag, policy.MinVersion)
	}
	skeletons, err := checkReleaseStatement(b.payload, imageRef, policy.Image)
	if err != nil {
		return NodeRelease{}, err
	}
	if _, digest, _ := strings.Cut(imageRef, "@"); containsExact(policy.RevokedImages, digest) {
		return NodeRelease{}, refuseRecord(RecordImageRevoked, "%s (%s) is revoked", imageRef, tag)
	}
	return NodeRelease{Tag: tag, Image: imageRef, ComposeSkeletons: skeletons}, nil
}

// releaseBundle is the parts of a bundle the checks read.
type releaseBundle struct {
	leaf    *x509.Certificate
	payload []byte
	sig     []byte
	entries []any
}

func parseReleaseBundle(record string) (*releaseBundle, error) {
	malformed := func(format string, args ...any) error {
		return refuseRecord(RecordMalformed, format, args...)
	}
	if len(record) > ReleaseRecordMaxBytes {
		return nil, malformed("%d bytes, over the %d cap", len(record), ReleaseRecordMaxBytes)
	}
	doc, ok := decodeRecordJSON([]byte(record))
	if !ok {
		return nil, malformed("not a JSON object")
	}
	if mt := recordString(doc, "mediaType"); mt != sigstoreBundleV03 {
		return nil, malformed("media type %q, want %q", mt, sigstoreBundleV03)
	}
	if pt := recordString(doc, "dsseEnvelope", "payloadType"); pt != dssePayloadTypeInToto {
		return nil, malformed("payload type %q, want %q", pt, dssePayloadTypeInToto)
	}
	b := &releaseBundle{}
	if b.payload, ok = recordBytes(doc, "dsseEnvelope", "payload"); !ok {
		return nil, malformed("no payload")
	}
	sigs := recordArray(doc, "dsseEnvelope", "signatures")
	if len(sigs) != 1 {
		return nil, malformed("%d signatures, want 1", len(sigs))
	}
	if b.sig, ok = recordBytes(sigs[0], "sig"); !ok {
		return nil, malformed("no signature")
	}
	der, ok := recordBytes(doc, "verificationMaterial", "certificate", "rawBytes")
	if !ok {
		return nil, malformed("no certificate")
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, malformed("certificate: %v", err)
	}
	b.leaf = leaf
	b.entries = recordArray(doc, "verificationMaterial", "tlogEntries")
	return b, nil
}

// verifyRekorEntry checks that the pinned log holds this bundle, and returns
// the time the log says it recorded it. That time is what makes a ten-minute
// certificate checkable afterwards, so it is read only once the log's signature
// over it verifies.
//
// An entry from another log is skipped, as sigstore-go does, so a bundle GitHub
// logs in two places still verifies.
func verifyRekorEntry(b *releaseBundle, trust SigstoreTrust) (time.Time, error) {
	refuse := func(format string, args ...any) (time.Time, error) {
		return time.Time{}, refuseRecord(RecordLogEntryInvalid, format, args...)
	}
	pub, err := x509.ParsePKIXPublicKey(trust.RekorKey)
	if err != nil {
		return refuse("the policy's log key: %v", err)
	}
	key, ok := pub.(*ecdsa.PublicKey)
	if !ok || key.Curve != elliptic.P256() {
		return refuse("the policy's log key is not ECDSA P-256")
	}
	logID := sha256.Sum256(trust.RekorKey)

	var entry any
	for _, e := range b.entries {
		if id, ok := recordBytes(e, "logId", "keyId"); ok && bytes.Equal(id, logID[:]) {
			entry = e
			break
		}
	}
	if entry == nil {
		return refuse("no entry from the pinned log")
	}
	if kind, version := recordString(entry, "kindVersion", "kind"), recordString(entry, "kindVersion", "version"); kind != "dsse" || version != "0.0.1" {
		return refuse("entry is %q version %q, want dsse 0.0.1", kind, version)
	}
	body, ok1 := recordBytes(entry, "canonicalizedBody")
	index, ok2 := recordInt(entry, "logIndex")
	integrated, ok3 := recordInt(entry, "integratedTime")
	set, ok4 := recordBytes(entry, "inclusionPromise", "signedEntryTimestamp")
	if !ok1 || !ok2 || !ok3 || !ok4 {
		return refuse("entry is missing its body, index, time or signature")
	}

	setSum := sha256.Sum256(rekorSETPayload(body, integrated, logID[:], index))
	if !ecdsa.VerifyASN1(key, setSum[:], set) {
		return refuse("the log's signature over the entry does not verify")
	}

	// The proof's index and size are its shard's, not the global index above.
	proofIndex, ok1 := recordInt(entry, "inclusionProof", "logIndex")
	treeSize, ok2 := recordInt(entry, "inclusionProof", "treeSize")
	root, ok3 := recordBytes(entry, "inclusionProof", "rootHash")
	if !ok1 || !ok2 || !ok3 {
		return refuse("no inclusion proof")
	}
	var path [][]byte
	for _, h := range recordArray(entry, "inclusionProof", "hashes") {
		p, ok := recordBytes(h)
		if !ok {
			return refuse("inclusion proof hash is not base64")
		}
		path = append(path, p)
	}
	if !merkleIncludes(proofIndex, treeSize, body, path, root) {
		return refuse("the inclusion proof does not reach its root")
	}
	if !rekorCheckpointSigns(recordString(entry, "inclusionProof", "checkpoint", "envelope"), key, logID[:4], treeSize, root) {
		return refuse("no checkpoint the log signed commits to the proof's root")
	}

	// The entry is the log's. Now that it is this bundle's.
	doc, ok := decodeRecordJSON(body)
	if !ok || recordString(doc, "kind") != "dsse" || recordString(doc, "apiVersion") != "0.0.1" {
		return refuse("entry body is not a dsse/0.0.1 record")
	}
	payloadSum := sha256.Sum256(b.payload)
	if recordString(doc, "spec", "payloadHash", "algorithm") != "sha256" ||
		recordString(doc, "spec", "payloadHash", "value") != hex.EncodeToString(payloadSum[:]) {
		return refuse("entry is for another statement")
	}
	sigs := recordArray(doc, "spec", "signatures")
	if len(sigs) != 1 {
		return refuse("entry holds %d signatures, want 1", len(sigs))
	}
	if s, ok := recordBytes(sigs[0], "signature"); !ok || !bytes.Equal(s, b.sig) {
		return refuse("entry is for another signature")
	}
	// Compared as PEM text rather than parsed: Rekor writes the canonical
	// encoding, and one spelling is easier to hold two languages to.
	want := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: b.leaf.Raw})
	if v, ok := recordBytes(sigs[0], "verifier"); !ok || !bytes.Equal(v, want) {
		return refuse("entry is for another certificate")
	}
	return time.Unix(integrated, 0), nil
}

// verifyFulcioLeaf checks the certificate was issued by the pinned CA, for code
// signing, and that it was valid at at.
func verifyFulcioLeaf(leaf *x509.Certificate, trust SigstoreTrust, at time.Time) error {
	ca, err := x509.ParseCertificate(trust.FulcioCA)
	if err != nil {
		return refuseRecord(RecordCertificateUntrusted, "the policy's CA: %v", err)
	}
	if leaf.SignatureAlgorithm != x509.ECDSAWithSHA384 {
		return refuseRecord(RecordCertificateUntrusted, "signed with %s, want ECDSA-SHA384", leaf.SignatureAlgorithm)
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	if _, err := leaf.Verify(x509.VerifyOptions{
		Roots:       roots,
		CurrentTime: at,
		KeyUsages:   []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning},
	}); err != nil {
		return refuseRecord(RecordCertificateUntrusted, "%v", err)
	}
	// Verify also passes a certificate that names no usage, or any.
	if !slices.Contains(leaf.ExtKeyUsage, x509.ExtKeyUsageCodeSigning) {
		return refuseRecord(RecordCertificateUntrusted, "not a code signing certificate")
	}
	return nil
}

// verifyReleaseSigner checks the certificate names our release job and returns
// the tag it ran at.
//
// The source-repository extensions are checked as well as the identity (SAN):
// for a reusable workflow the SAN names the CALLED workflow, so another
// repository could obtain one that names ours.
func verifyReleaseSigner(leaf *x509.Certificate, policy ReleasePolicy) (string, error) {
	refuse := func(format string, args ...any) (string, error) {
		return "", refuseRecord(RecordSignerMismatch, format, args...)
	}
	ref, ok := fulcioString(leaf, oidFulcioRepoRef)
	if !ok {
		return refuse("the certificate names no source ref")
	}
	tag, ok := strings.CutPrefix(ref, "refs/tags/")
	if !ok || tag == "" {
		return refuse("signed at %q, not a tag", ref)
	}
	identity, ok := onlyURI(leaf)
	if !ok {
		return refuse("the certificate does not carry exactly one URI identity")
	}
	repoURI := "https://github.com/" + policy.Repo
	for _, want := range []struct{ name, pin, got, value string }{
		{"workflow", policy.Workflow, identity, repoURI + "/.github/workflows/" + policy.Workflow + "@" + ref},
		{"issuer", githubActionsIssuer, fulcioValue(leaf, oidFulcioIssuer), githubActionsIssuer},
		{"repository", policy.Repo, fulcioValue(leaf, oidFulcioRepoURI), repoURI},
		{"repository id", policy.RepoID, fulcioValue(leaf, oidFulcioRepoID), policy.RepoID},
		{"owner id", policy.OwnerID, fulcioValue(leaf, oidFulcioOwnerID), policy.OwnerID},
		// A self-hosted runner's operator can change what it builds.
		{"runner", "github-hosted", fulcioValue(leaf, oidFulcioRunner), "github-hosted"},
		{"environment", policy.Environment, fulcioValue(leaf, oidFulcioEnvironment), policy.Environment},
	} {
		if want.pin == "" {
			return refuse("the policy names no %s", want.name)
		}
		if want.got != want.value {
			return refuse("%s is %q, want %q", want.name, want.got, want.value)
		}
	}
	return tag, nil
}

// checkReleaseStatement checks the signed statement is a release record for
// imageRef and returns the skeletons it names.
func checkReleaseStatement(payload []byte, imageRef, repository string) ([]string, error) {
	refuse := func(format string, args ...any) ([]string, error) {
		return nil, refuseRecord(RecordStatementMismatch, format, args...)
	}
	doc, ok := decodeRecordJSON(payload)
	if !ok || recordString(doc, "_type") != inTotoStatementV1 {
		return refuse("not an in-toto v1 statement")
	}
	if pt := recordString(doc, "predicateType"); pt != ReleaseRecordPredicateType {
		return refuse("predicate type %q, want %q", pt, ReleaseRecordPredicateType)
	}
	subjects := recordArray(doc, "subject")
	if len(subjects) != 1 {
		return refuse("names %d subjects, want 1", len(subjects))
	}
	name, digest := recordString(subjects[0], "name"), recordString(subjects[0], "digest", "sha256")
	if repository == "" || name != repository || !skeletonDigestRE.MatchString(digest) {
		return refuse("is about %q, not a digest of %q", name, repository)
	}
	if published := name + "@sha256:" + digest; published != imageRef {
		return refuse("is about %s, and the node runs %s", published, imageRef)
	}
	listed := recordArray(doc, "predicate", "compose_skeletons")
	if len(listed) == 0 || len(listed) > releaseRecordMaxSkeletons {
		return refuse("names %d compose skeletons, want 1 to %d", len(listed), releaseRecordMaxSkeletons)
	}
	skeletons := make([]string, 0, len(listed))
	for _, v := range listed {
		s, _ := v.(string)
		if !skeletonDigestRE.MatchString(s) {
			return refuse("compose skeleton %q is not a sha256 digest", s)
		}
		skeletons = append(skeletons, s)
	}
	return skeletons, nil
}

// releaseTagAtLeast reports whether tag is a release tag no older than floor.
// False when either is not vX.Y.Z, which is how a prerelease is refused.
func releaseTagAtLeast(tag, floor string) bool {
	t, f := releaseTagRE.FindStringSubmatch(tag), releaseTagRE.FindStringSubmatch(floor)
	if t == nil || f == nil {
		return false
	}
	for i := 1; i <= 3; i++ {
		a, _ := strconv.Atoi(t[i])
		b, _ := strconv.Atoi(f[i])
		if a != b {
			return a > b
		}
	}
	return true
}

// AdmitRelease returns p extended with the release a node's record vouches for,
// so a release newer than TrustedNodeImages can match in the VerifyAppCompose
// call that follows, for this node only. rawCompose and measurements are the
// ones that call gets, and nothing is read from the document unless it is the
// measured one.
//
// p itself is returned when there is nothing to admit: no record, an image p
// already trusts, or a document VerifyAppCompose will refuse and explain. An
// error is a record that was refused; p comes back unchanged with it, so the
// caller logs why and the release match then refuses the node as it would have
// with no record.
func (p ComposePolicy) AdmitRelease(rawCompose string, measurements map[string]string, record string, releases ReleasePolicy) (ComposePolicy, error) {
	if record == "" || !p.EnforceComposeSkeleton || VerifyComposeHash(rawCompose, measurements) != nil {
		return p, nil
	}
	doc, _, err := parseAppCompose(rawCompose)
	if err != nil {
		return p, nil
	}
	_, image, err := ExtractComposeSkeleton(doc.DockerCompose)
	if err != nil || containsExact(p.TrustedNodeImages, image) {
		return p, nil
	}
	release, err := VerifyReleaseRecord(record, image, releases)
	if err != nil {
		return p, err
	}
	// Cloned: an append into a caller's spare capacity would leak one node's
	// release into the policy every other node is judged by.
	p.TrustedNodeImages = append(slices.Clone(p.TrustedNodeImages), release.Image)
	p.TrustedComposeSkeletons = append(slices.Clone(p.TrustedComposeSkeletons), release.ComposeSkeletons...)
	return p, nil
}

// fulcioString reads one certificate extension holding a DER UTF8String, which
// must appear once. Through RawValue because encoding/asn1 fills a Go string
// from any ASN.1 string type.
func fulcioString(leaf *x509.Certificate, oid asn1.ObjectIdentifier) (string, bool) {
	var out string
	seen := false
	for _, ext := range leaf.Extensions {
		if !ext.Id.Equal(oid) {
			continue
		}
		var raw asn1.RawValue
		rest, err := asn1.Unmarshal(ext.Value, &raw)
		if seen || err != nil || len(rest) != 0 || raw.Class != asn1.ClassUniversal ||
			raw.Tag != asn1.TagUTF8String || raw.IsCompound || !utf8.Valid(raw.Bytes) {
			return "", false
		}
		out, seen = string(raw.Bytes), true
	}
	return out, seen
}

func fulcioValue(leaf *x509.Certificate, oid asn1.ObjectIdentifier) string {
	v, _ := fulcioString(leaf, oid)
	return v
}

// onlyURI is the certificate's subject alternative name when it is exactly one
// URI. Read from the extension because x509.Certificate has no field for some
// kinds of name, so its fields can't show there is no other.
func onlyURI(leaf *x509.Certificate) (string, bool) {
	for _, ext := range leaf.Extensions {
		if !ext.Id.Equal(oidSubjectAltName) {
			continue
		}
		var names []asn1.RawValue
		rest, err := asn1.Unmarshal(ext.Value, &names)
		if err != nil || len(rest) != 0 || len(names) != 1 ||
			names[0].Class != asn1.ClassContextSpecific || names[0].Tag != sanTagURI || names[0].IsCompound {
			return "", false
		}
		return string(names[0].Bytes), true
	}
	return "", false
}

// dssePAE is DSSE's pre-authentication encoding, the bytes actually signed.
func dssePAE(payloadType string, payload []byte) []byte {
	return append(fmt.Appendf(nil, "DSSEv1 %d %s %d ", len(payloadType), payloadType, len(payload)), payload...)
}

// rekorSETPayload is the canonical JSON the log signs for an entry. No value in
// it needs escaping.
func rekorSETPayload(body []byte, integratedTime int64, logID []byte, logIndex int64) []byte {
	return fmt.Appendf(nil, `{"body":"%s","integratedTime":%d,"logID":"%s","logIndex":%d}`,
		base64.StdEncoding.EncodeToString(body), integratedTime, hex.EncodeToString(logID), logIndex)
}

// merkleIncludes is RFC 9162 §2.1.3.2 over RFC 6962 hashes: walk the audit path
// from the leaf and require it to land on root with nothing left over.
func merkleIncludes(index, size int64, leaf []byte, path [][]byte, root []byte) bool {
	if index < 0 || index >= size {
		return false
	}
	node := func(prefix byte, parts ...[]byte) []byte {
		h := sha256.New()
		h.Write([]byte{prefix})
		for _, p := range parts {
			h.Write(p)
		}
		return h.Sum(nil)
	}
	fn, sn := index, size-1
	r := node(0, leaf)
	for _, p := range path {
		if len(p) != sha256.Size || sn == 0 {
			return false
		}
		if fn&1 == 1 || fn == sn {
			r = node(1, p, r)
			for fn&1 == 0 && fn != 0 {
				fn >>= 1
				sn >>= 1
			}
		} else {
			r = node(1, r, p)
		}
		fn >>= 1
		sn >>= 1
	}
	return sn == 0 && bytes.Equal(r, root)
}

// rekorCheckpointSigns reports whether envelope is a signed note from the
// pinned log committing to exactly this size and root.
//
// The note is "<origin>\n<size>\n<base64 root>\n[extensions…]\n\n" followed by
// lines "— <name> <base64(4-byte key hint ‖ signature)>", and the signature
// covers the text through the newline before the blank line. The origin's
// suffix is the shard's tree id, which changes on a routine reshard, so it is
// checked for shape only; the key is what is pinned.
//
// Witnesses may add lines, under their own names. Only the first line with the
// log's name and key hint is tried: nothing signs the lines, so a node could
// otherwise pad a genuine record with a thousand of them and have the payer
// check each, seconds of work in a browser.
func rekorCheckpointSigns(envelope string, key *ecdsa.PublicKey, hint []byte, size int64, root []byte) bool {
	text, sigs, ok := strings.Cut(envelope, "\n\n")
	if !ok {
		return false
	}
	lines := strings.Split(text, "\n")
	if len(lines) < 3 {
		return false
	}
	tree, ok := strings.CutPrefix(lines[0], rekorNoteName+" - ")
	if !ok || tree == "" || strings.Trim(tree, "0123456789") != "" {
		return false
	}
	if lines[1] != strconv.FormatInt(size, 10) || lines[2] != base64.StdEncoding.EncodeToString(root) {
		return false
	}
	sum := sha256.Sum256([]byte(text + "\n"))
	for _, line := range strings.Split(sigs, "\n") {
		b64, ok := strings.CutPrefix(line, "— "+rekorNoteName+" ")
		if !ok {
			continue
		}
		raw, err := base64.StdEncoding.DecodeString(b64)
		if err != nil || len(raw) < 5 || !bytes.Equal(raw[:4], hint) {
			continue
		}
		return ecdsa.VerifyASN1(key, sum[:], raw[4:])
	}
	return false
}

// The record is read through these rather than struct tags because
// encoding/json matches keys case-insensitively and JavaScript does not, and a
// document one SDK accepts and the other refuses splits the payers. A missing
// or wrongly typed value reads as absent.

func decodeRecordJSON(data []byte) (map[string]any, bool) {
	if !utf8.Valid(data) {
		return nil, false
	}
	// UseNumber because JSON.parse accepts a number too large for a float64
	// and Go's decoder otherwise refuses it. No check reads a number.
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var doc map[string]any
	if err := dec.Decode(&doc); err != nil || doc == nil {
		return nil, false
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, false
	}
	return doc, true
}

func recordAt(v any, path ...string) any {
	for _, k := range path {
		m, ok := v.(map[string]any)
		if !ok {
			return nil
		}
		v = m[k]
	}
	return v
}

func recordString(v any, path ...string) string {
	s, _ := recordAt(v, path...).(string)
	return s
}

func recordArray(v any, path ...string) []any {
	a, _ := recordAt(v, path...).([]any)
	return a
}

// recordBytes reads non-empty standard base64.
func recordBytes(v any, path ...string) ([]byte, bool) {
	b, err := base64.StdEncoding.DecodeString(recordString(v, path...))
	return b, err == nil && len(b) > 0
}

// recordInt reads a non-negative int64 in protobuf JSON's string form.
func recordInt(v any, path ...string) (int64, bool) {
	s := recordString(v, path...)
	if !recordIntRE.MatchString(s) {
		return 0, false
	}
	n, err := strconv.ParseInt(s, 10, 64)
	return n, err == nil
}
