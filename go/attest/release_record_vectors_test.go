/*
 * Copyright (c) 2026. TxnLab Inc.
 * SPDX-License-Identifier: Apache-2.0
 */

package attest

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"maps"
	"math/big"
	"net"
	"net/url"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"
)

// Cross-implementation vectors for release records, written to
// testdata/release_record_vectors.json and replayed by
// ts/test/attest-release-record-vectors.test.ts.
//
// Regenerate: cd go && go test ./attest -run TestReleaseRecordVectors -update-release-record
//
// The records are signed by a made-up Sigstore whose keys are derived from
// constants, so every refusal can be reached by changing one thing in a record
// that otherwise verifies. That says nothing about the real Sigstore's format,
// which the two captured_* cases hold: GitHub's own bundle for zs-node v0.45.0,
// a build-provenance statement, judged under the pinned trust. It is refused as
// not ours, and only a record whose log entry, certificate and signature all
// verified gets as far as that refusal.
var updateReleaseRecord = flag.Bool("update-release-record", false,
	"regenerate testdata/release_record_vectors.json")

const (
	releaseRecordVectorsPath = "../../testdata/release_record_vectors.json"
	capturedProvenanceFile   = "attest/zs_node_v0.45.0_provenance.json"
)

type releaseRecordVectors struct {
	Comment string `json:"comment"`
	// Pinned is what each SDK ships: NodeReleasePolicy and the constants
	// beside it. TypeScript compares its own with it.
	Pinned        releasePolicyVector `json:"pinned"`
	PredicateType string              `json:"predicate_type"`
	// MaxBytes is checked per language, by padding the "valid" case with
	// spaces, rather than by a 64 KB case here.
	MaxBytes   int                 `json:"max_bytes"`
	TestPolicy releasePolicyVector `json:"test_policy"`
	Cases      []releaseRecordCase `json:"cases"`
	Tags       []releaseTagVector  `json:"tags"`
	Inclusion  []inclusionVector   `json:"inclusion"`
}

type releasePolicyVector struct {
	FulcioCA      string   `json:"fulcio_ca"`
	RekorKey      string   `json:"rekor_key"`
	Image         string   `json:"image"`
	Repo          string   `json:"repo"`
	RepoID        string   `json:"repo_id"`
	OwnerID       string   `json:"owner_id"`
	Workflow      string   `json:"workflow"`
	Environment   string   `json:"environment"`
	MinVersion    string   `json:"min_version"`
	RevokedImages []string `json:"revoked_images"`
}

type releaseRecordCase struct {
	Name string `json:"name"`
	// Policy is "test", or "pinned" for the captured record.
	Policy string `json:"policy"`
	// PolicyPatch replaces fields of the named policy.
	PolicyPatch map[string]any `json:"policy_patch,omitempty"`
	// Record is the record, or RecordFile names a file under testdata/.
	Record     string `json:"record,omitempty"`
	RecordFile string `json:"record_file,omitempty"`
	ImageRef   string `json:"image_ref"`
	// Code is the refusal, or empty when the record verifies.
	Code      string   `json:"code,omitempty"`
	Tag       string   `json:"tag,omitempty"`
	Skeletons []string `json:"compose_skeletons,omitempty"`
}

type releaseTagVector struct {
	Tag     string `json:"tag"`
	Floor   string `json:"floor"`
	AtLeast bool   `json:"at_least"`
}

// inclusionVector is one audit path over a tree whose leaves are the decimal
// strings "0", "1", …, so the walk is checked at every shape a tree can take
// rather than only at the one the records use.
type inclusionVector struct {
	Index int64    `json:"index"`
	Size  int64    `json:"size"`
	Path  []string `json:"path"`
	Root  string   `json:"root"`
	OK    bool     `json:"ok"`
}

func (v releasePolicyVector) policy() ReleasePolicy {
	return ReleasePolicy{
		Trust:         SigstoreTrust{FulcioCA: mustBase64(v.FulcioCA), RekorKey: mustBase64(v.RekorKey)},
		Image:         v.Image,
		Repo:          v.Repo,
		RepoID:        v.RepoID,
		OwnerID:       v.OwnerID,
		Workflow:      v.Workflow,
		Environment:   v.Environment,
		MinVersion:    v.MinVersion,
		RevokedImages: v.RevokedImages,
	}
}

func policyVector(p ReleasePolicy) releasePolicyVector {
	return releasePolicyVector{
		FulcioCA:      base64.StdEncoding.EncodeToString(p.Trust.FulcioCA),
		RekorKey:      base64.StdEncoding.EncodeToString(p.Trust.RekorKey),
		Image:         p.Image,
		Repo:          p.Repo,
		RepoID:        p.RepoID,
		OwnerID:       p.OwnerID,
		Workflow:      p.Workflow,
		Environment:   p.Environment,
		MinVersion:    p.MinVersion,
		RevokedImages: append([]string{}, p.RevokedImages...),
	}
}

// fakeSigstore signs records the way Sigstore does. Its keys and its signatures
// are deterministic, so regenerating the file changes only what a case changed.
type fakeSigstore struct {
	t        *testing.T
	ca       *x509.Certificate
	caKey    *ecdsa.PrivateKey
	rekorKey *ecdsa.PrivateKey
	rekorDER []byte
}

func fixedKey(t *testing.T, curve elliptic.Curve, seed string) *ecdsa.PrivateKey {
	t.Helper()
	size := (curve.Params().BitSize + 7) / 8
	sum := sha256.Sum256([]byte(seed))
	raw := make([]byte, size)
	copy(raw[size-len(sum):], sum[:])
	raw[size-len(sum)] &= 0x7f // below either curve's order
	key, err := ecdsa.ParseRawPrivateKey(curve, raw)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func newFakeSigstore(t *testing.T, seed string) *fakeSigstore {
	t.Helper()
	s := &fakeSigstore{
		t:        t,
		caKey:    fixedKey(t, elliptic.P384(), seed+" ca"),
		rekorKey: fixedKey(t, elliptic.P256(), seed+" rekor"),
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{Organization: []string{"zs test"}, CommonName: "fake-fulcio"},
		NotBefore:             time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
		NotAfter:              time.Date(2036, 1, 1, 0, 0, 0, 0, time.UTC),
		KeyUsage:              x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning},
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLenZero:        true,
	}
	der, err := x509.CreateCertificate(nil, tmpl, tmpl, s.caKey.Public(), s.caKey)
	if err != nil {
		t.Fatal(err)
	}
	if s.ca, err = x509.ParseCertificate(der); err != nil {
		t.Fatal(err)
	}
	if s.rekorDER, err = x509.MarshalPKIXPublicKey(s.rekorKey.Public()); err != nil {
		t.Fatal(err)
	}
	return s
}

func (s *fakeSigstore) sign(key *ecdsa.PrivateKey, msg []byte) []byte {
	s.t.Helper()
	sum := sha256.Sum256(msg)
	// A nil source makes the signature deterministic (RFC 6979).
	sig, err := key.Sign(nil, sum[:], crypto.SHA256)
	if err != nil {
		s.t.Fatal(err)
	}
	return sig
}

const (
	testRecordDigest   = "1111111111111111111111111111111111111111111111111111111111111111"
	testRecordSkeleton = "2222222222222222222222222222222222222222222222222222222222222222"
	testRecordImage    = "ghcr.io/txnlab/zs-node@sha256:" + testRecordDigest

	measuredRecordDigest   = "abababababababababababababababababababababababababababababababab"
	measuredRecordSkeleton = goSkeletonDigestFixture
	measuredRecordImage    = "ghcr.io/txnlab/zs-node@sha256:" + measuredRecordDigest
)

// recordSpec is everything a case can change. The zero value of each hook
// changes nothing.
type recordSpec struct {
	tag        string
	workflow   string
	exts       map[string]string // Fulcio extension number -> value; "" omits it
	statement  map[string]any
	leafKeySig *ecdsa.PrivateKey // signs the envelope instead of the leaf's key
	leafCurve  elliptic.Curve
	leafPub    crypto.PublicKey         // certified instead of the leaf's key
	payload    func(stmt []byte) []byte // rewrites the statement before it is signed
	issuer     *fakeSigstore            // issues the certificate instead
	log        *fakeSigstore            // logs the entry instead
	loggedAt   time.Time
	template   func(*x509.Certificate)
	body       func(map[string]any)
	treeSize   int64
	entry      func(map[string]any)
	bundle     func(map[string]any)
}

var testLoggedAt = time.Date(2026, 12, 24, 20, 55, 8, 0, time.UTC)

func baseRecordSpec() recordSpec {
	return recordSpec{
		tag:      "v1.2.3",
		workflow: "release-docker.yml",
		exts: map[string]string{
			"8":  githubActionsIssuer,
			"11": "github-hosted",
			"12": "https://github.com/TxnLab/zs-node",
			"15": "1287671151",
			"17": "89664202",
			"23": "trusted-release",
		},
		statement: map[string]any{
			"_type":         inTotoStatementV1,
			"predicateType": ReleaseRecordPredicateType,
			"subject": []any{map[string]any{
				"name":   "ghcr.io/txnlab/zs-node",
				"digest": map[string]any{"sha256": testRecordDigest},
			}},
			"predicate": map[string]any{"compose_skeletons": []any{testRecordSkeleton}},
		},
		loggedAt: testLoggedAt,
		treeSize: 7,
	}
}

func b64(b []byte) string { return base64.StdEncoding.EncodeToString(b) }

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func (s *fakeSigstore) record(spec recordSpec) string {
	t := s.t
	t.Helper()
	issuer, log := s, s
	if spec.issuer != nil {
		issuer = spec.issuer
	}
	if spec.log != nil {
		log = spec.log
	}
	curve := spec.leafCurve
	if curve == nil {
		curve = elliptic.P256()
	}
	leafKey := fixedKey(t, curve, "leaf")

	ref := "refs/tags/" + spec.tag
	san, err := url.Parse("https://github.com/TxnLab/zs-node/.github/workflows/" + spec.workflow + "@" + ref)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		NotBefore:    testLoggedAt.Add(-time.Second),
		NotAfter:     testLoggedAt.Add(10 * time.Minute),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning},
		URIs:         []*url.URL{san},
	}
	if _, set := spec.exts["14"]; !set {
		spec.exts["14"] = ref
	}
	for _, n := range []int{8, 11, 12, 14, 15, 17, 23} {
		v := spec.exts[fmt.Sprint(n)]
		if v == "" {
			continue
		}
		der, err := asn1.MarshalWithParams(v, "utf8")
		if err != nil {
			t.Fatal(err)
		}
		tmpl.ExtraExtensions = append(tmpl.ExtraExtensions, pkix.Extension{Id: fulcioOID(n), Value: der})
	}
	if spec.template != nil {
		spec.template(tmpl)
	}
	leafPub := leafKey.Public()
	if spec.leafPub != nil {
		leafPub = spec.leafPub
	}
	leaf, err := x509.CreateCertificate(nil, tmpl, issuer.ca, leafPub, issuer.caKey)
	if err != nil {
		t.Fatal(err)
	}

	payload := mustJSON(t, spec.statement)
	if spec.payload != nil {
		payload = spec.payload(payload)
	}
	envKey := leafKey
	if spec.leafKeySig != nil {
		envKey = spec.leafKeySig
	}
	sig := s.sign(envKey, dssePAE(dssePayloadTypeInToto, payload))

	payloadSum := sha256.Sum256(payload)
	body := map[string]any{
		"apiVersion": "0.0.1",
		"kind":       "dsse",
		"spec": map[string]any{
			"payloadHash": map[string]any{"algorithm": "sha256", "value": hex.EncodeToString(payloadSum[:])},
			"signatures": []any{map[string]any{
				"signature": b64(sig),
				"verifier":  b64(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf})),
			}},
		},
	}
	if spec.body != nil {
		spec.body(body)
	}
	canonical := mustJSON(t, body)

	index := spec.treeSize - 1
	leaves := make([][]byte, spec.treeSize)
	for i := range leaves {
		leaves[i] = fmt.Append(nil, i)
	}
	leaves[index] = canonical
	root := refTreeHash(leaves)
	var hashes []any
	for _, h := range refAuditPath(int(index), leaves) {
		hashes = append(hashes, b64(h))
	}

	logID := sha256.Sum256(log.rekorDER)
	entry := map[string]any{
		"logIndex":          "4579748426",
		"logId":             map[string]any{"keyId": b64(logID[:])},
		"kindVersion":       map[string]any{"kind": "dsse", "version": "0.0.1"},
		"integratedTime":    fmt.Sprint(spec.loggedAt.Unix()),
		"canonicalizedBody": b64(canonical),
		"inclusionPromise": map[string]any{
			"signedEntryTimestamp": b64(log.sign(log.rekorKey,
				rekorSETPayload(canonical, spec.loggedAt.Unix(), logID[:], 4579748426))),
		},
		"inclusionProof": map[string]any{
			"logIndex":   fmt.Sprint(index),
			"treeSize":   fmt.Sprint(spec.treeSize),
			"rootHash":   b64(root),
			"hashes":     hashes,
			"checkpoint": map[string]any{"envelope": log.checkpoint("rekor.sigstore.dev - 1193050959916656506", spec.treeSize, root)},
		},
	}
	if spec.entry != nil {
		spec.entry(entry)
	}
	bundle := map[string]any{
		"mediaType": sigstoreBundleV03,
		"verificationMaterial": map[string]any{
			"certificate": map[string]any{"rawBytes": b64(leaf)},
			"tlogEntries": []any{entry},
		},
		"dsseEnvelope": map[string]any{
			"payload":     b64(payload),
			"payloadType": dssePayloadTypeInToto,
			"signatures":  []any{map[string]any{"sig": b64(sig)}},
		},
	}
	if spec.bundle != nil {
		spec.bundle(bundle)
	}
	return string(mustJSON(t, bundle))
}

func (s *fakeSigstore) checkpoint(origin string, size int64, root []byte) string {
	text := fmt.Sprintf("%s\n%d\n%s\n", origin, size, b64(root))
	logID := sha256.Sum256(s.rekorDER)
	return text + "\n— rekor.sigstore.dev " + b64(append(logID[:4:4], s.sign(s.rekorKey, []byte(text))...)) + "\n"
}

func fulcioOID(n int) asn1.ObjectIdentifier {
	return asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, n}
}

// refTreeHash and refAuditPath are RFC 6962 §2.1's recursive definitions,
// written apart from the walk they check.
func refTreeHash(leaves [][]byte) []byte {
	if len(leaves) == 1 {
		sum := sha256.Sum256(append([]byte{0}, leaves[0]...))
		return sum[:]
	}
	k := refSplit(len(leaves))
	sum := sha256.Sum256(append(append([]byte{1}, refTreeHash(leaves[:k])...), refTreeHash(leaves[k:])...))
	return sum[:]
}

func refAuditPath(m int, leaves [][]byte) [][]byte {
	if len(leaves) == 1 {
		return nil
	}
	k := refSplit(len(leaves))
	if m < k {
		return append(refAuditPath(m, leaves[:k]), refTreeHash(leaves[k:]))
	}
	return append(refAuditPath(m-k, leaves[k:]), refTreeHash(leaves[:k]))
}

func refSplit(n int) int {
	k := 1
	for k*2 < n {
		k *= 2
	}
	return k
}

// objAt walks a decoded JSON object to the object at path.
func objAt(m map[string]any, path ...string) map[string]any {
	for _, k := range path {
		m = m[k].(map[string]any)
	}
	return m
}

func buildReleaseRecordVectors(t *testing.T) releaseRecordVectors {
	t.Helper()
	real, other := newFakeSigstore(t, "real"), newFakeSigstore(t, "other")
	policy := NodeReleasePolicy()
	policy.Trust = SigstoreTrust{FulcioCA: real.ca.Raw, RekorKey: real.rekorDER}
	policy.MinVersion = "v1.0.0"
	policy.RevokedImages = []string{"sha256:" + strings.Repeat("9", 64)}

	out := releaseRecordVectors{
		Comment: "Release records (attest.VerifyReleaseRecord). Generated by go/attest/release_record_vectors_test.go; " +
			"every test record is signed by a made-up Sigstore.",
		Pinned:        policyVector(NodeReleasePolicy()),
		PredicateType: ReleaseRecordPredicateType,
		MaxBytes:      ReleaseRecordMaxBytes,
		TestPolicy:    policyVector(policy),
	}

	add := func(name string, code ReleaseRecordCode, edit func(*recordSpec)) *releaseRecordCase {
		spec := baseRecordSpec()
		if edit != nil {
			edit(&spec)
		}
		c := releaseRecordCase{Name: name, Policy: "test", Record: real.record(spec), ImageRef: testRecordImage, Code: string(code)}
		if code == "" {
			c.Tag, c.Skeletons = spec.tag, []string{testRecordSkeleton}
		}
		out.Cases = append(out.Cases, c)
		return &out.Cases[len(out.Cases)-1]
	}
	raw := func(name string, code ReleaseRecordCode, record string) {
		out.Cases = append(out.Cases, releaseRecordCase{Name: name, Policy: "test", Record: record, ImageRef: testRecordImage, Code: string(code)})
	}
	statement := func(edit func(map[string]any)) func(*recordSpec) {
		return func(s *recordSpec) { edit(s.statement) }
	}
	entry := func(edit func(map[string]any)) func(*recordSpec) {
		return func(s *recordSpec) { s.entry = edit }
	}
	bundle := func(edit func(map[string]any)) func(*recordSpec) {
		return func(s *recordSpec) { s.bundle = edit }
	}
	ext := func(n, v string) func(*recordSpec) {
		return func(s *recordSpec) { s.exts[n] = v }
	}

	add("valid", "", nil)
	add("valid_two_skeletons", "", statement(func(m map[string]any) {
		m["predicate"] = map[string]any{"compose_skeletons": []any{testRecordSkeleton, strings.Repeat("3", 64)}}
	})).Skeletons = []string{testRecordSkeleton, strings.Repeat("3", 64)}
	add("valid_in_a_one_entry_log", "", func(s *recordSpec) { s.treeSize = 1 })
	add("valid_beside_an_entry_from_another_log", "", bundle(func(m map[string]any) {
		vm := objAt(m, "verificationMaterial")
		foreign := map[string]any{"logId": map[string]any{"keyId": b64([]byte("another log"))}}
		vm["tlogEntries"] = append([]any{foreign}, vm["tlogEntries"].([]any)...)
	}))
	add("valid_before_a_broken_entry_from_the_log", "", bundle(func(m map[string]any) {
		vm := objAt(m, "verificationMaterial")
		entries := vm["tlogEntries"].([]any)
		vm["tlogEntries"] = append(entries, map[string]any{"logId": entries[0].(map[string]any)["logId"]})
	}))
	add("valid_at_the_minimum_version", "", nil).PolicyPatch = map[string]any{"min_version": "v1.2.3"}
	add("valid_with_unknown_fields", "", bundle(func(m map[string]any) { m["future"] = map[string]any{"x": 1} }))
	// Go's decoder refuses 1e999 as a float64, and JSON.parse reads Infinity.
	huge := add("valid_with_a_number_too_large_for_a_float", "", nil)
	huge.Record = strings.Replace(huge.Record, "{", `{"future":1e999,`, 1)
	// Go's base64 decoder skips CR and LF.
	add("valid_with_line_breaks_in_base64", "", bundle(func(m map[string]any) {
		c := objAt(m, "verificationMaterial", "certificate")
		c["rawBytes"] = c["rawBytes"].(string)[:64] + "\r\n" + c["rawBytes"].(string)[64:]
	}))

	// record_malformed
	raw("empty_object", RecordMalformed, "{}")
	raw("empty_string", RecordMalformed, "")
	raw("not_json", RecordMalformed, "not json")
	raw("json_null", RecordMalformed, "null")
	raw("json_array", RecordMalformed, "[]")
	raw("trailing_data", RecordMalformed, out.Cases[0].Record+"{}")
	raw("nested_past_gos_depth_limit", RecordMalformed, strings.Replace(out.Cases[0].Record, "{",
		`{"future":`+strings.Repeat("[", 10001)+strings.Repeat("]", 10001)+",", 1))
	add("older_bundle_version", RecordMalformed, bundle(func(m map[string]any) {
		m["mediaType"] = "application/vnd.dev.sigstore.bundle+json;version=0.2"
	}))
	add("key_in_another_case", RecordMalformed, bundle(func(m map[string]any) {
		m["MediaType"] = m["mediaType"]
		delete(m, "mediaType")
	}))
	add("another_payload_type", RecordMalformed, bundle(func(m map[string]any) {
		objAt(m, "dsseEnvelope")["payloadType"] = "text/plain"
	}))
	add("payload_is_not_base64", RecordMalformed, bundle(func(m map[string]any) {
		objAt(m, "dsseEnvelope")["payload"] = "%%%"
	}))
	add("no_signature", RecordMalformed, bundle(func(m map[string]any) {
		objAt(m, "dsseEnvelope")["signatures"] = []any{}
	}))
	add("two_signatures", RecordMalformed, bundle(func(m map[string]any) {
		env := objAt(m, "dsseEnvelope")
		sigs := env["signatures"].([]any)
		env["signatures"] = append(sigs, sigs[0])
	}))
	add("no_certificate", RecordMalformed, bundle(func(m map[string]any) {
		delete(objAt(m, "verificationMaterial"), "certificate")
	}))
	add("certificate_is_not_der", RecordMalformed, bundle(func(m map[string]any) {
		objAt(m, "verificationMaterial", "certificate")["rawBytes"] = b64([]byte("not a certificate"))
	}))
	add("certificate_with_a_repeated_extension", RecordMalformed, func(s *recordSpec) {
		s.template = func(c *x509.Certificate) {
			c.ExtraExtensions = append(c.ExtraExtensions, c.ExtraExtensions[len(c.ExtraExtensions)-1])
		}
	})

	// log_entry_invalid
	add("no_log_entry", RecordLogEntryInvalid, bundle(func(m map[string]any) {
		objAt(m, "verificationMaterial")["tlogEntries"] = []any{}
	}))
	add("logged_in_another_log", RecordLogEntryInvalid, func(s *recordSpec) { s.log = other })
	add("log_entry_claims_the_pinned_log", RecordLogEntryInvalid, func(s *recordSpec) {
		s.log = other
		id := sha256.Sum256(real.rekorDER)
		s.entry = func(m map[string]any) { objAt(m, "logId")["keyId"] = b64(id[:]) }
	})
	add("log_entry_of_another_kind", RecordLogEntryInvalid, entry(func(m map[string]any) {
		objAt(m, "kindVersion")["kind"] = "intoto"
	}))
	add("log_entry_of_another_version", RecordLogEntryInvalid, entry(func(m map[string]any) {
		objAt(m, "kindVersion")["version"] = "0.0.2"
	}))
	add("logged_time_moved", RecordLogEntryInvalid, entry(func(m map[string]any) {
		m["integratedTime"] = fmt.Sprint(testLoggedAt.Unix() + 1)
	}))
	add("logged_time_is_a_number", RecordLogEntryInvalid, entry(func(m map[string]any) {
		m["integratedTime"] = testLoggedAt.Unix()
	}))
	add("log_index_moved", RecordLogEntryInvalid, entry(func(m map[string]any) { m["logIndex"] = "1" }))
	add("log_index_with_a_leading_zero", RecordLogEntryInvalid, entry(func(m map[string]any) { m["logIndex"] = "04579748426" }))
	add("no_inclusion_promise", RecordLogEntryInvalid, entry(func(m map[string]any) { delete(m, "inclusionPromise") }))
	add("no_inclusion_proof", RecordLogEntryInvalid, entry(func(m map[string]any) { delete(m, "inclusionProof") }))
	add("inclusion_proof_is_short", RecordLogEntryInvalid, entry(func(m map[string]any) {
		p := objAt(m, "inclusionProof")
		p["hashes"] = p["hashes"].([]any)[1:]
	}))
	add("inclusion_proof_index_past_the_tree", RecordLogEntryInvalid, entry(func(m map[string]any) {
		objAt(m, "inclusionProof")["logIndex"] = "7"
	}))
	add("checkpoint_missing", RecordLogEntryInvalid, entry(func(m map[string]any) {
		delete(objAt(m, "inclusionProof"), "checkpoint")
	}))
	checkpoint := func(edit func(envelope string, root []byte) string) func(*recordSpec) {
		return entry(func(m map[string]any) {
			p := objAt(m, "inclusionProof")
			cp := objAt(p, "checkpoint")
			cp["envelope"] = edit(cp["envelope"].(string), mustBase64(p["rootHash"].(string)))
		})
	}
	const origin = "rekor.sigstore.dev - 1193050959916656506"
	add("checkpoint_signed_by_another_log", RecordLogEntryInvalid, checkpoint(func(_ string, root []byte) string {
		return other.checkpoint(origin, 7, root)
	}))
	add("checkpoint_for_another_size", RecordLogEntryInvalid, checkpoint(func(_ string, root []byte) string {
		return real.checkpoint(origin, 8, root)
	}))
	add("checkpoint_for_another_root", RecordLogEntryInvalid, checkpoint(func(_ string, root []byte) string {
		return real.checkpoint(origin, 7, make([]byte, len(root)))
	}))
	add("checkpoint_of_another_origin", RecordLogEntryInvalid, checkpoint(func(_ string, root []byte) string {
		return real.checkpoint("log.example.com - 1", 7, root)
	}))
	add("checkpoint_origin_without_a_tree", RecordLogEntryInvalid, checkpoint(func(_ string, root []byte) string {
		return real.checkpoint("rekor.sigstore.dev - ", 7, root)
	}))
	add("checkpoint_origin_tree_is_not_a_number", RecordLogEntryInvalid, checkpoint(func(_ string, root []byte) string {
		return real.checkpoint("rekor.sigstore.dev - 12x4", 7, root)
	}))
	add("checkpoint_of_one_line", RecordLogEntryInvalid, checkpoint(func(string, []byte) string { return origin + "\n\nx" }))
	add("checkpoint_of_two_lines", RecordLogEntryInvalid, checkpoint(func(string, []byte) string { return origin + "\n7\n\nx" }))
	// Signature lines are not themselves signed, so anyone can add one.
	before := func(line string) func(*recordSpec) {
		return checkpoint(func(envelope string, _ []byte) string {
			return strings.Replace(envelope, "\n\n", "\n\n"+line+"\n", 1)
		})
	}
	realID := sha256.Sum256(real.rekorDER)
	add("valid_beside_a_witness_signature", "", before("— witness.example.com "+b64([]byte("a witness's signature"))))
	add("valid_beside_another_key_of_the_log", "", before("— rekor.sigstore.dev "+b64([]byte("another key's signature"))))
	add("checkpoint_with_a_bad_signature_first", RecordLogEntryInvalid,
		before("— rekor.sigstore.dev "+b64(append(realID[:4:4], real.sign(real.rekorKey, []byte("another text"))...))))
	add("checkpoint_text_edited", RecordLogEntryInvalid, checkpoint(func(envelope string, _ []byte) string {
		return strings.Replace(envelope, "656506\n", "656507\n", 1)
	}))
	body := func(edit func(map[string]any)) func(*recordSpec) {
		return func(s *recordSpec) { s.body = edit }
	}
	add("entry_for_another_statement", RecordLogEntryInvalid, body(func(m map[string]any) {
		objAt(m, "spec", "payloadHash")["value"] = strings.Repeat("0", 64)
	}))
	add("entry_hashed_another_way", RecordLogEntryInvalid, body(func(m map[string]any) {
		objAt(m, "spec", "payloadHash")["algorithm"] = "sha512"
	}))
	add("entry_for_another_signature", RecordLogEntryInvalid, body(func(m map[string]any) {
		objAt(m, "spec")["signatures"].([]any)[0].(map[string]any)["signature"] = b64([]byte("another"))
	}))
	add("entry_for_another_certificate", RecordLogEntryInvalid, body(func(m map[string]any) {
		objAt(m, "spec")["signatures"].([]any)[0].(map[string]any)["verifier"] =
			b64(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: real.ca.Raw}))
	}))
	add("entry_with_no_signature", RecordLogEntryInvalid, body(func(m map[string]any) {
		objAt(m, "spec")["signatures"] = []any{}
	}))
	add("entry_with_two_signatures", RecordLogEntryInvalid, body(func(m map[string]any) {
		sigs := objAt(m, "spec")["signatures"].([]any)
		objAt(m, "spec")["signatures"] = append(sigs, sigs[0])
	}))
	add("entry_body_of_another_kind", RecordLogEntryInvalid, body(func(m map[string]any) { m["kind"] = "intoto" }))
	add("entry_body_of_another_version", RecordLogEntryInvalid, body(func(m map[string]any) { m["apiVersion"] = "0.0.2" }))

	// certificate_untrusted
	add("certificate_from_another_ca", RecordCertificateUntrusted, func(s *recordSpec) { s.issuer = other })
	add("certificate_signed_with_sha256", RecordCertificateUntrusted, func(s *recordSpec) {
		s.template = func(c *x509.Certificate) { c.SignatureAlgorithm = x509.ECDSAWithSHA256 }
	})
	add("logged_before_the_certificate", RecordCertificateUntrusted, func(s *recordSpec) { s.loggedAt = testLoggedAt.Add(-2 * time.Second) })
	add("logged_as_the_certificate_begins", "", func(s *recordSpec) { s.loggedAt = testLoggedAt.Add(-time.Second) })
	add("logged_as_the_certificate_ends", "", func(s *recordSpec) { s.loggedAt = testLoggedAt.Add(10 * time.Minute) })
	add("logged_after_the_certificate", RecordCertificateUntrusted, func(s *recordSpec) { s.loggedAt = testLoggedAt.Add(10*time.Minute + time.Second) })
	add("logged_after_the_ca", RecordCertificateUntrusted, func(s *recordSpec) {
		s.loggedAt = time.Date(2036, 1, 1, 0, 0, 1, 0, time.UTC)
		s.template = func(c *x509.Certificate) { c.NotAfter = time.Date(2037, 1, 1, 0, 0, 0, 0, time.UTC) }
	})
	add("certificate_not_for_code_signing", RecordCertificateUntrusted, func(s *recordSpec) {
		s.template = func(c *x509.Certificate) { c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth} }
	})
	add("certificate_that_names_no_usage", RecordCertificateUntrusted, func(s *recordSpec) {
		s.template = func(c *x509.Certificate) { c.ExtKeyUsage = nil }
	})
	add("certificate_for_any_usage", RecordCertificateUntrusted, func(s *recordSpec) {
		s.template = func(c *x509.Certificate) { c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageAny} }
	})
	add("certificate_for_a_key_that_is_not_ecdsa", RecordCertificateUntrusted, func(s *recordSpec) {
		s.leafPub = ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize)).Public()
	})
	add("certificate_with_an_unknown_critical_extension", RecordCertificateUntrusted, func(s *recordSpec) {
		s.template = func(c *x509.Certificate) {
			c.ExtraExtensions = append(c.ExtraExtensions, pkix.Extension{Id: fulcioOID(99), Critical: true, Value: []byte{5, 0}})
		}
	})
	add("certificate_key_on_another_curve", RecordCertificateUntrusted, func(s *recordSpec) { s.leafCurve = elliptic.P384() })

	// signature_invalid
	add("signed_by_another_key", RecordSignatureInvalid, func(s *recordSpec) {
		s.leafKeySig = fixedKey(t, elliptic.P256(), "not the leaf")
	})

	// signer_mismatch
	add("signed_by_another_workflow", RecordSignerMismatch, func(s *recordSpec) { s.workflow = "main-image.yml" })
	add("signed_on_a_branch", RecordSignerMismatch, ext("14", "refs/heads/main"))
	add("signed_at_a_ref_the_identity_does_not_name", RecordSignerMismatch, ext("14", "refs/tags/v9.9.9"))
	add("signed_at_an_empty_tag", RecordSignerMismatch, ext("14", "refs/tags/"))
	add("no_source_ref", RecordSignerMismatch, ext("14", ""))
	// Our workflow, called by someone else's repository: the identity is ours
	// and the source is theirs.
	add("our_workflow_run_by_another_repository", RecordSignerMismatch, ext("12", "https://github.com/someone/else"))
	add("repository_in_another_case", RecordSignerMismatch, ext("12", "https://github.com/txnlab/zs-node"))
	add("repository_recreated_under_our_name", RecordSignerMismatch, ext("15", "1"))
	add("owner_recreated_under_our_name", RecordSignerMismatch, ext("17", "1"))
	add("another_oidc_issuer", RecordSignerMismatch, ext("8", "https://gitlab.com"))
	add("self_hosted_runner", RecordSignerMismatch, ext("11", "self-hosted"))
	add("another_environment", RecordSignerMismatch, ext("23", "release"))
	add("no_environment", RecordSignerMismatch, ext("23", ""))
	environment := func(der []byte) func(*recordSpec) {
		return func(s *recordSpec) {
			s.template = func(c *x509.Certificate) { c.ExtraExtensions[len(c.ExtraExtensions)-1].Value = der }
		}
	}
	derString := func(tag byte, s string) []byte { return append([]byte{tag, byte(len(s))}, s...) }
	const utf8Tag, printableTag, constructed = 0x0c, 0x13, 0x20
	add("environment_is_not_a_utf8_string", RecordSignerMismatch, environment(derString(printableTag, "trusted-release")))
	add("environment_is_a_constructed_string", RecordSignerMismatch, environment(derString(utf8Tag|constructed, "trusted-release")))
	add("environment_with_trailing_bytes", RecordSignerMismatch, environment(append(derString(utf8Tag, "trusted-release"), 0)))
	add("environment_with_an_invalid_character", RecordSignerMismatch, environment(derString(utf8Tag, "trusted-release\xff")))
	add("two_identities", RecordSignerMismatch, func(s *recordSpec) {
		s.template = func(c *x509.Certificate) { c.URIs = append(c.URIs, c.URIs[0]) }
	})
	add("an_email_beside_the_identity", RecordSignerMismatch, func(s *recordSpec) {
		s.template = func(c *x509.Certificate) { c.EmailAddresses = []string{"a@example.com"} }
	})
	add("a_dns_name_beside_the_identity", RecordSignerMismatch, func(s *recordSpec) {
		s.template = func(c *x509.Certificate) { c.DNSNames = []string{"example.com"} }
	})
	add("an_address_beside_the_identity", RecordSignerMismatch, func(s *recordSpec) {
		s.template = func(c *x509.Certificate) { c.IPAddresses = []net.IP{net.IPv4(192, 0, 2, 1)} }
	})
	// A kind of name x509.Certificate has no field for.
	add("a_registered_id_beside_the_identity", RecordSignerMismatch, func(s *recordSpec) {
		s.template = func(c *x509.Certificate) {
			san, err := asn1.Marshal([]asn1.RawValue{
				{Class: asn1.ClassContextSpecific, Tag: sanTagURI, Bytes: []byte(c.URIs[0].String())},
				{Class: asn1.ClassContextSpecific, Tag: 8, Bytes: []byte{0x2a, 0x03}},
			})
			if err != nil {
				t.Fatal(err)
			}
			c.ExtraExtensions = append(c.ExtraExtensions, pkix.Extension{Id: oidSubjectAltName, Critical: true, Value: san})
		}
	})
	for _, f := range []string{"workflow", "repo", "repo_id", "owner_id", "environment"} {
		add("policy_without_"+f, RecordSignerMismatch, nil).PolicyPatch = map[string]any{f: ""}
	}
	// An unset pin must not match a certificate that also leaves the field out.
	add("policy_and_certificate_without_environment", RecordSignerMismatch, ext("23", "")).PolicyPatch = map[string]any{"environment": ""}

	// version_refused
	tag := func(v string) func(*recordSpec) { return func(s *recordSpec) { s.tag = v } }
	add("prerelease_tag", RecordVersionRefused, tag("v1.2.3-rc.1"))
	add("tag_below_the_minimum", RecordVersionRefused, tag("v0.9.9"))
	add("tag_with_no_patch", RecordVersionRefused, tag("v1.2"))
	add("policy_without_a_minimum", RecordVersionRefused, nil).PolicyPatch = map[string]any{"min_version": ""}

	// statement_mismatch
	add("build_provenance_statement", RecordStatementMismatch, statement(func(m map[string]any) {
		m["predicateType"] = "https://slsa.dev/provenance/v1"
	}))
	add("another_statement_type", RecordStatementMismatch, statement(func(m map[string]any) {
		m["_type"] = "https://in-toto.io/Statement/v0.1"
	}))
	add("statement_with_a_byte_order_mark", RecordStatementMismatch, func(s *recordSpec) {
		s.payload = func(stmt []byte) []byte { return append([]byte("\xef\xbb\xbf"), stmt...) }
	})
	add("statement_that_is_not_utf8", RecordStatementMismatch, func(s *recordSpec) {
		s.payload = func(stmt []byte) []byte { return append([]byte("{\"future\":\"\xff\","), stmt[1:]...) }
	})
	add("record_for_another_image", RecordStatementMismatch, nil).ImageRef = "ghcr.io/txnlab/zs-node@sha256:" + strings.Repeat("4", 64)
	add("record_for_another_repository", RecordStatementMismatch, statement(func(m map[string]any) {
		m["subject"].([]any)[0].(map[string]any)["name"] = "ghcr.io/txnlab/zs-proxy"
	})).ImageRef = "ghcr.io/txnlab/zs-proxy@sha256:" + testRecordDigest
	add("image_served_from_another_registry", RecordStatementMismatch, nil).ImageRef = "example.com/zs-node@sha256:" + testRecordDigest
	add("image_with_no_digest", RecordStatementMismatch, nil).ImageRef = "ghcr.io/txnlab/zs-node:v1.2.3"
	add("policy_without_an_image", RecordStatementMismatch, nil).PolicyPatch = map[string]any{"image": ""}
	add("two_subjects", RecordStatementMismatch, statement(func(m map[string]any) {
		m["subject"] = append(m["subject"].([]any), m["subject"].([]any)[0])
	}))
	add("no_subject", RecordStatementMismatch, statement(func(m map[string]any) { delete(m, "subject") }))
	add("no_skeletons", RecordStatementMismatch, statement(func(m map[string]any) { delete(m, "predicate") }))
	add("empty_skeletons", RecordStatementMismatch, statement(func(m map[string]any) {
		m["predicate"] = map[string]any{"compose_skeletons": []any{}}
	}))
	add("skeleton_in_upper_case", RecordStatementMismatch, statement(func(m map[string]any) {
		m["predicate"] = map[string]any{"compose_skeletons": []any{strings.Repeat("A", 64)}}
	}))
	add("skeleton_is_a_number", RecordStatementMismatch, statement(func(m map[string]any) {
		m["predicate"] = map[string]any{"compose_skeletons": []any{testRecordSkeleton, 5}}
	}))
	skeletons := func(n int) []any {
		var s []any
		for i := range n {
			s = append(s, fmt.Sprintf("%064x", i+1))
		}
		return s
	}
	most := add("sixteen_skeletons", "", statement(func(m map[string]any) {
		m["predicate"] = map[string]any{"compose_skeletons": skeletons(16)}
	}))
	most.Skeletons = nil
	for _, s := range skeletons(16) {
		most.Skeletons = append(most.Skeletons, s.(string))
	}
	add("seventeen_skeletons", RecordStatementMismatch, statement(func(m map[string]any) {
		m["predicate"] = map[string]any{"compose_skeletons": skeletons(17)}
	}))

	// image_revoked
	add("revoked_image", RecordImageRevoked, nil).PolicyPatch = map[string]any{"revoked_images": []any{"sha256:" + testRecordDigest}}
	add("revoked_image_with_a_stray_space", RecordImageRevoked, nil).PolicyPatch = map[string]any{"revoked_images": []any{"sha256:" + testRecordDigest + " "}}
	// Only ASCII space is trimmed. JavaScript's own trim takes this one too.
	add("revoked_digest_followed_by_a_no_break_space", "", nil).PolicyPatch = map[string]any{"revoked_images": []any{"sha256:" + testRecordDigest + "\u00a0"}}

	// Records for the workload zs/tee's verdict vectors measure, which name
	// them by these cases. TestVerdictVectors fails if the skeleton moves.
	measured := func(skeleton string, exts map[string]string) func(*recordSpec) {
		return func(s *recordSpec) {
			s.statement["subject"].([]any)[0].(map[string]any)["digest"] = map[string]any{"sha256": measuredRecordDigest}
			s.statement["predicate"] = map[string]any{"compose_skeletons": []any{skeleton}}
			maps.Copy(s.exts, exts)
		}
	}
	m := add("measured_workload", "", measured(measuredRecordSkeleton, nil))
	m.ImageRef, m.Skeletons = measuredRecordImage, []string{measuredRecordSkeleton}
	add("measured_workload_signed_without_approval", RecordSignerMismatch,
		measured(measuredRecordSkeleton, map[string]string{"23": ""})).ImageRef = measuredRecordImage
	add("measured_workload_with_another_skeleton", "", measured(testRecordSkeleton, nil)).ImageRef = measuredRecordImage

	const v0450 = "ghcr.io/txnlab/zs-node@sha256:6207f731b53ad392df3a189ae9176df35cca5a54a6d194cf5fa8ace2ca8ca773"
	out.Cases = append(out.Cases,
		releaseRecordCase{Name: "captured_provenance_is_not_a_release_record", Policy: "pinned",
			RecordFile: capturedProvenanceFile, ImageRef: v0450, Code: string(RecordSignerMismatch)},
		releaseRecordCase{Name: "captured_provenance_under_another_sigstore", Policy: "test",
			RecordFile: capturedProvenanceFile, ImageRef: v0450, Code: string(RecordLogEntryInvalid)},
	)

	for _, v := range []releaseTagVector{
		{"v1.2.3", "v1.2.3", true}, {"v1.2.4", "v1.2.3", true}, {"v1.2.2", "v1.2.3", false},
		{"v1.10.0", "v1.9.9", true}, {"v1.9.9", "v1.10.0", false},
		{"v2.0.0", "v1.99.99", true}, {"v0.99.99", "v1.0.0", false},
		{"v1.2.3-rc.1", "v1.0.0", false}, {"v1.2.3+build", "v1.0.0", false}, {"1.2.3", "v1.0.0", false},
		{"v01.2.3", "v1.0.0", false}, {"v1.2.3\n", "v1.0.0", false}, {"", "v1.0.0", false},
		{"v1.2.3", "", false}, {"v1.2.3", "v1.0", false},
		{"v999999.0.0", "v1.0.0", true}, {"v1000000.0.0", "v1.0.0", false},
	} {
		out.Tags = append(out.Tags, v)
	}

	for size := 1; size <= 9; size++ {
		leaves := make([][]byte, size)
		for i := range leaves {
			leaves[i] = fmt.Append(nil, i)
		}
		root := hex.EncodeToString(refTreeHash(leaves))
		for i := range size {
			path := []string{}
			for _, h := range refAuditPath(i, leaves) {
				path = append(path, hex.EncodeToString(h))
			}
			v := inclusionVector{Index: int64(i), Size: int64(size), Path: path, Root: root, OK: true}
			out.Inclusion = append(out.Inclusion, v)
			longer := v
			longer.Path, longer.OK = append(append([]string{}, path...), root), false
			out.Inclusion = append(out.Inclusion, longer)
			if len(path) > 0 {
				shorter := v
				shorter.Path, shorter.OK = path[:len(path)-1], false
				out.Inclusion = append(out.Inclusion, shorter)
			}
		}
	}
	return out
}

func TestReleaseRecordVectors(t *testing.T) {
	want := buildReleaseRecordVectors(t)
	data, err := json.MarshalIndent(want, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	data = append(data, '\n')
	if *updateReleaseRecord {
		if err := os.WriteFile(releaseRecordVectorsPath, data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	got, err := os.ReadFile(releaseRecordVectorsPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(data) {
		t.Fatal("testdata/release_record_vectors.json is stale; regenerate with -update-release-record")
	}

	reached := map[string]bool{}
	for _, c := range want.Cases {
		reached[c.Code] = true
		t.Run(c.Name, func(t *testing.T) {
			release, err := VerifyReleaseRecord(c.load(t), c.ImageRef, c.policy(t, want))
			c.check(t, release, err)
		})
	}
	for _, code := range []ReleaseRecordCode{"", RecordMalformed, RecordLogEntryInvalid, RecordCertificateUntrusted,
		RecordSignatureInvalid, RecordSignerMismatch, RecordVersionRefused, RecordStatementMismatch, RecordImageRevoked} {
		if !reached[string(code)] {
			t.Errorf("no case reaches code %q", code)
		}
	}
	for _, v := range want.Tags {
		if got := releaseTagAtLeast(v.Tag, v.Floor); got != v.AtLeast {
			t.Errorf("releaseTagAtLeast(%q, %q) = %t, want %t", v.Tag, v.Floor, got, v.AtLeast)
		}
	}
	for _, v := range want.Inclusion {
		var path [][]byte
		for _, h := range v.Path {
			path = append(path, mustHex(t, h))
		}
		if got := merkleIncludes(v.Index, v.Size, fmt.Append(nil, v.Index), path, mustHex(t, v.Root)); got != v.OK {
			t.Errorf("merkleIncludes(%d of %d, %d hashes) = %t, want %t", v.Index, v.Size, len(path), got, v.OK)
		}
	}
}

func (c releaseRecordCase) load(t *testing.T) string {
	t.Helper()
	if c.RecordFile == "" {
		return c.Record
	}
	b, err := os.ReadFile("../../testdata/" + c.RecordFile)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func (c releaseRecordCase) policy(t *testing.T, f releaseRecordVectors) ReleasePolicy {
	t.Helper()
	v := f.TestPolicy
	if c.Policy == "pinned" {
		v = f.Pinned
	}
	if c.PolicyPatch != nil {
		if err := json.Unmarshal(mustJSON(t, c.PolicyPatch), &v); err != nil {
			t.Fatal(err)
		}
	}
	return v.policy()
}

func (c releaseRecordCase) check(t *testing.T, got NodeRelease, err error) {
	t.Helper()
	if c.Code != "" {
		var re *ReleaseRecordError
		if !errors.As(err, &re) || string(re.Code) != c.Code {
			t.Fatalf("got %v, want a refusal with code %s", err, c.Code)
		}
		if !reflect.DeepEqual(got, NodeRelease{}) {
			t.Fatalf("a refusal returned %+v", got)
		}
		return
	}
	if err != nil {
		t.Fatal(err)
	}
	if want := (NodeRelease{Tag: c.Tag, Image: c.ImageRef, ComposeSkeletons: c.Skeletons}); !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v, want %+v", got, want)
	}
}

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestReleaseRecord_SizeCap(t *testing.T) {
	f := buildReleaseRecordVectors(t)
	record := f.Cases[0].Record
	pad := strings.Repeat(" ", ReleaseRecordMaxBytes-len(record))
	if _, err := VerifyReleaseRecord(record+pad, testRecordImage, f.TestPolicy.policy()); err != nil {
		t.Errorf("a record of exactly the cap: %v", err)
	}
	_, err := VerifyReleaseRecord(record+pad+" ", testRecordImage, f.TestPolicy.policy())
	var re *ReleaseRecordError
	if !errors.As(err, &re) || re.Code != RecordMalformed {
		t.Errorf("a record one byte over the cap: %v", err)
	}
}

// The values a refusal quotes are the node's, and every caller logs it.
func TestReleaseRecord_RefusalTextIsBounded(t *testing.T) {
	record := string(mustJSON(t, map[string]any{"mediaType": strings.Repeat("a\nb", 10_000)}))
	_, err := VerifyReleaseRecord(record, testRecordImage, NodeReleasePolicy())
	if err == nil || len(err.Error()) > 400 || strings.Contains(err.Error(), "\n") {
		t.Errorf("refusal of %d bytes: %.500v", len(fmt.Sprint(err)), err)
	}
	// Else the record was refused for something that quotes nothing.
	if err != nil && !strings.Contains(err.Error(), "media type") {
		t.Errorf("refused for another reason: %v", err)
	}
}

func TestAdmitRelease(t *testing.T) {
	f := buildReleaseRecordVectors(t)
	releases := f.TestPolicy.policy()
	record := func(name string) string {
		for _, c := range f.Cases {
			if c.Name == name {
				return c.Record
			}
		}
		t.Fatalf("no case %q", name)
		return ""
	}
	doc := string(mustJSON(t, map[string]any{"docker_compose_file": realisticCompose(measuredRecordImage, "        zs: {}\n")}))

	// Spare capacity, so an append that didn't clone would write into it.
	images := append(make([]string, 0, 8), "listed-image")
	skeletons := append(make([]string, 0, 8), "listed-skeleton")
	base := ComposePolicy{
		EnforceComposeSkeleton:  true,
		TrustedNodeImages:       images,
		TrustedComposeSkeletons: skeletons,
		KeyProviderIDs:          []string{"a-kms"},
	}
	admitted := base
	admitted.TrustedNodeImages = []string{"listed-image", measuredRecordImage}
	admitted.TrustedComposeSkeletons = []string{"listed-skeleton", measuredRecordSkeleton}
	listed := base
	listed.TrustedNodeImages = []string{measuredRecordImage}
	off := base
	off.EnforceComposeSkeleton = false

	good, unapproved := record("measured_workload"), record("measured_workload_signed_without_approval")
	for _, tc := range []struct {
		name         string
		policy       ComposePolicy
		doc          string
		measurements map[string]string
		record       string
		want         ComposePolicy
		code         ReleaseRecordCode
	}{
		{"an unlisted release", base, doc, sealed(doc), good, admitted, ""},
		{"no record", base, doc, sealed(doc), "", base, ""},
		{"a refused record", base, doc, sealed(doc), unapproved, base, RecordSignerMismatch},
		{"a listed release beside a refused record", listed, doc, sealed(doc), unapproved, listed, ""},
		{"no release match", off, doc, sealed(doc), good, off, ""},
		// Refused by VerifyAppCompose, which says why; the record isn't read.
		{"a document the quote didn't measure", base, doc, sealed(doc + " "), unapproved, base, ""},
		{"a document that isn't JSON", base, "x", sealed("x"), unapproved, base, ""},
		{"a compose with no image", base, "{}", sealed("{}"), unapproved, base, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := tc.policy.AdmitRelease(tc.doc, tc.measurements, tc.record, releases)
			var re *ReleaseRecordError
			if errors.As(err, &re) != (tc.code != "") || (re != nil && re.Code != tc.code) || (err != nil && re == nil) {
				t.Errorf("error %v, want code %q", err, tc.code)
			}
			if !reflect.DeepEqual(got, tc.want) {
				t.Errorf("policy %+v, want %+v", got, tc.want)
			}
		})
	}
	if images[:2][1] != "" || skeletons[:2][1] != "" {
		t.Errorf("the caller's lists were written to: %q, %q", images[:2], skeletons[:2])
	}
}

// The pinned Sigstore values are literals in both languages. These are the
// fingerprints of the ones in Sigstore's trusted_root.json, so a rotation is a
// reviewed change to this test as well as to the constants.
func TestPublicGoodSigstore_Pinned(t *testing.T) {
	trust := PublicGoodSigstore()
	ca, err := x509.ParseCertificate(trust.FulcioCA)
	if err != nil {
		t.Fatal(err)
	}
	if ca.Subject.CommonName != "sigstore-intermediate" || ca.Issuer.CommonName != "sigstore" {
		t.Errorf("CA is %s, issued by %s", ca.Subject, ca.Issuer)
	}
	if got := fmt.Sprintf("%x", ca.SubjectKeyId); got != "dfd3e9cf56241196f9a8d8e92855a2c62e18643f" {
		t.Errorf("CA key id %s", got)
	}
	if got := fmt.Sprintf("%x", sha256.Sum256(trust.RekorKey)); got != "c0d23d6ad406973f9559f3ba2d1ca01f84147d8ffc5b8445c224f98b9591801d" {
		t.Errorf("log id %s", got)
	}
}
