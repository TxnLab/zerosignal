/*
 * Copyright (c) 2026. TxnLab Inc.
 * SPDX-License-Identifier: Apache-2.0
 */

package tee

// Generates / verifies proto/testdata/tee_verdict_vectors.json: an evidence
// bundle as a node serves it, the verifier's configuration and the chain
// step's outcome in, the verdict out. sdk/test/tee-verdict-vectors.test.ts
// replays every case through the TypeScript BundleVerifier, so the two
// verifiers are held to one verdict rather than to two suites that each
// agree with themselves.
//
//	cd proto/go && go test ./zs/tee -run TestVerdictVectors -update
//
// The chain step is stubbed on both sides, as in dstack_test.go, so these
// cases pin every step around it and say nothing about whether a forged quote
// is refused. The quotes are the real capture with report_data (and, for the
// measured release, RTMR3) spliced, which only a stubbed chain lets through.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"log/slog"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/go-tdx-guest/pcs"

	"github.com/TxnLab/zerosignal/go/attest"
	"github.com/TxnLab/zerosignal/go/inject"
)

var updateVectors = flag.Bool("update", false, "regenerate proto/testdata/tee_verdict_vectors.json")

const (
	verdictVectorsPath    = "../../../testdata/tee_verdict_vectors.json"
	collateralVectorsPath = "../../../testdata/collateral_vectors.json"
	releaseRecordsPath    = "../../../testdata/release_record_vectors.json"
)

type verdictVectorsFile struct {
	Version   int               `json:"version"`
	Comment   string            `json:"comment"`
	Constants verdictConstants  `json:"constants"`
	Quotes    map[string]string `json:"quotes"`
	EventLogs map[string]string `json:"event_logs"`
	Cases     []verdictCase     `json:"cases"`
}

type verdictConstants struct {
	EvidenceMaxAgeCeilingMs    int64             `json:"evidence_max_age_ceiling_ms"`
	EmbeddedCollateralMaxAgeMs int64             `json:"embedded_collateral_max_age_ms"`
	AcceptedTCBStatus          string            `json:"accepted_tcb_status"`
	FailureTags                map[string]string `json:"failure_tags"`
	VerifierIDs                map[string]string `json:"verifier_ids"`
}

// verdictCase is one verification. Bundle is the node's JSON minus the four
// fields a replay supplies. cpu_report and event_log name entries in Quotes
// and EventLogs, so 6 KB of capture is not repeated per case; a literal
// cpu_report carries a value that is not a quote at all. release_record names
// a case of release_record_vectors.json. generated_at is
// dated by each side against its own clock: Go's BundleVerifier reads the
// real one, the TypeScript verifier takes now_unix_ms. A nil offset means
// the bundle carries no generated_at.
type verdictCase struct {
	Name                string         `json:"name"`
	Advertisement       map[string]any `json:"advertisement"`
	Bundle              map[string]any `json:"bundle"`
	CPUReportQuote      string         `json:"cpu_report_quote,omitempty"`
	CPUReport           *string        `json:"cpu_report,omitempty"`
	EventLog            string         `json:"event_log,omitempty"`
	ReleaseRecord       string         `json:"release_record,omitempty"`
	GeneratedAtOffsetMs *int64         `json:"generated_at_offset_ms"`
	Node                verdictNode    `json:"node"`
	Policy              verdictPolicy  `json:"policy"`
	AllowStub           bool           `json:"allow_stub"`
	Chain               string         `json:"chain"`
	Carried             string         `json:"carried"`
	Collateral          string         `json:"collateral"`
	NowUnixMs           int64          `json:"now_unix_ms"`
	Expect              verdictExpect  `json:"expect"`
}

// Decimal strings, because the ids are uint64 and a JSON number past 2^53
// would reach TypeScript rounded.
type verdictNode struct {
	OperatorID               string `json:"operator_id"`
	NodeID                   string `json:"node_id"`
	EphemeralRecipientPubkey string `json:"ephemeral_recipient_pubkey"`
}

// ComposePolicy is a NAME each side maps to its own constructor, so the
// vector pins that the two build the same policy rather than restating
// either. "none" is the zero policy and "shape_only" the shared rules without
// the release match. "shipped" is Go's DefaultComposePolicy, which TypeScript
// builds inline from zeroSignalComposePolicy and the generated trust lists:
// what it pins is that the release match is on, while the list contents are
// pinned by the trust-list generator test. "release" is the shared rules
// enforcing the two lists carried here.
type verdictPolicy struct {
	TrustedOSImages         []string `json:"trusted_os_images"`
	TrustedComposeHashes    []string `json:"trusted_compose_hashes"`
	ComposePolicy           string   `json:"compose_policy"`
	TrustedComposeSkeletons []string `json:"trusted_compose_skeletons,omitempty"`
	TrustedNodeImages       []string `json:"trusted_node_images,omitempty"`
	// TrustedBootChains is absent for the built-in table, whose contents the
	// trust-list generator test pins, and present (possibly empty) for a
	// caller's own, so the vectors pin that absent and empty differ.
	TrustedBootChains *[]verdictBootChain `json:"trusted_boot_chains,omitempty"`
	// KeyProviderIDs replaces the named rules' KMS list when present, so the
	// vectors pin that the verifier judges the replay against the caller's
	// list, and that an empty one falls back to Phala's like an absent one.
	KeyProviderIDs *[]string `json:"key_provider_ids,omitempty"`
	// AcceptReleaseRecords sets the verifier's release policy, to the
	// test_policy of release_record_vectors.json. Absent leaves it unset,
	// which ignores records.
	AcceptReleaseRecords bool `json:"accept_release_records,omitempty"`
}

// releaseRecords reads what the verdict cases borrow from
// release_record_vectors.json, whose test Sigstore signs both languages'
// records.
var releaseRecords = sync.OnceValues(func() (f struct {
	TestPolicy struct {
		FulcioCA    []byte `json:"fulcio_ca"`
		RekorKey    []byte `json:"rekor_key"`
		Image       string `json:"image"`
		Repo        string `json:"repo"`
		RepoID      string `json:"repo_id"`
		OwnerID     string `json:"owner_id"`
		Workflow    string `json:"workflow"`
		Environment string `json:"environment"`
		MinVersion  string `json:"min_version"`
	} `json:"test_policy"`
	Cases []struct {
		Name      string   `json:"name"`
		Record    string   `json:"record"`
		ImageRef  string   `json:"image_ref"`
		Skeletons []string `json:"compose_skeletons"`
	} `json:"cases"`
}, err error) {
	raw, err := os.ReadFile(releaseRecordsPath)
	if err != nil {
		return f, err
	}
	return f, json.Unmarshal(raw, &f)
})

type verdictBootChain struct {
	OSImage string   `json:"os_image"`
	Name    string   `json:"name"`
	MRTD    string   `json:"mrtd"`
	RTMR0   []string `json:"rtmr0"`
	RTMR1   string   `json:"rtmr1"`
	RTMR2   string   `json:"rtmr2"`
}

// AttestedModelIDs is null for no verified list and [] for a verified empty
// one; the two must not collapse. A null FailureTag means "refused, tag not
// asserted": SPEC §3e step 2 leaves the tag for an absent generated_at to the
// implementation, so a replay checks only that some tag refused.
type verdictExpect struct {
	Pass             bool     `json:"pass"`
	FailureTag       *string  `json:"failure_tag"`
	VerifierID       string   `json:"verifier_id"`
	AttestedModelIDs []string `json:"attested_model_ids"`
	CarriedCalled    bool     `json:"carried_called"`
	// MeasurementChecks is null on a refusal and on a stub pass. Routing
	// reads it, so the two verifiers must agree on it as on the pass itself.
	MeasurementChecks *verdictChecks `json:"measurement_checks"`
	// UpstreamCarveOuts is absent unless the verdict reports some.
	UpstreamCarveOuts []string `json:"upstream_carve_outs,omitempty"`
	// UpstreamAppraised is absent unless step 7 took the attested branch.
	UpstreamAppraised bool `json:"upstream_appraised,omitempty"`
	// PlaintextInEnclave is absent unless a passing dstack verdict carried a
	// bound in_enclave posture.
	PlaintextInEnclave bool `json:"plaintext_in_enclave,omitempty"`
	// SealedToModelEnclaves is absent unless the bound posture and upstream
	// block meet inject.SealedToModelEnclaves.
	SealedToModelEnclaves bool `json:"sealed_to_model_enclaves,omitempty"`
}

type verdictChecks struct {
	OSImage        bool `json:"os_image"`
	ComposeRelease bool `json:"compose_release"`
	ComposeHash    bool `json:"compose_hash"`
}

// verdictFailureTags maps the TypeScript FailureTag key to the Go constant.
// The Go names are listed too so TestVerdictVectors can check them against
// the package source: a tag added here without a vector entry fails there.
var verdictFailureTags = []struct{ goName, tsKey, value string }{
	{"FailureKeyBindingMismatch", "KeyBindingMismatch", FailureKeyBindingMismatch},
	{"FailureStubNotAllowed", "StubNotAllowed", FailureStubNotAllowed},
	{"FailureVerifierNotImpl", "VerifierNotImplemented", FailureVerifierNotImpl},
	{"FailureVendorChainInvalid", "VendorChainInvalid", FailureVendorChainInvalid},
	{"FailureNRASUnreachable", "NRASUnreachable", FailureNRASUnreachable},
	{"FailureAdvertisementMismatch", "AdvertisementMismatch", FailureAdvertisementMismatch},
	{"FailureFetchFailed", "FetchFailed", FailureFetchFailed},
	{"FailureStaleEvidence", "StaleEvidence", FailureStaleEvidence},
	{"FailureEphemeralUnavailable", "EphemeralUnavailable", FailureEphemeralUnavailable},
	{"FailureMeasurementMismatch", "MeasurementMismatch", FailureMeasurementMismatch},
	{"FailureCollateralUnreachable", "CollateralUnreachable", FailureCollateralUnreachable},
	{"FailureAuxBindingAbsent", "AuxBindingAbsent", FailureAuxBindingAbsent},
	{"FailureAuxBindingMismatch", "AuxBindingMismatch", FailureAuxBindingMismatch},
	{"FailureHAppPreimageMissing", "HAppPreimageMissing", FailureHAppPreimageMissing},
	{"FailureHAppPreimageInvalid", "HAppPreimageInvalid", FailureHAppPreimageInvalid},
	{"FailurePosturePreimageInvalid", "PosturePreimageInvalid", FailurePosturePreimageInvalid},
	{"FailurePostureUpstreamUnverifiable", "PostureUpstreamUnverifiable", FailurePostureUpstreamUnverifiable},
}

// verdictUnreachableTags are tags BundleVerifier never returns: the fetcher
// owns fetch_failed and ephemeral_unavailable, and nras_unreachable waits on
// an NVIDIA verifier. They are pinned as constants only.
var verdictUnreachableTags = []string{FailureFetchFailed, FailureEphemeralUnavailable, FailureNRASUnreachable}

const (
	verdictOtherKey      = "age1someoneelse000000000000000000000000000000000000000"
	verdictGatewayURL    = "https://gateway.example/v1"
	verdictStaleSkewDays = 1
)

var verdictReleaseImage = "ghcr.io/txnlab/zs-node@sha256:" + strings.Repeat("ab", 32)

func TestVerdictVectors(t *testing.T) {
	f := buildVerdictVectors(t)
	got, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	got = append(got, '\n')

	checkFailureTagsMatchSource(t)

	// Replayed from the serialized bytes, so Go is checked against exactly
	// what TypeScript reads rather than against the structs that produced it.
	var parsed verdictVectorsFile
	dec := json.NewDecoder(bytes.NewReader(got))
	dec.UseNumber()
	if err := dec.Decode(&parsed); err != nil {
		t.Fatalf("decode generated vectors: %v", err)
	}
	checkVerdictCoverage(t, parsed.Cases)
	for _, c := range parsed.Cases {
		t.Run(c.Name, func(t *testing.T) {
			v, err := replayVerdictCase(&parsed, c)
			if err != nil {
				t.Fatal(err)
			}
			if c.Expect.FailureTag == nil {
				if v.Pass || *v.FailureTag == "" {
					t.Fatalf("verdict = %+v, want a refusal with some tag", v)
				}
				v.FailureTag = nil
			}
			if !reflect.DeepEqual(v, c.Expect) {
				t.Errorf("verdict = %+v, want %+v", v, c.Expect)
			}
		})
	}
	if t.Failed() {
		return
	}

	if *updateVectors {
		if err := os.WriteFile(verdictVectorsPath, got, 0o644); err != nil {
			t.Fatalf("write %s: %v", verdictVectorsPath, err)
		}
		return
	}
	prev, err := os.ReadFile(verdictVectorsPath)
	if err != nil {
		t.Fatalf("read %s: %v", verdictVectorsPath, err)
	}
	if !bytes.Equal(got, prev) {
		t.Fatalf("%s is stale; regenerate with:\n  cd proto/go && go test ./zs/tee -run TestVerdictVectors -update",
			verdictVectorsPath)
	}
}

// replayVerdictCase builds the bundle body, decodes it with the real decoder
// and runs BundleVerifier over it.
func replayVerdictCase(f *verdictVectorsFile, c verdictCase) (verdictExpect, error) {
	raw := maps.Clone(c.Bundle)
	switch {
	case c.CPUReportQuote != "":
		q, ok := f.Quotes[c.CPUReportQuote]
		if !ok {
			return verdictExpect{}, fmt.Errorf("no quote named %q", c.CPUReportQuote)
		}
		raw["cpu_report"] = q
	case c.CPUReport != nil:
		raw["cpu_report"] = *c.CPUReport
	}
	if c.EventLog != "" {
		l, ok := f.EventLogs[c.EventLog]
		if !ok {
			return verdictExpect{}, fmt.Errorf("no event log named %q", c.EventLog)
		}
		raw["event_log"] = l
	}
	records, err := releaseRecords()
	if err != nil {
		return verdictExpect{}, err
	}
	if c.ReleaseRecord != "" {
		for _, r := range records.Cases {
			if r.Name == c.ReleaseRecord {
				raw["release_record"] = r.Record
			}
		}
		if raw["release_record"] == nil {
			return verdictExpect{}, fmt.Errorf("no release record named %q", c.ReleaseRecord)
		}
	}
	if c.GeneratedAtOffsetMs != nil {
		at := time.Now().Add(time.Duration(*c.GeneratedAtOffsetMs) * time.Millisecond)
		raw["generated_at"] = at.UTC().Format(time.RFC3339Nano)
	}
	body, err := json.Marshal(raw)
	if err != nil {
		return verdictExpect{}, err
	}
	var bundle inject.TEEEvidenceBundle
	if err := json.Unmarshal(body, &bundle); err != nil {
		return verdictExpect{}, fmt.Errorf("the bundle does not decode, so it belongs in tee_bundle_vectors.json: %w", err)
	}
	advBody, err := json.Marshal(c.Advertisement)
	if err != nil {
		return verdictExpect{}, err
	}
	var adv inject.TEEAdvertisement
	if err := json.Unmarshal(advBody, &adv); err != nil {
		return verdictExpect{}, fmt.Errorf("advertisement: %w", err)
	}
	opID, err := strconv.ParseUint(c.Node.OperatorID, 10, 64)
	if err != nil {
		return verdictExpect{}, err
	}
	nodeID, err := strconv.ParseUint(c.Node.NodeID, 10, 64)
	if err != nil {
		return verdictExpect{}, err
	}
	policy, err := verdictComposePolicy(c.Policy)
	if err != nil {
		return verdictExpect{}, err
	}
	chainErr, err := verdictChainOutcome(c.Chain)
	if err != nil {
		return verdictExpect{}, err
	}
	carriedErr, err := verdictCarriedOutcome(c.Carried)
	if err != nil {
		return verdictExpect{}, err
	}

	var chains []attest.BootChain
	if p := c.Policy.TrustedBootChains; p != nil {
		chains = []attest.BootChain{}
		for _, b := range *p {
			chains = append(chains, attest.BootChain{
				OSImage: b.OSImage, Name: b.Name, MRTD: b.MRTD, RTMR0: b.RTMR0, RTMR1: b.RTMR1, RTMR2: b.RTMR2,
			})
		}
	}

	var releases *attest.ReleasePolicy
	if p := records.TestPolicy; c.Policy.AcceptReleaseRecords {
		releases = &attest.ReleasePolicy{
			Trust: attest.SigstoreTrust{FulcioCA: p.FulcioCA, RekorKey: p.RekorKey},
			Image: p.Image, Repo: p.Repo, RepoID: p.RepoID, OwnerID: p.OwnerID,
			Workflow: p.Workflow, Environment: p.Environment, MinVersion: p.MinVersion,
		}
	}

	now := time.UnixMilli(c.NowUnixMs)
	called := false
	v := &BundleVerifier{
		AllowStub:            c.AllowStub,
		TrustedComposeHashes: c.Policy.TrustedComposeHashes,
		TrustedOSImages:      c.Policy.TrustedOSImages,
		TrustedBootChains:    chains,
		ComposePolicy:        policy,
		Releases:             releases,
		VerifyChain:          func(context.Context, []byte) error { return chainErr },
		// The stub replaces VerifyTDXQuoteChainCarried whole, guard included,
		// and that guard reads the real clock. So the stub re-applies it
		// against the case's clock, as the TypeScript verifier applies its
		// own guard before calling the host. Only the routing around the
		// guard is pinned here; its arithmetic is collateral_vectors.json's.
		// So on this side the absent, incomplete and stale cases exercise
		// this copy (Go's real guard is pinned by collateral_embedded_test.go),
		// while on the TypeScript side they pin the SDK's own guard.
		VerifyChainCarried: func(_ context.Context, _ []byte, coll *inject.TEECollateral) error {
			if !coll.Complete() || !attest.CollateralFreshEnough(coll, now, attest.EmbeddedCollateralMaxAge) {
				return ErrNoUsableCarriedCollateral
			}
			called = true
			return carriedErr
		},
		Log: slog.New(slog.DiscardHandler),
	}
	verdict := v.Verify(context.Background(), adv, bundle, Node{
		OperatorID:               opID,
		NodeID:                   nodeID,
		EphemeralRecipientPubkey: c.Node.EphemeralRecipientPubkey,
	})
	got := verdictExpect{
		Pass:                  verdict.Pass,
		FailureTag:            &verdict.FailureTag,
		VerifierID:            verdict.VerifierID,
		AttestedModelIDs:      verdict.AttestedModelIDs,
		CarriedCalled:         called,
		UpstreamCarveOuts:     verdict.UpstreamCarveOuts,
		UpstreamAppraised:     verdict.UpstreamAppraised,
		PlaintextInEnclave:    verdict.PlaintextInEnclave,
		SealedToModelEnclaves: verdict.SealedToModelEnclaves,
	}
	if c := verdict.MeasurementChecks; c != nil {
		got.MeasurementChecks = &verdictChecks{OSImage: c.OSImage, ComposeRelease: c.ComposeRelease, ComposeHash: c.ComposeHash}
	}
	return got, nil
}

func verdictComposePolicy(p verdictPolicy) (attest.ComposePolicy, error) {
	pol, err := verdictComposeRules(p)
	if err == nil && p.KeyProviderIDs != nil {
		pol.KeyProviderIDs = *p.KeyProviderIDs
	}
	return pol, err
}

func verdictComposeRules(p verdictPolicy) (attest.ComposePolicy, error) {
	switch p.ComposePolicy {
	case "none":
		return attest.ComposePolicy{}, nil
	case "shape_only":
		pol := attest.ZeroSignalComposePolicy()
		pol.EnforceComposeSkeleton = false
		return pol, nil
	case "shipped":
		return DefaultComposePolicy(), nil
	case "release":
		pol := attest.ZeroSignalComposePolicy()
		pol.EnforceComposeSkeleton = true
		pol.TrustedComposeSkeletons = p.TrustedComposeSkeletons
		pol.TrustedNodeImages = p.TrustedNodeImages
		return pol, nil
	}
	return attest.ComposePolicy{}, fmt.Errorf("unknown compose policy %q", p.ComposePolicy)
}

// verdictChainOutcome maps a chain outcome onto what VerifyTDXQuoteChain
// returns. A status other than UpToDate is a plain error because go-tdx-guest
// refuses it inside the chain check; on our stale cache that refusal is
// ErrStaleCollateralRejected. The TypeScript chain verifier reports the status
// instead and its DstackVerifier reaches the same tag.
func verdictChainOutcome(s string) (error, error) {
	upToDate := string(pcs.TcbComponentStatusUpToDate)
	switch {
	case s == "ok":
		return nil, nil
	case s == "unavailable":
		return fmt.Errorf("%w: dial tcp: no route to host", ErrCollateralUnavailable), nil
	case s == "stale_rejected":
		return fmt.Errorf("%w: crl expired", ErrStaleCollateralRejected), nil
	case s == "invalid":
		return errors.New("tdx quote verification: signature mismatch"), nil
	case strings.HasPrefix(s, "tcb:"):
		if status := strings.TrimPrefix(s, "tcb:"); status != upToDate {
			return fmt.Errorf("tdx quote verification: TCB Status is not %q, found %q", upToDate, status), nil
		}
		return nil, nil
	case strings.HasPrefix(s, "stale_tcb:"):
		if status := strings.TrimPrefix(s, "stale_tcb:"); status != upToDate {
			return fmt.Errorf("%w: TCB Status is not %q, found %q", ErrStaleCollateralRejected, upToDate, status), nil
		}
		return nil, nil
	}
	return nil, fmt.Errorf("unknown chain outcome %q", s)
}

func verdictCarriedOutcome(s string) (error, error) {
	upToDate := string(pcs.TcbComponentStatusUpToDate)
	switch {
	case s == "ok":
		return nil, nil
	case s == "invalid":
		return errors.New("tdx quote verification: chain does not root at Intel"), nil
	case strings.HasPrefix(s, "tcb:"):
		if status := strings.TrimPrefix(s, "tcb:"); status != upToDate {
			return fmt.Errorf("tdx quote verification: TCB Status is not %q, found %q", upToDate, status), nil
		}
		return nil, nil
	}
	return nil, fmt.Errorf("unknown carried outcome %q", s)
}

// checkFailureTagsMatchSource fails when a Failure* constant in this package
// has no vector entry, which would leave TypeScript free to lack it.
func checkFailureTagsMatchSource(t *testing.T) {
	t.Helper()
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	var declared []string
	fset := token.NewFileSet()
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", name, err)
		}
		for _, decl := range file.Decls {
			gd, ok := decl.(*ast.GenDecl)
			if !ok || gd.Tok != token.CONST {
				continue
			}
			for _, spec := range gd.Specs {
				for _, id := range spec.(*ast.ValueSpec).Names {
					if strings.HasPrefix(id.Name, "Failure") {
						declared = append(declared, id.Name)
					}
				}
			}
		}
	}
	var listed []string
	for _, tag := range verdictFailureTags {
		listed = append(listed, tag.goName)
	}
	slices.Sort(declared)
	slices.Sort(listed)
	if !slices.Equal(declared, listed) {
		t.Fatalf("Failure* constants in the package = %v, verdictFailureTags = %v", declared, listed)
	}
}

// checkVerdictCoverage keeps the case list from rotting into a file that no
// longer reaches what its names claim.
func checkVerdictCoverage(t *testing.T, cases []verdictCase) {
	t.Helper()
	tags := map[string]bool{}
	ids := map[string]bool{}
	names := map[string]bool{}
	var called, notCalled bool
	// The three shapes of a pass routing tells apart: on a release, without
	// one, and with no checks at all.
	var releasePass, noReleasePass, uncheckedPass bool
	for _, c := range cases {
		if names[c.Name] {
			t.Errorf("duplicate case name %q", c.Name)
		}
		names[c.Name] = true
		switch m := c.Expect.MeasurementChecks; {
		case !c.Expect.Pass && m != nil:
			t.Errorf("%s: a refusal carries measurement checks", c.Name)
		case c.Expect.Pass && m == nil:
			uncheckedPass = true
		case c.Expect.Pass && m.ComposeRelease:
			releasePass = true
		case c.Expect.Pass:
			noReleasePass = true
		}
		if c.Expect.FailureTag != nil {
			tags[*c.Expect.FailureTag] = true
		}
		ids[c.Expect.VerifierID] = true
		if c.Expect.CarriedCalled {
			called = true
		} else if c.Chain == "unavailable" {
			notCalled = true
		}
	}
	for _, tag := range verdictFailureTags {
		if !tags[tag.value] && !slices.Contains(verdictUnreachableTags, tag.value) {
			t.Errorf("no case produces %s", tag.value)
		}
	}
	for _, id := range []string{VerifierIDBuiltin, VerifierIDDstack} {
		if !ids[id] {
			t.Errorf("no case produces verifier id %s", id)
		}
	}
	if !called || !notCalled {
		t.Errorf("the carried rung must be both reached and refused: called=%v notCalled=%v", called, notCalled)
	}
	if !releasePass || !noReleasePass || !uncheckedPass {
		t.Errorf("passes must cover a release match, no release match and no checks: %v %v %v",
			releasePass, noReleasePass, uncheckedPass)
	}
}

// verdictFixture holds the pieces cases are built from.
type verdictFixture struct {
	t          *testing.T
	quote      []byte
	eventLog   string
	quotes     map[string]string
	eventLogs  map[string]string
	collateral map[string]any
	issuedMs   int64
}

func buildVerdictVectors(t *testing.T) verdictVectorsFile {
	quote, eventLog := loadDstackVectors(t)
	fx := &verdictFixture{
		t: t, quote: quote, eventLog: eventLog,
		quotes:    map[string]string{},
		eventLogs: map[string]string{"captured": eventLog},
	}
	fx.loadCollateral()

	tags := map[string]string{}
	for _, tag := range verdictFailureTags {
		tags[tag.tsKey] = tag.value
	}
	return verdictVectorsFile{
		Version: 1,
		Comment: "Generated by proto/go/zs/tee/verdict_vectors_test.go. Do not hand-edit; " +
			"regenerate with `cd proto/go && go test ./zs/tee -run TestVerdictVectors -update`.",
		Constants: verdictConstants{
			EvidenceMaxAgeCeilingMs:    EvidenceMaxAgeCeiling.Milliseconds(),
			EmbeddedCollateralMaxAgeMs: attest.EmbeddedCollateralMaxAge.Milliseconds(),
			AcceptedTCBStatus:          string(pcs.TcbComponentStatusUpToDate),
			FailureTags:                tags,
			VerifierIDs:                map[string]string{"builtin": VerifierIDBuiltin, "dstack": VerifierIDDstack},
		},
		Cases:     fx.cases(),
		Quotes:    fx.quotes,
		EventLogs: fx.eventLogs,
	}
}

// loadCollateral reads the complete, dated set collateral_vectors.json pins as
// fresh at its own now, so the carried guard's inputs are ones both sides
// already agree on.
func (fx *verdictFixture) loadCollateral() {
	raw, err := os.ReadFile(collateralVectorsPath)
	if err != nil {
		fx.t.Fatalf("read %s: %v", collateralVectorsPath, err)
	}
	var file struct {
		CollateralFresh []struct {
			Name       string         `json:"name"`
			Collateral map[string]any `json:"collateral"`
			NowUnixMs  int64          `json:"now_unix_ms"`
			Fresh      bool           `json:"fresh"`
		} `json:"collateral_fresh"`
	}
	if err := json.Unmarshal(raw, &file); err != nil {
		fx.t.Fatalf("parse %s: %v", collateralVectorsPath, err)
	}
	for _, c := range file.CollateralFresh {
		if c.Name == "all_now" && c.Fresh {
			fx.collateral = c.Collateral
			fx.issuedMs = c.NowUnixMs
			return
		}
	}
	fx.t.Fatalf("%s has no fresh all_now case", collateralVectorsPath)
}

// quoteNamed registers a quote and returns its name.
func (fx *verdictFixture) quoteNamed(name string, q []byte) string {
	fx.quotes[name] = base64.StdEncoding.EncodeToString(q)
	return name
}

// boundQuote is the capture with both report_data halves replaced: the key
// binding in the lower, the aux binding in the upper.
func (fx *verdictFixture) boundQuote(key string, nodeID uint64, models []inject.ModelEntry, posture *inject.TEEPosture, nonce *[32]byte) []byte {
	return spliceReportData(fx.quote, attest.ReportData(key, capturedOperatorID), fx.aux(nodeID, models, posture, nonce))
}

func (fx *verdictFixture) aux(nodeID uint64, models []inject.ModelEntry, posture *inject.TEEPosture, nonce *[32]byte) [32]byte {
	return fx.auxUpstream(nodeID, models, posture, nil, nonce)
}

// upstreamOf is the upstream_attestation a payer decodes from c's bundle.
func (fx *verdictFixture) upstreamOf(c *verdictCase) *inject.UpstreamAttestation {
	raw, err := json.Marshal(map[string]any{"upstream_attestation": c.Bundle["upstream_attestation"]})
	if err != nil {
		fx.t.Fatal(err)
	}
	var b inject.TEEEvidenceBundle
	if err := json.Unmarshal(raw, &b); err != nil {
		fx.t.Fatalf("%s: upstream_attestation: %v", c.Name, err)
	}
	return b.UpstreamAttestation
}

func (fx *verdictFixture) auxUpstream(nodeID uint64, models []inject.ModelEntry, posture *inject.TEEPosture, upstream *inject.UpstreamAttestation, nonce *[32]byte) [32]byte {
	hApp, err := attest.HApp(models)
	if err != nil {
		fx.t.Fatalf("HApp: %v", err)
	}
	hPosture, err := attest.HPosture(posture)
	if err != nil {
		fx.t.Fatalf("HPosture: %v", err)
	}
	hUpstream, err := attest.HUpstream(upstream)
	if err != nil {
		fx.t.Fatalf("HUpstream: %v", err)
	}
	return attest.AuxBinding(nodeID, hApp, hPosture, hUpstream, nonce)
}

func spliceReportData(quote, lower []byte, upper [32]byte) []byte {
	out := bytes.Clone(quote)
	copy(out[quoteReportDataOffset:quoteReportDataOffset+32], lower)
	copy(out[quoteReportDataOffset+32:quoteReportDataOffset+64], upper[:])
	return out
}

// measuredRelease returns a quote, event log and compose hash for a document
// the hardware measured: the log's compose-hash event is rewritten to the
// document's digest and the replayed RTMR3 written into the quote. Rewriting
// the document alone would leave every case stopping at the hash gate.
func (fx *verdictFixture) measuredRelease(doc string) (quote []byte, eventLog, composeHash string) {
	sum := sha256.Sum256([]byte(doc))
	composeHash = hex.EncodeToString(sum[:])

	quote, eventLog = fx.remeasured(func(events []map[string]json.RawMessage) []map[string]json.RawMessage {
		rewritten := false
		for _, e := range events {
			var name string
			if json.Unmarshal(e["event"], &name) == nil && name == attest.EventComposeHash {
				e["event_payload"], _ = json.Marshal(composeHash)
				rewritten = true
			}
		}
		if !rewritten {
			fx.t.Fatal("the capture has no compose-hash event to rewrite")
		}
		return events
	})
	return quote, eventLog, composeHash
}

// withStorageEvents is the capture's log with its own storage-encrypted event
// removed and one appended per payload, as dstack 0.6 emits it. No payloads
// is the absent case, the 0.5.x line.
func (fx *verdictFixture) withStorageEvents(payloads ...string) (quote []byte, eventLog string) {
	return fx.remeasured(func(events []map[string]json.RawMessage) []map[string]json.RawMessage {
		events = withoutEvent(fx.t, events, attest.EventStorageEncrypted)
		for _, p := range payloads {
			payload, _ := json.Marshal(p)
			events = append(events, map[string]json.RawMessage{
				"imr":           json.RawMessage("3"),
				"event_type":    json.RawMessage(strconv.FormatUint(uint64(attest.DstackRuntimeEventType), 10)),
				"digest":        json.RawMessage(`""`),
				"event":         json.RawMessage(`"` + attest.EventStorageEncrypted + `"`),
				"event_payload": payload,
			})
		}
		return events
	})
}

// withoutEvent drops every event named name, failing the test when the log
// has none, so an edit cannot silently measure the unedited log.
func withoutEvent(t *testing.T, events []map[string]json.RawMessage, name string) []map[string]json.RawMessage {
	t.Helper()
	out := events[:0:0]
	for _, e := range events {
		var got string
		if json.Unmarshal(e["event"], &got) == nil && got == name {
			continue
		}
		out = append(out, e)
	}
	if len(out) == len(events) {
		t.Fatalf("the capture's log has no %s event", name)
	}
	return out
}

// withKeyProvider is the capture's log with its key-provider event's payload
// set to the hex of payload, or the event removed when payload is nil.
func (fx *verdictFixture) withKeyProvider(payload *string) (quote []byte, eventLog string) {
	return fx.remeasured(func(events []map[string]json.RawMessage) []map[string]json.RawMessage {
		if payload == nil {
			return withoutEvent(fx.t, events, attest.EventKeyProvider)
		}
		return setEventPayload(fx.t, attest.EventKeyProvider, hex.EncodeToString([]byte(*payload)))(events)
	})
}

// remeasured returns the capture's log edited by edit, and the bound quote
// with the edited log's replay written into RTMR3, so a case reaches the
// checks after the replay instead of stopping at it.
func (fx *verdictFixture) remeasured(edit func([]map[string]json.RawMessage) []map[string]json.RawMessage) (quote []byte, eventLog string) {
	var events []map[string]json.RawMessage
	if err := json.Unmarshal([]byte(fx.eventLog), &events); err != nil {
		fx.t.Fatalf("parse event log: %v", err)
	}
	events = edit(events)
	logBytes, err := json.Marshal(events)
	if err != nil {
		fx.t.Fatal(err)
	}
	parsed, err := attest.ParseEventLog(string(logBytes))
	if err != nil {
		fx.t.Fatal(err)
	}
	rtmr3, _, err := attest.ReplayRTMR3(parsed)
	if err != nil {
		fx.t.Fatal(err)
	}
	quote = fx.boundQuote(capturedKey, capturedNodeID, capturedModels(), nil, nil)
	reg, ok := attest.QuoteRTMR(quote, 3)
	if !ok {
		fx.t.Fatal("the capture has no RTMR3")
	}
	copy(reg, rtmr3)
	return quote, string(logBytes)
}

// cleanAppCompose is a document in the shape the deploy recipe publishes,
// clean under the shared rules.
func cleanAppCompose(t *testing.T) (doc, dockerCompose string) {
	dockerCompose = "services:\n" +
		"  zs-node:\n" +
		"    image: " + verdictReleaseImage + "\n" +
		"    volumes:\n" +
		"      - /var/run/dstack.sock:/var/run/dstack.sock\n" +
		"      - zs-node-state:/data\n" +
		"    ports:\n" +
		"      - \"9090:9090\"\n" +
		"    environment:\n" +
		"      NODE_CONFIG_YAML: |\n" +
		"        zs: { operator_id: 1, node_id: 2 }\n" +
		"      NODE_LLM_OPENAI_API_KEY: ${NODE_LLM_OPENAI_API_KEY}\n" +
		"    restart: always\n" +
		"volumes:\n" +
		"  zs-node-state: {}\n"
	b, err := json.Marshal(map[string]any{
		"manifest_version":           2,
		"name":                       "zs-node",
		"runner":                     "docker-compose",
		"docker_compose_file":        dockerCompose,
		"pre_launch_script":          "",
		"allowed_envs":               []string{"NODE_LLM_OPENAI_API_KEY", "OPERATOR_SIGNING_MNEMONIC"},
		"features":                   []string{},
		"gateway_enabled":            true,
		"tproxy_enabled":             false,
		"kms_enabled":                true,
		"local_key_provider_enabled": false,
		"no_instance_id":             false,
		"secure_time":                false,
		"public_logs":                false,
		"public_sysinfo":             false,
		"public_tcbinfo":             true,
		"storage_fs":                 "",
	})
	if err != nil {
		t.Fatal(err)
	}
	return string(b), dockerCompose
}

// base is a healthy dstack node: the capture bound to our key, catalog and
// node id, fresh, under the shape rules with the capture's compose hash
// pinned and no app_compose published.
func (fx *verdictFixture) base(name string) verdictCase {
	offset := int64(-5 * time.Minute / time.Millisecond)
	return verdictCase{
		Name:          name,
		Advertisement: map[string]any{"mode": inject.TEEModeDstackTDX, "evidence_url": "/v1/zs/attestation"},
		Bundle: map[string]any{
			"mode":            inject.TEEModeDstackTDX,
			"node_pubkey":     capturedKey,
			"operator_id":     capturedOperatorID,
			"report_data":     attest.ReportDataB64(capturedKey, capturedOperatorID),
			"app_models":      capturedModels(),
			"refresh_seconds": 1200,
		},
		CPUReportQuote:      "bound",
		EventLog:            "captured",
		GeneratedAtOffsetMs: &offset,
		Node: verdictNode{
			OperatorID:               strconv.FormatUint(capturedOperatorID, 10),
			NodeID:                   strconv.FormatUint(capturedNodeID, 10),
			EphemeralRecipientPubkey: capturedKey,
		},
		Policy: verdictPolicy{
			TrustedOSImages:      []string{capturedOSImage},
			TrustedComposeHashes: []string{capturedComposeHash},
			ComposePolicy:        "shape_only",
		},
		Chain:      "ok",
		Carried:    "ok",
		Collateral: "absent",
		NowUnixMs:  fx.issuedMs + time.Minute.Milliseconds(),
		Expect: verdictExpect{
			Pass:              true,
			FailureTag:        tagp(""),
			VerifierID:        VerifierIDDstack,
			AttestedModelIDs:  modelIDs(capturedModels()),
			MeasurementChecks: baseChecks(),
		},
	}
}

// baseChecks is what base's pass rests on: the trusted image and the pinned
// compose hash, with the release match off.
func baseChecks() *verdictChecks { return &verdictChecks{OSImage: true, ComposeHash: true} }

func tagp(tag string) *string { return &tag }

func modelIDs(models []inject.ModelEntry) []string {
	ids := []string{}
	for _, m := range models {
		ids = append(ids, m.ModelID)
	}
	return ids
}

func (c *verdictCase) refuse(tag, verifierID string) {
	c.Expect = verdictExpect{FailureTag: tagp(tag), VerifierID: verifierID}
}

func (c *verdictCase) offset(d time.Duration) {
	ms := d.Milliseconds()
	c.GeneratedAtOffsetMs = &ms
}

func (c *verdictCase) literalCPUReport(s string) {
	c.CPUReportQuote = ""
	c.CPUReport = &s
}

// withCollateral sets the carried set and, for "stale", moves the clock a day
// past the floor.
func (fx *verdictFixture) withCollateral(c *verdictCase, state string) {
	c.Collateral = state
	switch state {
	case "absent":
		delete(c.Bundle, "collateral")
	case "incomplete":
		coll := maps.Clone(fx.collateral)
		coll["pck_crl"] = ""
		c.Bundle["collateral"] = coll
	case "fresh":
		c.Bundle["collateral"] = maps.Clone(fx.collateral)
	case "stale":
		c.Bundle["collateral"] = maps.Clone(fx.collateral)
		c.NowUnixMs = fx.issuedMs + (attest.EmbeddedCollateralMaxAge + verdictStaleSkewDays*24*time.Hour).Milliseconds()
	default:
		fx.t.Fatalf("unknown collateral state %q", state)
	}
}

func (fx *verdictFixture) stub(name string) verdictCase {
	c := fx.base(name)
	c.Advertisement["mode"] = inject.TEEModeStub
	c.Bundle["mode"] = inject.TEEModeStub
	c.Bundle["stub"] = true
	c.EventLog = ""
	c.CPUReportQuote = ""
	return c
}

func (fx *verdictFixture) cases() []verdictCase {
	t := fx.t
	models := capturedModels()
	fx.quoteNamed("bound", fx.boundQuote(capturedKey, capturedNodeID, models, nil, nil))
	bound := fx.boundQuote(capturedKey, capturedNodeID, models, nil, nil)

	var cases []verdictCase
	add := func(c verdictCase, mutate func(*verdictCase)) {
		mutate(&c)
		cases = append(cases, c)
	}
	none := func(*verdictCase) {}

	// The bundle-level checks.
	add(fx.base("dstack_pass_with_models"), none)
	add(fx.base("dstack_pass_signed_empty_catalog"), func(c *verdictCase) {
		// A signed empty catalog is a checkable claim. Absent from the body
		// because a node marshals app_models with omitempty.
		c.CPUReportQuote = fx.quoteNamed("bound_empty_catalog", fx.boundQuote(capturedKey, capturedNodeID, []inject.ModelEntry{}, nil, nil))
		delete(c.Bundle, "app_models")
		c.Expect.AttestedModelIDs = []string{}
	})
	add(fx.base("no_verified_ephemeral"), func(c *verdictCase) {
		c.Node.EphemeralRecipientPubkey = ""
		c.refuse(FailureKeyBindingMismatch, VerifierIDBuiltin)
	})
	add(fx.base("mode_disagrees_with_advertisement"), func(c *verdictCase) {
		c.Advertisement["mode"] = inject.TEEModeStub
		c.refuse(FailureAdvertisementMismatch, VerifierIDBuiltin)
	})
	add(fx.base("operator_id_disagrees_with_chain"), func(c *verdictCase) {
		c.Bundle["operator_id"] = capturedOperatorID + 1
		c.refuse(FailureAdvertisementMismatch, VerifierIDBuiltin)
	})
	add(fx.base("node_pubkey_is_not_the_sealing_key"), func(c *verdictCase) {
		c.Bundle["node_pubkey"] = verdictOtherKey
		c.refuse(FailureAdvertisementMismatch, VerifierIDBuiltin)
	})

	// Freshness. Offsets sit minutes from every window edge: Go dates the
	// bundle against the real clock, which cannot land on an edge exactly.
	add(fx.base("stale_past_twice_the_cadence"), func(c *verdictCase) {
		c.Bundle["refresh_seconds"] = 60
		c.offset(-10 * time.Minute)
		c.refuse(FailureStaleEvidence, VerifierIDBuiltin)
	})
	add(fx.base("future_dated_past_the_ceiling"), func(c *verdictCase) {
		c.offset(2 * time.Hour)
		c.refuse(FailureStaleEvidence, VerifierIDBuiltin)
	})
	add(fx.base("future_dated_past_twice_the_cadence"), func(c *verdictCase) {
		c.Bundle["refresh_seconds"] = 60
		c.offset(10 * time.Minute)
		c.refuse(FailureStaleEvidence, VerifierIDBuiltin)
	})
	add(fx.base("huge_cadence_capped_by_the_ceiling"), func(c *verdictCase) {
		c.Bundle["refresh_seconds"] = 86400
		c.offset(-2 * time.Hour)
		c.refuse(FailureStaleEvidence, VerifierIDBuiltin)
	})
	add(fx.base("huge_cadence_inside_the_ceiling"), func(c *verdictCase) {
		c.Bundle["refresh_seconds"] = 86400
		c.offset(-60 * time.Minute)
	})
	add(fx.base("zero_cadence_inside_the_ceiling"), func(c *verdictCase) {
		c.Bundle["refresh_seconds"] = 0
		c.offset(-10 * time.Minute)
	})
	add(fx.base("zero_cadence_past_the_ceiling"), func(c *verdictCase) {
		c.Bundle["refresh_seconds"] = 0
		c.offset(-90 * time.Minute)
		c.refuse(FailureStaleEvidence, VerifierIDBuiltin)
	})
	add(fx.base("negative_cadence_falls_to_the_ceiling"), func(c *verdictCase) {
		c.Bundle["refresh_seconds"] = -1
		c.offset(-10 * time.Minute)
	})
	// Cadences whose doubled nanoseconds would wrap int64: 4611686019 wraps
	// negative, 2197108676271213 to a 1024ns window. Clamped first, both get
	// the ceiling.
	for _, refresh := range []int{4611686019, 2197108676271213} {
		add(fx.base(fmt.Sprintf("int64_wrapping_cadence_%d_inside_the_ceiling", refresh)), func(c *verdictCase) {
			c.Bundle["refresh_seconds"] = refresh
			c.offset(-75 * time.Minute)
		})
		add(fx.base(fmt.Sprintf("int64_wrapping_cadence_%d_past_the_ceiling", refresh)), func(c *verdictCase) {
			c.Bundle["refresh_seconds"] = refresh
			c.offset(-90 * time.Minute)
			c.refuse(FailureStaleEvidence, VerifierIDBuiltin)
		})
	}
	add(fx.base("generated_at_absent"), func(c *verdictCase) {
		c.GeneratedAtOffsetMs = nil
		c.refuse(FailureStaleEvidence, VerifierIDBuiltin)
		c.Expect.FailureTag = nil
	})
	add(fx.base("staleness_reported_before_the_key_binding"), func(c *verdictCase) {
		c.Bundle["refresh_seconds"] = 60
		c.offset(-10 * time.Minute)
		c.Bundle["report_data"] = base64.StdEncoding.EncodeToString(make([]byte, 32))
		c.refuse(FailureStaleEvidence, VerifierIDBuiltin)
	})

	// The self-reported report_data.
	add(fx.base("report_data_wrong"), func(c *verdictCase) {
		c.Bundle["report_data"] = base64.StdEncoding.EncodeToString(make([]byte, 32))
		c.refuse(FailureKeyBindingMismatch, VerifierIDBuiltin)
	})
	add(fx.base("report_data_unpadded"), func(c *verdictCase) {
		c.Bundle["report_data"] = strings.TrimRight(attest.ReportDataB64(capturedKey, capturedOperatorID), "=")
		c.refuse(FailureKeyBindingMismatch, VerifierIDBuiltin)
	})
	add(fx.base("report_data_not_base64"), func(c *verdictCase) {
		c.Bundle["report_data"] = "!!!not b64"
		c.refuse(FailureKeyBindingMismatch, VerifierIDBuiltin)
	})
	// Go's StdEncoding skips CR and LF wherever they fall; a stricter
	// decoder would refuse nodes the proxy admits.
	add(fx.base("report_data_and_cpu_report_line_wrapped"), func(c *verdictCase) {
		c.Bundle["report_data"] = wrapBase64(attest.ReportDataB64(capturedKey, capturedOperatorID), 20)
		c.literalCPUReport(wrapBase64(base64.StdEncoding.EncodeToString(bound), 76))
	})

	// Stub gating.
	add(fx.stub("stub_allowed"), func(c *verdictCase) {
		c.AllowStub = true
		c.Expect = verdictExpect{Pass: true, FailureTag: tagp(""), VerifierID: VerifierIDBuiltin}
	})
	// The gate is the stub BOOL, ahead of the mode dispatch, so a dstack-tdx
	// bundle flagged stub never reaches DstackVerifier and attests no models.
	add(fx.base("stub_flag_on_a_dstack_bundle"), func(c *verdictCase) {
		c.AllowStub = true
		c.Bundle["stub"] = true
		c.Expect = verdictExpect{Pass: true, FailureTag: tagp(""), VerifierID: VerifierIDBuiltin}
	})
	// No quote binds a stub's posture, so its in_enclave claim is not
	// credited: crediting it would let a stub pass reach the enclave level.
	add(fx.stub("stub_allowed_with_an_in_enclave_posture"), func(c *verdictCase) {
		c.AllowStub = true
		c.Bundle["posture"] = &inject.TEEPosture{PlaintextTerminates: inject.PlaintextInEnclave}
		c.Expect = verdictExpect{Pass: true, FailureTag: tagp(""), VerifierID: VerifierIDBuiltin}
	})
	add(fx.stub("stub_refused"), func(c *verdictCase) {
		c.refuse(FailureStubNotAllowed, VerifierIDBuiltin)
	})
	add(fx.stub("stub_with_a_wrong_binding"), func(c *verdictCase) {
		c.AllowStub = true
		c.Bundle["report_data"] = base64.StdEncoding.EncodeToString(make([]byte, 32))
		c.refuse(FailureKeyBindingMismatch, VerifierIDBuiltin)
	})
	add(fx.stub("stub_mode_without_the_stub_flag"), func(c *verdictCase) {
		c.AllowStub = true
		delete(c.Bundle, "stub")
		c.refuse(FailureVerifierNotImpl, VerifierIDBuiltin)
	})

	// Mode dispatch.
	for _, mode := range []string{inject.TEEModeNvidiaCCTDX, inject.TEEModeNvidiaCCSEVSNP, "sev-snp-someday"} {
		add(fx.base("mode_"+mode+"_not_implemented"), func(c *verdictCase) {
			c.Advertisement["mode"] = mode
			c.Bundle["mode"] = mode
			c.refuse(FailureVerifierNotImpl, VerifierIDBuiltin)
		})
	}

	// The platform from the bytes.
	add(fx.base("quote_not_tdx"), func(c *verdictCase) {
		sgx := bytes.Clone(bound)
		sgx[4] = 0x00
		c.CPUReportQuote = fx.quoteNamed("sgx", sgx)
		c.refuse(FailureVendorChainInvalid, VerifierIDDstack)
	})
	add(fx.base("cpu_report_not_base64"), func(c *verdictCase) {
		c.literalCPUReport("!!!not base64!!!")
		c.refuse(FailureVendorChainInvalid, VerifierIDDstack)
	})
	add(fx.base("cpu_report_absent"), func(c *verdictCase) {
		c.CPUReportQuote = ""
		c.refuse(FailureVendorChainInvalid, VerifierIDDstack)
	})
	// The capture needs no padding; one byte past the signed region makes it
	// need two, which Go's StdEncoding then requires.
	add(fx.base("cpu_report_unpadded"), func(c *verdictCase) {
		longer := append(bytes.Clone(bound), 0)
		c.literalCPUReport(strings.TrimRight(base64.StdEncoding.EncodeToString(longer), "="))
		c.refuse(FailureVendorChainInvalid, VerifierIDDstack)
	})

	// The chain step and SPEC §3e's collateral precedence.
	chain := func(name, outcome, carried, collateral string, want verdictExpect) {
		add(fx.base(name), func(c *verdictCase) {
			c.Chain = outcome
			c.Carried = carried
			fx.withCollateral(c, collateral)
			want.VerifierID = VerifierIDDstack
			if want.Pass {
				want.AttestedModelIDs = modelIDs(models)
				want.MeasurementChecks = baseChecks()
			}
			c.Expect = want
		})
	}
	pass := verdictExpect{Pass: true, FailureTag: tagp("")}
	unreachable := verdictExpect{FailureTag: tagp(FailureCollateralUnreachable)}
	unreachableAfterCarried := verdictExpect{FailureTag: tagp(FailureCollateralUnreachable), CarriedCalled: true}
	invalid := verdictExpect{FailureTag: tagp(FailureVendorChainInvalid)}
	chain("chain_unavailable_carried_verifies", "unavailable", "ok", "fresh", verdictExpect{Pass: true, FailureTag: tagp(""), CarriedCalled: true})
	chain("chain_unavailable_carried_invalid", "unavailable", "invalid", "fresh", unreachableAfterCarried)
	chain("chain_unavailable_carried_out_of_date", "unavailable", "tcb:OutOfDate", "fresh", unreachableAfterCarried)
	chain("chain_unavailable_collateral_absent", "unavailable", "ok", "absent", unreachable)
	chain("chain_unavailable_collateral_incomplete", "unavailable", "ok", "incomplete", unreachable)
	chain("chain_unavailable_collateral_stale", "unavailable", "ok", "stale", unreachable)
	chain("chain_stale_cache_rejected", "stale_rejected", "ok", "fresh", unreachable)
	chain("chain_stale_cache_out_of_date", "stale_tcb:OutOfDate", "ok", "fresh", unreachable)
	chain("chain_stale_cache_up_to_date", "stale_tcb:UpToDate", "ok", "fresh", pass)
	chain("chain_out_of_date", "tcb:OutOfDate", "ok", "fresh", invalid)
	chain("chain_sw_hardening_needed", "tcb:SWHardeningNeeded", "ok", "fresh", invalid)
	chain("chain_invalid", "invalid", "ok", "fresh", invalid)

	// The replay and the measurement lists.
	add(fx.base("event_log_tampered"), func(c *verdictCase) {
		var events []map[string]any
		if err := json.Unmarshal([]byte(fx.eventLog), &events); err != nil {
			t.Fatal(err)
		}
		// A runtime event's: the boot events in IMR 0-2 are not replayed
		// into RTMR3, so editing one of those changes nothing.
		tamperedOne := false
		for _, e := range events {
			imr, _ := e["imr"].(float64)
			if p, _ := e["event_payload"].(string); p != "" && imr == 3 {
				e["event_payload"] = "aabb"
				tamperedOne = true
				break
			}
		}
		if !tamperedOne {
			t.Fatal("the capture's log has no runtime event with a payload")
		}
		tampered, err := json.Marshal(events)
		if err != nil {
			t.Fatal(err)
		}
		fx.eventLogs["tampered"] = string(tampered)
		c.EventLog = "tampered"
		c.refuse(FailureMeasurementMismatch, VerifierIDDstack)
	})
	add(fx.base("event_log_empty"), func(c *verdictCase) {
		fx.eventLogs["empty"] = "[]"
		c.EventLog = "empty"
		c.refuse(FailureMeasurementMismatch, VerifierIDDstack)
	})
	add(fx.base("os_image_not_trusted"), func(c *verdictCase) {
		c.Policy.TrustedOSImages = []string{strings.Repeat("00", 32)}
		c.refuse(FailureMeasurementMismatch, VerifierIDDstack)
	})
	add(fx.base("os_image_list_empty"), func(c *verdictCase) {
		c.Policy.TrustedOSImages = []string{}
		c.refuse(FailureMeasurementMismatch, VerifierIDDstack)
	})

	// dstack 0.6's storage-encrypted record. The capture is 0.6.5 and
	// records "1", so every base case is the encrypted one. The refusals
	// share their construction with the passes, so a pass proves the
	// edited log replays and a refusal can only come from the record.
	storage := func(name string, pass bool, payloads ...string) {
		add(fx.base(name), func(c *verdictCase) {
			q, log := fx.withStorageEvents(payloads...)
			c.CPUReportQuote = fx.quoteNamed(name, q)
			fx.eventLogs[name] = log
			c.EventLog = name
			if !pass {
				c.refuse(FailureMeasurementMismatch, VerifierIDDstack)
			}
		})
	}
	storage("storage_encrypted_recorded", true, "31")
	// The 0.5.x line records nothing, and passes.
	storage("storage_absent", true)
	storage("storage_unencrypted", false, "30")
	// A 0x prefix is trimmed, as for every measurement.
	storage("storage_encrypted_hex_prefixed", true, "0x31")
	// Only the byte dstack writes for "encrypted" counts.
	storage("storage_encrypted_spelled_true", false, "74727565")
	storage("storage_encrypted_empty_payload", false, "")
	// The first record counts, so a later "1" cannot cover an unencrypted boot.
	storage("storage_unencrypted_then_encrypted", false, "30", "31")

	// TDATTRIBUTES. The capture sets only SEPT_VE_DISABLE (bit 28), so the
	// base cases are a non-debug TD. Each case edits one attribute byte of
	// an otherwise passing quote, and the chain step is stubbed, so the
	// verdict can only come from the attribute check.
	tdAttrs := func(name string, pass bool, byteIdx int, value byte) {
		add(fx.base(name), func(c *verdictCase) {
			q := fx.boundQuote(capturedKey, capturedNodeID, models, nil, nil)
			attrs, ok := attest.QuoteTDAttributes(q)
			if !ok {
				fx.t.Fatal("the capture has no TDATTRIBUTES")
			}
			attrs[byteIdx] = value
			c.CPUReportQuote = fx.quoteNamed(name, q)
			if !pass {
				c.refuse(FailureMeasurementMismatch, VerifierIDDstack)
			}
		})
	}
	tdAttrs("td_debug", false, 0, 0x01)
	// Bits 7:1 are the rest of Intel's "TD under debug" group.
	tdAttrs("td_debug_reserved_tud_bit", false, 0, 0x80)
	// SEPT_VE_DISABLE cleared, and PERFMON (bit 63) set: neither is debug.
	tdAttrs("td_attributes_all_zero", true, 3, 0x00)
	tdAttrs("td_perfmon_set", true, 7, 0x80)
	// The attribute check runs after the chain: a debug quote whose chain
	// also fails reports the chain, as every quote-field check does.
	add(fx.base("td_debug_chain_invalid"), func(c *verdictCase) {
		c.CPUReportQuote = "td_debug"
		c.Chain = "invalid"
		c.refuse(FailureVendorChainInvalid, VerifierIDDstack)
	})

	// The boot chain. The capture is dstack-0.6.5 on tdx.small, which the
	// built-in table lists, so the base cases pass it; each case below edits
	// one register or the image the replay names, with the chain stubbed.
	//
	// dstack-0.6.4 shares 0.6.5's MRTD and RTMR0s and differs in RTMR1 and
	// RTMR2, which is what makes it the image to borrow from: a register
	// lifted from it matches some row, just not the one the replay names.
	const image064 = "feff3645893ad910d4f0e06d8f553cf80a7c9fede2ce0698fa63116283260366"
	builtin := attest.TrustedDstackBootChains()
	rowOf := func(osImage string) attest.BootChain {
		for _, b := range builtin {
			if b.OSImage == osImage {
				return b
			}
		}
		fx.t.Fatalf("no built-in boot chain for %s", osImage)
		return attest.BootChain{}
	}
	captured065 := rowOf(capturedOSImage)
	setReg := func(q []byte, reg int, hexValue string) {
		var dst []byte
		var ok bool
		if reg < 0 {
			dst, ok = attest.QuoteMRTD(q)
		} else {
			dst, ok = attest.QuoteRTMR(q, reg)
		}
		v, err := hex.DecodeString(hexValue)
		if !ok || err != nil || len(v) != len(dst) {
			fx.t.Fatalf("set register %d: ok=%v err=%v", reg, ok, err)
		}
		copy(dst, v)
	}
	bootReg := func(name string, pass bool, reg int, hexValue string) {
		add(fx.base(name), func(c *verdictCase) {
			q := fx.boundQuote(capturedKey, capturedNodeID, models, nil, nil)
			setReg(q, reg, hexValue)
			c.CPUReportQuote = fx.quoteNamed(name, q)
			if !pass {
				c.refuse(FailureMeasurementMismatch, VerifierIDDstack)
			}
		})
	}
	// One flipped register each, MRTD as -1.
	flip := func(v string) string { return "00" + v[2:] }
	bootReg("boot_mrtd_other", false, -1, flip(captured065.MRTD))
	bootReg("boot_rtmr0_other", false, 0, flip(captured065.RTMR0[0]))
	bootReg("boot_rtmr1_other", false, 1, flip(captured065.RTMR1))
	bootReg("boot_rtmr2_other", false, 2, flip(captured065.RTMR2))
	// RTMR0 is a set per image: tdx.large passes on 0.6.5 too.
	bootReg("boot_rtmr0_second_shape", true, 0, captured065.RTMR0[1])
	// 0.6.4's RTMR1 on a quote whose MRTD both images share: each register
	// is checked against the one row the replay names, not against any row.
	bootReg("boot_rtmr1_of_another_image", false, 1, rowOf(image064).RTMR1)
	bootReg("boot_rtmr2_of_another_image", false, 2, rowOf(image064).RTMR2)

	// The replay names a trusted image whose boot this is not: the forgery
	// the boot chain exists to catch, a guest writing a friendlier
	// os-image-hash into RTMR3.
	claimImage := func(name, osImage string) {
		q, log := fx.remeasured(func(events []map[string]json.RawMessage) []map[string]json.RawMessage {
			for _, e := range events {
				if string(e["event"]) == `"`+attest.EventOSImageHash+`"` {
					e["event_payload"] = json.RawMessage(`"` + osImage + `"`)
				}
			}
			return events
		})
		fx.quoteNamed(name, q)
		fx.eventLogs[name] = log
		add(fx.base(name), func(c *verdictCase) {
			c.CPUReportQuote = name
			c.EventLog = name
			c.Policy.TrustedOSImages = []string{osImage}
			c.refuse(FailureMeasurementMismatch, VerifierIDDstack)
		})
	}
	claimImage("boot_claims_another_image", image064)
	// Trusted but not yet measured: refused until the grid fills the row.
	claimImage("boot_image_not_measured", "91fd5d69ccee3e5ea4f2aeb8c9b632c4358c4ecfc29ba1aa6fb1e402af209829")

	// A caller's own table replaces the built-in one, and an empty one
	// refuses everything rather than reading as "unchecked".
	toVector := func(b attest.BootChain) verdictBootChain {
		return verdictBootChain{OSImage: b.OSImage, Name: b.Name, MRTD: b.MRTD, RTMR0: b.RTMR0, RTMR1: b.RTMR1, RTMR2: b.RTMR2}
	}
	add(fx.base("boot_policy_empty"), func(c *verdictCase) {
		c.Policy.TrustedBootChains = &[]verdictBootChain{}
		c.refuse(FailureMeasurementMismatch, VerifierIDDstack)
	})
	add(fx.base("boot_policy_own_row"), func(c *verdictCase) {
		c.Policy.TrustedBootChains = &[]verdictBootChain{toVector(captured065)}
	})
	add(fx.base("boot_policy_own_row_other_shape"), func(c *verdictCase) {
		row := toVector(captured065)
		row.RTMR0 = []string{captured065.RTMR0[1]}
		c.Policy.TrustedBootChains = &[]verdictBootChain{row}
		c.refuse(FailureMeasurementMismatch, VerifierIDDstack)
	})
	// The quote's RTMR0 is listed, but only on another image's row: each
	// register is judged against the replayed image's row, never the union.
	add(fx.base("boot_policy_rtmr0_on_another_row"), func(c *verdictCase) {
		own := toVector(captured065)
		own.RTMR0 = []string{captured065.RTMR0[1]}
		other := toVector(rowOf(image064))
		other.RTMR0 = []string{captured065.RTMR0[0]}
		c.Policy.TrustedBootChains = &[]verdictBootChain{own, other}
		c.refuse(FailureMeasurementMismatch, VerifierIDDstack)
	})
	// Register values compare case-insensitively, as every measurement does.
	add(fx.base("boot_policy_uppercase_row"), func(c *verdictCase) {
		row := toVector(captured065)
		row.OSImage, row.MRTD, row.RTMR1, row.RTMR2 = strings.ToUpper(row.OSImage), strings.ToUpper(row.MRTD), strings.ToUpper(row.RTMR1), strings.ToUpper(row.RTMR2)
		row.RTMR0 = []string{strings.ToUpper(row.RTMR0[0])}
		c.Policy.TrustedBootChains = &[]verdictBootChain{row}
	})
	// The boot chain runs after the OS-image check, so an untrusted image
	// is still refused there even with a matching row.
	add(fx.base("boot_row_for_untrusted_image"), func(c *verdictCase) {
		c.Policy.TrustedOSImages = []string{image064}
		c.Policy.TrustedBootChains = &[]verdictBootChain{toVector(captured065)}
		c.refuse(FailureMeasurementMismatch, VerifierIDDstack)
	})

	// The measured KMS. The capture's key-provider event names Phala's
	// 2026-11 KMS, so every base case passes it under the shared policy;
	// each case below rewrites or removes that one event. "none" pins no
	// KMS, so it checks nothing.
	trustedKMS := attest.PhalaKMSKeyProviderIDs()[0]
	keyProvider := func(name string, pass bool, policy string, payload *string) {
		q, log := fx.withKeyProvider(payload)
		fx.quoteNamed(name, q)
		fx.eventLogs[name] = log
		add(fx.base(name), func(c *verdictCase) {
			c.CPUReportQuote = name
			c.EventLog = name
			if policy != "" {
				c.Policy.ComposePolicy = policy
			}
			if !pass {
				c.refuse(FailureMeasurementMismatch, VerifierIDDstack)
			}
		})
	}
	str := func(s string) *string { return &s }
	keyProvider("kms_trusted_respelled", true, "",
		str(`{"name":"kms","id":"0X`+strings.ToUpper(trustedKMS)+`"}`))
	keyProvider("kms_leaked", false, "", str(leakedKMSKeyProvider))
	// A policy naming no KMS falls back to Phala's list, so it still refuses
	// the leaked root and still passes the trusted one.
	keyProvider("kms_leaked_policy_pins_none", false, "none", str(leakedKMSKeyProvider))
	keyProvider("kms_trusted_policy_pins_none", true, "none", str(`{"name":"kms","id":"`+trustedKMS+`"}`))

	// A caller's own list judges the replay in place of Phala's, and an
	// empty one falls back to Phala's as an absent one does. These bundles
	// carry no app_compose, so the document's key_provider_id is not read.
	const callerKMS = "3059301306072a8648ce3d0201aa"
	kmsList := func(name string, pass bool, ids []string, payload *string) {
		q, log := fx.withKeyProvider(payload)
		fx.quoteNamed(name, q)
		fx.eventLogs[name] = log
		add(fx.base(name), func(c *verdictCase) {
			c.CPUReportQuote = name
			c.EventLog = name
			c.Policy.ComposePolicy = "none"
			c.Policy.KeyProviderIDs = &ids
			if !pass {
				c.refuse(FailureMeasurementMismatch, VerifierIDDstack)
			}
		})
	}
	kmsList("kms_caller_list_names_the_replay", true, []string{callerKMS}, str(`{"name":"kms","id":"`+callerKMS+`"}`))
	kmsList("kms_caller_list_omits_phala", false, []string{callerKMS}, str(`{"name":"kms","id":"`+trustedKMS+`"}`))
	kmsList("kms_empty_list_falls_back_to_phala", true, []string{}, str(`{"name":"kms","id":"`+trustedKMS+`"}`))
	kmsList("kms_empty_list_refuses_the_leaked_root", false, []string{}, str(leakedKMSKeyProvider))
	keyProvider("kms_event_absent", false, "", nil)
	keyProvider("kms_not_a_kms", false, "", str(`{"name":"local","id":"`+trustedKMS+`"}`))
	// Exact field names: a case-folding decoder would read these as the
	// trusted KMS.
	keyProvider("kms_field_names_case_folded", false, "", str(`{"NAME":"kms","ID":"`+trustedKMS+`"}`))
	keyProvider("kms_id_not_a_string", false, "", str(`{"name":"kms","id":null}`))
	// Arrays, which JavaScript's loose comparisons coerce: String(["<id>"])
	// is the id itself and ["kms"] == "kms". Only the string checks refuse.
	keyProvider("kms_id_array", false, "", str(`{"name":"kms","id":["`+trustedKMS+`"]}`))
	keyProvider("kms_name_array", false, "", str(`{"name":["kms"],"id":"`+trustedKMS+`"}`))
	keyProvider("kms_id_empty", false, "", str(`{"name":"kms","id":""}`))
	keyProvider("kms_payload_not_an_object", false, "", str(`["kms","`+trustedKMS+`"]`))
	keyProvider("kms_payload_not_json", false, "", str(`kms`))
	// The bad byte sits in a field nothing reads, beside the trusted id, so
	// only the UTF-8 check can refuse it: a lossy decoder passes it.
	keyProvider("kms_payload_not_utf8", false, "", str(`{"name":"kms","id":"`+trustedKMS+`","x":"`+"\xff"+`"}`))
	keyProvider("kms_name_case_folded", false, "", str(`{"name":"KMS","id":"`+trustedKMS+`"}`))
	// ASCII whitespace around the id, the tab as a JSON escape.
	keyProvider("kms_id_padded", true, "", str(`{"name":"kms","id":" `+trustedKMS+`\t"}`))
	// Past the 1 KiB bound, however well-formed: Go's decoder refuses deep
	// nesting that JSON.parse accepts, so the bound decides instead.
	keyProvider("kms_payload_too_long", false, "", str(`{"name":"kms","id":"`+trustedKMS+`","x":"`+strings.Repeat("a", 1024)+`"}`))
	keyProvider("kms_payload_at_the_bound", true, "", str(`{"name":"kms","id":"`+trustedKMS+`","x":"`+strings.Repeat("a", 1024-len(`{"name":"kms","id":"`+trustedKMS+`","x":""}`))+`"}`))
	// A text decoder drops a leading BOM unless told not to; JSON refuses it.
	keyProvider("kms_payload_leading_bom", false, "", str("\xef\xbb\xbf"+`{"name":"kms","id":"`+trustedKMS+`"}`))
	// Only the two fields are read, and a repeated one reads its last value.
	keyProvider("kms_extra_field_ignored", true, "", str(`{"name":"kms","id":"`+trustedKMS+`","note":"x"}`))
	keyProvider("kms_repeated_name_last_wins", true, "", str(`{"name":"local","name":"kms","id":"`+trustedKMS+`"}`))
	keyProvider("kms_repeated_id_last_wins", false, "", str(`{"name":"kms","id":"`+trustedKMS+`","id":"00"}`))

	// The compose-hash guard: an empty pin is "no constraint" only under the
	// release match.
	captured := capturedAppCompose(t)
	clean, cleanCompose := cleanAppCompose(t)
	measuredQuote, measuredLog, measuredHash := fx.measuredRelease(clean)
	fx.quoteNamed("measured_release", measuredQuote)
	fx.eventLogs["measured_release"] = measuredLog
	skeleton, _, err := attest.ExtractComposeSkeleton(cleanCompose)
	if err != nil {
		t.Fatalf("extract skeleton: %v", err)
	}
	release := func(hashes []string) verdictPolicy {
		return verdictPolicy{
			TrustedOSImages:         []string{capturedOSImage},
			TrustedComposeHashes:    hashes,
			ComposePolicy:           "release",
			TrustedComposeSkeletons: []string{attest.ComposeSkeletonDigest(skeleton)},
			TrustedNodeImages:       []string{verdictReleaseImage},
		}
	}
	measured := func(name string, policy verdictPolicy, mutate func(*verdictCase)) {
		add(fx.base(name), func(c *verdictCase) {
			c.CPUReportQuote = "measured_release"
			c.EventLog = "measured_release"
			c.Bundle["app_compose"] = clean
			c.Policy = policy
			mutate(c)
		})
	}
	add(fx.base("compose_pin_empty_release_match_off"), func(c *verdictCase) {
		c.Policy.TrustedComposeHashes = []string{}
		c.refuse(FailureMeasurementMismatch, VerifierIDDstack)
	})
	add(fx.base("compose_pin_matching_release_match_off"), func(c *verdictCase) {
		c.Policy.ComposePolicy = "none"
	})
	measured("compose_pin_empty_release_match_on", release([]string{}), func(c *verdictCase) {
		c.Expect.MeasurementChecks = &verdictChecks{OSImage: true, ComposeRelease: true}
	})
	measured("compose_pin_matching_release_match_on", release([]string{measuredHash}), func(c *verdictCase) {
		c.Expect.MeasurementChecks = &verdictChecks{OSImage: true, ComposeRelease: true, ComposeHash: true}
	})
	measured("compose_pin_not_matching_release_match_on", release([]string{strings.Repeat("aa", 32)}), func(c *verdictCase) {
		c.refuse(FailureMeasurementMismatch, VerifierIDDstack)
	})
	measured("measured_document_shape_only", verdictPolicy{
		TrustedOSImages:      []string{capturedOSImage},
		TrustedComposeHashes: []string{measuredHash},
		ComposePolicy:        "shape_only",
	}, none)
	measured("measured_document_not_a_shipped_release", verdictPolicy{
		TrustedOSImages:      []string{capturedOSImage},
		TrustedComposeHashes: []string{},
		ComposePolicy:        "shipped",
	}, func(c *verdictCase) {
		c.refuse(FailureMeasurementMismatch, VerifierIDDstack)
	})
	// The same measured workload with neither its image nor its skeleton
	// listed, so only its release record can identify it.
	records, err := releaseRecords()
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range records.Cases {
		if want := attest.ComposeSkeletonDigest(skeleton); r.Name == "measured_workload" &&
			(r.ImageRef != verdictReleaseImage || !slices.Equal(r.Skeletons, []string{want})) {
			t.Fatalf("release_record_vectors.json records %s with %v; the measured workload is %s with %s. "+
				"Update measuredRecord* in go/attest/release_record_vectors_test.go and regenerate it first",
				r.ImageRef, r.Skeletons, verdictReleaseImage, want)
		}
	}
	unlisted := release([]string{})
	unlisted.TrustedComposeSkeletons, unlisted.TrustedNodeImages = nil, nil
	unlisted.AcceptReleaseRecords = true
	recorded := func(name, record string, pass bool, policy verdictPolicy) {
		measured(name, policy, func(c *verdictCase) {
			c.ReleaseRecord = record
			if pass {
				c.Expect.MeasurementChecks = &verdictChecks{OSImage: true, ComposeRelease: true}
			} else {
				c.refuse(FailureMeasurementMismatch, VerifierIDDstack)
			}
		})
	}
	recorded("release_record_identifies_an_unlisted_release", "measured_workload", true, unlisted)
	recorded("unlisted_release_with_no_record", "", false, unlisted)
	recorded("release_record_signed_without_approval", "measured_workload_signed_without_approval", false, unlisted)
	recorded("release_record_for_another_image", "valid", false, unlisted)
	recorded("release_record_for_another_skeleton", "measured_workload_with_another_skeleton", false, unlisted)
	recordsOff := unlisted
	recordsOff.AcceptReleaseRecords = false
	recorded("release_record_ignored_by_a_caller_who_accepts_none", "measured_workload", false, recordsOff)
	// A node on a listed release is not worse off for carrying a bad record.
	listed := release([]string{})
	listed.AcceptReleaseRecords = true
	recorded("release_record_refused_beside_a_listed_release", "measured_workload_signed_without_approval", true, listed)

	add(fx.base("compose_pin_does_not_bypass_the_release_match"), func(c *verdictCase) {
		c.Bundle["app_compose"] = captured
		c.Policy = release([]string{capturedComposeHash})
		c.refuse(FailureMeasurementMismatch, VerifierIDDstack)
	})
	add(fx.base("app_compose_absent_under_the_release_match"), func(c *verdictCase) {
		c.Policy = verdictPolicy{TrustedOSImages: []string{capturedOSImage}, TrustedComposeHashes: []string{}, ComposePolicy: "shipped"}
		c.refuse(FailureMeasurementMismatch, VerifierIDDstack)
	})
	// The capture's own document with the root key's name added to
	// allowed_envs, measured into the capture: a release in every other
	// respect, so the back door is the one rule that can refuse it.
	backdoored := withAllowedEnv(t, captured, "DSTACK_AUTHORIZED_KEYS")
	requireOnlyViolation(t, backdoored, attest.ViolationRootBackdoorEnv)
	bdQuote, bdLog, bdHash := fx.measuredRelease(backdoored)
	fx.quoteNamed("measured_backdoor", bdQuote)
	fx.eventLogs["measured_backdoor"] = bdLog
	add(fx.base("app_compose_installs_a_root_key"), func(c *verdictCase) {
		c.CPUReportQuote = "measured_backdoor"
		c.EventLog = "measured_backdoor"
		c.Bundle["app_compose"] = backdoored
		c.Policy.TrustedComposeHashes = []string{bdHash}
		c.refuse(FailureMeasurementMismatch, VerifierIDDstack)
	})
	// The capture's own document is a published release, clean under the
	// shared rules.
	add(fx.base("app_compose_captured_release"), func(c *verdictCase) {
		c.Bundle["app_compose"] = captured
	})
	add(fx.base("app_compose_not_the_measured_one"), func(c *verdictCase) {
		c.Bundle["app_compose"] = clean
		c.refuse(FailureMeasurementMismatch, VerifierIDDstack)
	})

	// Both halves of the signed report_data.
	add(fx.base("aux_binding_zero_upper_half"), func(c *verdictCase) {
		c.CPUReportQuote = fx.quoteNamed("zero_upper", spliceReportData(fx.quote, attest.ReportData(capturedKey, capturedOperatorID), [32]byte{}))
		c.refuse(FailureAuxBindingAbsent, VerifierIDDstack)
	})
	add(fx.base("quote_binds_another_key"), func(c *verdictCase) {
		c.CPUReportQuote = fx.quoteNamed("wrong_key", spliceReportData(fx.quote,
			attest.ReportData(verdictOtherKey, capturedOperatorID), fx.aux(capturedNodeID, models, nil, nil)))
		c.refuse(FailureKeyBindingMismatch, VerifierIDDstack)
	})
	add(fx.base("quote_truncated_inside_report_data"), func(c *verdictCase) {
		c.CPUReportQuote = fx.quoteNamed("truncated", bound[:600])
		c.refuse(FailureKeyBindingMismatch, VerifierIDDstack)
	})
	add(fx.base("aux_binding_for_a_sibling_node"), func(c *verdictCase) {
		c.CPUReportQuote = fx.quoteNamed("sibling_node", fx.boundQuote(capturedKey, capturedNodeID+1, models, nil, nil))
		c.refuse(FailureAuxBindingMismatch, VerifierIDDstack)
	})
	add(fx.base("catalog_withheld"), func(c *verdictCase) {
		delete(c.Bundle, "app_models")
		c.refuse(FailureHAppPreimageMissing, VerifierIDDstack)
	})
	add(fx.base("catalog_entry_missing_weights_digest"), func(c *verdictCase) {
		c.Bundle["app_models"] = []map[string]any{{"model_id": "qwen3-30b", "source": "hf/Qwen/Qwen3-30B", "weights_state": 1}}
		c.refuse(FailureHAppPreimageInvalid, VerifierIDDstack)
	})
	add(fx.base("catalog_duplicate_model_id"), func(c *verdictCase) {
		dup := capturedModels()
		dup[1].ModelID = dup[0].ModelID
		c.Bundle["app_models"] = dup
		c.refuse(FailureHAppPreimageInvalid, VerifierIDDstack)
	})
	add(fx.base("catalog_substituted"), func(c *verdictCase) {
		other := capturedModels()
		other[0].ModelID = "something-else"
		c.Bundle["app_models"] = other
		c.refuse(FailureAuxBindingMismatch, VerifierIDDstack)
	})
	var nonce [32]byte
	for i := range nonce {
		nonce[i] = byte(i + 0xa0)
	}
	add(fx.base("nonce_echoed_in_upper_case"), func(c *verdictCase) {
		c.CPUReportQuote = fx.quoteNamed("bound_nonce", fx.boundQuote(capturedKey, capturedNodeID, models, nil, &nonce))
		c.Bundle["nonce"] = strings.ToUpper(hex.EncodeToString(nonce[:]))
	})
	add(fx.base("nonce_malformed"), func(c *verdictCase) {
		c.Bundle["nonce"] = "zz"
		c.refuse(FailureAuxBindingMismatch, VerifierIDDstack)
	})

	// The posture and the upstream block mutate adds, bound into the quote they
	// are published with.
	posture := func(name string, p *inject.TEEPosture, mutate func(*verdictCase)) {
		add(fx.base(name), func(c *verdictCase) {
			c.Bundle["posture"] = p
			mutate(c)
			c.CPUReportQuote = fx.quoteNamed(name, spliceReportData(fx.quote, attest.ReportData(capturedKey, capturedOperatorID),
				fx.auxUpstream(capturedNodeID, models, p, fx.upstreamOf(c), nil)))
		})
	}
	posture("posture_in_enclave", &inject.TEEPosture{PlaintextTerminates: inject.PlaintextInEnclave},
		func(c *verdictCase) { c.Expect.PlaintextInEnclave = true })
	posture("posture_in_enclave_claims_an_attested_upstream", &inject.TEEPosture{
		PlaintextTerminates: inject.PlaintextInEnclave, UpstreamAttested: true,
	}, func(c *verdictCase) { c.refuse(FailureAdvertisementMismatch, VerifierIDDstack) })
	// Unknown must never read as the stronger claim.
	posture("posture_unrecognised_termination", &inject.TEEPosture{PlaintextTerminates: "somewhere_else"},
		func(c *verdictCase) { c.refuse(FailureAdvertisementMismatch, VerifierIDDstack) })
	posture("posture_in_enclave_names_an_upstream", &inject.TEEPosture{
		PlaintextTerminates: inject.PlaintextInEnclave, UpstreamBaseURL: "https://x",
	}, func(c *verdictCase) { c.refuse(FailureAdvertisementMismatch, VerifierIDDstack) })
	posture("posture_named_upstream_names_nobody", &inject.TEEPosture{
		PlaintextTerminates: inject.PlaintextNamedUpstream, ZeroRetention: true,
	}, func(c *verdictCase) { c.refuse(FailureAdvertisementMismatch, VerifierIDDstack) })
	posture("posture_xai_zero_retention", &inject.TEEPosture{
		PlaintextTerminates: inject.PlaintextNamedUpstream, UpstreamBaseURL: "https://api.x.ai/v1", ZeroRetention: true,
	}, none)
	posture("posture_gateway_without_attestation", &inject.TEEPosture{
		PlaintextTerminates: inject.PlaintextNamedUpstream, UpstreamBaseURL: verdictGatewayURL,
	}, func(c *verdictCase) { c.refuse(FailurePostureUpstreamUnverifiable, VerifierIDDstack) })
	attested := &inject.TEEPosture{
		PlaintextTerminates: inject.PlaintextNamedUpstream, UpstreamBaseURL: verdictGatewayURL, UpstreamAttested: true,
	}
	posture("posture_gateway_attested_with_aci", attested, func(c *verdictCase) {
		c.Bundle["upstream_attestation"] = map[string]any{"protocol": inject.UpstreamProtocolACI1, "base_url": verdictGatewayURL}
		c.Expect.UpstreamAppraised = true
	})
	posture("posture_router_attested_with_tinfoil", attested, func(c *verdictCase) {
		c.Bundle["upstream_attestation"] = map[string]any{"protocol": inject.UpstreamProtocolTinfoilV3, "base_url": verdictGatewayURL}
		c.Expect.UpstreamAppraised = true
	})
	posture("posture_gateway_attested_with_tinfoil_gateway", attested, func(c *verdictCase) {
		c.Bundle["upstream_attestation"] = map[string]any{"protocol": inject.UpstreamProtocolTinfoilGatewayV1, "base_url": verdictGatewayURL}
		c.Expect.UpstreamAppraised = true
	})
	// Sealed to model enclaves the node appraised: the one forwarding shape that
	// meets the enclave level. Each case after the first moves one input.
	block := func(edit func(map[string]any)) map[string]any {
		b := map[string]any{
			"protocol": inject.UpstreamProtocolTinfoilGatewayV1, "base_url": verdictGatewayURL,
			"enclaves": []map[string]any{{"model": "m", "host": "h", "keyset_digest": "sha256:01"}},
		}
		edit(b)
		return b
	}
	sealed := func(name string, p *inject.TEEPosture, want bool, edit func(map[string]any)) {
		posture(name, p, func(c *verdictCase) {
			c.Bundle["upstream_attestation"] = block(edit)
			c.Expect.UpstreamAppraised = true
			c.Expect.SealedToModelEnclaves = want
		})
	}
	withImages := *attested
	withImages.ImageUpstreamBaseURL = "https://api.x.ai/v1"
	sealed("sealed_to_model_enclaves", attested, true, func(map[string]any) {})
	sealed("sealed_with_an_image_upstream", &withImages, false, func(map[string]any) {})
	sealed("sealed_with_no_enclave_named", attested, false, func(b map[string]any) { delete(b, "enclaves") })
	// An empty list hashes as an absent one, so a relay can swap the two and the
	// block still verifies. They must read the same.
	sealed("sealed_with_an_empty_enclave_list", attested, false, func(b map[string]any) { b["enclaves"] = []any{} })
	sealed("sealed_with_an_empty_carve_out_list", attested, true, func(b map[string]any) { b["carve_outs"] = []any{} })
	sealed("sealed_block_for_another_upstream", attested, false, func(b map[string]any) { b["base_url"] = "https://other.example/v1" })
	sealed("sealed_block_under_aci", attested, false, func(b map[string]any) { b["protocol"] = inject.UpstreamProtocolACI1 })
	sealed("sealed_block_under_tinfoil_v3", attested, false, func(b map[string]any) { b["protocol"] = inject.UpstreamProtocolTinfoilV3 })
	posture("sealed_with_a_carve_out", attested, func(c *verdictCase) {
		c.Bundle["upstream_attestation"] = block(func(b map[string]any) { b["carve_outs"] = []string{"r:a"} })
		c.Expect.UpstreamAppraised = true
		c.Expect.UpstreamCarveOuts = []string{"r:a"}
	})
	// An xAI posture passes step 7 on zero retention, so the appraisal bit is
	// what keeps a block beside it from counting.
	posture("sealed_block_without_the_bound_bit", &inject.TEEPosture{
		PlaintextTerminates: inject.PlaintextNamedUpstream, UpstreamBaseURL: "https://api.x.ai/v1", ZeroRetention: true,
	}, func(c *verdictCase) {
		c.Bundle["upstream_attestation"] = block(func(b map[string]any) { b["base_url"] = "https://api.x.ai/v1" })
	})
	posture("posture_in_enclave_names_an_image_upstream", &inject.TEEPosture{
		PlaintextTerminates: inject.PlaintextInEnclave, ImageUpstreamBaseURL: "https://api.x.ai/v1",
	}, func(c *verdictCase) { c.refuse(FailureAdvertisementMismatch, VerifierIDDstack) })
	// A relay's edits to a block the quote commits to: each would raise the
	// level, and none verifies.
	for _, e := range []struct {
		name string
		was  func(map[string]any)
	}{
		{"upstream_carve_outs_stripped_after_the_quote", func(b map[string]any) { b["carve_outs"] = []string{"r:a"} }},
		{"upstream_protocol_renamed_after_the_quote", func(b map[string]any) { b["protocol"] = inject.UpstreamProtocolACI1 }},
	} {
		name := e.name
		add(fx.base(name), func(c *verdictCase) {
			c.Bundle["posture"] = attested
			c.Bundle["upstream_attestation"] = block(e.was)
			c.CPUReportQuote = fx.quoteNamed(name, spliceReportData(fx.quote, attest.ReportData(capturedKey, capturedOperatorID),
				fx.auxUpstream(capturedNodeID, models, attested, fx.upstreamOf(c), nil)))
			c.Bundle["upstream_attestation"] = block(func(map[string]any) {})
			c.refuse(FailureAuxBindingMismatch, VerifierIDDstack)
		})
	}
	// V2 binds no nonce, so a block naming it is no appraisal at all.
	posture("posture_router_attested_with_tinfoil_v2", attested, func(c *verdictCase) {
		c.Bundle["upstream_attestation"] = map[string]any{"protocol": "tinfoil/v2", "base_url": verdictGatewayURL}
		c.refuse(FailurePostureUpstreamUnverifiable, VerifierIDDstack)
	})
	carveOuts := []string{"root_backdoor_env:DSTACK_ROOT_PUBLIC_KEY"}
	posture("posture_gateway_attested_reports_carve_outs", attested, func(c *verdictCase) {
		c.Bundle["upstream_attestation"] = map[string]any{
			"protocol": inject.UpstreamProtocolACI1, "base_url": verdictGatewayURL, "carve_outs": carveOuts,
		}
		c.Expect.UpstreamCarveOuts = carveOuts
		c.Expect.UpstreamAppraised = true
	})
	posture("posture_gateway_attested_empty_carve_outs", attested, func(c *verdictCase) {
		c.Bundle["upstream_attestation"] = map[string]any{
			"protocol": inject.UpstreamProtocolACI1, "base_url": verdictGatewayURL, "carve_outs": []string{},
		}
		c.Expect.UpstreamAppraised = true
	})
	// Without the bound appraisal bit the block is not what the node vouches
	// for, so its list is not reported either.
	posture("posture_xai_carve_outs_not_reported", &inject.TEEPosture{
		PlaintextTerminates: inject.PlaintextNamedUpstream, UpstreamBaseURL: "https://api.x.ai/v1", ZeroRetention: true,
	}, func(c *verdictCase) {
		c.Bundle["upstream_attestation"] = map[string]any{
			"protocol": inject.UpstreamProtocolACI1, "base_url": "https://api.x.ai/v1", "carve_outs": carveOuts,
		}
	})
	// xAI passes on zero retention alone, so the bound bit can be set with no
	// block the verifier credits: neither case reports a list.
	xaiClaimsAppraisal := &inject.TEEPosture{
		PlaintextTerminates: inject.PlaintextNamedUpstream, UpstreamBaseURL: "https://api.x.ai/v1",
		ZeroRetention: true, UpstreamAttested: true,
	}
	posture("posture_appraisal_bit_without_a_block", xaiClaimsAppraisal, none)
	posture("posture_appraisal_bit_with_an_unknown_protocol", xaiClaimsAppraisal, func(c *verdictCase) {
		c.Bundle["upstream_attestation"] = map[string]any{
			"protocol": "other/1", "base_url": "https://api.x.ai/v1", "carve_outs": carveOuts,
		}
	})
	posture("posture_gateway_attested_without_a_block", attested, func(c *verdictCase) {
		c.refuse(FailurePostureUpstreamUnverifiable, VerifierIDDstack)
	})
	add(fx.base("posture_unhashable"), func(c *verdictCase) {
		c.Bundle["posture"] = map[string]any{"zero_retention": "yes"}
		c.refuse(FailurePosturePreimageInvalid, VerifierIDDstack)
	})
	add(fx.base("posture_added_after_the_quote"), func(c *verdictCase) {
		c.Bundle["posture"] = &inject.TEEPosture{PlaintextTerminates: inject.PlaintextInEnclave}
		c.refuse(FailureAuxBindingMismatch, VerifierIDDstack)
	})

	return cases
}

// wrapBase64 inserts CRLF every n characters.
func wrapBase64(s string, n int) string {
	var b strings.Builder
	for i := 0; i < len(s); i += n {
		if i > 0 {
			b.WriteString("\r\n")
		}
		b.WriteString(s[i:min(i+n, len(s))])
	}
	return b.String()
}

// withAllowedEnv is doc with name added to its allowed_envs. The other fields
// are kept as raw JSON; key order changes, which only moves the compose hash
// the caller measures anyway.
func withAllowedEnv(t *testing.T, doc, name string) string {
	t.Helper()
	var fields map[string]json.RawMessage
	if err := json.Unmarshal([]byte(doc), &fields); err != nil {
		t.Fatalf("app_compose: %v", err)
	}
	var envs []string
	if raw, ok := fields["allowed_envs"]; ok {
		if err := json.Unmarshal(raw, &envs); err != nil {
			t.Fatalf("allowed_envs: %v", err)
		}
	}
	raw, err := json.Marshal(append(envs, name))
	if err != nil {
		t.Fatal(err)
	}
	fields["allowed_envs"] = raw
	out, err := json.Marshal(fields)
	if err != nil {
		t.Fatal(err)
	}
	return string(out)
}

// requireOnlyViolation fails unless the vectors' shared rules refuse doc for
// want alone, so a case named for that rule cannot pass on another.
func requireOnlyViolation(t *testing.T, doc string, want attest.ViolationCode) {
	t.Helper()
	pol, err := verdictComposePolicy(verdictPolicy{ComposePolicy: "shape_only"})
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte(doc))
	_, err = attest.VerifyAppCompose(doc, map[string]string{attest.EventComposeHash: hex.EncodeToString(sum[:])}, pol)
	var pe *attest.ComposePolicyError
	if !errors.As(err, &pe) || len(pe.Violations) != 1 || pe.Violations[0].Code != want {
		t.Fatalf("the document refuses with %v, want %s alone", err, want)
	}
}
