/*
 * Copyright (c) 2026. TxnLab Inc.
 * SPDX-License-Identifier: Apache-2.0
 */

package zs

import (
	"context"
	"io"
	"log/slog"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/TxnLab/zerosignal/go/selection"
	"github.com/TxnLab/zerosignal/go/wire"
	"github.com/TxnLab/zerosignal/go/zs/tee"
)

// minimalTEEServer builds a Client with just enough wiring to drive
// pickCandidates and a turn through their TEE-filter branches.
// Skips the wallet / keystore / reserve-client wiring that the full
// admission flow needs — TEE filtering happens before any of that.
func minimalTEEServer(t *testing.T, ops []Operator) *Client {
	t.Helper()
	registry, err := NewStaticRegistryProvider(ops)
	if err != nil {
		t.Fatalf("NewStaticRegistryProvider: %v", err)
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	return &Client{
		cfg:              Config{Privacy: PrivacyDirect, Affinity: Affinity{Policy: AffinityNone}},
		log:              log,
		registryProvider: registry,
	}
}

func teeOp(id uint64, model string, tee *TEEStatus) Operator {
	return Operator{
		ID:      id,
		BaseURL: "http://op.example",
		Models:  []string{model},
		ModelCapacities: map[string]ModelCapacity{
			model: {ContextWindow: 128_000, MaxOutputTokens: 16_384},
		},
		TEE:          tee,
		ProtoVersion: wire.ProtoVersion,
	}
}

var attestedTEE = &TEEStatus{
	Mode:                  "dstack-tdx",
	VerifierID:            tee.VerifierIDDstack,
	Verified:              true,
	OSImageChecked:        true,
	ComposeReleaseChecked: true,
}

// unreleasedTEE passed on a trusted image whose compose matched no published
// release: verified, and still not attested. A pick that read the pass alone
// would keep it.
var unreleasedTEE = &TEEStatus{
	Mode:           "dstack-tdx",
	VerifierID:     tee.VerifierIDDstack,
	Verified:       true,
	OSImageChecked: true,
}

var failedTEE = &TEEStatus{
	Mode:       "stub",
	VerifierID: tee.VerifierIDBuiltin,
	Verified:   false,
	FailureTag: tee.FailureStubNotAllowed,
}

// The enclave level's shapes. attestedTEE above stands for a node forwarding
// to a named upstream on zero retention: attested, and not enclave-only.
var (
	inEnclaveTEE = withTEE(attestedTEE, func(s *TEEStatus) { s.PlaintextInEnclave = true })
	appraisedTEE = withTEE(attestedTEE, func(s *TEEStatus) { s.UpstreamAppraised = true })
	carvedOutTEE = withTEE(attestedTEE, func(s *TEEStatus) {
		s.UpstreamAppraised = true
		s.UpstreamCarveOuts = []string{"root_backdoor_env:DSTACK_ROOT_PUBLIC_KEY"}
	})
	sealedTEE = withTEE(attestedTEE, func(s *TEEStatus) {
		s.UpstreamAppraised = true
		s.SealedToModelEnclaves = true
	})
)

func withTEE(base *TEEStatus, edit func(*TEEStatus)) *TEEStatus {
	s := *base
	edit(&s)
	return &s
}

func TestTEEStatus_EnclaveOnly(t *testing.T) {
	for _, tc := range []struct {
		name   string
		status *TEEStatus
		want   bool
	}{
		{"attested with a bound in_enclave posture", inEnclaveTEE, true},
		{"attested and sealed to model enclaves", sealedTEE, true},
		{"sealed on a failed verdict", withTEE(sealedTEE, func(s *TEEStatus) { s.Verified = false }), false},
		// An appraised upstream may be only a front enclave.
		{"attested with an appraised upstream and no carve-outs", appraisedTEE, false},
		{"attested with an appraised upstream that admits a carve-out", carvedOutTEE, false},
		{"attested forwarding to a zero-retention upstream", attestedTEE, false},
		{"in_enclave on a failed verdict", withTEE(inEnclaveTEE, func(s *TEEStatus) { s.Verified = false }), false},
		{"in_enclave without the release match", withTEE(inEnclaveTEE, func(s *TEEStatus) { s.ComposeReleaseChecked = false }), false},
		{"in_enclave without the image match", withTEE(inEnclaveTEE, func(s *TEEStatus) { s.OSImageChecked = false }), false},
		{"no status", nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.status.EnclaveOnly(); got != tc.want {
				t.Errorf("EnclaveOnly = %v, want %v", got, tc.want)
			}
			if got := (Operator{TEE: tc.status}).IsTEEEnclaveOnly(); got != tc.want {
				t.Errorf("IsTEEEnclaveOnly = %v, want %v", got, tc.want)
			}
		})
	}
}

// The enclave level takes the in_enclave nodes and those sealed to model
// enclaves. A node forwarding any other way, to an appraised upstream or not,
// passes only the attested level.
func TestPickCandidates_EnclaveSkipsAnAttestedForwarder(t *testing.T) {
	srv := minimalTEEServer(t, []Operator{
		teeOp(1, "gpt-4o-mini", attestedTEE),
		teeOp(2, "gpt-4o-mini", appraisedTEE),
		teeOp(3, "gpt-4o-mini", carvedOutTEE),
		teeOp(4, "gpt-4o-mini", inEnclaveTEE),
		teeOp(5, "gpt-4o-mini", sealedTEE),
	})
	pick := func(req teeRequirement) []uint64 {
		res, err := srv.pickCandidates(context.Background(), endpointChatCompletions, "gpt-4o-mini", []byte(`{"model":"gpt-4o-mini"}`),
			SizingRequest{Model: "gpt-4o-mini", InputTokens: 100, MaxOutputTokens: 100}, req, selection.ImageToolBudgets{}, selection.RoutingPreferences{})
		if err != nil {
			t.Fatalf("pickCandidates: %v", err)
		}
		if res.TEEBlocked {
			t.Fatalf("level %d: TEEBlocked with enclave-only nodes in the pool", req)
		}
		ids := make([]uint64, len(res.Operators))
		for i, op := range res.Operators {
			ids[i] = op.ID
		}
		slices.Sort(ids)
		return ids
	}
	if got := pick(teeEnclave); !slices.Equal(got, []uint64{4, 5}) {
		t.Errorf("enclave level kept %v, want [4 5]", got)
	}
	if got := pick(teeAttested); !slices.Equal(got, []uint64{1, 2, 3, 4, 5}) {
		t.Errorf("attested level kept %v, want all five", got)
	}
}

// The max_output clamp reads only the nodes the request's level can reach: an
// attested forwarder's larger ceiling must not lift an enclave turn's clamp
// above what its enclave-only nodes serve.
func TestPoolMaxOutput_EnclaveLevelIgnoresAnAttestedForwarder(t *testing.T) {
	capped := func(op Operator, maxOut uint64) Operator {
		c := op.ModelCapacities[op.Models[0]]
		c.MaxOutputTokens, c.ContextWindow = maxOut, 1_000_000
		op.ModelCapacities[op.Models[0]] = c
		return op
	}
	enclave, forwarder := spellingOp(1, "a", "hf:org/m", 1), spellingOp(2, "a", "hf:org/m", 1)
	enclave.TEE, forwarder.TEE = inEnclaveTEE, attestedTEE
	srv := minimalTEEServer(t, []Operator{capped(enclave, 8192), capped(forwarder, 32768)})
	for _, tc := range []struct {
		level teeRequirement
		want  uint64
	}{{teeEnclave, 8192}, {teeAttested, 32768}} {
		if got := srv.poolMaxOutput(context.Background(), "a", tc.level, selection.RoutingPreferences{}); got != tc.want {
			t.Errorf("level %d: ceiling %d, want %d", tc.level, got, tc.want)
		}
	}
}

func TestPickCandidates_EnclaveWithOnlyForwardersSetsTEEBlocked(t *testing.T) {
	srv := minimalTEEServer(t, []Operator{
		teeOp(1, "gpt-4o-mini", attestedTEE),
		teeOp(2, "gpt-4o-mini", carvedOutTEE),
		teeOp(3, "gpt-4o-mini", appraisedTEE),
	})
	pick, err := srv.pickCandidates(context.Background(), endpointChatCompletions, "gpt-4o-mini", []byte(`{"model":"gpt-4o-mini"}`),
		SizingRequest{Model: "gpt-4o-mini", InputTokens: 100, MaxOutputTokens: 100}, teeEnclave, selection.ImageToolBudgets{}, selection.RoutingPreferences{})
	if err != nil {
		t.Fatalf("pickCandidates: %v", err)
	}
	if !pick.TEEBlocked || len(pick.Operators) != 0 {
		t.Fatalf("got TEEBlocked=%v with %d operators, want blocked and empty", pick.TEEBlocked, len(pick.Operators))
	}
}

// The response-id pin is checked past the shared filter, so it applies the
// level itself.
func TestPickCandidates_EnclaveOverridesAResponseIDPinOnAForwarder(t *testing.T) {
	const model = "gpt-4o-mini"
	body := []byte(`{"model":"gpt-4o-mini","previous_response_id":"rid","input":[]}`)
	for _, tc := range []struct {
		status      *TEEStatus
		wantBlocked bool
	}{{attestedTEE, true}, {inEnclaveTEE, false}} {
		srv := minimalTEEServer(t, []Operator{teeOp(1, model, tc.status)})
		srv.responseAffinity = NewIDAffinity(16, time.Minute, time.Now)
		srv.responseAffinity.Record(1, 0, []string{"rid"})
		pick, err := srv.pickCandidates(context.Background(), endpointResponses, model, body,
			SizingRequest{Model: model, InputTokens: 100, MaxOutputTokens: 100}, teeEnclave, selection.ImageToolBudgets{}, selection.RoutingPreferences{})
		if err != nil {
			t.Fatalf("pickCandidates: %v", err)
		}
		if pick.TEEBlocked != tc.wantBlocked {
			t.Errorf("enclave-only %v: TEEBlocked = %v, want %v", tc.status.EnclaveOnly(), pick.TEEBlocked, tc.wantBlocked)
		}
	}
}

// A strict pin on an attested forwarder is not stale evidence, so its reason
// must not tell the caller to wait for a refresh. One that lost its
// attestation is, and must.
func TestPickCandidates_EnclaveStrictPinSaysWhy(t *testing.T) {
	const model = "gpt-4o-mini"
	for _, tc := range []struct {
		name   string
		status *TEEStatus
		want   string
	}{
		{"forwarder", attestedTEE, "outside an enclave"},
		{"attestation lost", nil, "no longer has current TEE attestation"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pinned := teeOp(7, model, tc.status)
			srv := minimalTEEServer(t, []Operator{teeOp(1, model, inEnclaveTEE), pinned})
			srv.cfg.Affinity.Policy = AffinityStrict
			srv.toolAffinity = NewIDAffinity(16, time.Minute, time.Now)
			srv.toolAffinity.Record(pinned.ID, pinned.NodeID, []string{"call_1"})
			res, err := srv.pickCandidates(context.Background(), endpointChatCompletions, model,
				[]byte(`{"model":"gpt-4o-mini","messages":[{"role":"tool","tool_call_id":"call_1","content":"x"}]}`),
				SizingRequest{Model: model, InputTokens: 100, MaxOutputTokens: 100}, teeEnclave, selection.ImageToolBudgets{}, selection.RoutingPreferences{})
			if err != nil {
				t.Fatalf("pickCandidates: %v", err)
			}
			if r := res.TEEBlockedReason; !res.TEEBlocked || !strings.Contains(r, "operator 7 node") || !strings.Contains(r, tc.want) {
				t.Fatalf("TEEBlocked=%v reason=%q, want the pin named with %q", res.TEEBlocked, r, tc.want)
			}
		})
	}
}

func TestDispatch_RequireEnclave_OnlyForwardersIsNoTEECapacity(t *testing.T) {
	for _, tc := range []struct {
		name string
		req  Request
		cfg  func(*Config)
	}{
		{"request", Request{RequireEnclave: true}, nil},
		{"request asking for both levels", Request{RequireTEE: true, RequireEnclave: true}, nil},
		{"config", Request{}, func(c *Config) { c.RequireEnclaveModels = []string{"gpt-4o-mini"} }},
		{"config listing both levels", Request{}, func(c *Config) {
			c.RequireTEEModels = []string{"gpt-4o-mini"}
			c.RequireEnclaveModels = []string{"gpt-4o-mini"}
		}},
		{"attested request, enclave config", Request{RequireTEE: true}, func(c *Config) { c.RequireEnclaveModels = []string{"gpt-4o-mini"} }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := minimalTEEServer(t, []Operator{
				teeOp(1, "gpt-4o-mini", attestedTEE),
				teeOp(2, "gpt-4o-mini", carvedOutTEE),
				teeOp(3, "gpt-4o-mini", appraisedTEE),
			})
			srv.tokenizer = testTokenizer()
			if tc.cfg != nil {
				tc.cfg(&srv.cfg)
			}
			req := tc.req
			req.Endpoint = EndpointChatCompletions
			req.Body = []byte(`{"model":"gpt-4o-mini","max_completion_tokens":100}`)
			ze := requestErr(t, srv, req)
			if ze.Code != "no_tee_capacity" || ze.Kind != KindNoRoute || !strings.Contains(ze.Message, "enclave") {
				t.Fatalf("error = %s/%s %q, want no_route/no_tee_capacity naming the enclave level", ze.Kind, ze.Code, ze.Message)
			}
		})
	}
}

// RequireEnclaveModels follows a model across its spellings as
// RequireTEEModels does. The nodes are attested forwarders, so only the
// enclave gate refuses them; an ungated turn reaches reserve, which refuses it.
func TestDispatch_RequireEnclaveFollowsTheModelAcrossSpellings(t *testing.T) {
	for _, tc := range []struct {
		listed, requested string
		gated             bool
	}{
		{"b", "a", true},
		{"a", "b", true},
		{"other", "a", false},
	} {
		a, b := spellingOp(1, "a", "hf:org/m", 1), spellingOp(2, "b", "hf:org/m", 1)
		a.TEE, b.TEE = attestedTEE, attestedTEE
		srv, _ := admitClient(t, []Operator{a, b}, nil)
		srv.cfg.RequireTEEModels = []string{tc.requested}
		srv.cfg.RequireEnclaveModels = []string{tc.listed}
		ze := turnErr(t, srv, `{"model":"`+tc.requested+`","max_completion_tokens":100}`)
		if gated := ze.Code == "no_tee_capacity"; gated != tc.gated {
			t.Errorf("listed %s, requested %s: error %s, want gated %v", tc.listed, tc.requested, ze.Code, tc.gated)
		}
	}
}

// A strict tool-call pin whose node lost its attestation blocks, and the 503
// names the pin and the prefer escape rather than claiming the pool has no
// attested node: here op 1 is attested and serves the model.
func TestPickCandidates_ToolAffinityStrict_UnattestedNamesThePin(t *testing.T) {
	const model = "gpt-4o-mini"
	pinned := teeOp(7, model, nil)
	pick := func(policy AffinityPolicy) pickResult {
		srv := minimalTEEServer(t, []Operator{teeOp(1, model, attestedTEE), pinned})
		srv.cfg.Affinity.Policy = policy
		srv.toolAffinity = NewIDAffinity(16, time.Minute, time.Now)
		srv.toolAffinity.Record(pinned.ID, pinned.NodeID, []string{"call_1"})
		res, err := srv.pickCandidates(context.Background(), endpointChatCompletions, model,
			[]byte(`{"model":"gpt-4o-mini","messages":[{"role":"tool","tool_call_id":"call_1","content":"x"}]}`),
			SizingRequest{Model: model, InputTokens: 100, MaxOutputTokens: 100}, teeAttested, selection.ImageToolBudgets{}, selection.RoutingPreferences{})
		if err != nil {
			t.Fatalf("pickCandidates: %v", err)
		}
		return res
	}

	res := pick(AffinityStrict)
	if !res.TEEBlocked || len(res.Operators) != 0 {
		t.Fatalf("strict: got %+v, want empty + TEEBlocked", res)
	}
	if r := res.TEEBlockedReason; !strings.Contains(r, "operator 7 node") || !strings.Contains(r, "affinity policy to prefer") {
		t.Errorf("reason = %q, want the pinned node and the prefer hint", r)
	}

	res = pick(AffinityPrefer)
	if res.TEEBlocked || res.TEEBlockedReason != "" || len(res.Operators) != 1 || res.Operators[0].ID != 1 {
		t.Fatalf("prefer: got %+v, want only the attested op 1 and no reason", res)
	}
}

// The pin-specific reason is only for a strict pin that lost its attestation.
// When the pool itself has no attested node the pool's message stands: under
// prefer, and under strict when the pin is attested but was dropped earlier.
func TestPickCandidates_TEEBlockedReasonOnlyBlamesAStrictUnattestedPin(t *testing.T) {
	const model = "gpt-4o-mini"
	body := []byte(`{"model":"gpt-4o-mini","messages":[{"role":"tool","tool_call_id":"call_1","content":"x"}]}`)
	cases := []struct {
		name   string
		policy AffinityPolicy
		pinned Operator
	}{
		{"prefer, unattested pin", AffinityPrefer, teeOp(7, model, nil)},
		{"strict, attested pin on another wire generation", AffinityStrict, func() Operator {
			o := teeOp(7, model, attestedTEE)
			o.ProtoVersion = "1.0"
			return o
		}()},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := minimalTEEServer(t, []Operator{teeOp(1, model, nil), tc.pinned})
			srv.cfg.Affinity.Policy = tc.policy
			srv.toolAffinity = NewIDAffinity(16, time.Minute, time.Now)
			srv.toolAffinity.Record(tc.pinned.ID, tc.pinned.NodeID, []string{"call_1"})
			res, err := srv.pickCandidates(context.Background(), endpointChatCompletions, model, body,
				SizingRequest{Model: model, InputTokens: 100, MaxOutputTokens: 100}, teeAttested, selection.ImageToolBudgets{}, selection.RoutingPreferences{})
			if err != nil {
				t.Fatalf("pickCandidates: %v", err)
			}
			if !res.TEEBlocked || res.TEEBlockedReason != "" {
				t.Fatalf("got TEEBlocked=%v reason=%q, want the pool's block with no pin reason", res.TEEBlocked, res.TEEBlockedReason)
			}
		})
	}
}

// End to end: the strict pin's reason is the error the caller sees.
func TestDispatch_StrictUnattestedPinNamesThePin(t *testing.T) {
	const model = "gpt-4o-mini"
	pinned := teeOp(7, model, nil)
	srv := minimalTEEServer(t, []Operator{teeOp(1, model, attestedTEE), pinned})
	srv.tokenizer = testTokenizer()
	srv.cfg.Affinity.Policy = AffinityStrict
	srv.toolAffinity = NewIDAffinity(16, time.Minute, time.Now)
	srv.toolAffinity.Record(pinned.ID, pinned.NodeID, []string{"call_1"})

	ze := requestErr(t, srv, Request{
		Endpoint:   EndpointChatCompletions,
		Body:       []byte(`{"model":"gpt-4o-mini","max_completion_tokens":100,"messages":[{"role":"tool","tool_call_id":"call_1","content":"x"}]}`),
		RequireTEE: true,
	})
	if ze.Code != "no_tee_capacity" || !strings.Contains(ze.Message, "pinned (strict affinity) to operator 7") {
		t.Fatalf("error = %s: %q, want no_tee_capacity naming the pin", ze.Code, ze.Message)
	}
}

func TestPickCandidates_TEEFilter_KeepsOnlyAttested(t *testing.T) {
	srv := minimalTEEServer(t, []Operator{
		teeOp(1, "gpt-4o-mini", attestedTEE),
		teeOp(2, "gpt-4o-mini", nil),       // doesn't advertise
		teeOp(3, "gpt-4o-mini", failedTEE), // advertised but failed
		teeOp(4, "gpt-4o-mini", unreleasedTEE),
	})

	pick, err := srv.pickCandidates(context.Background(), endpointChatCompletions, "gpt-4o-mini", []byte(`{"model":"gpt-4o-mini"}`),
		SizingRequest{Model: "gpt-4o-mini", InputTokens: 100, MaxOutputTokens: 100}, teeAttested, selection.ImageToolBudgets{}, selection.RoutingPreferences{})
	if err != nil {
		t.Fatalf("pickCandidates: %v", err)
	}

	if pick.TEEBlocked {
		t.Fatalf("TEEBlocked unexpectedly set; surviving operators: %d", len(pick.Operators))
	}
	if len(pick.Operators) != 1 || pick.Operators[0].ID != 1 {
		ids := make([]uint64, len(pick.Operators))
		for i, op := range pick.Operators {
			ids[i] = op.ID
		}
		t.Fatalf("expected only op 1; got %v", ids)
	}
}

func TestPickCandidates_TEEFilter_AllNonAttestedSetsTEEBlocked(t *testing.T) {
	srv := minimalTEEServer(t, []Operator{
		teeOp(1, "gpt-4o-mini", nil),
		teeOp(2, "gpt-4o-mini", failedTEE),
		teeOp(3, "gpt-4o-mini", unreleasedTEE),
	})

	pick, err := srv.pickCandidates(context.Background(), endpointChatCompletions, "gpt-4o-mini", []byte(`{"model":"gpt-4o-mini"}`),
		SizingRequest{Model: "gpt-4o-mini", InputTokens: 100, MaxOutputTokens: 100}, teeAttested, selection.ImageToolBudgets{}, selection.RoutingPreferences{})
	if err != nil {
		t.Fatalf("pickCandidates: %v", err)
	}

	if !pick.TEEBlocked {
		t.Fatalf("TEEBlocked should be set when no attested operator survives; got %d operators", len(pick.Operators))
	}
	if len(pick.Operators) != 0 {
		t.Errorf("Operators should be empty; got %d", len(pick.Operators))
	}
}

func TestPickCandidates_TEEFilter_NoOpWhenRequireFalse(t *testing.T) {
	// Same registry as the strict test, but requireTEE=false → all
	// three operators survive.
	srv := minimalTEEServer(t, []Operator{
		teeOp(1, "gpt-4o-mini", attestedTEE),
		teeOp(2, "gpt-4o-mini", nil),
		teeOp(3, "gpt-4o-mini", failedTEE),
	})

	pick, err := srv.pickCandidates(context.Background(), endpointChatCompletions, "gpt-4o-mini", []byte(`{"model":"gpt-4o-mini"}`),
		SizingRequest{Model: "gpt-4o-mini", InputTokens: 100, MaxOutputTokens: 100}, teeNone, selection.ImageToolBudgets{}, selection.RoutingPreferences{})
	if err != nil {
		t.Fatalf("pickCandidates: %v", err)
	}

	if pick.TEEBlocked {
		t.Errorf("TEEBlocked set with requireTEE=false")
	}
	if len(pick.Operators) != 3 {
		t.Errorf("got %d operators, want 3", len(pick.Operators))
	}
}

func TestPickCandidates_TEEFilter_RegistryMissTakesPrecedence(t *testing.T) {
	// No operators serve the requested model at all — RegistryCount
	// = 0, no TEE filter even runs. The dispatch caller should see
	// the existing no_operator path, not no_tee_capacity.
	srv := minimalTEEServer(t, nil)

	pick, err := srv.pickCandidates(context.Background(), endpointChatCompletions, "gpt-4o-mini", []byte(`{}`),
		SizingRequest{Model: "gpt-4o-mini", InputTokens: 1, MaxOutputTokens: 1}, teeAttested, selection.ImageToolBudgets{}, selection.RoutingPreferences{})
	if err != nil {
		t.Fatalf("pickCandidates: %v", err)
	}
	if pick.TEEBlocked {
		t.Errorf("TEEBlocked should not fire when registry is empty for the model")
	}
	if pick.RegistryCount != 0 {
		t.Errorf("RegistryCount = %d, want 0", pick.RegistryCount)
	}
}

// The previous_response_id pin resolves its operator by id, past the shared
// filter, so it applies the TEE rule itself. A node that passed on no
// published release must still override the pin, and an attested one keeps it.
func TestPickCandidates_TEEFilter_ResponseIDPin(t *testing.T) {
	const model = "gpt-4o-mini"
	body := []byte(`{"model":"gpt-4o-mini","previous_response_id":"rid","input":[]}`)
	sizing := SizingRequest{Model: model, InputTokens: 100, MaxOutputTokens: 100}
	for _, tc := range []struct {
		name        string
		status      *TEEStatus
		wantBlocked bool
	}{
		{"attested keeps the pin", attestedTEE, false},
		{"verified on no published release overrides it", unreleasedTEE, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := minimalTEEServer(t, []Operator{teeOp(1, model, tc.status)})
			srv.responseAffinity = NewIDAffinity(16, time.Minute, time.Now)
			srv.responseAffinity.Record(1, 0, []string{"rid"})
			pick, err := srv.pickCandidates(context.Background(), endpointResponses, model, body, sizing,
				teeAttested, selection.ImageToolBudgets{}, selection.RoutingPreferences{})
			if err != nil {
				t.Fatalf("pickCandidates: %v", err)
			}
			if pick.AffinityBlocked {
				t.Fatalf("the pin did not resolve: %s", pick.AffinityBlockReason)
			}
			if pick.TEEBlocked != tc.wantBlocked {
				t.Fatalf("TEEBlocked = %v, want %v", pick.TEEBlocked, tc.wantBlocked)
			}
		})
	}
}

func TestDispatch_RequireTEE_TriggersFilter(t *testing.T) {
	// End-to-end: two non-TEE operators and a request that requires TEE →
	// no_tee_capacity from the turn's translation of pickResult.TEEBlocked.
	srv := minimalTEEServer(t, []Operator{
		teeOp(1, "gpt-4o-mini", nil),
		teeOp(2, "gpt-4o-mini", failedTEE),
	})

	// The turn needs the tokenizer to estimate input tokens — without it, the
	// tokenize path would fail before we reach the pickCandidates call.
	srv.tokenizer = testTokenizer()

	ze := requestErr(t, srv, Request{
		Endpoint:   EndpointChatCompletions,
		Body:       []byte(`{"model":"gpt-4o-mini","max_completion_tokens":100}`),
		RequireTEE: true,
	})
	if ze.Code != "no_tee_capacity" || ze.Kind != KindNoRoute {
		t.Fatalf("error = %s/%s, want no_route/no_tee_capacity", ze.Kind, ze.Code)
	}
}

func TestDispatch_RequireForModels_TriggersFilter(t *testing.T) {
	// Same shape as above, but the requirement comes from
	// Config.RequireTEEModels rather than the request. Should produce the
	// same no_tee_capacity.
	srv := minimalTEEServer(t, []Operator{
		teeOp(1, "gpt-4o-mini", nil),
	})
	srv.cfg.RequireTEEModels = []string{"gpt-4o-mini"}
	srv.tokenizer = testTokenizer()

	ze := turnErr(t, srv, `{"model":"gpt-4o-mini","max_completion_tokens":100}`)
	if ze.Code != "no_tee_capacity" || ze.Kind != KindNoRoute {
		t.Fatalf("error = %s/%s, want no_route/no_tee_capacity", ze.Kind, ze.Code)
	}
}
