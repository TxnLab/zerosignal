/*
 * Copyright (c) 2026. TxnLab Inc.
 * SPDX-License-Identifier: Apache-2.0
 */

package zs

import (
	"bytes"
	"context"
	"encoding/json"
	"maps"
	"mime/multipart"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/TxnLab/zerosignal/go/selection"
	"github.com/TxnLab/zerosignal/go/ticket"
)

// spellingOp serves model under its own spelling, declaring source, at the
// given per-1M rates.
func spellingOp(id uint64, model, source string, rate float64) Operator {
	op := stagingNodeOp(id, model, false)
	op.NodeID, op.Reachable, op.OwnerAddr = 1, true, "OWNER"+string(rune('A'+id))
	cap := op.ModelCapacities[model]
	cap.Source, cap.InputUSDPer1M, cap.OutputUSDPer1M = source, rate, rate
	op.ModelCapacities[model] = cap
	return op
}

func pickedModels(p pickResult, model string) []string {
	out := make([]string, len(p.Operators))
	for i, op := range p.Operators {
		out[i] = modelFor(p.wireIDs, op, model)
	}
	return out
}

func pickedIDs(p pickResult) []uint64 {
	out := make([]uint64, len(p.Operators))
	for i, op := range p.Operators {
		out[i] = op.ID
	}
	return out
}

// A node serving the model under another spelling joins the candidates under
// its own id, ranked by price with the rest; a node serving another model
// doesn't.
func TestPickCandidates_PoolsOtherSpellingsByPrice(t *testing.T) {
	srv := minimalTEEServer(t, []Operator{
		spellingOp(1, "deepseek-v4-1-flash", "hf:deepseek-ai/DeepSeek-V4.1-Flash-1017", 2),
		spellingOp(2, "deepseek/deepseek-v4.1-flash", "hf:deepseek-ai/deepseek-v4.1-flash-1017@main", 1),
		spellingOp(3, "deepseek/deepseek-v4.1-pro", "hf:deepseek-ai/DeepSeek-V4.1-Pro", 0.5),
		spellingOp(4, "deepseek/deepseek-v4.1-flash", "hf:other/model", 0.1),
	})
	p := pickChat(t, srv, "deepseek-v4-1-flash", []byte(`{"model":"deepseek-v4-1-flash"}`))
	if got, want := pickedIDs(p), []uint64{2, 1}; !slices.Equal(got, want) {
		t.Fatalf("candidates %v, want %v: the cheaper other spelling first, the unrelated and mis-sourced nodes out", got, want)
	}
	if got, want := pickedModels(p, "deepseek-v4-1-flash"), []string{"deepseek/deepseek-v4.1-flash", "deepseek-v4-1-flash"}; !slices.Equal(got, want) {
		t.Errorf("wire ids %v, want %v", got, want)
	}
}

func TestPickCandidates_SplitEquivalentModelsPoolsNothing(t *testing.T) {
	srv := minimalTEEServer(t, []Operator{
		spellingOp(1, "a", "hf:org/m", 2),
		spellingOp(2, "b", "hf:org/m", 1),
	})
	srv.cfg.SplitEquivalentModels = true
	if got := pickedIDs(pickChat(t, srv, "a", []byte(`{"model":"a"}`))); !slices.Equal(got, []uint64{1}) {
		t.Errorf("candidates %v, want only the exact spelling", got)
	}
}

// An image-edit body is multipart, whose model can't be renamed for another
// spelling, so the edit route routes the named id alone.
func TestPickCandidates_ImageEditsPoolNothing(t *testing.T) {
	ops := []Operator{spellingOp(1, "a", "hf:org/m", 2), spellingOp(2, "b", "hf:org/m", 1)}
	for i := range ops {
		id := ops[i].Models[0]
		c := ops[i].ModelCapacities[id]
		c.ImageEditRateMicroUSDC = 1000
		c.OutputModalities = []string{"image"}
		ops[i].ModelCapacities[id] = c
	}
	srv := minimalTEEServer(t, ops)
	p, err := srv.pickCandidates(context.Background(), endpointImageEdits, "a", nil,
		SizingRequest{Model: "a"}, teeNone, selection.ImageToolBudgets{}, selection.RoutingPreferences{})
	if err != nil {
		t.Fatal(err)
	}
	if got := pickedIDs(p); !slices.Equal(got, []uint64{1}) {
		t.Errorf("candidates %v, want only the exact spelling", got)
	}
}

// A prefer pin stays first though a pooled spelling is cheaper; a strict pin
// stays alone.
func TestPickCandidates_PinLeadsThePool(t *testing.T) {
	body := []byte(`{"model":"a","messages":[{"role":"tool","tool_call_id":"call_1","content":"x"}]}`)
	for _, tc := range []struct {
		policy AffinityPolicy
		want   []uint64
	}{
		{AffinityPrefer, []uint64{1, 3, 2}},
		{AffinityStrict, []uint64{1}},
	} {
		srv := minimalTEEServer(t, []Operator{
			spellingOp(1, "a", "hf:org/m", 5),
			spellingOp(2, "a", "hf:org/m", 4),
			spellingOp(3, "b", "hf:org/m", 1),
		})
		srv.cfg.Affinity.Policy = tc.policy
		srv.toolAffinity = NewIDAffinity(16, time.Minute, time.Now)
		srv.toolAffinity.Record(1, 1, []string{"call_1"})
		if got := pickedIDs(pickChat(t, srv, "a", body)); !slices.Equal(got, tc.want) {
			t.Errorf("%s: candidates %v, want %v", tc.policy, got, tc.want)
		}
	}
}

// The only node serving the requested spelling is staging, so it can't serve
// but still carries the spelling's identity; the request reaches the model
// under the spelling still served.
func TestPickCandidates_PoolsWhenOnlyAStagingNodeServesTheNamedSpelling(t *testing.T) {
	gone := spellingOp(1, "a", "hf:org/m", 1)
	gone.Staging = true
	srv := minimalTEEServer(t, []Operator{gone, spellingOp(2, "b", "hf:org/m", 1)})
	p := pickChat(t, srv, "a", []byte(`{"model":"a"}`))
	if got := pickedModels(p, "a"); !slices.Equal(got, []string{"b"}) {
		t.Errorf("wire ids %v, want [b]", got)
	}
}

// Reserve gets the registry's own record, serving b with its own capacity, not
// selection's alias; and the request is sized from that capacity, the clamp
// included.
func TestDispatch_ReservesPooledNodeUnderItsOwnSpelling(t *testing.T) {
	staged := spellingOp(1, "a", "hf:org/m", 1)
	staged.Staging = true
	pooled := spellingOp(2, "b", "hf:org/m", 1)
	c := pooled.ModelCapacities["b"]
	c.MaxOutputTokens, c.ContextWindow = 64, 100_000
	pooled.ModelCapacities["b"] = c
	registry, err := NewStaticRegistryProvider([]Operator{staged, pooled})
	if err != nil {
		t.Fatal(err)
	}
	rc := &scriptedReserveClient{script: []error{&ReserveHTTPError{Status: 400, Code: "invalid_request"}}}
	cfg := suppliedParts(t)
	cfg.Privacy = PrivacyDirect
	cfg.Registry, cfg.ReserveClient = registry, rc
	client, err := New(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	turnErr(t, client, `{"model":"a","max_tokens":1000,"messages":[{"role":"user","content":"hi"}]}`)
	if rc.calls() == 0 || rc.reqs[0].Model != "b" || rc.ops[0].ID != 2 {
		t.Fatalf("reserve requests %+v, want node 2 reserved under b", rc.reqs)
	}
	if op := rc.ops[0]; !op.ServesModel("b") || op.ServesModel("a") || !reflect.DeepEqual(op.ModelCapacities["b"], c) {
		t.Errorf("reserved %+v, want the registry's record serving b", op)
	}
	if got := rc.reqs[0].MaxOutputCount; got != 64 {
		t.Errorf("max_output %d, want b's 64: the clamp and the sizing read b's capacity", got)
	}
}

// A tool loop whose last turn a pooled node served stays on it: strict keeps
// only it, prefer puts it first though it is the dearest.
func TestPickCandidates_PinsAPooledNode(t *testing.T) {
	body := []byte(`{"model":"a","messages":[{"role":"tool","tool_call_id":"call_1","content":"x"}]}`)
	for _, tc := range []struct {
		policy AffinityPolicy
		want   []uint64
	}{
		{AffinityPrefer, []uint64{3, 2, 1}},
		{AffinityStrict, []uint64{3}},
	} {
		srv := minimalTEEServer(t, []Operator{
			spellingOp(1, "a", "hf:org/m", 5),
			spellingOp(2, "a", "hf:org/m", 4),
			spellingOp(3, "b", "hf:org/m", 9),
		})
		srv.cfg.Affinity.Policy = tc.policy
		srv.toolAffinity = NewIDAffinity(16, time.Minute, time.Now)
		srv.toolAffinity.Record(3, 1, []string{"call_1"})
		p := pickChat(t, srv, "a", body)
		if got := pickedIDs(p); !slices.Equal(got, tc.want) {
			t.Errorf("%s: candidates %v, want %v", tc.policy, got, tc.want)
		}
		if got := modelFor(p.wireIDs, p.Operators[0], "a"); got != "b" {
			t.Errorf("%s: the pin goes out as %q, want b", tc.policy, got)
		}
	}
}

// The caller's provider.order outranks price across spellings, as it does
// within one.
func TestPickCandidates_ProviderOrderOutranksAPooledPrice(t *testing.T) {
	srv := minimalTEEServer(t, []Operator{spellingOp(1, "a", "hf:org/m", 10), spellingOp(3, "b", "hf:org/m", 1)})
	prefs := selection.ExtractRoutingPreferences([]byte(`{"provider":{"order":["1"]}}`))
	if len(prefs.Order) == 0 {
		t.Fatal("test body names no order")
	}
	p, err := srv.pickCandidates(context.Background(), endpointChatCompletions, "a", []byte(`{"model":"a"}`),
		SizingRequest{Model: "a", InputTokens: 100, MaxOutputTokens: 100}, teeNone, selection.ImageToolBudgets{}, prefs)
	if err != nil {
		t.Fatal(err)
	}
	if got := pickedIDs(p); !slices.Equal(got, []uint64{1, 3}) {
		t.Errorf("candidates %v, want [1 3]", got)
	}
}

// A Responses session begun on a pooled node continues there, under its id:
// the caller only ever saw its own.
func TestPickCandidates_ContinuesAResponseOnAPooledNode(t *testing.T) {
	for _, split := range []bool{false, true} {
		srv := minimalTEEServer(t, []Operator{spellingOp(1, "a", "hf:org/m", 1), spellingOp(3, "b", "hf:org/m", 1)})
		srv.cfg.SplitEquivalentModels = split
		srv.responseAffinity = NewIDAffinity(16, time.Minute, time.Now)
		srv.responseAffinity.Record(3, 1, []string{"resp_1"})
		p, err := srv.pickCandidates(context.Background(), endpointResponses, "a",
			[]byte(`{"model":"a","previous_response_id":"resp_1","input":[]}`),
			SizingRequest{Model: "a", InputTokens: 1, MaxOutputTokens: 1}, teeNone, selection.ImageToolBudgets{}, selection.RoutingPreferences{})
		if err != nil {
			t.Fatal(err)
		}
		if split {
			if !p.AffinityBlocked {
				t.Errorf("split: continuation on another spelling's node not refused: %+v", p)
			}
			continue
		}
		if got := pickedModels(p, "a"); len(p.Operators) != 1 || p.Operators[0].ID != 3 || got[0] != "b" {
			t.Errorf("candidates %v under %v, want node 3 under b (blocked %q)", pickedIDs(p), got, p.AffinityBlockReason)
		}
	}
}

// The max_output clamp reads the pooled nodes' ceilings under their own ids.
func TestPoolMaxOutput_CountsPooledNodes(t *testing.T) {
	capped := func(op Operator, maxOut uint64) Operator {
		c := op.ModelCapacities[op.Models[0]]
		c.MaxOutputTokens, c.ContextWindow = maxOut, 1_000_000
		op.ModelCapacities[op.Models[0]] = c
		return op
	}
	for _, split := range []bool{false, true} {
		srv := minimalTEEServer(t, []Operator{
			capped(spellingOp(1, "a", "hf:org/m", 1), 8192),
			capped(spellingOp(3, "b", "hf:org/m", 1), 32768),
		})
		srv.cfg.SplitEquivalentModels = split
		want := uint64(32768)
		if split {
			want = 8192
		}
		if got := srv.poolMaxOutput(context.Background(), "a", teeNone, selection.RoutingPreferences{}); got != want {
			t.Errorf("split %v: ceiling %d, want %d", split, got, want)
		}
	}
}

// End to end: a node serving the model under another id is reserved under it,
// the sealed body it opens names it, the turn reports it, and the caller's
// spelling is never sent.
func TestDispatch_SealsAPooledTurnUnderTheNodesID(t *testing.T) {
	_, node, rt, n := newFreeTurn(t, 0)
	node.Models = []string{"b"}
	node.ModelCapacities = map[string]ModelCapacity{"b": {Source: "hf:org/m"}}
	staged := spellingOp(1, "a", "hf:org/m", 1)
	staged.Staging = true
	rt.Ticket.Model = "b"
	c, _ := admitClient(t, []Operator{staged, node}, nil)
	rc := &fixedReserveClient{rt: rt}
	c.reserveClient = rc
	c.httpClient = http.DefaultClient
	c.deployment = Deployment{Rail: ticket.RailSolana}
	c.wallet = &noOpenWallet{}

	evs, err := runRequest(t, c, Request{Endpoint: EndpointChatCompletions,
		Body: []byte(`{"model":"a","max_tokens":10,"messages":[{"role":"user","content":"hi"}]}`)})
	if err != nil {
		t.Fatalf("turn failed: %v", err)
	}
	if len(rc.reqs) != 1 || rc.reqs[0].Model != "b" {
		t.Fatalf("reserve requests %+v, want one under b", rc.reqs)
	}
	var sent struct{ Model string }
	if err := json.Unmarshal(n.body, &sent); err != nil || sent.Model != "b" {
		t.Errorf("the node opened %s, want a body naming b", n.body)
	}
	var reserved *ReserveSucceeded
	for _, ev := range evs {
		if r, ok := ev.(ReserveSucceeded); ok {
			reserved = &r
		}
	}
	if reserved == nil || reserved.Model != "b" {
		t.Errorf("reserve.succeeded %+v, want model b", reserved)
	}
}

// fixedReserveClient answers every reserve with rt, recording the requests.
type fixedReserveClient struct {
	mu   sync.Mutex
	rt   *ReservedTicket
	reqs []ticket.ReserveRequest
}

func (c *fixedReserveClient) Reserve(_ context.Context, _ Operator, req ticket.ReserveRequest, _ *RelayHop) (*ReservedTicket, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.reqs = append(c.reqs, req)
	return c.rt, nil
}

// A re-probe hands back the node's own record, which serves b alone; the
// re-sent reserve is sized from its refreshed capacity for b, not from a
// capacity for a it never declares.
func TestDispatch_ResizesAPooledNodeAfterAReprobe(t *testing.T) {
	staged := spellingOp(1, "a", "hf:org/m", 1)
	staged.Staging = true
	pooled := spellingOp(2, "b", "hf:org/m", 1)
	static, err := NewStaticRegistryProvider([]Operator{staged, pooled})
	if err != nil {
		t.Fatal(err)
	}
	reg := &healingRegistry{StaticRegistryProvider: static, heal: func(op Operator) (Operator, bool) {
		op.ModelCapacities = maps.Clone(op.ModelCapacities)
		c := op.ModelCapacities["b"]
		c.MaxOutputTokens, c.ContextWindow = 32, 100_000
		op.ModelCapacities["b"] = c
		return op, true
	}}
	rc := &scriptedReserveClient{script: []error{ErrNoEphemeral, &ReserveHTTPError{Status: 400, Code: "invalid_request"}}}
	cfg := suppliedParts(t)
	cfg.Privacy = PrivacyDirect
	cfg.Registry, cfg.ReserveClient = reg, rc
	client, err := New(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	// No max_tokens: the reserve derives max_output from the node's capacity.
	turnErr(t, client, `{"model":"a","messages":[{"role":"user","content":"hi"}]}`)
	if reg.calls != 1 || rc.calls() < 2 {
		t.Fatalf("reprobes %d, reserves %d: want the reserve re-sent after one re-probe", reg.calls, rc.calls())
	}
	if got := rc.reqs[1]; got.Model != "b" || got.MaxOutputCount != 32 {
		t.Errorf("re-sent reserve under %q for max_output %d, want b for its refreshed 32", got.Model, got.MaxOutputCount)
	}
}

// swapRegistry is a registry a test replaces between two picks.
type swapRegistry struct{ RegistryProvider }

// A re-sweep's pick can pool a node the first pick didn't; it is reserved under
// its own id, which only the re-pick's map knows.
func TestDispatch_ResweepReservesANewlyPooledNodeUnderItsOwnID(t *testing.T) {
	first, err := NewStaticRegistryProvider([]Operator{spellingOp(1, "a", "hf:org/m", 1)})
	if err != nil {
		t.Fatal(err)
	}
	second, err := NewStaticRegistryProvider([]Operator{spellingOp(1, "a", "hf:org/m", 1), spellingOp(2, "b", "hf:org/m", 1)})
	if err != nil {
		t.Fatal(err)
	}
	reg := &swapRegistry{first}
	rc := &hookReserveClient{fn: func(op Operator, _ ticket.ReserveRequest) error {
		if op.ID == 1 {
			// Weather: every candidate of the first pick fails transiently,
			// and the fleet grows before the re-sweep.
			reg.RegistryProvider = second
			return &ReserveHTTPError{Status: 503}
		}
		return &ReserveHTTPError{Status: 400, Code: "invalid_request"}
	}}
	cfg := suppliedParts(t)
	cfg.Privacy = PrivacyDirect
	cfg.Registry, cfg.ReserveClient = reg, rc
	client, err := New(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	client.sweepDelayFn = func(int) time.Duration { return time.Millisecond }
	turnErr(t, client, `{"model":"a","max_tokens":10,"messages":[{"role":"user","content":"hi"}]}`)
	var pooled []string
	for i, op := range rc.ops {
		if op.ID == 2 {
			pooled = append(pooled, rc.reqs[i].Model)
		}
	}
	if len(pooled) == 0 || slices.ContainsFunc(pooled, func(m string) bool { return m != "b" }) {
		t.Errorf("node 2 reserved under %v, want b each time", pooled)
	}
}

// hookReserveClient answers each reserve with fn and records what it was sent.
type hookReserveClient struct {
	mu   sync.Mutex
	fn   func(Operator, ticket.ReserveRequest) error
	ops  []Operator
	reqs []ticket.ReserveRequest
}

func (c *hookReserveClient) Reserve(_ context.Context, op Operator, req ticket.ReserveRequest, _ *RelayHop) (*ReservedTicket, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.ops, c.reqs = append(c.ops, op), append(c.reqs, req)
	return nil, c.fn(op, req)
}

// A continuation pinned to a pooled node is fit-checked against the node's
// window for its own id, and refused when the request can't fit it.
func TestPickCandidates_ContinuationOnAPooledNodeMustFit(t *testing.T) {
	small := spellingOp(3, "b", "hf:org/m", 1)
	c := small.ModelCapacities["b"]
	c.ContextWindow = 100
	small.ModelCapacities["b"] = c
	srv := minimalTEEServer(t, []Operator{spellingOp(1, "a", "hf:org/m", 1), small})
	srv.responseAffinity = NewIDAffinity(16, time.Minute, time.Now)
	srv.responseAffinity.Record(3, 1, []string{"resp_1"})
	p, err := srv.pickCandidates(context.Background(), endpointResponses, "a",
		[]byte(`{"model":"a","previous_response_id":"resp_1","input":[]}`),
		SizingRequest{Model: "a", InputTokens: 1000, MaxOutputTokens: 1}, teeNone, selection.ImageToolBudgets{}, selection.RoutingPreferences{})
	if err != nil {
		t.Fatal(err)
	}
	if !p.AffinityBlocked || !strings.Contains(p.AffinityBlockReason, "cannot fit") {
		t.Errorf("blocked %v (%q), want a cannot-fit refusal", p.AffinityBlocked, p.AffinityBlockReason)
	}
}

// RequireTEEModels names a model, so it gates a request for any spelling that
// can reach the listed one, either way round; an unrelated model stays ungated.
func TestDispatch_RequireTEEFollowsTheModelAcrossSpellings(t *testing.T) {
	for _, tc := range []struct {
		listed, requested string
		gated             bool
	}{
		{"b", "a", true},
		{"a", "b", true},
		{"other", "a", false},
	} {
		// An ungated turn reaches reserve, which refuses it.
		srv, _ := admitClient(t, []Operator{spellingOp(1, "a", "hf:org/m", 1), spellingOp(2, "b", "hf:org/m", 1)}, nil)
		srv.cfg.RequireTEEModels = []string{tc.listed}
		ze := turnErr(t, srv, `{"model":"`+tc.requested+`","max_completion_tokens":100}`)
		if gated := ze.Code == "no_tee_capacity"; gated != tc.gated {
			t.Errorf("listed %s, requested %s: error %s, want gated %v", tc.listed, tc.requested, ze.Code, tc.gated)
		}
	}

	// An image edit never pools, so another spelling's gate doesn't reach it.
	edits := func(op Operator) Operator {
		m := op.Models[0]
		c := op.ModelCapacities[m]
		c.ImageEditRateMicroUSDC = 40_000
		op.ModelCapacities[m] = c
		return op
	}
	var edit bytes.Buffer
	mw := multipart.NewWriter(&edit)
	_ = mw.WriteField("model", "a")
	_ = mw.WriteField("prompt", "a cat")
	img, _ := mw.CreateFormFile("image", "cat.png")
	_, _ = img.Write([]byte("\x89PNG\r\n\x1a\n"))
	_ = mw.Close()
	srv, rc := admitClient(t, []Operator{edits(spellingOp(1, "a", "hf:org/m", 1)), edits(spellingOp(2, "b", "hf:org/m", 1))}, nil)
	srv.cfg.RequireTEEModels = []string{"b"}
	ze := requestErr(t, srv, Request{Endpoint: EndpointImageEdits, Body: edit.Bytes(), ContentType: mw.FormDataContentType()})
	if ze.Code == "no_tee_capacity" || rc.calls() == 0 {
		t.Errorf("image edit for a: error %s after %d reserves, want it ungated and reserved", ze.Code, rc.calls())
	}
}

func TestClient_ModelGroups(t *testing.T) {
	srv := minimalTEEServer(t, []Operator{
		spellingOp(1, "b", "hf:org/m", 1),
		spellingOp(2, "a", "hf:org/m", 1),
	})
	groups, ok := srv.ModelGroups(context.Background())
	if !ok || len(groups) != 1 || groups[0].ID != "a" || !slices.Equal(groups[0].Members, []string{"a", "b"}) {
		t.Fatalf("groups %+v ok %v, want one group listed as a", groups, ok)
	}
	srv.cfg.SplitEquivalentModels = true
	if _, ok := srv.ModelGroups(context.Background()); ok {
		t.Error("SplitEquivalentModels still grouped")
	}
}
