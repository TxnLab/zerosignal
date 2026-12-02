/*
 * Copyright (c) 2026. TxnLab Inc.
 * SPDX-License-Identifier: Apache-2.0
 */

package handler

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"

	"github.com/TxnLab/zerosignal/go/wire"
	"github.com/TxnLab/zerosignal/go/zs"
)

func spellingOperator(id uint64, owner, model, source string, rate float64) zs.Operator {
	return zs.Operator{
		ID: id, NodeID: 1, OwnerAddr: owner, BaseURL: "http://n", Reachable: true, ProtoVersion: wire.ProtoVersion,
		Models: []string{model},
		ModelCapacities: map[string]zs.ModelCapacity{
			model: {InputUSDPer1M: rate, OutputUSDPer1M: rate, ContextWindow: 1000, Source: source},
		},
	}
}

func modelIDs(t *testing.T, body []byte) []string {
	t.Helper()
	var list struct {
		Data []struct {
			ID string `json:"id"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &list); err != nil {
		t.Fatal(err)
	}
	out := make([]string, len(list.Data))
	for i, d := range list.Data {
		out[i] = d.ID
	}
	return out
}

// Two spellings of one declared source list once, under the listed id, and
// either spelling answers GET /v1/models/{id} under its own id.
func TestModels_ListsEachModelOnce(t *testing.T) {
	ops := []zs.Operator{
		spellingOperator(1, "A", "deepseek-v4-1-flash", "hf:deepseek-ai/DeepSeek-V4.1-Flash-1017", 0.66),
		spellingOperator(2, "B", "deepseek/deepseek-v4.1-flash", "hf:deepseek-ai/deepseek-v4.1-flash-1017", 0.4),
		spellingOperator(3, "C", "other", "hf:org/other", 1),
	}
	s := feeServer(t, ops, 0)
	got := modelIDs(t, getJSON(t, "/v1/models", s.handleListModels))
	if len(got) != 2 || got[0] != "deepseek-v4-1-flash" || got[1] != "other" {
		t.Fatalf("listed %v, want [deepseek-v4-1-flash other]", got)
	}
	var entry struct {
		ID      string `json:"id"`
		Pricing struct {
			Prompt string `json:"prompt"`
		} `json:"pricing"`
	}
	if err := json.Unmarshal(getJSON(t, "/v1/models/deepseek/deepseek-v4.1-flash", s.handleGetModel), &entry); err != nil {
		t.Fatal(err)
	}
	if entry.ID != "deepseek/deepseek-v4.1-flash" || entry.Pricing.Prompt != "0.0000004" {
		t.Errorf("entry %+v, want the member's own id priced from the cheapest spelling", entry)
	}

	// The details aggregate, which `zs-proxy models` and `connect` read, lists
	// the same one entry per model.
	var details struct {
		Models []struct {
			ID string `json:"id"`
		} `json:"models"`
	}
	if err := json.Unmarshal(getJSON(t, "/v1/zs/details", s.handleDetails), &details); err != nil {
		t.Fatal(err)
	}
	var detailIDs []string
	for _, m := range details.Models {
		detailIDs = append(detailIDs, m.ID)
	}
	slices.Sort(detailIDs)
	if !slices.Equal(detailIDs, []string{"deepseek-v4-1-flash", "other"}) {
		t.Errorf("details listed %v, want [deepseek-v4-1-flash other]", detailIDs)
	}

	req := httptest.NewRequest(http.MethodGet, "/v1/models/nope", nil)
	req.SetPathValue("id", "nope")
	w := httptest.NewRecorder()
	s.handleGetModel(w, req)
	if w.Code != http.StatusNotFound {
		t.Errorf("unknown id answered %d", w.Code)
	}
}

// A turn reserved under another spelling answers under the caller's, streamed
// or not; a turn reserved under the caller's own is left alone.
func TestHTTPEmitter_AnswersUnderTheRequestedModel(t *testing.T) {
	for _, tc := range []struct {
		name      string
		served    string
		streaming bool
		want      string
	}{
		{"reply", "b", false, `{"model":"a"}`},
		{"stream", "b", true, "data: {\"model\":\"a\"}\n\n"},
		{"own spelling", "a", false, `{"model":"a","x":1}`},
	} {
		req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", nil)
		w := httptest.NewRecorder()
		e := newHTTPEmitter(w, req, formatChat, "")
		e.requestedModel = "a"
		frame := `{"model":"b"}`
		if tc.served == "a" {
			frame = `{"model":"a","x":1}`
		}
		events := func(yield func(zs.Event, error) bool) {
			for _, ev := range []zs.Event{
				zs.ReserveSucceeded{Model: tc.served},
				zs.ResponseStarted{Status: http.StatusOK, Streaming: tc.streaming},
				zs.Frame{Data: []byte(frame), Sealed: true},
				zs.Done{},
			} {
				if !yield(ev, nil) {
					return
				}
			}
		}
		e.serve(events)
		if got := w.Body.String(); got != tc.want {
			t.Errorf("%s: body %q, want %q", tc.name, got, tc.want)
		}
	}
}

func TestRenameResponseModel(t *testing.T) {
	for _, tc := range []struct{ name, in, from, to, want string }{
		{"chat chunk", `{"id":"x","model":"b","choices":[]}`, "b", "a", `{"id":"x","model":"a","choices":[]}`},
		{"responses event", `{"type":"response.created","response":{"model":"b","id":"r"}}`, "b", "a", `{"type":"response.created","response":{"model":"a","id":"r"}}`},
		// Only the value changes: no re-encoding of the rest.
		{"rest kept byte for byte", `{ "seed" : 12345678901234567890, "content":"<think>&", "model" : "b" }`, "b", "a<&>", `{ "seed" : 12345678901234567890, "content":"<think>&", "model" : "a<&>" }`},
		{"both levels", `{"model":"b","response":{"model":"b"}}`, "b", "a", `{"model":"a","response":{"model":"a"}}`},
		// A rename that changes the length moves every later offset.
		{"both levels, longer id", `{"model":"b","response":{"model":"b"}}`, "b", "org/a-long", `{"model":"org/a-long","response":{"model":"org/a-long"}}`},
		{"both levels, shorter id", `{"model":"org/b-long","response":{"model":"org/b-long"}}`, "org/b-long", "a", `{"model":"a","response":{"model":"a"}}`},
		{"a big integer in a response event", `{"response":{"n":12345678901234567890,"model":"b"}}`, "b", "a", `{"response":{"n":12345678901234567890,"model":"a"}}`},
		{"a model inside a string", `{"x":"\"model\":\"b\"","model":"b"}`, "b", "a", `{"x":"\"model\":\"b\"","model":"a"}`},
		{"another model left alone", `{"model":"c"}`, "b", "a", `{"model":"c"}`},
		{"nested elsewhere left alone", `{"metadata":{"model":"b"}}`, "b", "a", `{"metadata":{"model":"b"}}`},
		{"no rename asked", `{"model":"b"}`, "", "a", `{"model":"b"}`},
		{"not json", `[DONE]`, "b", "a", `[DONE]`},
		{"not valid UTF-8", "{\"x\":\"\xff\",\"model\":\"b\"}", "b", "a", "{\"x\":\"\xff\",\"model\":\"b\"}"},
		{"top-level array", `[{"model":"b"}]`, "b", "a", `[{"model":"b"}]`},
	} {
		if got := string(renameResponseModel([]byte(tc.in), tc.from, tc.to)); got != tc.want {
			t.Errorf("%s: %s, want %s", tc.name, got, tc.want)
		}
	}
}
