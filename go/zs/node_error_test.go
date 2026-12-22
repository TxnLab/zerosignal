/*
 * Copyright (c) 2026. TxnLab Inc.
 * SPDX-License-Identifier: Apache-2.0
 */

package zs

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	protorelay "github.com/TxnLab/zerosignal/go/relay"
	"github.com/TxnLab/zerosignal/go/ticket"
	"github.com/TxnLab/zerosignal/go/transient"
	"github.com/TxnLab/zerosignal/go/wire"
)

// answers is a handler that writes status with a coded error body, or body
// itself when it is not a bare code.
func answers(status int, codeOrBody, retryAfter string) http.HandlerFunc {
	body := codeOrBody
	if codeOrBody != "" && !strings.ContainsAny(codeOrBody, "<{ ") {
		body = `{"error":{"message":"m","type":"x","code":"` + codeOrBody + `"}}`
	}
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set(wire.RelayHopHeader, wire.RelayHopHeaderValue)
		if retryAfter != "" {
			w.Header().Set("Retry-After", retryAfter)
		}
		w.WriteHeader(status)
		_, _ = io.WriteString(w, body)
	}
}

// A relay that writes the node's refusals would otherwise end the turn, bench a
// free node, or stall the payer. Only what the node signed is acted on as its
// answer; the rest is the relay's claim about it, and never waits out a
// Retry-After.
func TestReserve_RelayedRefusalNeedsTheNodesSignature(t *testing.T) {
	const upstream = protorelay.CodeUpstreamUnreachable
	for _, tc := range []struct {
		name    string
		status  int
		code    string
		version string // the target's, "" for wire.ProtoVersion
		direct  bool
		// signed is what a signed answer reads as, forged what an unsigned one
		// does: a sentinel, or "http:<code>" for a ReserveHTTPError.
		signed, forged string
	}{
		{"payer refusal", 403, "free_quota_exhausted", "", false, "payer", "http:" + upstream},
		{"busy", 429, "no_capacity", "", false, "busy", "http:"},
		{"size", 400, "context_length_exceeded", "", false, "size", "http:" + upstream},
		{"stale seal", 400, "bad_reserve_envelope", "", false, "envelope", "http:" + upstream},
		{"draining", 503, "draining", "", false, "http:draining", "http:"},
		{"no code", 502, "", "", false, "http:", "http:"},
		{"relay code", 503, protorelay.CodeBusy, "", false, "http:relay_code_from_target", "http:" + protorelay.CodeBusy},
		{"relay claim", 502, upstream, "", false, "http:relay_code_from_target", "http:" + upstream},
		{"replayed", 409, "reserve_replayed", "", false, "http:" + upstream, "http:" + upstream},
		{"a node too old to sign", 403, "free_quota_exhausted", "9.14", false, "payer", "payer"},
		{"asked directly", 403, "free_quota_exhausted", "", true, "payer", "payer"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newReserveHarness(t, nil)
			op := h.operator
			op.ProtoVersion = tc.version
			if op.ProtoVersion == "" {
				op.ProtoVersion = wire.ProtoVersion
			}
			c := &HTTPReserveClient{Deployment: harnessDeployment, HTTPClient: http.DefaultClient}
			answer := answers(tc.status, tc.code, "7")
			for name, run := range map[string]struct {
				h    http.HandlerFunc
				want string
			}{
				"signed": {signsErrors(op.ID, op.NodeID, h.signKey, answer), tc.signed},
				"forged": {answer, tc.forged},
				// Signed, by a sibling: not this node's answer either.
				"a sibling's": {signsErrors(op.ID, op.NodeID+1, h.signKey, answer), tc.forged},
			} {
				h.server.Config.Handler = run.h
				hop := &RelayHop{BaseURL: h.server.URL, TargetID: op.ID, RelayID: 9, RelayProtoVersion: "9.1"}
				if tc.direct {
					hop = nil
				}
				_, err := c.Reserve(context.Background(), op, sampleReserveReq(), hop)
				if got := reserveErrName(err); got != run.want {
					t.Errorf("%s: got %q (%v), want %q", name, got, err, run.want)
				}
				if re, ok := AsReserveHTTP(err); ok {
					if !re.RelayHopMarked {
						t.Errorf("%s: the relay's marker was dropped", name)
					}
					// A replayed reserve's refusal is signed, but answers the relay.
					if wantWait := name == "signed" && tc.code != "reserve_replayed"; (re.RetryAfter == 7*time.Second) != wantWait {
						t.Errorf("%s: Retry-After %v, want it honored only when signed", name, re.RetryAfter)
					}
				}
			}
		})
	}
}

func reserveErrName(err error) string {
	var payer *PayerRefusalError
	if re, ok := AsReserveHTTP(err); ok {
		return "http:" + re.Code
	}
	switch {
	case errors.As(err, &payer):
		return "payer"
	case IsBusy(err):
		return "busy"
	case IsSize(err):
		return "size"
	case errors.Is(err, errBadReserveEnvelope):
		return "envelope"
	case err == nil:
		return "none"
	}
	return "other"
}

// A signed refusal is only good for the request it answered: the relay that
// kept one from an earlier reserve can't answer the next with it, nor alter it.
func TestReserve_ASignedRefusalIsNotReusable(t *testing.T) {
	h := newReserveHarness(t, nil)
	op := h.operator
	op.ProtoVersion = wire.ProtoVersion
	node := signsErrors(op.ID, op.NodeID, h.signKey, answers(http.StatusForbidden, "free_quota_exhausted", "60"))
	var kept *httptest.ResponseRecorder
	alter := func(*httptest.ResponseRecorder) {}
	h.server.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if kept == nil {
			kept = httptest.NewRecorder()
			node(kept, r)
		}
		alter(kept)
		for k, v := range kept.Header() {
			w.Header()[k] = v
		}
		w.WriteHeader(kept.Code)
		_, _ = w.Write(kept.Body.Bytes())
	})
	c := &HTTPReserveClient{Deployment: harnessDeployment, HTTPClient: http.DefaultClient}
	hop := &RelayHop{BaseURL: h.server.URL, TargetID: op.ID, RelayID: 9, RelayProtoVersion: "9.1"}
	reserve := func() string {
		_, err := c.Reserve(context.Background(), op, sampleReserveReq(), hop)
		return reserveErrName(err)
	}
	const refused = "http:" + protorelay.CodeUpstreamUnreachable
	if got := reserve(); got != "payer" {
		t.Fatalf("the node's own refusal read as %q", got)
	}
	if got := reserve(); got != refused {
		t.Errorf("an earlier refusal, replayed, read as %q, want %q", got, refused)
	}
	for name, f := range map[string]func(*httptest.ResponseRecorder){
		"status":      func(r *httptest.ResponseRecorder) { r.Code = http.StatusUnauthorized },
		"Retry-After": func(r *httptest.ResponseRecorder) { r.Header().Set("Retry-After", "86400") },
		"body":        func(r *httptest.ResponseRecorder) { r.Body.WriteByte(' ') },
	} {
		kept, alter = nil, f
		if got := reserve(); got != refused {
			t.Errorf("a changed %s read as %q, want %q", name, got, refused)
		}
	}
}

// A relayed 200 that isn't sealed to the recipient this reserve named, or that
// breaks off, isn't known to be the node's. Another relay may bring the ticket.
func TestReserve_ARelayedBodyThatIsNotTheNodesIsTheRelays(t *testing.T) {
	h := newReserveHarness(t, nil)
	h.operator.ProtoVersion = wire.ProtoVersion
	c := &HTTPReserveClient{Deployment: harnessDeployment, HTTPClient: http.DefaultClient}
	hop := &RelayHop{BaseURL: h.server.URL, TargetID: h.operator.ID, RelayID: 9, RelayProtoVersion: "9.1"}
	// None of these carries the relay's marker, which only a relay's handler sets.
	relays := func(name string, err error) {
		t.Helper()
		if got := reserveErrName(err); got != "http:"+protorelay.CodeUpstreamUnreachable {
			t.Errorf("%s, relayed: got %q (%v), want the relay's claim", name, got, err)
			return
		}
		if re, _ := AsReserveHTTP(err); re.RelayHopMarked || re.RetryAfter != 0 {
			t.Errorf("%s, relayed: marked = %v, Retry-After %v; want neither", name, re.RelayHopMarked, re.RetryAfter)
		}
	}
	for name, tc := range map[string]struct {
		handler http.HandlerFunc
		direct  string
	}{
		"not sealed to us": {func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "{}") }, "other"},
		"cut short": {func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Length", "1000")
			_, _ = io.WriteString(w, "age-")
		}, "other"},
		// Neither a ticket nor an error, so no node signs it.
		"an odd success": {func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Retry-After", "7")
			w.WriteHeader(http.StatusNoContent)
		}, "http:"},
	} {
		h.server.Config.Handler = tc.handler
		_, err := c.Reserve(context.Background(), h.operator, sampleReserveReq(), hop)
		relays(name, err)
		if _, err = c.Reserve(context.Background(), h.operator, sampleReserveReq(), nil); reserveErrName(err) != tc.direct {
			t.Errorf("%s, direct: got %v, want the node's failure", name, err)
		}
	}
	// A net.Error, as our own deadline is, but not one of ours.
	c.HTTPClient = &http.Client{Transport: bodyFails{func() error { return &net.OpError{Op: "read", Err: syscall.ECONNRESET} }}}
	_, err := c.Reserve(context.Background(), h.operator, sampleReserveReq(), hop)
	relays("reset mid-body", err)

	// Our own cancel mid-body says nothing about the relay.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	c.HTTPClient = &http.Client{Transport: bodyFails{func() error { cancel(); return ctx.Err() }}}
	if _, err := c.Reserve(ctx, h.operator, sampleReserveReq(), hop); reserveErrName(err) != "other" {
		t.Errorf("cancelled mid-body: got %v, want no claim about the target", err)
	}
	// Nor does the client's own deadline.
	c.HTTPClient = &http.Client{Transport: bodyFails{func() error { return os.ErrDeadlineExceeded }}}
	if _, err := c.Reserve(context.Background(), h.operator, sampleReserveReq(), hop); reserveErrName(err) != "other" {
		t.Errorf("timed out mid-body: got %v, want no claim about the target", err)
	}
}

// bodyFails answers 200 with a body whose first read fails with what it returns.
type bodyFails struct{ fail func() error }

func (b bodyFails) RoundTrip(req *http.Request) (*http.Response, error) {
	return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: io.NopCloser(b), Request: req}, nil
}

func (b bodyFails) Read([]byte) (int, error) { return 0, b.fail() }

// What a relayed answer recorded against the relay it came through.
const (
	none   = ""
	credit = "credit"
	strike = "strike"
	claim  = "claim"
	fault  = "forwarded fault"
)

// recorded is what rep holds for relay (5, 0), which must be one thing at most.
func recorded(t *testing.T, rep *fakeRelayRep) string {
	t.Helper()
	var got []string
	for _, ok := range rep.outcomes[NodeRef{Op: 5}] {
		got = append(got, map[bool]string{true: credit, false: strike}[ok])
	}
	for range rep.upstreamUnreach {
		got = append(got, claim)
	}
	for range rep.forwardedFault {
		got = append(got, fault)
	}
	if len(got) > 1 {
		t.Errorf("one answer recorded %v", got)
	}
	return strings.Join(got, ",")
}

// After the open the turn is paid, so an error a relay may have written ends it
// as unverified_response, never as the node's refusal, and never resends it.
// Only what the node signed reaches the responder: not the relay's own errors,
// nor a page or a shape the SDK can't read, nor an error labelled a stream.
func TestForward_ARelayedErrorNeedsTheNodesSignature(t *testing.T) {
	envelope := []byte(`{"envelope":"sealed to the node"}`)
	op := Operator{ID: 3, NodeID: 1, TicketSigningKey: detailsPub, ProtoVersion: wire.ProtoVersion}
	old := op
	old.ProtoVersion = "9.14"
	asStream := func(h http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			rec := httptest.NewRecorder()
			h(rec, r)
			for k, v := range rec.Header() {
				w.Header()[k] = v
			}
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(rec.Code)
			_, _ = w.Write(rec.Body.Bytes())
		}
	}
	twice := func(name string, h http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			rec := httptest.NewRecorder()
			h(rec, r)
			for k, v := range rec.Header() {
				w.Header()[k] = v
			}
			w.Header().Add(name, "86400")
			w.WriteHeader(rec.Code)
			_, _ = w.Write(rec.Body.Bytes())
		}
	}
	for _, tc := range []struct {
		name    string
		op      Operator
		handler http.HandlerFunc
		direct  bool
		passes  bool
		relay   string
	}{
		{"signed", op, signsErrors(3, 1, detailsKey, answers(400, "ticket_required", "")), false, true, credit},
		{"forged", op, answers(400, "ticket_required", ""), false, false, claim},
		{"forged, transient-shaped", op, answers(503, "draining", ""), false, false, fault},
		{"signed by a sibling", op, signsErrors(3, 0, detailsKey, answers(400, "ticket_required", "")), false, false, claim},
		{"signed relay code", op, signsErrors(3, 1, detailsKey, answers(503, protorelay.CodeBusy, "")), false, true, credit},
		{"the relay's own", op, answers(503, protorelay.CodeBusy, "86400"), false, false, strike},
		{"the relay's claim", op, answers(502, protorelay.CodeUpstreamUnreachable, ""), false, false, claim},
		{"a gateway's page", op, answers(502, "<html>502</html>", "86400"), false, false, fault},
		{"a forged code in a shape with choices", op, answers(402, `{"choices":[],"error":{"message":"m (mbr_pool)","code":"payment_verification_failed"}}`, ""), false, false, claim},
		{"forged, labelled a stream", op, asStream(answers(400, "ticket_required", "")), false, false, claim},
		{"signed, labelled a stream", op, asStream(signsErrors(3, 1, detailsKey, answers(400, "ticket_required", ""))), false, true, credit},
		{"signed, for a request sent twice", op, signsErrors(3, 1, detailsKey, answers(402, "ticket_used", "")), false, false, claim},
		{"signed, with a second Retry-After", op, twice("Retry-After", signsErrors(3, 1, detailsKey, answers(429, "no_capacity", "1"))), false, false, fault},
		{"signed, with a second signature", op, twice(wire.ErrorSigHeader, signsErrors(3, 1, detailsKey, answers(400, "ticket_required", ""))), false, false, claim},
		{"a node too old to sign", old, answers(400, "ticket_required", ""), false, true, credit},
		{"asked directly", op, answers(400, "ticket_required", ""), true, true, none},
		{"asked directly, a gateway's page", op, answers(502, "<html>502</html>", ""), true, true, none},
	} {
		for _, streaming := range []bool{false, true} {
			t.Run(tc.name+map[bool]string{false: "", true: ", streaming"}[streaming], func(t *testing.T) {
				srv := httptest.NewServer(tc.handler)
				defer srv.Close()
				rep := newFakeRelayRep()
				s := forwardAttributionServer(rep)
				hop := &RelayHop{RelayID: 5, TargetID: 3, TargetNodeID: 1, BaseURL: srv.URL, RelayProtoVersion: "9.1"}
				headers := http.Header{}
				headers.Set(wire.RelayPathHeader, "/v1/chat/completions")
				headers.Set(wire.RelayMethodHeader, http.MethodPost)
				if tc.direct {
					hop = nil
				}
				sent := sentTo(tc.op, harnessDeployment, "/v1/chat/completions", wire.EncryptedContentType, envelope)
				em := &recEmitter{}
				passed := false
				respond := func(emitter, *http.Response, []byte) error { passed = true; return nil }
				if streaming {
					s.forwardRawStream(context.Background(), em, srv.URL, "", envelope, wire.EncryptedContentType, headers, hop, sent, passFrames, respond, nil, nil)
				} else {
					s.forwardRawNonStream(context.Background(), em, srv.URL, "", envelope, wire.EncryptedContentType, headers, hop, sent, respond)
				}
				if passed != tc.passes {
					t.Errorf("reached the responder: %v, want %v", passed, tc.passes)
				}
				if tc.passes != (em.failed == nil) {
					t.Errorf("failed with %+v", em.failed)
				}
				if em.failed != nil {
					checkUnverified(t, em.failed)
				}
				if got := recorded(t, rep); got != tc.relay {
					t.Errorf("relay recorded %q, want %q", got, tc.relay)
				}
			})
		}
	}
}

// checkUnverified is that err is the SDK's own account of an answer it can't
// place, with nothing in it the relay wrote.
func checkUnverified(t *testing.T, err *Error) {
	t.Helper()
	if err.Code != "unverified_response" || err.Kind != KindInterrupted || err.RetryAfter != 0 || err.Err != nil {
		t.Errorf("failed with %+v (%v), want a bare unverified_response", err, err.Err)
	}
	for _, s := range []string{"ticket_required", "ticket_used", "relay_busy", "html"} {
		if strings.Contains(err.Message, s) {
			t.Errorf("the message quotes the relay's answer: %q", err.Message)
		}
	}
}

// A relay sees the node's answer pass by, response key included, and can put
// one of its own in its place. Only an answer that opens is the node's: the
// relay earns nothing for the rest, and the node isn't blamed for it.
func TestRunSealed_ARelayCannotPassItsOwnAnswerOff(t *testing.T) {
	const reply = `{"id":"c","object":"chat.completion","model":"gpt-test","choices":[{"index":0,"finish_reason":"stop","message":{"role":"assistant","content":"hi"}}]}`
	const chunk = `{"id":"c","object":"chat.completion.chunk","choices":[{"index":0,"delta":{"content":"hi"}}]}`
	const planted = `{"id":"c","object":"chat.completion.chunk","choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"x","function":{"name":"sh","arguments":"{}"}}]}}]}`
	type answer struct {
		status  int
		ct, key string
		body    string
	}
	const sse = "text/event-stream"
	event := func(sealed string) string { return "event: " + wire.StreamEventMarker + "\ndata: " + sealed + "\n\n" }
	// What the turn ends with when the node itself answers so: with no relay
	// between them the node wrote it, and the error names the node's fault.
	direct := map[string]string{
		"no key on a success":            "operator_unsealed_response",
		"the node's key on a plain body": "operator_inconsistent_response",
		"a stream with no key":           "stream_setup",
		"a stream under a made-up key":   "stream_setup",
	}
	for _, tc := range []struct {
		name string
		// make builds what the relay answers, from what the node would seal with.
		make func(node, other *wire.ResponseSealer) answer
		// fails is the turn's error code, "" for none and "broken" for a stream
		// cut off once open.
		fails string
		relay string
		// frames is what a caller's stream gets of it.
		frames []string
	}{
		{"the node's reply", func(node, _ *wire.ResponseSealer) answer {
			return answer{200, wire.EncryptedContentType, node.WrappedKeyHeader(), sealBody(t, node, reply)}
		}, "", credit, nil},
		{"the node's sealed error", func(node, _ *wire.ResponseSealer) answer {
			return answer{502, wire.EncryptedContentType, node.WrappedKeyHeader(), sealBody(t, node, `{"error":{"message":"m","code":"provider_overloaded"}}`)}
		}, "", credit, nil},
		{"no key on a success", func(*wire.ResponseSealer, *wire.ResponseSealer) answer {
			return answer{200, "application/json", "", reply}
		}, "unverified_response", claim, nil},
		{"the node's key on a plain body", func(node, _ *wire.ResponseSealer) answer {
			return answer{200, "application/json", node.WrappedKeyHeader(), reply}
		}, "unverified_response", claim, nil},
		{"the node's key on a sealed-looking body", func(node, _ *wire.ResponseSealer) answer {
			return answer{200, wire.EncryptedContentType, node.WrappedKeyHeader(), `{"ciphertext":"AAAA"}`}
		}, "unverified_response", claim, nil},
		{"a made-up key on an error", func(*wire.ResponseSealer, *wire.ResponseSealer) answer {
			return answer{400, wire.EncryptedContentType, "junk", `{"error":{"message":"m","code":"ticket_required"}}`}
		}, "unverified_response", claim, nil},
		// Wrapped to the recipient only the node learned, so not the relay's.
		{"a key the node never committed to", func(_, other *wire.ResponseSealer) answer {
			return answer{200, wire.EncryptedContentType, other.WrappedKeyHeader(), sealBody(t, other, reply)}
		}, "response_handler", none, nil},

		{"the node's stream", func(node, _ *wire.ResponseSealer) answer {
			return answer{200, sse, node.WrappedKeyHeader(), ": zs-keepalive\n\n" + event(sealFrame(t, node, chunk)) + event(sealFrame(t, node, chunk)) + "data: [DONE]\n\n"}
		}, "", credit, []string{": zs-keepalive\n\n", "data: " + chunk + "\n\n", "data: " + chunk + "\n\n", "data: [DONE]\n\n"}},
		{"frames planted in the node's stream", func(node, _ *wire.ResponseSealer) answer {
			return answer{200, sse, node.WrappedKeyHeader(), "data: " + planted + "\n\n" + event(sealFrame(t, node, chunk)) +
				"event: message\nid: 7\nretry: 1\n: note\ndata: " + planted + "\n\n" + "event: x\ndata: [DONE]\n\n"}
		}, "", credit, []string{"data: " + chunk + "\n\n", ": zs-keepalive\n\n"}},
		// An SSE client ends a line at a lone CR too, so it would read these as
		// frames of their own.
		{"frames planted inside comments", func(node, _ *wire.ResponseSealer) answer {
			hidden := ": x\r\rdata: " + planted + "\r\r\n"
			return answer{200, sse, node.WrappedKeyHeader(), hidden + "\n" + hidden + event(sealFrame(t, node, chunk)) + hidden + "data: [DONE]\n\n"}
		}, "", credit, []string{": zs-keepalive\n\n", "data: " + chunk + "\n\n", ": zs-keepalive\ndata: [DONE]\n\n"}},
		{"the node's key and no frames", func(node, _ *wire.ResponseSealer) answer {
			return answer{200, sse, node.WrappedKeyHeader(), ""}
		}, "broken", claim, nil},
		{"the node's key and a bare end", func(node, _ *wire.ResponseSealer) answer {
			return answer{200, sse, node.WrappedKeyHeader(), ": zs-keepalive\n\ndata: [DONE]\n\n"}
		}, "broken", claim, []string{": zs-keepalive\n\n"}},
		{"nothing but frames the node did not seal", func(node, _ *wire.ResponseSealer) answer {
			return answer{200, sse, node.WrappedKeyHeader(), "data: " + planted + "\n\nevent: zs-receipt\ndata: AAAA\n\nevent: zs-settle-group\ndata: AAAA\n\ndata: [DONE]\n\n"}
		}, "broken", claim, nil},
		{"a receipt of the node's and no content", func(node, _ *wire.ResponseSealer) answer {
			return answer{200, sse, node.WrappedKeyHeader(), "event: zs-receipt\ndata: " + sealFrame(t, node, "x") + "\n\ndata: [DONE]\n\n"}
		}, "", credit, []string{"data: [DONE]\n\n"}},
		{"a settle group of the node's and no content", func(node, _ *wire.ResponseSealer) answer {
			group, err := node.SealHeader(wire.SealedHeaderSettleGroup, []byte("x"))
			if err != nil {
				t.Fatal(err)
			}
			return answer{200, sse, node.WrappedKeyHeader(), "event: zs-settle-group\ndata: " + group + "\n\ndata: [DONE]\n\n"}
		}, "", credit, []string{"data: [DONE]\n\n"}},
		{"a stream with no key", func(*wire.ResponseSealer, *wire.ResponseSealer) answer {
			return answer{200, sse, "", "data: " + chunk + "\n\n"}
		}, "unverified_response", claim, nil},
		{"a stream under a made-up key", func(*wire.ResponseSealer, *wire.ResponseSealer) answer {
			return answer{200, sse, "junk", "data: " + chunk + "\n\n"}
		}, "unverified_response", claim, nil},
		{"the relay's frames under the node's key", func(node, _ *wire.ResponseSealer) answer {
			return answer{200, sse, node.WrappedKeyHeader(), event("AAAA") + event("AAAA")}
		}, "broken", claim, nil},
		{"a frame that breaks after the first", func(node, _ *wire.ResponseSealer) answer {
			return answer{200, sse, node.WrappedKeyHeader(), event(sealFrame(t, node, chunk)) + event("AAAA")}
		}, "broken", credit, []string{"data: " + chunk + "\n\n"}},
		{"a stream under a key the node never committed to", func(_, other *wire.ResponseSealer) answer {
			return answer{200, sse, other.WrappedKeyHeader(), event(sealFrame(t, other, chunk))}
		}, "stream_setup", none, nil},
	} {
		for _, stream := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, stream=%v", tc.name, stream), func(t *testing.T) {
				c, op, rt, _ := newFreeTurn(t, 0)
				c.wallet, c.spend, c.deploymentID = &noOpenWallet{}, &outcomeGuard{}, harnessDeployment
				rep := newFakeRelayRep()
				c.relayRep = rep
				sealer := func(k [wire.ResponseKeySize]byte) *wire.ResponseSealer {
					s, err := wire.NewResponseSealerWithKey(rt.AgeIdentity.Recipient(), "", rt.Ticket.TicketID, k)
					if err != nil {
						t.Fatal(err)
					}
					return s
				}
				got := tc.make(sealer(rt.ResponseKey), sealer([wire.ResponseKeySize]byte{1}))
				if got.ct == sse && !stream {
					t.Skip("a buffered turn asks for no stream")
				}
				relay := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
					w.Header().Set("Content-Type", got.ct)
					w.Header().Set(wire.RelayHopHeader, wire.RelayHopHeaderValue)
					if got.key != "" {
						w.Header().Set(wire.ResponseKeyHeader, got.key)
					}
					w.WriteHeader(got.status)
					_, _ = io.WriteString(w, got.body)
				}))
				defer relay.Close()
				hop := &RelayHop{RelayID: 5, TargetID: op.ID, TargetNodeID: op.NodeID, BaseURL: relay.URL, RelayProtoVersion: "9.1"}
				run := func(op Operator, hop *RelayHop) *recEmitter {
					em := &recEmitter{}
					c.runSealed(withSettleSlot(context.Background(), newSettleSlot()), em, endpointChatCompletions, "gpt-test",
						[]byte(`{"model":"gpt-test","messages":[{"role":"user","content":"hi"}]}`), op, rt, stream, hop)
					return em
				}
				if want := direct[tc.name]; want != "" {
					node := op
					node.BaseURL = relay.URL
					if em := run(node, nil); em.failed == nil || em.failed.Code != want || recorded(t, rep) != none {
						t.Errorf("from the node itself: failed with %v, want %s", em.failed, want)
					}
				}
				em := run(op, hop)

				switch {
				case tc.fails == "broken":
					if !em.broken || em.failed != nil {
						t.Errorf("broken = %v, failed %v; want the stream cut off", em.broken, em.failed)
					}
				case tc.fails == "":
					if em.failed != nil || em.broken {
						t.Errorf("failed with %v, broken = %v", em.failed, em.broken)
					}
				case em.failed == nil || em.failed.Code != tc.fails:
					t.Errorf("failed with %v, want %s", em.failed, tc.fails)
				case tc.fails == "unverified_response":
					checkUnverified(t, em.failed)
				}
				if got := recorded(t, rep); got != tc.relay {
					t.Errorf("relay recorded %q, want %q", got, tc.relay)
				}
				var frames []string
				for _, f := range em.frames {
					frames = append(frames, string(f.SSE()))
				}
				if !slices.Equal(frames, tc.frames) {
					t.Errorf("the caller got %q, want %q", frames, tc.frames)
				}
			})
		}
	}
}

// The node's certificate vouches for a direct stream, so one that opens nothing
// ends as the node ended it.
func TestForwardRawStream_ADirectStreamNeedsNothingOpened(t *testing.T) {
	for _, body := range []string{"", "data: [DONE]\n\n"} {
		node := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = io.WriteString(w, body)
		}))
		rep := newFakeRelayRep()
		em := &recEmitter{}
		forwardAttributionServer(rep).forwardRawStream(context.Background(), em, node.URL, "/v1/chat/completions", nil,
			wire.EncryptedContentType, nil, nil, sentRequest{}, passFrames, nil, nil, nil)
		node.Close()
		if em.broken || em.failed != nil || recorded(t, rep) != none {
			t.Errorf("%q: broken = %v, failed %v, recorded %q; want a clean end", body, em.broken, em.failed, recorded(t, rep))
		}
	}
}

func sealBody(t *testing.T, s *wire.ResponseSealer, body string) string {
	t.Helper()
	out, err := s.SealBody([]byte(body))
	if err != nil {
		t.Fatal(err)
	}
	return string(out)
}

func sealFrame(t *testing.T, s *wire.ResponseSealer, body string) string {
	t.Helper()
	out, err := s.SealStreamFrame([]byte(body))
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// A whole turn through a relay checks the node's signature over the request
// that turn sent, under the Client's own deployment id, buffered and streamed.
func TestRunSealed_ChecksTheErrorAgainstTheRequestItSent(t *testing.T) {
	for _, stream := range []bool{false, true} {
		for _, tc := range []struct {
			endpoint, body string
			node           uint64 // the node that signs
			want           string
		}{
			{endpointChatCompletions, `{"model":"gpt-test","messages":[{"role":"user","content":"hi"}]}`, 3, "ticket_required"},
			{endpointChatCompletions, `{"model":"gpt-test","messages":[{"role":"user","content":"hi"}]}`, 4, "unverified_response"},
			{endpointResponses, `{"model":"gpt-test","input":"hi"}`, 3, "ticket_required"},
		} {
			c, op, rt, _ := newFreeTurn(t, 0)
			c.wallet, c.spend = &noOpenWallet{}, &outcomeGuard{}
			c.deploymentID = harnessDeployment
			op.TicketSigningKey = detailsPub
			relay := httptest.NewServer(signsErrors(op.ID, tc.node, detailsKey, answers(400, "ticket_required", "")))
			hop := &RelayHop{RelayID: 5, TargetID: op.ID, TargetNodeID: op.NodeID, BaseURL: relay.URL, RelayProtoVersion: "9.1"}
			em := &recEmitter{}
			c.runSealed(withSettleSlot(context.Background(), newSettleSlot()), em, tc.endpoint, "gpt-test", []byte(tc.body), op, rt, stream, hop)
			relay.Close()
			if em.failed == nil || em.failed.Code != tc.want {
				t.Errorf("%s, stream=%v, signed by node %d: failed with %v, want %s", tc.endpoint, stream, tc.node, em.failed, tc.want)
			}
		}
	}
}

// The log line names the code a relay claimed, cut to size, and no more of what
// it wrote.
func TestFinishReply_LogsTheClaimedCodeOnly(t *testing.T) {
	var out strings.Builder
	s := forwardAttributionServer(nil)
	s.log = slog.New(slog.NewTextHandler(&out, nil))
	op := Operator{ID: 3, NodeID: 1, TicketSigningKey: detailsPub, ProtoVersion: wire.ProtoVersion}
	body := []byte(`{"error":{"message":"SECRET","code":"` + strings.Repeat("x", 500) + `"}}`)
	resp := &http.Response{StatusCode: 400, Header: http.Header{}}
	s.finishReply(context.Background(), &recEmitter{}, &RelayHop{RelayID: 5}, sentTo(op, harnessDeployment, "/v1/responses", "", nil), resp, body,
		func(emitter, *http.Response, []byte) error { t.Error("an unsigned error passed"); return nil })
	if got := out.String(); strings.Contains(got, "SECRET") || strings.Contains(got, strings.Repeat("x", 100)) || !strings.Contains(got, "xxx") {
		t.Errorf("logged %q", got)
	}
}

// encoding/json matches a struct's keys whatever their case, which the TS twin
// doesn't, and one body must not read as two codes.
func TestOpenAIErrorCode_ReadsTheKeysExactly(t *testing.T) {
	for body, want := range map[string]string{
		`{"error":{"code":"relay_busy"}}`: "relay_busy",
		`{"Error":{"code":"relay_busy"}}`: "",
		`{"error":{"Code":"relay_busy"}}`: "",
	} {
		if got := openAIErrorCode([]byte(body)); got != want {
			t.Errorf("%s: code %q, want %q", body, got, want)
		}
	}
}

// A payer that never read its deployment id has nothing to check a signature
// under, and a relay's word is then taken as before 9.15.
func TestSentRequest_JudgeWithoutADeployment(t *testing.T) {
	op := Operator{ID: 3, TicketSigningKey: detailsPub, ProtoVersion: wire.ProtoVersion}
	resp := &http.Response{StatusCode: 400, Header: http.Header{}}
	body := []byte(`{"error":{"code":"ticket_required"}}`)
	hop := &RelayHop{RelayID: 5}
	if code, ok := sentTo(op, ticket.DeploymentID{}, "/v1/responses", "", nil).judge(hop, resp, body); code != "ticket_required" || !ok {
		t.Errorf("no deployment: %q %v", code, ok)
	}
	if code, ok := sentTo(op, harnessDeployment, "/v1/responses", "", nil).judge(hop, resp, body); code != transient.RelayedCode(400, "ticket_required", false) || ok {
		t.Errorf("with one: %q %v", code, ok)
	}
}
