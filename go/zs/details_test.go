/*
 * Copyright (c) 2026. TxnLab Inc.
 * SPDX-License-Identifier: Apache-2.0
 */

package zs

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	protorelay "github.com/TxnLab/zerosignal/go/relay"
	"github.com/TxnLab/zerosignal/go/ticket"
	"github.com/TxnLab/zerosignal/go/wire"
)

func TestDetails_FetchHappyPath(t *testing.T) {
	srv := httptest.NewServer(signsDetails(3, 0, detailsKey, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/zs/details" {
			t.Fatalf("path = %q", r.URL.Path)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"builtin_tools":[
				{"type":"zs_web_search","name":"zs_web_search","description":"x","parameters":{}},
				{"type":"zs_web_read","name":"zs_web_read","description":"y","parameters":{}}
			],
			"max_tool_iterations":4
		}`))
	}))
	defer srv.Close()

	c := NewDetailsClient(srv.Client(), 2*time.Second)
	got, err := c.Fetch(context.Background(), testDetailsTarget(srv.URL), nil)
	if err != nil {
		t.Fatalf("fetch: %v", err)
	}
	if len(got.BuiltinTools) != 2 {
		t.Fatalf("expected 2 tools, got %d", len(got.BuiltinTools))
	}
	if got.BuiltinTools[0].Type != "zs_web_search" {
		t.Fatalf("first tool = %q", got.BuiltinTools[0].Type)
	}
	if got.MaxToolIterations != 4 {
		t.Fatalf("MaxToolIterations = %d", got.MaxToolIterations)
	}
}

func TestDetails_FetchTimeout(t *testing.T) {
	blocker := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-blocker
	}))
	defer func() {
		close(blocker)
		srv.Close()
	}()
	c := NewDetailsClient(nil, 50*time.Millisecond)
	_, err := c.Fetch(context.Background(), testDetailsTarget(srv.URL), nil)
	if err == nil {
		t.Fatalf("expected timeout error")
	}
}

func TestDetails_Fetch500(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()
	c := NewDetailsClient(srv.Client(), 500*time.Millisecond)
	_, err := c.Fetch(context.Background(), testDetailsTarget(srv.URL), nil)
	if err == nil {
		t.Fatalf("expected error on 500")
	}
	if !strings.Contains(err.Error(), "500") {
		t.Fatalf("expected 500 in error, got %v", err)
	}
	if bodyErr := (*DetailsBodyError)(nil); errors.As(err, &bodyErr) {
		t.Fatalf("a non-2xx is not a body error: %v", err)
	}
}

// A 2xx the target did not sign for this request is a DetailsSignatureError,
// whatever is wrong with it, and never yields the advertisement.
func TestDetails_FetchUnsigned(t *testing.T) {
	const body = `{"models":[{"id":"m"}]}`
	plain := func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(body)) }
	var recorded []byte
	for name, h := range map[string]http.HandlerFunc{
		"a node older than 9.15": plain,
		"not json":               func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(`not json`)) },
		"a sibling node's":       signsDetails(3, 1, detailsKey, plain),
		"another key's":          signsDetails(3, 0, ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize)), plain),
		"an edited one": func(w http.ResponseWriter, r *http.Request) {
			rec := httptest.NewRecorder()
			signsDetails(3, 0, detailsKey, plain)(rec, r)
			_, _ = w.Write(bytes.Replace(rec.Body.Bytes(), []byte(`\"m\"`), []byte(`\"x\"`), 1))
		},
		"a replayed one": func(w http.ResponseWriter, r *http.Request) {
			if recorded == nil {
				rec := httptest.NewRecorder()
				r.URL.RawQuery = "nonce=" + strings.Repeat("00", 32)
				signsDetails(3, 0, detailsKey, plain)(rec, r)
				recorded = rec.Body.Bytes()
			}
			_, _ = w.Write(recorded)
		},
	} {
		t.Run(name, func(t *testing.T) {
			srv := httptest.NewServer(h)
			defer srv.Close()
			got, err := NewDetailsClient(srv.Client(), time.Second).Fetch(context.Background(), testDetailsTarget(srv.URL), nil)
			if sigErr := (*DetailsSignatureError)(nil); !errors.As(err, &sigErr) {
				t.Fatalf("err = %v, want a *DetailsSignatureError", err)
			}
			if len(got.Models) != 0 {
				t.Errorf("an unsigned advertisement was returned: %+v", got)
			}
		})
	}
}

// With no deployment or key to check an answer against, nothing is sent: every
// answer would fail, and through a relay that reads as the relay's doing.
func TestDetails_FetchWithoutTheMeansToVerify(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits.Add(1) }))
	defer srv.Close()
	noDeployment, noKey := testDetailsTarget(srv.URL), testDetailsTarget(srv.URL)
	noDeployment.Deployment = ticket.DeploymentID{}
	noKey.SigningKey = nil
	for name, target := range map[string]DetailsTarget{"no deployment": noDeployment, "no key": noKey} {
		_, err := NewDetailsClient(srv.Client(), time.Second).Fetch(context.Background(), target, nil)
		if sigErr := (*DetailsSignatureError)(nil); err == nil || errors.As(err, &sigErr) {
			t.Errorf("%s: err = %v, want a refusal that is not a signature error", name, err)
		}
	}
	if hits.Load() != 0 {
		t.Errorf("%d probes were sent, want 0", hits.Load())
	}
}

// A signed 2xx that won't decode is a DetailsBodyError: the target wrote it, so
// a relay that carried it is credited.
func TestDetails_FetchMalformedJSON(t *testing.T) {
	srv := httptest.NewServer(signsDetails(3, 0, detailsKey, func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`not json`))
	}))
	defer srv.Close()
	c := NewDetailsClient(srv.Client(), 500*time.Millisecond)
	_, err := c.Fetch(context.Background(), testDetailsTarget(srv.URL), nil)
	var bodyErr *DetailsBodyError
	if !errors.As(err, &bodyErr) {
		t.Fatalf("err = %v, want a *DetailsBodyError", err)
	}
}

func TestDetails_FetchFieldsAbsent(t *testing.T) {
	// Older nodes don't advertise builtin_tools; fetch should still
	// succeed and return zero-value capability data.
	srv := httptest.NewServer(signsDetails(3, 0, detailsKey, func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"models":[]}`))
	}))
	defer srv.Close()
	c := NewDetailsClient(srv.Client(), 500*time.Millisecond)
	got, err := c.Fetch(context.Background(), testDetailsTarget(srv.URL), nil)
	if err != nil {
		t.Fatalf("fetch: %v", err)
	}
	if len(got.BuiltinTools) != 0 || got.MaxToolIterations != 0 {
		t.Fatalf("expected zero caps, got %+v", got)
	}
}

// TestDetails_FetchRelayHopTransportError verifies that when a relayed probe
// can't reach the relay host at all (transport error), Fetch returns a
// *RelayHopError naming the relay — so the caller blames the relay, not the
// target. This is the exact symptom from the field report.
func TestDetails_FetchRelayHopTransportError(t *testing.T) {
	// hop.BaseURL points at a port nothing is listening on → dial refused.
	hop := &RelayHop{BaseURL: "http://127.0.0.1:0", TargetID: 3, RelayID: 9}
	c := NewDetailsClient(nil, 500*time.Millisecond)
	_, err := c.Fetch(context.Background(), testDetailsTarget("https://target.example:9000"), hop)
	if err == nil {
		t.Fatalf("expected error")
	}
	var hopErr *RelayHopError
	if !errors.As(err, &hopErr) {
		t.Fatalf("expected *RelayHopError, got %T: %v", err, err)
	}
	if hopErr.RelayID != 9 {
		t.Fatalf("RelayID = %d, want 9", hopErr.RelayID)
	}
}

// blackholeClient's dial never completes: a relay that drops our SYNs.
func blackholeClient() *http.Client {
	return &http.Client{Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			<-ctx.Done()
			return nil, ctx.Err()
		},
	}}
}

// The transport's dial timeout outlasts the probe's deadline, so a relay that
// never accepts the connection ends every probe at our deadline. That is a
// relay that didn't answer, not one waiting on a slow target, and is charged;
// only the caller's own cancel excuses it.
func TestDetails_FetchRelayNeverConnects(t *testing.T) {
	hop := &RelayHop{BaseURL: "http://relay.example", TargetID: 3, RelayID: 9}

	_, err := NewDetailsClient(blackholeClient(), 50*time.Millisecond).Fetch(context.Background(), testDetailsTarget("https://target.example:9000"), hop)
	var hopErr *RelayHopError
	if !errors.As(err, &hopErr) || hopErr.CallerAborted {
		t.Fatalf("own deadline before connect: err = %v, want a chargeable RelayHopError (CallerAborted false)", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	_, err = NewDetailsClient(blackholeClient(), time.Second).Fetch(ctx, testDetailsTarget("https://target.example:9000"), hop)
	if !errors.As(err, &hopErr) || !hopErr.CallerAborted {
		t.Fatalf("caller's deadline before connect: err = %v, want CallerAborted", err)
	}
}

// stallAfterHeaders sends status and a partial body, then hangs until the
// test ends.
func stallAfterHeaders(t *testing.T, status int, partial string) *httptest.Server {
	t.Helper()
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = w.Write([]byte(partial))
		w.(http.Flusher).Flush()
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}))
	t.Cleanup(func() { close(release); srv.Close() })
	return srv
}

// The cap has to admit a document that fits the plain cap once it is wrapped in
// a JSON string, or a node with a large catalog is dropped as unsigned.
func TestDetails_FetchALargeCatalog(t *testing.T) {
	doc := `{"models":[{"id":"m","tags":["` + strings.Repeat(`a","`, 60_000) + `"]}]}`
	if len(doc) > maxOperatorResponseBytes {
		t.Fatalf("document is %d bytes, over the plain cap", len(doc))
	}
	srv := httptest.NewServer(signsDetails(3, 0, detailsKey, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(doc))
	}))
	defer srv.Close()
	got, err := NewDetailsClient(srv.Client(), 5*time.Second).Fetch(context.Background(), testDetailsTarget(srv.URL), nil)
	if err != nil || len(got.Models) != 1 || len(got.Models[0].Tags) != 60_001 {
		t.Fatalf("err %v, %d models: want the whole catalog", err, len(got.Models))
	}
}

// A deadline mid-body is a slow read, not an answer the target failed to sign:
// a DetailsSignatureError would count it against the relay or the target.
func TestDetails_FetchDeadlineMidBody(t *testing.T) {
	srv := stallAfterHeaders(t, http.StatusOK, `{"models":[`)
	c := NewDetailsClient(nil, 100*time.Millisecond)

	_, err := c.Fetch(context.Background(), testDetailsTarget(srv.URL), nil)
	var sigErr *DetailsSignatureError
	if err == nil || errors.As(err, &sigErr) {
		t.Fatalf("direct: err = %v, want a plain read error", err)
	}

	hop := &RelayHop{BaseURL: srv.URL, TargetID: 3, RelayID: 9}
	_, err = c.Fetch(context.Background(), testDetailsTarget("https://target.example:9000"), hop)
	var hopErr *RelayHopError
	if !errors.As(err, &hopErr) || !hopErr.CallerAborted {
		t.Fatalf("relayed: err = %v, want a RelayHopError marked CallerAborted", err)
	}
}

// A deadline while reading a relay's error body leaves the code unknown, so
// neither hop is blamed: it is not the target's own error status.
func TestDetails_FetchDeadlineMidRelayErrorBody(t *testing.T) {
	srv := stallAfterHeaders(t, http.StatusBadGateway, `{"error":`)
	hop := &RelayHop{BaseURL: srv.URL, TargetID: 3, RelayID: 9}

	_, err := NewDetailsClient(nil, 100*time.Millisecond).Fetch(context.Background(), testDetailsTarget("https://target.example:9000"), hop)
	var hopErr *RelayHopError
	if !errors.As(err, &hopErr) || !hopErr.CallerAborted {
		t.Fatalf("err = %v, want a RelayHopError marked CallerAborted", err)
	}
}

// TestDetails_FetchRelayHopErrorCodes verifies that relay-generated error
// codes that indicate the relay (outer hop) failed are classified as
// *RelayHopError, relay_upstream_unreachable as the relay's claim about the
// target, any other status the target did not sign as a *DetailsSignatureError,
// and one it signed as its own whatever the code, marker or relay version.
func TestDetails_FetchRelayHopErrorCodes(t *testing.T) {
	cases := []struct {
		name       string
		status     int
		code       string
		relayVer   string // relay's advertised proto_version ("" = unknown, pre-floor)
		setMarker  bool   // relay stamped wire.RelayHopHeader on the response
		wantHopErr bool
	}{
		{"relay_busy", http.StatusServiceUnavailable, protorelay.CodeBusy, "", false, true},
		{"relay_unknown_target", http.StatusNotFound, protorelay.CodeUnknownTarget, "", false, true},
		{"relay_bad_method", http.StatusBadRequest, protorelay.CodeBadMethod, "", false, true},
		{"relay_upstream_unreachable", http.StatusBadGateway, protorelay.CodeUpstreamUnreachable, "", false, false},
		// The relay's handler wrote the code, so the code wins over a missing
		// marker: the relay ran and is making a claim about the target.
		{"relay_upstream_unreachable_unmarked_9_1", http.StatusBadGateway, protorelay.CodeUpstreamUnreachable, "9.1", false, false},
		{"target_own_500_no_code", http.StatusInternalServerError, "", "", false, false},

		// The amplifier this fix removes. A code-less transient status from a
		// relay that advertises the hop marker, arriving WITHOUT it, means the
		// relay's own front door answered and the target was never contacted —
		// so it is a hop error, not a target failure. Classifying it as the
		// latter is what let one broken relay bench healthy nodes out of
		// discovery for hours.
		{"relay_front_door_502_unmarked", http.StatusBadGateway, "", "9.1", false, true},
		{"relay_front_door_cloudflare_521_unmarked", 521, "", "9.1", false, true},
		{"relay_front_door_cloudflare_522_unmarked", 522, "", "9.1", false, true},
		// Marker-absence outranks the BODY on this path (unlike NarrowRelayed,
		// which must not flip retryability). A front door that emits its own
		// coded JSON — an Envoy upstream_connect_error, or the node's per-IP
		// throttle which runs AHEAD of the relay handler and answers a coded 429
		// — used to fall through and bench the healthy target.
		{"relay_front_door_coded_429_unmarked", http.StatusTooManyRequests, "rate_limited", "9.1", false, true},
		{"relay_front_door_coded_502_unmarked", http.StatusBadGateway, "upstream_connect_error", "9.1", false, true},
		// A gateway TIMEOUT is not proof: the relay is byte-silent while
		// forwarding, so it may merely have been waiting on a slow target.
		{"relay_front_door_504_timeout_unmarked_is_ambiguous", http.StatusGatewayTimeout, "", "9.1", false, false},
		{"relay_front_door_cloudflare_524_timeout_unmarked_is_ambiguous", 524, "", "9.1", false, false},

		// A MARKED response is the relay's claim to have forwarded, which may
		// not be turned into an accusation here.
		{"relay_forwarded_target_502_marked", http.StatusBadGateway, "", "9.1", true, false},

		// The version gate. A pre-floor relay owes no header, so its absence
		// proves nothing — inverting this would reclassify every code-less
		// target error in the current fleet as a relay fault.
		{"pre_floor_relay_502_unmarked", http.StatusBadGateway, "", "9.0", false, false},
		{"unknown_version_relay_502_unmarked", http.StatusBadGateway, "", "", false, false},

		// A code-less status that is NOT transient-shaped reached us through a
		// working relay, marker or no marker.
		{"non_transient_404_unmarked", http.StatusNotFound, "", "9.1", false, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			answer := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				// ApplyRelay repoints the probe at the relay endpoint and POSTs it.
				if !strings.HasSuffix(r.URL.Path, "/v1/zs/relay") || r.Method != http.MethodPost {
					t.Fatalf("relay request = %s %q", r.Method, r.URL.Path)
				}
				w.Header().Set("Content-Type", "application/json")
				if tc.setMarker {
					w.Header().Set(wire.RelayHopHeader, wire.RelayHopHeaderValue)
				}
				w.WriteHeader(tc.status)
				if tc.code != "" {
					_, _ = w.Write([]byte(`{"error":{"type":"x","code":"` + tc.code + `","message":"m"}}`))
				}
			})
			srv := httptest.NewServer(answer)
			defer srv.Close()
			signs := httptest.NewServer(signsDetails(3, 0, detailsKey, answer))
			defer signs.Close()

			hop := &RelayHop{
				BaseURL: srv.URL, TargetID: 3, RelayID: 9, RelayNodeID: 1,
				RelayProtoVersion: tc.relayVer,
			}
			c := NewDetailsClient(srv.Client(), time.Second)
			_, err := c.Fetch(context.Background(), testDetailsTarget("https://target.example:9000"), hop)
			if err == nil {
				t.Fatalf("expected error")
			}
			var hopErr *RelayHopError
			gotHopErr := errors.As(err, &hopErr)
			if gotHopErr != tc.wantHopErr {
				t.Fatalf("RelayHopError = %v, want %v (err: %v)", gotHopErr, tc.wantHopErr, err)
			}
			// The (operator, node) pair is how every downstream reliability
			// store keys — an id-only hop error would let a dead node tar a
			// healthy sibling under the same operator.
			if gotHopErr && (hopErr.RelayID != 9 || hopErr.RelayNodeID != 1) {
				t.Errorf("hop error names relay (%d, %d), want (9, 1)", hopErr.RelayID, hopErr.RelayNodeID)
			}
			// The relay's claim about the target is its own type, so the probe
			// can rotate past it without reading it as a dead relay.
			var upErr *RelayUpstreamUnreachableError
			gotUp := errors.As(err, &upErr)
			if wantUp := tc.code == protorelay.CodeUpstreamUnreachable; gotUp != wantUp {
				t.Fatalf("RelayUpstreamUnreachableError = %v, want %v (err: %v)", gotUp, wantUp, err)
			}
			if gotUp && (upErr.RelayID != 9 || upErr.RelayNodeID != 1 || upErr.Status != tc.status) {
				t.Errorf("upstream error = %+v, want relay (9, 1) and status %d", upErr, tc.status)
			}
			var sigErr *DetailsSignatureError
			if gotSig, want := errors.As(err, &sigErr), !gotHopErr && !gotUp; gotSig != want {
				t.Errorf("DetailsSignatureError = %v, want %v (err: %v)", gotSig, want, err)
			}

			hop.BaseURL = signs.URL
			_, err = c.Fetch(context.Background(), testDetailsTarget("https://target.example:9000"), hop)
			if statusErr := (*DetailsHTTPError)(nil); !errors.As(err, &statusErr) || statusErr.Status != tc.status {
				t.Errorf("signed by the target: err = %v, want its HTTP %d", err, tc.status)
			}
		})
	}
}

func TestOperator_SupportsBuiltinTool(t *testing.T) {
	op := Operator{
		BuiltinTools: []BuiltinToolDef{
			{Type: "zs_web_search"},
			{Type: "zs_web_read"},
		},
	}
	if !op.SupportsBuiltinTool("zs_web_search") {
		t.Fatalf("expected supports web_search")
	}
	if op.SupportsBuiltinTool("zs_bogus") {
		t.Fatalf("expected !supports bogus")
	}
	if !op.SupportsAllBuiltinTools([]string{"zs_web_search", "zs_web_read"}) {
		t.Fatalf("expected supports all")
	}
	if op.SupportsAllBuiltinTools([]string{"zs_web_search", "zs_image_search"}) {
		t.Fatalf("expected !supports all when one missing")
	}
}
