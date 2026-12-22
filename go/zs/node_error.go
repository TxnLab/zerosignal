/*
 * Copyright (c) 2026. TxnLab Inc.
 * SPDX-License-Identifier: Apache-2.0
 */

package zs

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"

	protorelay "github.com/TxnLab/zerosignal/go/relay"
	"github.com/TxnLab/zerosignal/go/ticket"
	"github.com/TxnLab/zerosignal/go/transient"
	"github.com/TxnLab/zerosignal/go/wire"
)

// sentRequest is one request to a node as the payer sent it, which a signed
// error is checked against (SPEC.md § 10 "Signed errors"). All of it is the
// payer's own: the ids and key from the chain, the rest what it put on the
// wire, never values read off the response.
type sentRequest struct {
	operatorID, nodeID uint64
	signingKey         ed25519.PublicKey
	// protoVersion is the node's, from its signed details. A node older than
	// 9.15 signs no errors.
	protoVersion string
	deployment   ticket.DeploymentID

	method, path, rawQuery, contentType string
	body                                []byte
}

// sentTo is a POST of body to op's route path.
func sentTo(op Operator, deployment ticket.DeploymentID, path, contentType string, body []byte) sentRequest {
	return sentRequest{
		operatorID:   op.ID,
		nodeID:       op.NodeID,
		signingKey:   op.TicketSigningKey,
		protoVersion: op.ProtoVersion,
		deployment:   deployment,
		method:       http.MethodPost,
		path:         path,
		contentType:  contentType,
		body:         body,
	}
}

// verify checks that resp, whose body is body, is an error the node signed for
// this request.
func (r sentRequest) verify(resp *http.Response, body []byte) error {
	return ticket.NodeError{
		Method:      r.method,
		Path:        r.path,
		RawQuery:    r.rawQuery,
		ContentType: r.contentType,
		RequestHash: sha256.Sum256(r.body),
		Status:      resp.StatusCode,
		RetryAfter:  joinedHeader(resp.Header, "Retry-After"),
		Body:        body,
	}.VerifyFor(joinedHeader(resp.Header, wire.ErrorSigHeader), r.signingKey, r.operatorID, r.nodeID, r.deployment)
}

// joinedHeader is every value of a header, joined as a browser's fetch joins
// them, so that a relay adding a second one breaks the signature in both SDKs.
func joinedHeader(h http.Header, name string) string {
	return strings.Join(h.Values(name), ", ")
}

// judge returns the error.code to act on for resp, a response other than the
// one asked for, and whether the rest of it may be acted on as the node's.
//
// Only a relayed response is doubted. Asked directly, the node is whoever holds
// its TLS certificate, and its own load balancer's errors are its to answer for.
// A node too old to sign, and a payer that never read its deployment id (a host
// that supplied its own registry, wallet and reserve client), leave nothing to
// check, so the response is taken as it stands.
func (r sentRequest) judge(hop *RelayHop, resp *http.Response, body []byte) (code string, believed bool) {
	code = openAIErrorCode(body)
	if hop == nil || !wire.SignsErrors(r.protoVersion) || r.deployment.IsZero() {
		return code, true
	}
	signed := r.verify(resp, body) == nil
	code = transient.RelayedCode(resp.StatusCode, code, signed)
	// The node signs its refusal of a request the relay sent it twice, and
	// that refusal isn't its answer to the payer.
	return code, signed && code != protorelay.CodeUpstreamUnreachable
}

// unopenedReply is the error of an answer that isn't what a node seals: a
// success with no response key, or a key or body that doesn't open. direct is
// what the turn ends with when the node itself answered. A key that opens but
// isn't the one the ticket committed to is not one of these: only the node
// learned the recipient it is wrapped to, so that is the node's doing.
type unopenedReply struct {
	direct *Error
	err    error
}

func (e *unopenedReply) Error() string { return e.err.Error() }
func (e *unopenedReply) Unwrap() error { return e.err }

// finishReply hands a whole answer to sent to respond, and records what the
// answer says about the relay it came through.
//
// An answer a relay brought counts as the node's only once something shows it
// is: its body opens, or it is an error the node signed. Anything else ends the
// turn as unverified_response, since the relay may have written it: neither its
// code nor its text nor its Retry-After reaches the caller as the node's, and
// the node isn't blamed. The turn stays paid and is never resent, because the
// node may be serving it.
//
// ctx is the one the request rode, as attributeRelayHop needs.
func (s *Client) finishReply(ctx context.Context, em emitter, hop *RelayHop, sent sentRequest, resp *http.Response, body []byte, respond nonStreamResponder) {
	sealed := !plaintextError(resp)
	if !sealed {
		code, believed := sent.judge(hop, resp, body)
		s.attributeRelayHop(ctx, hop, resp.StatusCode, resp.Header, code)
		if !believed {
			s.failUnverified(em, hop, sent, resp.StatusCode, "the node did not sign it",
				slog.String("claimed_code", truncateForLog(openAIErrorCode(body), 64)))
			return
		}
	}
	if err := respond(em, resp, body); err != nil {
		s.failReply(ctx, em, hop, sent, resp.StatusCode, err, newError("response_handler", "operator response could not be processed"))
		return
	}
	if sealed {
		// Credited only now that the body opened: the relay could have kept the
		// node's response key and put a body of its own under it.
		s.recordRelayOutcome(hop, true)
	}
}

// failReply ends the turn on an answer that was refused with err. fallback is
// the error for one that is not an *unopenedReply. An unopened one through a
// relay is judged as the relay's claim that the node was unreachable, as a
// reserve answer that doesn't open is.
func (s *Client) failReply(ctx context.Context, em emitter, hop *RelayHop, sent sentRequest, status int, err error, fallback *Error) {
	var unopened *unopenedReply
	if errors.As(err, &unopened) {
		if hop != nil {
			s.claimUnreachable(ctx, hop)
			s.failUnverified(em, hop, sent, status, "it does not open", slog.Any("err", err))
			return
		}
		fallback = unopened.direct
	}
	// Full detail goes to the log; client sees a generic proxy_error so
	// we don't leak transform/decrypt internals to callers.
	s.log.Error("response handling failed", slog.String("endpoint", sent.path), slog.Any("err", err))
	em.fail(fallback)
}

// plaintextError reports whether resp is an error the node would have written
// before it could seal one. Its Content-Type doesn't matter: one labelled an
// event stream is no less a claim to check.
func plaintextError(resp *http.Response) bool {
	return resp.StatusCode >= http.StatusBadRequest && resp.Header.Get(wire.ResponseKeyHeader) == ""
}

// claimUnreachable records a relayed answer that nothing shows to be the
// node's, whatever its status, as a relay_upstream_unreachable from that relay.
func (s *Client) claimUnreachable(ctx context.Context, hop *RelayHop) {
	s.attributeRelayHop(ctx, hop, http.StatusBadGateway, nil, protorelay.CodeUpstreamUnreachable)
}

func (s *Client) failUnverified(em emitter, hop *RelayHop, sent sentRequest, status int, why string, detail slog.Attr) {
	s.log.Warn("a relay brought an answer that may not be the node's",
		slog.String("endpoint", sent.path),
		slog.Uint64("operator_id", sent.operatorID),
		slog.Uint64("node_id", sent.nodeID),
		relayAttr(hop),
		slog.Int("status", status),
		slog.String("why", why),
		detail)
	em.fail(newError("unverified_response", fmt.Sprintf(
		"the relay's answer (HTTP %d) can't be shown to be the node's: %s", status, why)))
}
