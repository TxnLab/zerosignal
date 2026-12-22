/*
 * Copyright (c) 2026. TxnLab Inc.
 * SPDX-License-Identifier: Apache-2.0
 */

package ticket

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
)

// NodeError is a plaintext error a node answered and the request it answered
// (SPEC.md § 10 "Signed errors"). The signature over it rides
// wire.ErrorSigHeader.
//
// The request half is what a verifier sent, not what the response says. A
// sealed body differs on every send, and a details query carries a nonce, so
// RequestHash and RawQuery make the signature good for one request: a relay
// cannot answer with an error the node gave to another. Method and ContentType
// are bound because a relay chooses the ones it forwards, and a node refuses a
// wrong one with an error it would otherwise sign for the caller's request.
type NodeError struct {
	Method string
	// Path is the node's route, without any prefix of its base URL.
	Path string
	// RawQuery is the query string without the "?", exactly as sent.
	RawQuery    string
	ContentType string
	RequestHash [sha256.Size]byte // sha256 of the request body

	Status int
	// RetryAfter is the Retry-After header's text, "" when absent.
	RetryAfter string
	Body       []byte
}

// nodeErrorSigningTag domain-separates error signatures from every other
// Ed25519 signature the node's key makes.
const nodeErrorSigningTag = "zs-error-v1\x00"

// ErrNodeErrorUnsigned is an error response with no signature. The node may
// have sent it from a place that cannot sign (a load balancer, a crash), or a
// relay may have written it or stripped the signature.
var ErrNodeErrorUnsigned = errors.New("error response is not signed by the node")

// ErrNodeErrorBadSignature is a signature that does not verify for this node,
// deployment, request and response.
var ErrNodeErrorBadSignature = errors.New("error response signature verification failed")

// CanonicalBytes is what SigDigest hashes. LOCKED layout:
//
//	nodeErrorSigningTag ‖ deployment[32] ‖ u64(operatorID) ‖ u64(nodeID) ‖
//	lenStr(method) ‖ lenStr(path) ‖ lenStr(rawQuery) ‖ lenStr(contentType) ‖
//	requestHash[32] ‖ u64(status) ‖ lenStr(retryAfter) ‖ sha256(body)[32]
func (e NodeError) CanonicalBytes(deployment DeploymentID, operatorID, nodeID uint64) []byte {
	sum := sha256.Sum256(e.Body)
	b := make([]byte, 0, len(nodeErrorSigningTag)+len(deployment)+3*8+5*4+
		len(e.Method)+len(e.Path)+len(e.RawQuery)+len(e.ContentType)+len(e.RetryAfter)+2*sha256.Size)
	b = append(b, nodeErrorSigningTag...)
	b = append(b, deployment[:]...)
	b = appendU64(b, operatorID)
	b = appendU64(b, nodeID)
	b = appendLenStr(b, e.Method)
	b = appendLenStr(b, e.Path)
	b = appendLenStr(b, e.RawQuery)
	b = appendLenStr(b, e.ContentType)
	b = append(b, e.RequestHash[:]...)
	b = appendU64(b, uint64(e.Status))
	b = appendLenStr(b, e.RetryAfter)
	return append(b, sum[:]...)
}

// SigDigest is sha256(CanonicalBytes), the digest the signature is over.
func (e NodeError) SigDigest(deployment DeploymentID, operatorID, nodeID uint64) [sha256.Size]byte {
	return sha256.Sum256(e.CanonicalBytes(deployment, operatorID, nodeID))
}

// Sign returns the wire.ErrorSigHeader value for e. operatorID, nodeID and
// deployment are the node's own; signingAddr is the account its tickets are
// signed with.
func (e NodeError) Sign(ctx context.Context, signer BytesSigner, signingAddr string, deployment DeploymentID, operatorID, nodeID uint64) (string, error) {
	if signer == nil {
		return "", errors.New("error sign: signer is nil")
	}
	if deployment.IsZero() {
		return "", errors.New("error sign: no deployment")
	}
	digest := e.SigDigest(deployment, operatorID, nodeID)
	sig, err := signer.SignBytes(ctx, signingAddr, digest[:])
	if err != nil {
		return "", fmt.Errorf("error sign: %w", err)
	}
	if len(sig) != ed25519.SignatureSize {
		return "", fmt.Errorf("error sign: signer returned %d-byte signature, want %d", len(sig), ed25519.SignatureSize)
	}
	return base64.StdEncoding.EncodeToString(sig), nil
}

// VerifyFor checks that sigHeader is the signature of the node (operatorID,
// nodeID) of deployment want, holding pub, over e. The ids, the key and e's
// request half are the verifier's own, never values read off the response.
func (e NodeError) VerifyFor(sigHeader string, pub ed25519.PublicKey, operatorID, nodeID uint64, want DeploymentID) error {
	if len(pub) != ed25519.PublicKeySize {
		return fmt.Errorf("invalid ed25519 public key length %d", len(pub))
	}
	if want.IsZero() {
		return ErrDeploymentMismatch
	}
	if sigHeader == "" {
		return ErrNodeErrorUnsigned
	}
	sig, err := base64.StdEncoding.DecodeString(sigHeader)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return ErrNodeErrorBadSignature
	}
	digest := e.SigDigest(want, operatorID, nodeID)
	if !ed25519.Verify(pub, digest[:], sig) {
		return ErrNodeErrorBadSignature
	}
	return nil
}
