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

// SignedDetails is the body of a GET /v1/zs/details that carried a nonce
// (SPEC.md § 3c "Signed details"): the advertisement as the exact JSON text
// the node signed, and the signature.
//
// The advertisement travels as text inside the body, not as a nested object
// with the signature in a header. A verifier then checks the bytes it goes on
// to parse, with no canonical JSON to agree on, and a browser needs no
// CORS-exposed header, which a relay older than 9.15 would not list.
//
// What the signature buys is that a relay cannot alter or replay an
// advertisement. EphemeralAdvertisement already binds the sealing key on its
// own; everything else in the document (models, prices, limits, the TEE
// block's evidence URL) is bound here.
type SignedDetails struct {
	Details string `json:"details"`
	Sig     string `json:"sig"` // base64(Ed25519 over DetailsSigDigest)
}

// detailsSigningTag domain-separates details signatures from every other
// Ed25519 signature the node's key makes.
const detailsSigningTag = "zs-details-v1\x00"

// ErrDetailsUnsigned is an answer with no signature: a node older than 9.15,
// or a relay that stripped it. A payer cannot tell which.
var ErrDetailsUnsigned = errors.New("details response is not signed (the node may predate protocol 9.15)")

// ErrDetailsBadSignature is a signature that does not verify for this node,
// deployment and request.
var ErrDetailsBadSignature = errors.New("details signature verification failed")

// DetailsCanonicalBytes is what DetailsSigDigest hashes. LOCKED layout:
//
//	detailsSigningTag ‖ deployment[32] ‖ u64(operatorID) ‖ u64(nodeID) ‖
//	lenStr(rawQuery) ‖ sha256(details)[32]
//
// rawQuery is the request's query string, without the "?", exactly as sent. It
// holds the caller's nonce, which is what makes the answer fresh without
// either side trusting a clock, and the model and expand parameters, so an
// answer about one model cannot stand in for another.
func DetailsCanonicalBytes(deployment DeploymentID, operatorID, nodeID uint64, rawQuery string, details []byte) []byte {
	sum := sha256.Sum256(details)
	b := make([]byte, 0, len(detailsSigningTag)+len(deployment)+8+8+4+len(rawQuery)+len(sum))
	b = append(b, detailsSigningTag...)
	b = append(b, deployment[:]...)
	b = appendU64(b, operatorID)
	b = appendU64(b, nodeID)
	b = appendLenStr(b, rawQuery)
	return append(b, sum[:]...)
}

// DetailsSigDigest is sha256(DetailsCanonicalBytes), the digest Sig signs.
func DetailsSigDigest(deployment DeploymentID, operatorID, nodeID uint64, rawQuery string, details []byte) [sha256.Size]byte {
	return sha256.Sum256(DetailsCanonicalBytes(deployment, operatorID, nodeID, rawQuery, details))
}

// SignDetails signs details, a JSON document, as the answer to a request whose
// query string was rawQuery. operatorID, nodeID and deployment are the node's
// own; signingAddr is the account its tickets are signed with.
func SignDetails(ctx context.Context, signer BytesSigner, signingAddr string, deployment DeploymentID, operatorID, nodeID uint64, rawQuery string, details []byte) (SignedDetails, error) {
	if signer == nil {
		return SignedDetails{}, errors.New("details sign: signer is nil")
	}
	if deployment.IsZero() {
		return SignedDetails{}, errors.New("details sign: no deployment")
	}
	digest := DetailsSigDigest(deployment, operatorID, nodeID, rawQuery, details)
	sig, err := signer.SignBytes(ctx, signingAddr, digest[:])
	if err != nil {
		return SignedDetails{}, fmt.Errorf("details sign: %w", err)
	}
	if len(sig) != ed25519.SignatureSize {
		return SignedDetails{}, fmt.Errorf("details sign: signer returned %d-byte signature, want %d", len(sig), ed25519.SignatureSize)
	}
	return SignedDetails{Details: string(details), Sig: base64.StdEncoding.EncodeToString(sig)}, nil
}

// VerifyFor checks that Details is what the node (operatorID, nodeID) of
// deployment want, holding pub, answered to a request whose query string was
// rawQuery. Every argument is the verifier's own: the ids and key from the
// chain, the query it sent, never values read off the response.
func (s SignedDetails) VerifyFor(pub ed25519.PublicKey, operatorID, nodeID uint64, want DeploymentID, rawQuery string) error {
	if len(pub) != ed25519.PublicKeySize {
		return fmt.Errorf("invalid ed25519 public key length %d", len(pub))
	}
	if want.IsZero() {
		return ErrDeploymentMismatch
	}
	if s.Sig == "" {
		return ErrDetailsUnsigned
	}
	sig, err := base64.StdEncoding.DecodeString(s.Sig)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return ErrDetailsBadSignature
	}
	digest := DetailsSigDigest(want, operatorID, nodeID, rawQuery, []byte(s.Details))
	if !ed25519.Verify(pub, digest[:], sig) {
		return ErrDetailsBadSignature
	}
	return nil
}
