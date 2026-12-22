/*
 * Copyright (c) 2026. TxnLab Inc.
 * SPDX-License-Identifier: Apache-2.0
 */

package ticket_test

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"testing"

	"github.com/TxnLab/zerosignal/go/ticket"
)

type detailsSigner ed25519.PrivateKey

func (s detailsSigner) SignBytes(_ context.Context, _ string, msg []byte) ([]byte, error) {
	return ed25519.Sign(ed25519.PrivateKey(s), msg), nil
}

type shortSigner struct{}

func (shortSigner) SignBytes(context.Context, string, []byte) ([]byte, error) {
	return make([]byte, 10), nil
}

func TestSignedDetails(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	otherPub, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	dep, otherDep := ticket.DeploymentID{1}, ticket.DeploymentID{2}
	const query = "nonce=aa"
	signed, err := ticket.SignDetails(context.Background(), detailsSigner(priv), "addr", dep, 42, 7, query, []byte(`{"models":[]}`))
	if err != nil {
		t.Fatalf("SignDetails: %v", err)
	}
	if err := signed.VerifyFor(pub, 42, 7, dep, query); err != nil {
		t.Fatalf("VerifyFor refused the answer its own inputs signed: %v", err)
	}

	cases := map[string]struct {
		edit  func(*ticket.SignedDetails)
		pub   ed25519.PublicKey
		op    uint64
		node  uint64
		dep   ticket.DeploymentID
		query string
		want  error
	}{
		"edited body":           {edit: func(s *ticket.SignedDetails) { s.Details += " " }, pub: pub, op: 42, node: 7, dep: dep, query: query, want: ticket.ErrDetailsBadSignature},
		"another key":           {pub: otherPub, op: 42, node: 7, dep: dep, query: query, want: ticket.ErrDetailsBadSignature},
		"another operator":      {pub: pub, op: 43, node: 7, dep: dep, query: query, want: ticket.ErrDetailsBadSignature},
		"a sibling node":        {pub: pub, op: 42, node: 8, dep: dep, query: query, want: ticket.ErrDetailsBadSignature},
		"another deployment":    {pub: pub, op: 42, node: 7, dep: otherDep, query: query, want: ticket.ErrDetailsBadSignature},
		"a replay":              {pub: pub, op: 42, node: 7, dep: dep, query: "nonce=bb", want: ticket.ErrDetailsBadSignature},
		"another model's query": {pub: pub, op: 42, node: 7, dep: dep, query: "model=m&nonce=aa", want: ticket.ErrDetailsBadSignature},
		"no signature":          {edit: func(s *ticket.SignedDetails) { s.Sig = "" }, pub: pub, op: 42, node: 7, dep: dep, query: query, want: ticket.ErrDetailsUnsigned},
		"not base64":            {edit: func(s *ticket.SignedDetails) { s.Sig = "%%" }, pub: pub, op: 42, node: 7, dep: dep, query: query, want: ticket.ErrDetailsBadSignature},
		"short signature": {edit: func(s *ticket.SignedDetails) { s.Sig = base64.StdEncoding.EncodeToString(make([]byte, 63)) },
			pub: pub, op: 42, node: 7, dep: dep, query: query, want: ticket.ErrDetailsBadSignature},
		"payer's deployment unknown": {pub: pub, op: 42, node: 7, query: query, want: ticket.ErrDeploymentMismatch},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			s := signed
			if tc.edit != nil {
				tc.edit(&s)
			}
			if err := s.VerifyFor(tc.pub, tc.op, tc.node, tc.dep, tc.query); !errors.Is(err, tc.want) {
				t.Errorf("VerifyFor = %v, want %v", err, tc.want)
			}
		})
	}
	if err := signed.VerifyFor(pub[:31], 42, 7, dep, query); err == nil {
		t.Error("VerifyFor accepted a 31-byte key")
	}
}

func TestSignDetailsRefuses(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		signer ticket.BytesSigner
		dep    ticket.DeploymentID
	}{
		"no signer":       {nil, ticket.DeploymentID{1}},
		"no deployment":   {detailsSigner(priv), ticket.DeploymentID{}},
		"short signature": {shortSigner{}, ticket.DeploymentID{1}},
	} {
		if s, err := ticket.SignDetails(context.Background(), tc.signer, "addr", tc.dep, 1, 1, "", nil); err == nil || s.Sig != "" {
			t.Errorf("%s: SignDetails = %+v, %v; want an error", name, s, err)
		}
	}
}
