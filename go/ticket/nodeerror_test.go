/*
 * Copyright (c) 2026. TxnLab Inc.
 * SPDX-License-Identifier: Apache-2.0
 */

package ticket_test

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"testing"

	"github.com/TxnLab/zerosignal/go/ticket"
)

func TestNodeError(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	otherPub, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	dep, otherDep := ticket.DeploymentID{1}, ticket.DeploymentID{2}
	sent := ticket.NodeError{
		Method: "POST", Path: "/v1/zs/reserve", RawQuery: "a=1", ContentType: "application/x",
		RequestHash: sha256.Sum256([]byte("sealed")),
		Status:      403, RetryAfter: "60", Body: []byte(`{"error":{"code":"free_quota_exhausted"}}`),
	}
	sig, err := sent.Sign(context.Background(), detailsSigner(priv), "addr", dep, 42, 7)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	if err := sent.VerifyFor(sig, pub, 42, 7, dep); err != nil {
		t.Fatalf("VerifyFor refused the error its own inputs signed: %v", err)
	}

	cases := map[string]struct {
		edit func(*ticket.NodeError)
		sig  string
		pub  ed25519.PublicKey
		op   uint64
		node uint64
		dep  ticket.DeploymentID
		want error
	}{
		"another method":       {edit: func(e *ticket.NodeError) { e.Method = "GET" }},
		"another route":        {edit: func(e *ticket.NodeError) { e.Path = "/v1/responses" }},
		"another query":        {edit: func(e *ticket.NodeError) { e.RawQuery = "a=2" }},
		"another content type": {edit: func(e *ticket.NodeError) { e.ContentType = "text/plain" }},
		"a replay to another request": {edit: func(e *ticket.NodeError) {
			e.RequestHash = sha256.Sum256([]byte("sealed again"))
		}},
		"another status":      {edit: func(e *ticket.NodeError) { e.Status = 429 }},
		"another Retry-After": {edit: func(e *ticket.NodeError) { e.RetryAfter = "3600" }},
		"no Retry-After":      {edit: func(e *ticket.NodeError) { e.RetryAfter = "" }},
		"another body":        {edit: func(e *ticket.NodeError) { e.Body = []byte("{}") }},
		// The length prefixes keep a byte from moving between two fields.
		"a shifted boundary": {edit: func(e *ticket.NodeError) { e.Path, e.RawQuery = e.Path+"a", "=1" }},
		"another key":        {pub: otherPub},
		"another operator":   {op: 43},
		"a sibling node":     {node: 8},
		"another deployment": {dep: otherDep},
		"no signature":       {sig: "none", want: ticket.ErrNodeErrorUnsigned},
		"not base64":         {sig: "%%"},
		"short signature":    {sig: base64.StdEncoding.EncodeToString(make([]byte, 63))},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			e, s, key, op, node, d, want := sent, sig, pub, uint64(42), uint64(7), dep, ticket.ErrNodeErrorBadSignature
			if tc.edit != nil {
				tc.edit(&e)
			}
			if tc.sig != "" {
				s = tc.sig
			}
			if tc.want != nil {
				s, want = "", tc.want
			}
			if tc.pub != nil {
				key = tc.pub
			}
			if tc.op != 0 {
				op = tc.op
			}
			if tc.node != 0 {
				node = tc.node
			}
			if !tc.dep.IsZero() {
				d = tc.dep
			}
			if err := e.VerifyFor(s, key, op, node, d); !errors.Is(err, want) {
				t.Errorf("VerifyFor = %v, want %v", err, want)
			}
		})
	}
	if err := sent.VerifyFor(sig, pub, 42, 7, ticket.DeploymentID{}); !errors.Is(err, ticket.ErrDeploymentMismatch) {
		t.Errorf("VerifyFor with no deployment = %v, want ErrDeploymentMismatch", err)
	}
	if err := sent.VerifyFor(sig, pub[:31], 42, 7, dep); err == nil {
		t.Error("VerifyFor accepted a 31-byte key")
	}
}

func TestNodeErrorSignRefuses(t *testing.T) {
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
		if s, err := (ticket.NodeError{Status: 500}).Sign(context.Background(), tc.signer, "addr", tc.dep, 1, 1); err == nil || s != "" {
			t.Errorf("%s: Sign = %q, %v; want an error", name, s, err)
		}
	}
}
