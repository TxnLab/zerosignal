/*
 * Copyright (c) 2026. TxnLab Inc.
 * SPDX-License-Identifier: Apache-2.0
 */

package zs

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"

	"github.com/TxnLab/zerosignal/go/ticket"
	"github.com/TxnLab/zerosignal/go/wire"
)

// detailsKey signs the fake nodes' details answers, and detailsPub is the key
// a test's Operator carries for them as TicketSigningKey.
var (
	detailsKey = ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, ed25519.SeedSize))
	detailsPub = detailsKey.Public().(ed25519.PublicKey)
)

type detailsKeySigner ed25519.PrivateKey

func (k detailsKeySigner) SignBytes(_ context.Context, _ string, msg []byte) ([]byte, error) {
	return ed25519.Sign(ed25519.PrivateKey(k), msg), nil
}

// innerRoute is the method, path and query of the request the target behind r
// sees: the relay headers' when r is a relayed one.
func innerRoute(r *http.Request) (method, path, rawQuery string) {
	inner := r.Header.Get(wire.RelayPathHeader)
	if inner == "" {
		return r.Method, r.URL.Path, r.URL.RawQuery
	}
	path, rawQuery, _ = strings.Cut(inner, "?")
	return r.Header.Get(wire.RelayMethodHeader), path, rawQuery
}

// signsDetails makes h answer /v1/zs/details as node (op, node) on
// harnessDeployment does: whatever body h writes with a 2xx goes out in the
// signed envelope, and an error signed for the request. It reads the query off
// a relayed request too, so it can stand in for a relay and the target behind
// it. Other paths pass through.
func signsDetails(op, node uint64, key ed25519.PrivateKey, h http.HandlerFunc) http.HandlerFunc {
	errs := signsErrors(op, node, key, h)
	return func(w http.ResponseWriter, r *http.Request) {
		_, path, rawQuery := innerRoute(r)
		if path != "/v1/zs/details" {
			h(w, r)
			return
		}
		rec := httptest.NewRecorder()
		errs(rec, r)
		for k, v := range rec.Header() {
			w.Header()[k] = v
		}
		w.WriteHeader(rec.Code)
		if rec.Code >= 300 {
			_, _ = w.Write(rec.Body.Bytes())
			return
		}
		signed, err := ticket.SignDetails(r.Context(), detailsKeySigner(key), "", harnessDeployment, op, node, rawQuery, rec.Body.Bytes())
		if err != nil {
			panic(err)
		}
		_ = json.NewEncoder(w).Encode(signed)
	}
}

// signsErrors makes h sign the errors it answers with, on any route, as node
// (op, node) on harnessDeployment does. Like signsDetails it can stand in for a
// relay and the target behind it.
func signsErrors(op, node uint64, key ed25519.PrivateKey, h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		sent, err := io.ReadAll(r.Body)
		if err != nil {
			panic(err)
		}
		r.Body = io.NopCloser(bytes.NewReader(sent))
		rec := httptest.NewRecorder()
		h(rec, r)
		for k, v := range rec.Header() {
			w.Header()[k] = v
		}
		if rec.Code >= 400 {
			method, path, rawQuery := innerRoute(r)
			sig, err := ticket.NodeError{
				Method:      method,
				Path:        path,
				RawQuery:    rawQuery,
				ContentType: r.Header.Get("Content-Type"),
				RequestHash: sha256.Sum256(sent),
				Status:      rec.Code,
				RetryAfter:  rec.Header().Get("Retry-After"),
				Body:        rec.Body.Bytes(),
			}.Sign(r.Context(), detailsKeySigner(key), "", harnessDeployment, op, node)
			if err != nil {
				panic(err)
			}
			w.Header().Set(wire.ErrorSigHeader, sig)
		}
		w.WriteHeader(rec.Code)
		_, _ = w.Write(rec.Body.Bytes())
	}
}

// testDetailsTarget is node (3, 0) at baseURL, as a payer on harnessDeployment
// knows it from the chain.
func testDetailsTarget(baseURL string) DetailsTarget {
	return DetailsTarget{BaseURL: baseURL, OperatorID: 3, SigningKey: detailsPub, Deployment: harnessDeployment}
}
