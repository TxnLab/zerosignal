/*
 * Copyright (c) 2026. TxnLab Inc.
 * SPDX-License-Identifier: Apache-2.0
 */

package handler

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/TxnLab/zerosignal/go/grant"
	"github.com/TxnLab/zerosignal/go/zs"
)

// grantWallet pays from grant 7, which approves operator 1 alone.
type grantWallet struct{ fakeWallet }

func (*grantWallet) GrantID() string { return "7" }

func (*grantWallet) ReadGrant(context.Context) (*grant.Grant, *grant.Key, error) {
	until := uint64(time.Now().Add(time.Hour).Unix())
	g := &grant.Grant{Active: true, ExpiresAt: until}
	g.Operators[0] = 1
	return g, &grant.Key{Active: true, ExpiresAt: until}, nil
}

// Every catalog route shows a payer on a spending grant only what the grant can
// pay for, and the operator directory still shows every node.
func TestCatalogRoutes_OnASpendingGrant(t *testing.T) {
	approved, other := catalogOp(1, "approved-model", false), catalogOp(2, "other-model", false)
	approved.BuiltinTools = []zs.BuiltinToolDef{{Type: "zs_web_search"}}
	other.BuiltinTools = []zs.BuiltinToolDef{{Type: "zs_web_read"}}
	for name, split := range map[string]bool{"grouped": false, "one entry per id": true} {
		t.Run(name, func(t *testing.T) {
			reg, err := zs.NewStaticRegistryProvider([]zs.Operator{approved, other})
			if err != nil {
				t.Fatal(err)
			}
			s := testServer(testConfig(), deps{RegistryProvider: reg, Wallet: &grantWallet{}, SplitEquivalentModels: split})

			if ids := listedModelIDs(t, s); !ids["approved-model"] || len(ids) != 1 {
				t.Errorf("/v1/models = %v, want approved-model only", ids)
			}
			if ids := detailsModelIDs(t, s); !ids["approved-model"] || len(ids) != 1 {
				t.Errorf("/v1/zs/details = %v, want approved-model only", ids)
			}
			if a, o := getModelStatus(t, s, "approved-model"), getModelStatus(t, s, "other-model"); a != http.StatusOK || o != http.StatusNotFound {
				t.Errorf("GET /v1/models/{id} = %d and %d, want 200 and 404", a, o)
			}
			w := httptest.NewRecorder()
			s.handleDetails(w, httptest.NewRequest(http.MethodGet, "/v1/zs/details", nil))
			if body := w.Body.String(); !strings.Contains(body, "zs_web_search") || strings.Contains(body, "zs_web_read") {
				t.Errorf("/v1/zs/details lists the other operator's tools: %s", body)
			}
			if n := len(operatorsPayload(t, s)); n != 2 {
				t.Errorf("/v1/zs/operators = %d nodes, want both", n)
			}
		})
	}
}

// Both model routes read a model's figures here: they are those of the nodes the
// grant can pay, not the lower price of one it can't.
func TestModelDetails_OnASpendingGrant(t *testing.T) {
	approved, cheaper := catalogOp(1, "m", false), catalogOp(2, "m", false)
	approved.ModelCapacities["m"] = zs.ModelCapacity{InputUSDPer1M: 3, OutputUSDPer1M: 6}
	reg, err := zs.NewStaticRegistryProvider([]zs.Operator{approved, cheaper})
	if err != nil {
		t.Fatal(err)
	}
	s := testServer(testConfig(), deps{RegistryProvider: reg, Wallet: &grantWallet{}})
	if d := s.modelDetailsByID(t.Context())["m"]; d.InputRateUSDPer1M != 3 || d.OutputRateUSDPer1M != 6 {
		t.Errorf("m is listed at %v and %v, want the approved operator's 3 and 6", d.InputRateUSDPer1M, d.OutputRateUSDPer1M)
	}
}
