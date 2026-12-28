/*
 * Copyright (c) 2026. TxnLab Inc.
 * SPDX-License-Identifier: Apache-2.0
 */

package zs

import (
	"context"
	"slices"

	"github.com/TxnLab/zerosignal/go/grant"
	"github.com/TxnLab/zerosignal/go/inject"
	"github.com/TxnLab/zerosignal/go/ticket"
)

// What a payer on a spending grant is shown. Its catalog lists only what the
// grant can pay for: an app that picks a model from the full one would pick
// some whose every request is refused. The TS twin is sdk/src/grant-catalog.ts.

// AdvertisedOperatorsProvider is the optional RegistryProvider method behind a
// grant's catalog: the nodes AllModels folds, each with its whole model list.
// Without it a payer on a grant is shown the registry's own catalog.
type AdvertisedOperatorsProvider interface {
	AdvertisedOperators(ctx context.Context) []Operator
}

// Catalog is Registry as the payer is shown it: Registry itself, or on a
// spending grant one that lists only the models the grant can pay for, at the
// nodes it can pay: none once the grant is closed. Whether it is revoked,
// expired or spent changes nothing here; a request then says so.
func (s *Client) Catalog() RegistryProvider {
	a, ok := s.registryProvider.(AdvertisedOperatorsProvider)
	if s.grant == nil || !ok {
		return s.registryProvider
	}
	return &grantCatalog{RegistryProvider: s.registryProvider, advertised: a, grant: s.grant, rail: s.deployment.Rail}
}

// Grant is the spending grant this Client pays from and its own key on it, read
// from chain now, each nil when it isn't there. Both are nil for a payer with
// its own funds.
func (s *Client) Grant(ctx context.Context) (*grant.Grant, *grant.Key, error) {
	if s.grant == nil {
		return nil, nil, nil
	}
	g, k, err := s.grant.fetch(ctx, s.grant.now())
	// Copies, since requests read the originals.
	if g != nil {
		g = new(*g)
	}
	if k != nil {
		k = new(*k)
	}
	return g, k, err
}

type grantCatalog struct {
	RegistryProvider
	advertised AdvertisedOperatorsProvider
	grant      *grantPayer
	rail       ticket.Rail
}

// operators is the advertised nodes, each listing only what the grant can pay
// it for.
func (c *grantCatalog) operators(ctx context.Context) []Operator {
	g, gone := c.grant.listed(ctx)
	if gone {
		return nil
	}
	return payableOperators(c.rail, c.advertised.AdvertisedOperators(ctx), g)
}

// payableOperators is ops with each one's models cut to those g can pay it for,
// and the nodes left with none dropped. grant_catalog_vectors.json pins it.
func payableOperators(rail ticket.Rail, ops []Operator, g *grant.Grant) []Operator {
	var out []Operator
	for _, op := range ops {
		op.Models = slices.DeleteFunc(slices.Clone(op.Models), func(m string) bool {
			r, unsupported := grantBars(rail, op, m, g)
			return unsupported || r != grant.Allowed
		})
		if len(op.Models) > 0 {
			out = append(out, op)
		}
	}
	return out
}

func every(Operator) bool { return true }

func (c *grantCatalog) AllModels(ctx context.Context) []string {
	return aggregateModels(c.operators(ctx), every)
}

func (c *grantCatalog) ModelGroups(ctx context.Context) []ModelGroup {
	return groupModels(c.operators(ctx), every)
}

func (c *grantCatalog) AllBuiltinTools(ctx context.Context) []BuiltinToolDef {
	return aggregateBuiltinTools(c.operators(ctx), every)
}

func (c *grantCatalog) AllModelDetails(ctx context.Context) []inject.OperatorDetailsModel {
	return aggregateModelDetails(c.operators(ctx), every)
}
