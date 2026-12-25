/*
 * Copyright (c) 2026. TxnLab Inc.
 * SPDX-License-Identifier: Apache-2.0
 */

package zs

import (
	"context"
	"testing"
	"time"

	"github.com/TxnLab/zerosignal/go/wire"
)

func relayPoolOp(id uint64, mutate func(*Operator)) Operator {
	op := Operator{
		ID: id, OwnerAddr: "A", BaseURL: "http://op.example",
		Reachable: true, Probed: true, ReachableAsOf: time.Now(),
		Models:       []string{"m"},
		ProtoVersion: wire.ProtoVersion,
	}
	mutate(&op)
	return op
}

func relayPoolOf(t *testing.T, allowStaging bool, ops ...Operator) int {
	t.Helper()
	reg, err := NewStaticRegistryProviderWithConfig(ops, StaticRegistryConfig{AllowStaging: allowStaging})
	if err != nil {
		t.Fatalf("registry: %v", err)
	}
	s := &Client{cfg: Config{AllowStaging: allowStaging}, registryProvider: reg}
	return len(s.relayPool(context.Background()))
}

// SPEC.md § 3f "Staging gate": a payer that hasn't opted in sends a staging node
// nothing, relayed requests included. The registry lists staging nodes either
// way (TestDynamicRegistry_AllOperatorsKeepsStaging), so the pool is where they
// are held out.
func TestRelayPoolHoldsOutStagingNodes(t *testing.T) {
	staging := func(op *Operator) { op.Staging = true }
	production := func(*Operator) {}
	ops := []Operator{relayPoolOp(1, staging), relayPoolOp(2, production)}
	if n := relayPoolOf(t, false, ops...); n != 1 {
		t.Errorf("relayPool = %d nodes, want only the production one", n)
	}
	if n := relayPoolOf(t, true, ops...); n != 2 {
		t.Errorf("relayPool with AllowStaging = %d nodes, want both", n)
	}
}

// Target-only: the relay pool still includes a broke node, since a relay pays
// no fee for the request it forwards.
func TestRelayPoolKeepsUnderfundedNodes(t *testing.T) {
	broke := func(op *Operator) { op.SignerSpendableMicroAlgos = micro(0) }
	if n := relayPoolOf(t, false, relayPoolOp(1, broke), relayPoolOp(2, broke)); n != 2 {
		t.Fatalf("relayPool = %d nodes, want 2 — underfunded nodes are still valid relay hops", n)
	}
}
