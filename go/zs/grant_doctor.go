/*
 * Copyright (c) 2026. TxnLab Inc.
 * SPDX-License-Identifier: Apache-2.0
 */

package zs

import (
	"context"
	"fmt"
	"time"

	"github.com/TxnLab/zerosignal/go/grant"
)

// The doctor's part for a payer on a spending grant, the same on either rail:
// the grant and the agent key's place on it are judged in place of USDC and a
// ticket pool the agent doesn't need. The TS twin is sdk/src/grant-doctor.ts.

// DoctorGrant is what the doctor reads of the spending grant that pays.
type DoctorGrant struct {
	// ID is the grant as Config.GrantID names it.
	ID string `json:"id"`
	// FeePayer is whether another account pays for what the agent sends itself.
	FeePayer bool `json:"feePayer"`

	Err string `json:"err,omitempty"`
	// Refusal is why the grant would pay for no ticket at all, empty when it
	// would for one.
	Refusal grant.Reason `json:"refusal,omitempty"`
	// Balance is its micro-USDC, FreeSlots how many more tickets its deposit
	// backs, and KeySlots how many more the agent key may have open.
	Balance   uint64 `json:"balance,string"`
	FreeSlots uint64 `json:"freeSlots,string"`
	KeySlots  uint64 `json:"keySlots,string"`
}

// doctorGrant is the grant a defaulted cfg names, nil for a payer with its own
// funds.
func doctorGrant(cfg Config) *DoctorGrant {
	if cfg.GrantID == "" {
		return nil
	}
	return &DoctorGrant{ID: cfg.GrantID, FeePayer: cfg.FeePayer != nil || cfg.SolanaFeePayer != nil}
}

// readDoctorGrant fills in base from read, and returns the grant itself for the
// operators it approves, nil when it isn't on chain or couldn't be read.
func readDoctorGrant(ctx context.Context, base DoctorGrant, read func(context.Context) (*grant.Grant, *grant.Key, error)) (*DoctorGrant, *grant.Grant) {
	ctx, cancel := context.WithTimeout(ctx, doctorReadTimeout)
	defer cancel()
	g, k, err := read(ctx)
	if err != nil {
		base.Err = err.Error()
		return &base, nil
	}
	base.Refusal = grant.CheckAnyTicket(g, k, uint64(time.Now().Unix()))
	if g != nil {
		base.Balance, base.FreeSlots = g.Balance, g.FreeSlots
	}
	if k != nil {
		base.KeySlots = k.MaxOpenTickets - min(k.MaxOpenTickets, k.OpenTickets)
	}
	return &base, g
}

// grantVerdict is the grant check.
func grantVerdict(g *DoctorGrant) (DoctorStatus, string) {
	switch {
	case g.Err != "":
		return DoctorFail, fmt.Sprintf("can't read spending grant %s: %s", g.ID, g.Err)
	case g.Refusal == grant.Allowed:
		return DoctorPass, fmt.Sprintf("spending grant %s pays for this agent key: it holds %s USDC and backs %d more tickets, and the key may open %d more",
			g.ID, micros(g.Balance), g.FreeSlots, g.KeySlots)
	}
	// One that ends as open tickets settle is a pool in use, not a broken setup.
	s := DoctorFail
	if errorKinds[string(g.Refusal)] == KindBusy {
		s = DoctorWarn
	}
	return s, fmt.Sprintf("spending grant %s pays for no ticket now: %s", g.ID, g.Refusal.Text())
}

// agentWithoutCoin is the verdict on an agent key that holds none of the fee
// coin, which its turns don't need.
func agentWithoutCoin(address, coin, net string, g *DoctorGrant) (DoctorStatus, string) {
	if g.FeePayer {
		return DoctorPass, fmt.Sprintf("%s holds no %s on %s and needs none: the grant pays for its turns, and the fee payer for what it sends itself", address, coin, net)
	}
	return DoctorWarn, fmt.Sprintf("%s holds no %s on %s; the grant pays for its turns, but without a fee payer it can't dispute a receipt or end a ticket itself", address, coin, net)
}
