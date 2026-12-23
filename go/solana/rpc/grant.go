/*
 * Copyright (c) 2026. TxnLab Inc.
 * SPDX-License-Identifier: Apache-2.0
 */

package rpc

import (
	"context"
	"errors"
	"fmt"

	"golang.org/x/sync/errgroup"

	"github.com/TxnLab/zerosignal/go/grant"
	"github.com/TxnLab/zerosignal/go/solana"
	"github.com/TxnLab/zerosignal/go/solana/zsescrow"
)

// ReadGrant reads a spending grant and agent's key on it, as grant.Check takes
// them, with the balance and the deposit a Solana grant holds in its accounts
// rather than its record. A nil record is one that isn't on chain. The reads
// are separate requests, so a ticket opened between them can still make an open
// fail that they say is allowed.
func ReadGrant(ctx context.Context, c Client, d zsescrow.Deployment, grantAddr, agent solana.PublicKey, cm Commitment) (*grant.Grant, *grant.Key, error) {
	var (
		record, key, usdc     *Account
		grantRent, ticketRent uint64
	)
	read := func(ctx context.Context, into **Account, what string, k solana.PublicKey) func() error {
		return func() error {
			a, err := c.GetAccountInfo(ctx, k, cm)
			if err != nil && !errors.Is(err, ErrNotFound) {
				return fmt.Errorf("solana rpc: read %s %s: %w", what, k, err)
			}
			if err == nil {
				*into = a
			}
			return nil
		}
	}
	rent := func(ctx context.Context, into *uint64, size uint64) func() error {
		return func() (err error) {
			if *into, err = c.GetMinimumBalanceForRentExemption(ctx, size, cm); err != nil {
				return fmt.Errorf("solana rpc: rent of %d bytes: %w", size, err)
			}
			return nil
		}
	}
	g, gctx := errgroup.WithContext(ctx)
	g.Go(read(gctx, &record, "grant", grantAddr))
	g.Go(read(gctx, &key, "grant key", d.GrantKey(grantAddr, agent)))
	g.Go(read(gctx, &usdc, "grant token account", d.TokenAccount(grantAddr)))
	g.Go(rent(gctx, &grantRent, zsescrow.GrantSize))
	g.Go(rent(gctx, &ticketRent, zsescrow.TicketSize))
	if err := g.Wait(); err != nil {
		return nil, nil, err
	}

	// An account the program doesn't own is no grant or key: anyone can send
	// lamports to either address before it exists.
	var gv *grant.Grant
	if record != nil && record.Owner == d.Program {
		rec, err := zsescrow.DecodeGrant(record.Data)
		if err != nil {
			return nil, nil, fmt.Errorf("solana rpc: grant %s: %w", grantAddr, err)
		}
		var free uint64
		if ticketRent > 0 {
			free = (record.Lamports - min(record.Lamports, grantRent)) / ticketRent
		}
		balance, err := SpendableUSDC(usdc, d, grantAddr)
		if err != nil {
			return nil, nil, fmt.Errorf("solana rpc: token account of grant %s: %w", grantAddr, err)
		}
		gv = rec.View(balance, free)
	}
	var kv *grant.Key
	if key != nil && key.Owner == d.Program {
		rec, err := zsescrow.DecodeGrantKey(key.Data)
		if err != nil {
			return nil, nil, fmt.Errorf("solana rpc: key of %s on grant %s: %w", agent, grantAddr, err)
		}
		kv = rec.View()
	}
	return gv, kv, nil
}

// SpendableUSDC is what an open can take from the grant's token account, read as
// acct: 0 for one that doesn't exist or is frozen, which the token program
// refuses to debit.
func SpendableUSDC(acct *Account, d zsescrow.Deployment, owner solana.PublicKey) (uint64, error) {
	if acct == nil || acct.Owner != solana.TokenProgramID {
		return 0, nil
	}
	t, err := zsescrow.DecodeTokenAccount(acct.Data)
	if err != nil {
		return 0, err
	}
	if t.Mint != d.Mint || t.Owner != owner || t.State != zsescrow.TokenInitialized {
		return 0, nil
	}
	return t.Amount, nil
}
