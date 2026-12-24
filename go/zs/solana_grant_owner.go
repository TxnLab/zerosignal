/*
 * Copyright (c) 2026. TxnLab Inc.
 * SPDX-License-Identifier: Apache-2.0
 */

package zs

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"math"
	"time"

	"github.com/TxnLab/zerosignal/go/grant"
	"github.com/TxnLab/zerosignal/go/settle"
	"github.com/TxnLab/zerosignal/go/solana"
	"github.com/TxnLab/zerosignal/go/solana/rpc"
	"github.com/TxnLab/zerosignal/go/solana/zsescrow"
)

// SolanaGrantOwnerConfig is what NewSolanaGrantOwner needs.
type SolanaGrantOwnerConfig struct {
	RPC        rpc.Client
	Deployment zsescrow.Deployment
	Owner      solana.PublicKey
	// Signer is Owner's; nil only reads.
	Signer SolanaSigner
	// Confirm tunes the wait for a call to land; the zero value polls.
	Confirm rpc.ConfirmOptions
}

// NewSolanaGrantOwner manages the grants Owner holds on a Solana deployment.
func NewSolanaGrantOwner(cfg SolanaGrantOwnerConfig) (*GrantOwner, error) {
	// Without the mint every grant would read as holding no USDC.
	if cfg.RPC == nil || cfg.Owner.IsZero() || cfg.Deployment.Mint.IsZero() {
		return nil, errors.New("zs: a Solana grant owner needs RPC, Owner and the deployment's mint")
	}
	s := &solanaGrantOwner{
		signs: cfg.Signer != nil,
		// The wallet's own send and refund checks, for an owner that opens no
		// tickets. NewSolanaWallet would ask for a signer to read with.
		w: &SolanaWallet{
			rpc: cfg.RPC, confirm: cfg.Confirm, deployment: cfg.Deployment, payer: cfg.Owner,
			payerUSDC: cfg.Deployment.TokenAccount(cfg.Owner), now: time.Now,
		},
	}
	if s.signs {
		if a := cfg.Signer.Address(); a != cfg.Owner.String() {
			return nil, fmt.Errorf("zs: the signer is %s, not the grant owner %s", a, cfg.Owner)
		}
		s.w.signer = cfg.Signer
	}
	return &GrantOwner{chain: s, now: time.Now}, nil
}

type solanaGrantOwner struct {
	w     *SolanaWallet
	signs bool
}

func (s *solanaGrantOwner) owner() string { return s.w.payer.String() }
func (s *solanaGrantOwner) canSign() bool { return s.signs }

func (s *solanaGrantOwner) checkAgent(agent string) error {
	k, err := solana.ParsePublicKey(agent)
	if err == nil && k.IsZero() {
		err = errors.New("it is the zero address")
	}
	return err
}

func (s *solanaGrantOwner) rent(ctx context.Context, size uint64) (uint64, error) {
	r, err := s.w.rpc.GetMinimumBalanceForRentExemption(ctx, size, rentCommitment)
	if err != nil {
		return 0, fmt.Errorf("zs: rent of %d bytes: %w", size, err)
	}
	return r, nil
}

// costs counts the grant's token account with the grant, since Close closes
// both.
func (s *solanaGrantOwner) costs(ctx context.Context) (c GrantCosts, err error) {
	var record, token uint64
	for _, r := range []struct {
		into *uint64
		size uint64
	}{{&record, zsescrow.GrantSize}, {&token, zsescrow.TokenAccountSize}, {&c.Key, zsescrow.GrantKeySize}, {&c.Ticket, zsescrow.TicketSize}} {
		if *r.into, err = s.rent(ctx, r.size); err != nil {
			return GrantCosts{}, err
		}
	}
	c.Grant = record + token
	return c, nil
}

func (s *solanaGrantOwner) list(ctx context.Context) ([]OwnedGrant, error) {
	accts, err := s.w.rpc.GetProgramAccounts(ctx, s.w.deployment.Program, rentCommitment,
		solanaAccountFilter("Grant"), rpc.Memcmp(zsescrow.GrantOwnerOffset, s.w.payer[:]))
	if err != nil {
		return nil, fmt.Errorf("zs: list spending grants: %w", err)
	}
	out := make([]OwnedGrant, 0, len(accts))
	for _, a := range accts {
		g, err := s.view(ctx, a.Key, &a.Account)
		if err != nil {
			return nil, err
		}
		out = append(out, *g)
	}
	return out, nil
}

func (s *solanaGrantOwner) read(ctx context.Context, id string) (*OwnedGrant, error) {
	key, err := solana.ParsePublicKey(id)
	if err != nil {
		return nil, fmt.Errorf("zs: spending grant address: %w", err)
	}
	acct, err := getAccount(ctx, s.w.rpc, key)
	if err != nil {
		return nil, fmt.Errorf("zs: read spending grant %s: %w", id, err)
	}
	if acct == nil || acct.Owner != s.w.deployment.Program {
		return nil, nil
	}
	return s.view(ctx, key, acct)
}

func (s *solanaGrantOwner) view(ctx context.Context, key solana.PublicKey, acct *rpc.Account) (*OwnedGrant, error) {
	rec, err := zsescrow.DecodeGrant(acct.Data)
	if err != nil {
		return nil, fmt.Errorf("zs: spending grant %s: %w", key, err)
	}
	grantRent, err := s.rent(ctx, zsescrow.GrantSize)
	if err != nil {
		return nil, err
	}
	ticketRent, err := s.rent(ctx, zsescrow.TicketSize)
	if err != nil {
		return nil, err
	}
	token, err := getAccount(ctx, s.w.rpc, s.w.deployment.TokenAccount(key))
	if err != nil {
		return nil, fmt.Errorf("zs: read the token account of spending grant %s: %w", key, err)
	}
	usdc, err := rpc.SpendableUSDC(token, s.w.deployment, key)
	if err != nil {
		return nil, fmt.Errorf("zs: token account of spending grant %s: %w", key, err)
	}
	g := &OwnedGrant{
		ID: key.String(), Owner: rec.Owner.String(), OpenTickets: rec.OpenTickets,
		FreeDeposit: acct.Lamports - min(acct.Lamports, grantRent),
	}
	var free uint64
	if ticketRent > 0 {
		free = g.FreeDeposit / ticketRent
	}
	g.Grant = *rec.View(usdc, free)

	keys, err := s.w.rpc.GetProgramAccounts(ctx, s.w.deployment.Program, rentCommitment,
		solanaAccountFilter("GrantKey"), rpc.Memcmp(zsescrow.GrantKeyGrantOffset, key[:]))
	if err != nil {
		return nil, fmt.Errorf("zs: list the keys of spending grant %s: %w", key, err)
	}
	for _, a := range keys {
		k, err := zsescrow.DecodeGrantKey(a.Account.Data)
		if err != nil {
			return nil, fmt.Errorf("zs: key %s of spending grant %s: %w", a.Key, key, err)
		}
		g.Keys = append(g.Keys, OwnedGrantKey{Agent: k.Agent.String(), Key: *k.View()})
	}
	sortGrantKeys(g.Keys)
	return g, nil
}

func (s *solanaGrantOwner) send(ctx context.Context, what string, ixs ...solana.Instruction) (string, error) {
	r, err := s.w.send(ctx, what, ixs, solanaSignatureFee)
	if refusedAs(err, r.TxErr, zsescrow.ErrGrantHasOpenTickets) || refusedAs(err, r.TxErr, zsescrow.ErrKeyHasOpenTickets) {
		err = fmt.Errorf("%w: %w", ErrGrantHasTickets, err)
	}
	return r.Sig, err
}

// create names the grant by the time in milliseconds. Its address comes from
// the id, so an owner that closed a grant doesn't get its address again and
// leave an agent still configured with it pointed at another grant.
func (s *solanaGrantOwner) create(ctx context.Context, t grant.Terms, usdc, deposit uint64) (string, string, error) {
	n := uint64(s.w.now().UnixMilli())
	key := s.w.deployment.Grant(s.w.payer, n)
	ixs := []solana.Instruction{s.w.deployment.CreateGrant(s.w.payer, n, solanaTerms(t))}
	funds, err := s.funds(ctx, key, usdc, deposit)
	if err != nil {
		return "", "", err
	}
	sig, err := s.send(ctx, "create grant", append(ixs, funds...)...)
	if err != nil {
		return "", sig, err
	}
	return key.String(), sig, nil
}

// funds are the transfers that put usdc and deposit in a grant. Its token
// account is made even for none, since a node refuses a grant whose refunds
// have nowhere to go.
func (s *solanaGrantOwner) funds(ctx context.Context, key solana.PublicKey, usdc, deposit uint64) ([]solana.Instruction, error) {
	d := s.w.deployment
	ixs := []solana.Instruction{solana.CreateAssociatedTokenAccountIdempotent(s.w.payer, key, d.Mint)}
	if usdc > 0 {
		c, err := readSolanaConfig(ctx, s.w.rpc, d)
		if err != nil {
			return nil, fmt.Errorf("zs: %w", err)
		}
		ixs = append(ixs, solana.TransferChecked(s.w.payerUSDC, d.Mint, d.TokenAccount(key), s.w.payer, usdc, c.USDCDecimals))
	}
	if deposit > 0 {
		ixs = append(ixs, solana.SystemTransfer(s.w.payer, key, deposit))
	}
	return ixs, nil
}

func (s *solanaGrantOwner) fund(ctx context.Context, id string, usdc, deposit uint64) (string, error) {
	ixs, err := s.funds(ctx, solanaKey(id), usdc, deposit)
	if err != nil {
		return "", err
	}
	return s.send(ctx, "fund grant", ixs...)
}

func (s *solanaGrantOwner) update(ctx context.Context, id string, t grant.Terms) (string, error) {
	return s.send(ctx, "update grant", s.w.deployment.UpdateGrant(s.w.payer, solanaKey(id), solanaTerms(t)))
}

// ownUSDC makes the owner's token account when it has none, for a withdrawal to
// arrive in.
func (s *solanaGrantOwner) ownUSDC() solana.Instruction {
	return solana.CreateAssociatedTokenAccountIdempotent(s.w.payer, s.w.payer, s.w.deployment.Mint)
}

func (s *solanaGrantOwner) withdraw(ctx context.Context, id string, usdc, deposit uint64) (string, error) {
	return s.send(ctx, "withdraw from grant", s.ownUSDC(), s.w.deployment.WithdrawGrant(s.w.payer, solanaKey(id), usdc, deposit))
}

func (s *solanaGrantOwner) revoke(ctx context.Context, id string) (string, error) {
	return s.send(ctx, "revoke grant", s.w.deployment.RevokeGrant(s.w.payer, solanaKey(id)))
}

func (s *solanaGrantOwner) close(ctx context.Context, id string, agents []string) (string, error) {
	d, key := s.w.deployment, solanaKey(id)
	var ixs []solana.Instruction
	for _, agent := range agents {
		ixs = append(ixs, d.DeleteGrantKey(s.w.payer, key, solanaKey(agent)))
	}
	// After the deletions, whose rent can pay for the owner's token account.
	return s.send(ctx, "close grant", append(ixs, s.ownUSDC(), d.CloseGrant(s.w.payer, key))...)
}

func (s *solanaGrantOwner) addKey(ctx context.Context, id, agent string, l grant.Limits) (string, error) {
	return s.send(ctx, "add grant key", s.w.deployment.AddGrantKey(s.w.payer, solanaKey(id), solanaKey(agent), solanaLimits(l)))
}

func (s *solanaGrantOwner) updateKey(ctx context.Context, id, agent string, l grant.Limits) (string, error) {
	return s.send(ctx, "update grant key", s.w.deployment.UpdateGrantKey(s.w.payer, solanaKey(id), solanaKey(agent), solanaLimits(l)))
}

func (s *solanaGrantOwner) revokeKey(ctx context.Context, id, agent string) (string, error) {
	return s.send(ctx, "revoke grant key", s.w.deployment.RevokeGrantKey(s.w.payer, solanaKey(id), solanaKey(agent)))
}

func (s *solanaGrantOwner) deleteKey(ctx context.Context, id, agent string) (string, error) {
	return s.send(ctx, "delete grant key", s.w.deployment.DeleteGrantKey(s.w.payer, solanaKey(id), solanaKey(agent)))
}

func (s *solanaGrantOwner) tickets(ctx context.Context, id string, now time.Time) ([]GrantTicket, error) {
	key := solanaKey(id)
	fetched, err := fetchSolanaTickets(ctx, s.w.rpc, s.w.deployment, zsescrow.TicketRentPayerOffset, key)
	if err != nil {
		return nil, err
	}
	out := make([]GrantTicket, len(fetched.Tickets))
	for i := range fetched.Tickets {
		t := &fetched.Tickets[i]
		out[i] = GrantTicket{
			ID: base64.StdEncoding.EncodeToString(t.Ticket.TicketID[:]), Agent: t.Ticket.Payer.String(),
			OperatorID: t.OperatorID, NodeID: t.NodeID, MaxPrice: t.Ticket.MaxPrice,
			Deadline: time.Unix(t.Ticket.Deadline(), 0), Verdict: zsescrow.Classify(t.Ticket, now), account: t,
		}
	}
	return out, nil
}

func (s *solanaGrantOwner) end(ctx context.Context, t GrantTicket) (string, error) {
	if t.account == nil {
		return "", errTicketNotListed(t)
	}
	what, ix := "refund-inactive", s.w.deployment.RefundInactive
	if t.Verdict == settle.VerdictLapse {
		what, ix = "settle-lapsed", s.w.deployment.SettleLapsed
	}
	tk := t.account.Ticket
	e := zsescrow.Ending{
		Submitter: s.w.payer, OperatorID: t.OperatorID, NodeID: t.NodeID, TicketID: tk.TicketID,
		RentPayer: tk.RentPayer, Payer: tk.Payer, Grant: tk.Grant(s.w.deployment),
	}
	if err := s.w.refundFallback(ctx, what, &e); err != nil {
		return "", err
	}
	return s.send(ctx, what, ix(e))
}

// solanaKey reads an address read, checkAgent or the chain has already
// accepted.
func solanaKey(s string) solana.PublicKey {
	k, _ := solana.ParsePublicKey(s)
	return k
}

// solanaExpiry is an expiry as the program keeps one. One past its int64, which
// an owner who wants none may pass, is the latest it can hold.
func solanaExpiry(at uint64) int64 { return int64(min(at, math.MaxInt64)) }

func solanaTerms(t grant.Terms) zsescrow.GrantTerms {
	return zsescrow.GrantTerms{ExpiresAt: solanaExpiry(t.ExpiresAt), DailyLimit: t.DailyLimit, Operators: t.Operators}
}

func solanaLimits(l grant.Limits) zsescrow.GrantKeyLimits {
	return zsescrow.GrantKeyLimits{
		ExpiresAt: solanaExpiry(l.ExpiresAt), MaxPerTicket: l.MaxPerTicket, DailyLimit: l.DailyLimit,
		TotalLimit: l.TotalLimit, MaxOpenTickets: l.MaxOpenTickets,
	}
}
