/*
 * Copyright (c) 2026. TxnLab Inc.
 * SPDX-License-Identifier: Apache-2.0
 */

package escrow

import (
	"context"
	"encoding/binary"
	"fmt"
	"strconv"

	"github.com/algorand/go-algorand-sdk/v2/abi"
	"github.com/algorand/go-algorand-sdk/v2/types"

	protoalgod "github.com/TxnLab/zerosignal/go/algod"
	"github.com/TxnLab/zerosignal/go/grant"
)

// Spending grants (SPEC.md § 3a "Spending grants"). An owner's grant box holds
// USDC and a ticket-storage deposit; a key box lists one agent address on it,
// with limits of its own. A ticket opened from a grant carries the grant's id,
// names the agent as its payer, and returns the payer's share to the grant.

// The ARC-4 signatures of the two calls that open a grant ticket: the agent's
// approval and the node's open. They are written out because the ABI these
// bindings embed is the deployed contract's, which gains them only once it is
// updated, and nodes and payers must run this code before that.
const (
	ApproveGrantSpendSignature = "approveGrantSpend()void"
	OpenFromGrantSignature     = "openFromGrant(appl,byte[],uint64,uint64,uint64,uint64,uint64,uint64)void"
)

var (
	approveGrantSpendMethod = mustMethod(ApproveGrantSpendSignature)
	openFromGrantMethod     = mustMethod(OpenFromGrantSignature)
)

func mustMethod(signature string) abi.Method {
	m, err := abi.MethodFromSignature(signature)
	if err != nil {
		panic(err)
	}
	return m
}

// ParseGrantID reads a reserve's grant_id (ticket.ReserveRequest.GrantID): an
// unsigned decimal with no leading zero. The contract numbers grants from 1,
// and 0 on a ticket means no grant, so 0 names none.
func ParseGrantID(s string) (uint64, error) {
	id, err := strconv.ParseUint(s, 10, 64)
	if err != nil || id == 0 || strconv.FormatUint(id, 10) != s {
		return 0, fmt.Errorf("escrow: grant id %q is not a decimal u64 from 1", s)
	}
	return id, nil
}

// Grant and grant-key status, mirrored from ZeroSignalEscrow.algo.ts.
const (
	GrantStatusActive  uint64 = 1
	GrantStatusRevoked uint64 = 2
)

// GrantRecord mirrors the contract's GrantRecord box.
type GrantRecord struct {
	ID          uint64 // from the box key
	OwnerAddr   string
	Status      uint64
	UsdcBalance uint64 // micro-USDC no open ticket holds
	AlgoBalance uint64 // µALGO deposited for ticket boxes
	OpenTickets uint64
	KeyCount    uint64
	ExpiresAt   uint64
	DailyLimit  uint64
	WindowStart uint64
	WindowSpent uint64
	// Operators are the approved operator ids, 0 for an empty slot; all zeros
	// approves every operator.
	Operators     [grant.MaxOperators]uint64
	ReservedSlots [32]byte
}

// GrantKeyRecord mirrors the contract's GrantKeyRecord box: one agent key's
// limits on one grant.
type GrantKeyRecord struct {
	GrantID        uint64 // from the box key
	AgentAddr      string // from the box key
	Status         uint64
	ExpiresAt      uint64
	MaxPerTicket   uint64
	DailyLimit     uint64
	WindowStart    uint64
	WindowSpent    uint64
	TotalLimit     uint64
	TotalSpent     uint64
	MaxOpenTickets uint64
	OpenTickets    uint64
	ReservedSlots  [32]byte
}

const (
	grantRecordSize    = 32 + 1 + 8*8 + 8*grant.MaxOperators + 32 // 193
	grantKeyRecordSize = 1 + 8*9 + 32                             // 105
)

func parseGrantRecord(id uint64, data []byte) (*GrantRecord, error) {
	if len(data) < grantRecordSize {
		return nil, fmt.Errorf("grant %d box too short: %d bytes (want %d)", id, len(data), grantRecordSize)
	}
	var owner types.Address
	copy(owner[:], data[0:32])
	r := &GrantRecord{
		ID:          id,
		OwnerAddr:   owner.String(),
		Status:      uint64(data[32]), // arc4.Uint8 — 1 byte
		UsdcBalance: binary.BigEndian.Uint64(data[33:41]),
		AlgoBalance: binary.BigEndian.Uint64(data[41:49]),
		OpenTickets: binary.BigEndian.Uint64(data[49:57]),
		KeyCount:    binary.BigEndian.Uint64(data[57:65]),
		ExpiresAt:   binary.BigEndian.Uint64(data[65:73]),
		DailyLimit:  binary.BigEndian.Uint64(data[73:81]),
		WindowStart: binary.BigEndian.Uint64(data[81:89]),
		WindowSpent: binary.BigEndian.Uint64(data[89:97]),
	}
	for i := range r.Operators {
		r.Operators[i] = binary.BigEndian.Uint64(data[97+8*i:])
	}
	copy(r.ReservedSlots[:], data[161:193])
	return r, nil
}

func parseGrantKeyRecord(grantID uint64, agent types.Address, data []byte) (*GrantKeyRecord, error) {
	if len(data) < grantKeyRecordSize {
		return nil, fmt.Errorf("grant %d key %s box too short: %d bytes (want %d)", grantID, agent, len(data), grantKeyRecordSize)
	}
	r := &GrantKeyRecord{
		GrantID:        grantID,
		AgentAddr:      agent.String(),
		Status:         uint64(data[0]), // arc4.Uint8 — 1 byte
		ExpiresAt:      binary.BigEndian.Uint64(data[1:9]),
		MaxPerTicket:   binary.BigEndian.Uint64(data[9:17]),
		DailyLimit:     binary.BigEndian.Uint64(data[17:25]),
		WindowStart:    binary.BigEndian.Uint64(data[25:33]),
		WindowSpent:    binary.BigEndian.Uint64(data[33:41]),
		TotalLimit:     binary.BigEndian.Uint64(data[41:49]),
		TotalSpent:     binary.BigEndian.Uint64(data[49:57]),
		MaxOpenTickets: binary.BigEndian.Uint64(data[57:65]),
		OpenTickets:    binary.BigEndian.Uint64(data[65:73]),
	}
	copy(r.ReservedSlots[:], data[73:105])
	return r, nil
}

// View is the record as grant.Check reads it. ticketMbr is the deposit one
// ticket box holds (Client.TicketMbr); 0, not loaded, backs no slot. A nil
// record has a nil view, which Check reports as not found.
func (r *GrantRecord) View(ticketMbr uint64) *grant.Grant {
	if r == nil {
		return nil
	}
	g := &grant.Grant{
		Active: r.Status == GrantStatusActive, ExpiresAt: r.ExpiresAt,
		DailyLimit: r.DailyLimit, WindowStart: r.WindowStart, WindowSpent: r.WindowSpent,
		Operators: r.Operators, Balance: r.UsdcBalance,
	}
	if ticketMbr > 0 {
		if slots := r.AlgoBalance / ticketMbr; slots > r.OpenTickets {
			g.FreeSlots = slots - r.OpenTickets
		}
	}
	return g
}

// View is the record as grant.Check reads it; nil for a nil record.
func (r *GrantKeyRecord) View() *grant.Key {
	if r == nil {
		return nil
	}
	return &grant.Key{
		Active: r.Status == GrantStatusActive, ExpiresAt: r.ExpiresAt, MaxPerTicket: r.MaxPerTicket,
		DailyLimit: r.DailyLimit, WindowStart: r.WindowStart, WindowSpent: r.WindowSpent,
		TotalLimit: r.TotalLimit, TotalSpent: r.TotalSpent,
		MaxOpenTickets: r.MaxOpenTickets, OpenTickets: r.OpenTickets,
	}
}

// ReadGrantBox fetches and parses a grant's box: (nil, nil) when there is none,
// because the id was never assigned or the owner closed the grant.
func ReadGrantBox(ctx context.Context, appID, grantID uint64, algodClient protoalgod.Client) (*GrantRecord, error) {
	box, err := algodClient.SDKClient().GetApplicationBoxByName(appID, GrantBoxKey(grantID)).Do(ctx)
	if err != nil {
		if isNotFound(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("fetch grant %d box: %w", grantID, err)
	}
	return parseGrantRecord(grantID, box.Value)
}

// ReadGrantKeyBox fetches and parses the box listing agentAddr on a grant:
// (nil, nil) when the agent has no key on it.
func ReadGrantKeyBox(ctx context.Context, appID, grantID uint64, agentAddr string, algodClient protoalgod.Client) (*GrantKeyRecord, error) {
	agent, err := types.DecodeAddress(agentAddr)
	if err != nil {
		return nil, fmt.Errorf("escrow: decode agent addr: %w", err)
	}
	box, err := algodClient.SDKClient().GetApplicationBoxByName(appID, GrantKeyBoxKey(grantID, agent)).Do(ctx)
	if err != nil {
		if isNotFound(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("fetch grant %d key %s box: %w", grantID, agentAddr, err)
	}
	return parseGrantKeyRecord(grantID, agent, box.Value)
}

// ReadGrant reads a grant and an agent's key on it as grant.Check takes them; a
// nil one isn't on chain. The two boxes are read one after the other, so a
// ticket opened between the reads can still make an open revert that they say is
// allowed.
func (c *Client) ReadGrant(ctx context.Context, grantID uint64, agentAddr string) (*grant.Grant, *grant.Key, error) {
	g, err := ReadGrantBox(ctx, c.AppID, grantID, c.Algod)
	if err != nil {
		return nil, nil, err
	}
	k, err := ReadGrantKeyBox(ctx, c.AppID, grantID, agentAddr, c.Algod)
	if err != nil {
		return nil, nil, err
	}
	return g.View(c.TicketMbr), k.View(), nil
}

// CheckGrant says whether a grant and an agent's key on it, read now, would pay
// for t.
func (c *Client) CheckGrant(ctx context.Context, grantID uint64, agentAddr string, t grant.Ticket, now uint64) (grant.Reason, error) {
	g, k, err := c.ReadGrant(ctx, grantID, agentAddr)
	if err != nil {
		return "", err
	}
	return grant.Check(g, k, t, now), nil
}
