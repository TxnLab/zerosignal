/*
 * Copyright (c) 2026. TxnLab Inc.
 * SPDX-License-Identifier: Apache-2.0
 */

package zsescrow_test

import (
	"encoding/json"
	"os"
	"testing"

	"github.com/TxnLab/zerosignal/go/grant"
	"github.com/TxnLab/zerosignal/go/solana"
	"github.com/TxnLab/zerosignal/go/solana/zsescrow"
)

type idlEntry struct {
	Name          string  `json:"name"`
	Discriminator []uint8 `json:"discriminator"`
}

var idl struct {
	Address      solana.PublicKey `json:"address"`
	Instructions []idlEntry       `json:"instructions"`
	Accounts     []idlEntry       `json:"accounts"`
	Events       []idlEntry       `json:"events"`
	Errors       []struct {
		Code uint32 `json:"code"`
		Name string `json:"name"`
	} `json:"errors"`
}

// A code a payer branches on is the program's own: one moved by a reordered
// ErrorCode would leave the branch reading another error.
func TestIDLErrorCodes(t *testing.T) {
	readIDL(t)
	codes := map[string]uint32{}
	for _, e := range idl.Errors {
		codes[e.Name] = e.Code
	}
	for name, want := range map[string]uint32{
		"PastDeadline": zsescrow.ErrPastDeadline, "GrantHasOpenTickets": zsescrow.ErrGrantHasOpenTickets, "KeyHasOpenTickets": zsescrow.ErrKeyHasOpenTickets,
	} {
		if got, ok := codes[name]; !ok || got != want {
			t.Errorf("error %s: the IDL has %d (listed %v), the constant %d", name, got, ok, want)
		}
	}
}

// Every program error, by name, reads as the grant's reason it is, or as none.
func TestGrantOpenRefusal(t *testing.T) {
	readIDL(t)
	reasons := map[string]grant.Reason{
		"InsufficientRentDeposit": "grant_deposit_too_low",
		"GrantRevoked":            "grant_revoked",
		"GrantExpired":            "grant_expired",
		"GrantKeyRevoked":         "grant_key_revoked",
		"GrantKeyExpired":         "grant_key_expired",
		"OverKeyPerTicket":        "grant_key_ticket_limit",
		"OperatorNotApproved":     "grant_operator_not_approved",
		"OverGrantDailyLimit":     "grant_daily_limit",
		"OverKeyDailyLimit":       "grant_key_daily_limit",
		"OverKeyTotalLimit":       "grant_key_total_limit",
		"KeyTooManyOpen":          "grant_key_too_many_tickets",
		"GrantBalanceTooLow":      "grant_balance_too_low",
		"GrantTicketTooLong":      "grant_ticket_too_long",
	}
	seen := 0
	for _, e := range idl.Errors {
		want, named := reasons[e.Name]
		if got, ok := zsescrow.GrantOpenRefusal(e.Code); got != want || ok != named {
			t.Errorf("error %s (%d) = %q, %v; want %q, %v", e.Name, e.Code, got, ok, want, named)
		}
		if named {
			seen++
			if _, ok := grant.ParseReason(string(want)); !ok {
				t.Errorf("%q is not a grant reason", want)
			}
		}
	}
	if seen != len(reasons) {
		t.Errorf("the IDL lists %d of the %d errors named here", seen, len(reasons))
	}
}

func readIDL(t *testing.T) {
	t.Helper()
	if idl.Instructions != nil {
		return
	}
	b, err := os.ReadFile("../idl/zs_escrow.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, &idl); err != nil {
		t.Fatal(err)
	}
}

// The builders and decoders compute Anchor's discriminators from names; the
// IDL lists the program's own. A renamed instruction, account or event fails
// here before it fails on chain.
func TestIDLDiscriminators(t *testing.T) {
	readIDL(t)
	if idl.Address != zsescrow.ProgramID {
		t.Errorf("IDL program %s, ProgramID %s", idl.Address, zsescrow.ProgramID)
	}
	for _, e := range idl.Instructions {
		if got := zsescrow.Discriminator("global", e.Name); string(got[:]) != string(e.Discriminator) {
			t.Errorf("instruction %s: %x, IDL %x", e.Name, got, e.Discriminator)
		}
	}
	for _, e := range idl.Accounts {
		if got := zsescrow.Discriminator("account", e.Name); string(got[:]) != string(e.Discriminator) {
			t.Errorf("account %s: %x, IDL %x", e.Name, got, e.Discriminator)
		}
	}
	if len(idl.Accounts) != 7 {
		t.Errorf("the IDL has %d account types; the decoders read 7", len(idl.Accounts))
	}
	for _, e := range idl.Events {
		if got := zsescrow.Discriminator("event", e.Name); string(got[:]) != string(e.Discriminator) {
			t.Errorf("event %s: %x, IDL %x", e.Name, got, e.Discriminator)
		}
	}
	if len(idl.Events) != 6 {
		t.Errorf("the IDL has %d events; ParseEvent reads 6", len(idl.Events))
	}
}
