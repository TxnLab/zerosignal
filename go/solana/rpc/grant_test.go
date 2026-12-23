/*
 * Copyright (c) 2026. TxnLab Inc.
 * SPDX-License-Identifier: Apache-2.0
 */

package rpc

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/TxnLab/zerosignal/go/solana"
	"github.com/TxnLab/zerosignal/go/solana/zsescrow"
)

// accountChain answers account reads from a map and rents at the default rate.
type accountChain struct {
	Client
	accounts map[solana.PublicKey]*Account
	failing  solana.PublicKey
	rentErr  error
}

func (c *accountChain) GetAccountInfo(_ context.Context, k solana.PublicKey, _ Commitment) (*Account, error) {
	if k == c.failing {
		return nil, errors.New("rpc is down")
	}
	if a := c.accounts[k]; a != nil {
		return a, nil
	}
	return nil, ErrNotFound
}

func (c *accountChain) GetMinimumBalanceForRentExemption(_ context.Context, n uint64, _ Commitment) (uint64, error) {
	return (128 + n) * 6_960, c.rentErr
}

// grantFixture is the program's own grant and the agent's key on it, with its
// token account holding usdc.
func grantFixture(t *testing.T, usdc uint64) (c *accountChain, d zsescrow.Deployment, grantAddr, agent solana.PublicKey) {
	t.Helper()
	var f struct {
		Accounts []struct {
			Name    string `json:"name"`
			Address string `json:"address"`
			Data    string `json:"data_base64"`
		} `json:"accounts"`
	}
	b, err := os.ReadFile("../../../testdata/solana_account_vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, &f); err != nil {
		t.Fatal(err)
	}
	d = zsescrow.Deployment{Program: zsescrow.ProgramID, Mint: solana.PublicKey{5}}
	c = &accountChain{accounts: map[solana.PublicKey]*Account{}}
	for _, a := range f.Accounts {
		if a.Name != "grant" && a.Name != "grant_key" {
			continue
		}
		data, err := base64.StdEncoding.DecodeString(a.Data)
		if err != nil {
			t.Fatal(err)
		}
		addr := solana.MustPublicKey(a.Address)
		c.accounts[addr] = &Account{Owner: d.Program, Data: data}
		if a.Name == "grant" {
			grantAddr = addr
		} else if k, err := zsescrow.DecodeGrantKey(data); err != nil {
			t.Fatal(err)
		} else {
			agent = k.Agent
		}
	}
	token := make([]byte, zsescrow.TokenAccountSize)
	copy(token, d.Mint[:])
	copy(token[32:], grantAddr[:])
	binary.LittleEndian.PutUint64(token[64:], usdc)
	token[108] = byte(zsescrow.TokenInitialized)
	c.accounts[d.TokenAccount(grantAddr)] = &Account{Owner: solana.TokenProgramID, Data: token}
	return c, d, grantAddr, agent
}

const (
	testGrantRent  = (128 + zsescrow.GrantSize) * 6_960
	testTicketRent = (128 + zsescrow.TicketSize) * 6_960
)

// The balance is the grant's token account's, and the tickets it can still pay
// rent for come from its lamports above its own rent.
func TestReadGrant(t *testing.T) {
	c, d, g, agent := grantFixture(t, 1_234_567)
	c.accounts[g].Lamports = testGrantRent + 3*testTicketRent - 1
	gv, kv, err := ReadGrant(t.Context(), c, d, g, agent, Confirmed)
	if err != nil {
		t.Fatal(err)
	}
	if gv == nil || !gv.Active || gv.Balance != 1_234_567 || gv.FreeSlots != 2 {
		t.Errorf("grant %+v, want it active with 1234567 and 2 free tickets", gv)
	}
	if kv == nil || !kv.Active || kv.MaxPerTicket == 0 {
		t.Errorf("key %+v, want the program's", kv)
	}

	for name, set := range map[string]func(token *Account){
		"frozen":        func(a *Account) { a.Data[108] = byte(zsescrow.TokenFrozen) },
		"another mint":  func(a *Account) { a.Data[0]++ },
		"another owner": func(a *Account) { a.Data[32]++ },
		"not a token":   func(a *Account) { a.Owner = d.Program },
	} {
		c, d, g, agent := grantFixture(t, 9)
		set(c.accounts[d.TokenAccount(g)])
		if gv, _, err := ReadGrant(t.Context(), c, d, g, agent, Confirmed); err != nil || gv.Balance != 0 {
			t.Errorf("%s token account: %+v, %v; want nothing to spend", name, gv, err)
		}
	}

	// A grant whose lamports are below its rent backs no ticket.
	c.accounts[g].Lamports = testGrantRent - 1
	delete(c.accounts, d.TokenAccount(g))
	if gv, _, err = ReadGrant(t.Context(), c, d, g, agent, Confirmed); err != nil || gv.FreeSlots != 0 || gv.Balance != 0 {
		t.Errorf("a drained grant: %+v, %v", gv, err)
	}
}

// A record that isn't on chain is nil, and so is an address someone only sent
// lamports to; one that can't be read or decoded is an error.
func TestReadGrant_MissingAndUnreadable(t *testing.T) {
	c, d, g, agent := grantFixture(t, 1)
	if gv, kv, err := ReadGrant(t.Context(), c, d, g, solana.PublicKey{8}, Confirmed); gv == nil || kv != nil || err != nil {
		t.Errorf("a key not on the grant: %v, %v, %v", gv, kv, err)
	}
	c.accounts[g] = &Account{Lamports: 5}
	if gv, kv, err := ReadGrant(t.Context(), c, d, g, agent, Confirmed); gv != nil || kv == nil || err != nil {
		t.Errorf("lamports at a grant's address: %v, %v, %v", gv, kv, err)
	}
	c.accounts[g] = &Account{Owner: d.Program, Data: []byte{1, 2, 3}}
	if _, _, err := ReadGrant(t.Context(), c, d, g, agent, Confirmed); err == nil {
		t.Errorf("an undecodable grant: %v", err)
	}

	for name, failing := range map[string]func(*accountChain, zsescrow.Deployment, solana.PublicKey, solana.PublicKey){
		"grant": func(c *accountChain, _ zsescrow.Deployment, g, _ solana.PublicKey) { c.failing = g },
		"key":   func(c *accountChain, d zsescrow.Deployment, g, a solana.PublicKey) { c.failing = d.GrantKey(g, a) },
		"token": func(c *accountChain, d zsescrow.Deployment, g, _ solana.PublicKey) { c.failing = d.TokenAccount(g) },
		"rent": func(c *accountChain, _ zsescrow.Deployment, _, _ solana.PublicKey) {
			c.rentErr = errors.New("rpc is down")
		},
	} {
		c, d, g, agent := grantFixture(t, 1)
		failing(c, d, g, agent)
		if _, _, err := ReadGrant(t.Context(), c, d, g, agent, Confirmed); err == nil || !strings.Contains(err.Error(), "rpc is down") {
			t.Errorf("%s read failing: err = %v", name, err)
		}
	}
}
