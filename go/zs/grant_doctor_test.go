/*
 * Copyright (c) 2026. TxnLab Inc.
 * SPDX-License-Identifier: Apache-2.0
 */

package zs

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"math"
	"net/http/httptest"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/TxnLab/zerosignal/go/algod"
	"github.com/TxnLab/zerosignal/go/escrow"
	"github.com/TxnLab/zerosignal/go/grant"
	"github.com/TxnLab/zerosignal/go/solana"
	"github.com/TxnLab/zerosignal/go/solana/zsescrow"
)

// The TS twin of this file is sdk/test/grant-doctor.test.ts.

// grantRead is what a fake doctor chain answers for the grant.
type grantRead struct {
	g   *grant.Grant
	k   *grant.Key
	err error
}

// The grant is read in place of the USDC and the pool on either rail, its
// standing judged now, and the operators it leaves out marked on their nodes.
func TestGatherReadings_FromAGrant(t *testing.T) {
	until := uint64(time.Now().Add(time.Hour).Unix())
	good := func() grantRead {
		return grantRead{
			g: &grant.Grant{Active: true, ExpiresAt: until, DailyLimit: 1e6, Operators: [grant.MaxOperators]uint64{1}, Balance: 2_500_000, FreeSlots: 4},
			k: &grant.Key{Active: true, ExpiresAt: until, MaxPerTicket: 1e6, DailyLimit: 1e6, TotalLimit: 1e6, MaxOpenTickets: 5, OpenTickets: 2},
		}
	}
	for _, tc := range []struct {
		name string
		edit func(*grantRead)
		want DoctorGrant
		// unapproved is the ids of the nodes, of operators 1 and 2, the grant
		// leaves out.
		unapproved []uint64
	}{
		{"in good standing", func(*grantRead) {}, DoctorGrant{Balance: 2_500_000, FreeSlots: 4, KeySlots: 3}, []uint64{2}},
		{"every operator approved", func(r *grantRead) { r.g.Operators = [grant.MaxOperators]uint64{} }, DoctorGrant{Balance: 2_500_000, FreeSlots: 4, KeySlots: 3}, nil},
		{"revoked", func(r *grantRead) { r.g.Active = false }, DoctorGrant{Refusal: grant.ReasonGrantRevoked, Balance: 2_500_000, FreeSlots: 4, KeySlots: 3}, []uint64{2}},
		{"expired", func(r *grantRead) { r.g.ExpiresAt = until - 7_200 }, DoctorGrant{Refusal: grant.ReasonGrantExpired, Balance: 2_500_000, FreeSlots: 4, KeySlots: 3}, []uint64{2}},
		{"the key's limit lowered below what is open", func(r *grantRead) { r.k.MaxOpenTickets = 1 }, DoctorGrant{Refusal: grant.ReasonTooManyOpenTickets, Balance: 2_500_000, FreeSlots: 4}, []uint64{2}},
		{"no such key", func(r *grantRead) { r.k = nil }, DoctorGrant{Refusal: grant.ReasonKeyNotFound, Balance: 2_500_000, FreeSlots: 4}, []uint64{2}},
		{"no such grant", func(r *grantRead) { r.g, r.k = nil, nil }, DoctorGrant{Refusal: grant.ReasonGrantNotFound}, nil},
		{"unreadable", func(r *grantRead) { *r = grantRead{err: errors.New("HTTP 503")} }, DoctorGrant{Err: "HTTP 503"}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			read := good()
			tc.edit(&read)
			want := tc.want
			want.ID, want.FeePayer = "7", true
			ops := []Operator{{ID: 1, OwnerAddr: "A"}, {ID: 2, OwnerAddr: "B"}}
			check := func(rail string, got *DoctorGrant, nodes []DoctorNode, calls []string, wantCalls string) {
				t.Helper()
				if got == nil || *got != want {
					t.Errorf("%s: grant = %+v, want %+v", rail, got, want)
				}
				var unapproved []uint64
				for i, n := range nodes {
					if n.Unapproved {
						unapproved = append(unapproved, ops[i].ID)
					}
				}
				if !slices.Equal(unapproved, tc.unapproved) {
					t.Errorf("%s: unapproved = %v, want %v", rail, unapproved, tc.unapproved)
				}
				if got := strings.Join(calls, ","); got != wantCalls {
					t.Errorf("%s: calls = %s, want %s", rail, got, wantCalls)
				}
			}

			// Opted in, so its own pool would be read were it to pay.
			a := &fakeDoctorChain{acct: optedInAccount(99), dep: escrow.PayerDeposit{AlgoBalance: 5}, read: read, ops: ops}
			ar := gatherDoctorReadings(t.Context(), a, DoctorReadings{EscrowAppID: 99, Grant: &DoctorGrant{ID: "7", FeePayer: true}})
			check("algorand", ar.Grant, ar.Nodes, a.calls, "status,escrow,account,grant")

			s := &fakeSolanaDoctorChain{read: read, ops: ops}
			sr := gatherSolanaDoctorReadings(t.Context(), s, SolanaDoctorReadings{Grant: &DoctorGrant{ID: "7", FeePayer: true}})
			check("solana", sr.Grant, sr.Nodes, s.calls, "cluster,config,grant,balance")
			if s.mint != (solana.PublicKey{3}) {
				t.Errorf("the grant's USDC read in mint %s, want the Config's", s.mint)
			}
		})
	}
}

// Without the escrow, or the program's Config, there is no grant to read.
func TestGatherReadings_NoGrantWithoutTheEscrow(t *testing.T) {
	a := &fakeDoctorChain{escrowErr: errors.New("no app"), acct: optedInAccount(99)}
	ar := gatherDoctorReadings(t.Context(), a, DoctorReadings{EscrowAppID: 99, Grant: &DoctorGrant{ID: "7"}})
	if got := strings.Join(a.calls, ","); got != "status,escrow,account" || *ar.Grant != (DoctorGrant{ID: "7"}) {
		t.Errorf("calls = %s, grant = %+v", got, ar.Grant)
	}
	s := &fakeSolanaDoctorChain{configErr: errors.New("no Config")}
	sr := gatherSolanaDoctorReadings(t.Context(), s, SolanaDoctorReadings{Grant: &DoctorGrant{ID: "7"}})
	if got := strings.Join(s.calls, ","); got != "cluster,config,balance" || *sr.Grant != (DoctorGrant{ID: "7"}) {
		t.Errorf("calls = %s, grant = %+v", got, sr.Grant)
	}
}

// The bases carry the grant and whether another account pays the agent's fees.
func TestDoctorBase_Grant(t *testing.T) {
	for _, tc := range []struct {
		cfg  Config
		want *DoctorGrant
	}{
		{Config{}, nil},
		{Config{GrantID: "7"}, &DoctorGrant{ID: "7"}},
		{Config{GrantID: "7", FeePayer: &escrow.FeePayer{}}, &DoctorGrant{ID: "7", FeePayer: true}},
		{Config{GrantID: "7", SolanaFeePayer: &SolanaFeePayer{}}, &DoctorGrant{ID: "7", FeePayer: true}},
	} {
		cfg := tc.cfg.withDefaults()
		for rail, got := range map[string]*DoctorGrant{
			"algorand": doctorBase(cfg, algod.Config{}, 7, "A").Grant,
			"solana":   solanaDoctorBase(cfg, SolanaNetwork{}, "A").Grant,
		} {
			if !reflect.DeepEqual(got, tc.want) {
				t.Errorf("%s: grant = %+v, want %+v", rail, got, tc.want)
			}
		}
	}
}

// Diagnose finds the program's own grant, its USDC and its agent's key from the
// addresses it is given, against a cluster. The fixtures' expiry is moved to
// where the clock never reaches.
func TestDiagnose_SolanaReadsTheGrant(t *testing.T) {
	raw, err := os.ReadFile("../../testdata/solana_account_vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		Accounts []struct {
			Name    string `json:"name"`
			Address string `json:"address"`
			Data    string `json:"data_base64"`
		} `json:"accounts"`
	}
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	program := zsescrow.ProgramID
	configAddr, configAcct, config := solanaConfigAccount(t, program)
	d := zsescrow.Deployment{Program: program, Mint: config.USDCMint}
	accounts := map[string]solanaRegistryAccount{configAddr: configAcct}
	unending := func(data []byte, expiresAt int64) string {
		was := binary.LittleEndian.AppendUint64(nil, uint64(expiresAt))
		if bytes.Count(data, was) != 1 {
			t.Fatalf("the fixture holds its expiry %d times, want once", bytes.Count(data, was))
		}
		return base64.StdEncoding.EncodeToString(bytes.Replace(data, was, binary.LittleEndian.AppendUint64(nil, math.MaxInt64), 1))
	}
	var grantAddr, agent solana.PublicKey
	for _, a := range f.Accounts {
		if a.Name != "grant" && a.Name != "grant_key" {
			continue
		}
		data, err := base64.StdEncoding.DecodeString(a.Data)
		if err != nil {
			t.Fatal(err)
		}
		acct := solanaRegistryAccount{Pubkey: a.Address, Owner: program.String(), Lamports: 1}
		if a.Name == "grant" {
			g, err := zsescrow.DecodeGrant(data)
			if err != nil {
				t.Fatal(err)
			}
			grantAddr = solana.MustPublicKey(a.Address)
			// Its own rent, and that of two more tickets.
			acct.Lamports = ((128 + uint64(zsescrow.GrantSize)) + 2*(128+uint64(zsescrow.TicketSize))) * 6_960
			acct.DataBase64 = unending(data, g.ExpiresAt)
		} else {
			k, err := zsescrow.DecodeGrantKey(data)
			if err != nil {
				t.Fatal(err)
			}
			agent = k.Agent
			acct.DataBase64 = unending(data, k.ExpiresAt)
		}
		accounts[a.Address] = acct
	}
	ata := d.TokenAccount(grantAddr).String()
	accounts[ata] = solanaRegistryAccount{
		Pubkey: ata, Owner: solana.TokenProgramID.String(), Lamports: 1,
		DataBase64: base64.StdEncoding.EncodeToString(encodeTokenAccount(config.USDCMint, grantAddr, 2_500_000, zsescrow.TokenInitialized)),
	}
	srv := httptest.NewServer(&fakeSolanaRPC{genesis: config.GenesisHash, accounts: accounts, balances: map[string]*uint64{agent.String(): new(uint64)}})
	t.Cleanup(srv.Close)
	network := SolanaLocalnet()
	network.Solana.RPCEndpoint = srv.URL
	for _, tc := range []struct {
		name    string
		address solana.PublicKey
		status  DoctorStatus
		message string
	}{
		{"its agent", agent, DoctorPass, "pays for this agent key: it holds 2.5 USDC and backs 2 more tickets, and the key may open 3 more"},
		{"another key", solana.PublicKey{8}, DoctorFail, "pays for no ticket now: " + grant.ReasonKeyNotFound.Text()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rep, err := Diagnose(t.Context(), Config{Network: network, GrantID: grantAddr.String(), DisableTEE: true}, tc.address.String())
			if err != nil {
				t.Fatal(err)
			}
			var ids []string
			for _, c := range rep.Checks {
				ids = append(ids, c.ID)
				if want := "spending grant " + grantAddr.String() + " " + tc.message; c.ID == "grant" && (c.Status != tc.status || c.Message != want) {
					t.Errorf("grant = %s (%s), want %s (%s)", c.Status, c.Message, tc.status, want)
				}
			}
			if got := strings.Join(ids, ","); got != "rpc,program,sol,grant,operators" {
				t.Errorf("checks = %s", got)
			}
		})
	}
}
