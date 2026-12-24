/*
 * Copyright (c) 2026. TxnLab Inc.
 * SPDX-License-Identifier: Apache-2.0
 */

package zs

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/algorand/go-algorand-sdk/v2/client/v2/common/models"
	"github.com/algorand/go-algorand-sdk/v2/crypto"
	"github.com/algorand/go-algorand-sdk/v2/encoding/msgpack"
	"github.com/algorand/go-algorand-sdk/v2/transaction"
	"github.com/algorand/go-algorand-sdk/v2/types"

	"github.com/TxnLab/zerosignal/go/algod"
	"github.com/TxnLab/zerosignal/go/escrow"
	"github.com/TxnLab/zerosignal/go/grant"
	"github.com/TxnLab/zerosignal/go/settle"
	"github.com/TxnLab/zerosignal/go/solana"
	"github.com/TxnLab/zerosignal/go/solana/rpc"
	"github.com/TxnLab/zerosignal/go/solana/zsescrow"
)

// fakeOwnerChain holds one grant and records what it is asked to send.
type fakeOwnerChain struct {
	grantOwnerChain // panics on what a test doesn't expect
	g               *OwnedGrant
	unsigned        bool
	sent            []string
	fail            string // the call that is sent, and fails
	refuse          string // the call the chain refuses, so that nothing goes out
	onSend          func(string)
	listed          []GrantTicket
}

func (f *fakeOwnerChain) tickets(context.Context, string, time.Time) ([]GrantTicket, error) {
	return f.listed, nil
}

func (f *fakeOwnerChain) owner() string { return "OWNER" }
func (f *fakeOwnerChain) canSign() bool { return !f.unsigned }
func (f *fakeOwnerChain) read(context.Context, string) (*OwnedGrant, error) {
	return f.g, nil
}

func (f *fakeOwnerChain) checkAgent(a string) error {
	if a == "bad" {
		return errors.New("bad address")
	}
	return nil
}

func (f *fakeOwnerChain) send(format string, args ...any) (string, error) {
	f.sent = append(f.sent, fmt.Sprintf(format, args...))
	if f.onSend != nil {
		f.onSend(f.sent[len(f.sent)-1])
	}
	if f.fail != "" && strings.HasPrefix(f.sent[len(f.sent)-1], f.fail) {
		return "FAILEDTX", errors.New("refused")
	}
	if f.refuse != "" && strings.HasPrefix(f.sent[len(f.sent)-1], f.refuse) {
		return "", errors.New("refused")
	}
	return "TX", nil
}

// manyKeys gives the grant n idle keys, K01 on, and returns their names.
func (f *fakeOwnerChain) manyKeys(n int) (names []string) {
	f.g.OpenTickets, f.g.Keys = 0, nil
	for i := range n {
		names = append(names, fmt.Sprintf("K%02d", i+1))
		f.g.Keys = append(f.g.Keys, OwnedGrantKey{names[i], grant.Key{Active: true}})
	}
	return names
}

func (f *fakeOwnerChain) create(_ context.Context, t grant.Terms, usdc, deposit uint64) (string, string, error) {
	tx, err := f.send("create %d %d %d", t.DailyLimit, usdc, deposit)
	return "9", tx, err
}
func (f *fakeOwnerChain) fund(_ context.Context, id string, usdc, deposit uint64) (string, error) {
	return f.send("fund %s %d %d", id, usdc, deposit)
}
func (f *fakeOwnerChain) update(_ context.Context, id string, t grant.Terms) (string, error) {
	return f.send("update %s %d", id, t.DailyLimit)
}
func (f *fakeOwnerChain) withdraw(_ context.Context, id string, usdc, deposit uint64) (string, error) {
	return f.send("withdraw %s %d %d", id, usdc, deposit)
}
func (f *fakeOwnerChain) revoke(_ context.Context, id string) (string, error) {
	return f.send("revoke %s", id)
}
func (f *fakeOwnerChain) close(_ context.Context, id string, agents []string) (string, error) {
	return f.send("close %s", strings.Join(append([]string{id}, agents...), " "))
}
func (f *fakeOwnerChain) addKey(_ context.Context, id, agent string, l grant.Limits) (string, error) {
	return f.send("addKey %s %s %d", id, agent, l.TotalLimit)
}
func (f *fakeOwnerChain) updateKey(_ context.Context, id, agent string, l grant.Limits) (string, error) {
	return f.send("updateKey %s %s %d", id, agent, l.TotalLimit)
}
func (f *fakeOwnerChain) revokeKey(_ context.Context, id, agent string) (string, error) {
	return f.send("revokeKey %s %s", id, agent)
}
func (f *fakeOwnerChain) deleteKey(_ context.Context, id, agent string) (string, error) {
	return f.send("deleteKey %s %s", id, agent)
}
func (f *fakeOwnerChain) end(_ context.Context, t GrantTicket) (string, error) {
	return f.send("end %s", t.ID)
}

// Each call sends one thing, and one the contract would revert is refused by
// name before anything is signed.
func TestGrantOwner_Calls(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	terms := grant.Terms{ExpiresAt: 1_800_000_001, DailyLimit: 5}
	limits := grant.Limits{ExpiresAt: 1_800_000_001, MaxPerTicket: 1, DailyLimit: 2, TotalLimit: 3, MaxOpenTickets: 4}
	with := func(edit func(*grant.Limits)) grant.Limits { l := limits; edit(&l); return l }
	ctx := t.Context()
	const fifteen = " K02 K03 K04 K05 K06 K07 K08 K09 K10 K11 K12 K13 K14 K15 K16"
	closeIt := func(o *GrantOwner) (string, error) { return o.Close(ctx, "9") }

	for _, tc := range []struct {
		name string
		call func(o *GrantOwner) (string, error)
		edit func(f *fakeOwnerChain)
		want string // what is sent, in order; "" for nothing
		err  string // part of the refusal
		is   error
	}{
		{"create", func(o *GrantOwner) (string, error) { _, tx, err := o.Create(ctx, terms, 7, 8); return tx, err }, nil, "create 5 7 8", "", nil},
		{"create with no daily limit", func(o *GrantOwner) (string, error) {
			_, tx, err := o.Create(ctx, grant.Terms{ExpiresAt: 1_800_000_001}, 7, 8)
			return tx, err
		}, nil, "", "daily limit can't be 0", nil},
		{"create already expired", func(o *GrantOwner) (string, error) {
			_, tx, err := o.Create(ctx, grant.Terms{ExpiresAt: 1_800_000_000, DailyLimit: 1}, 7, 8)
			return tx, err
		}, nil, "", "expiry, 2027-01-15T08:00:00Z, has passed", nil},

		{"fund", func(o *GrantOwner) (string, error) { return o.Fund(ctx, "9", 7, 8) }, nil, "fund 9 7 8", "", nil},
		{"fund with only a deposit", func(o *GrantOwner) (string, error) { return o.Fund(ctx, "9", 0, 8) }, nil, "fund 9 0 8", "", nil},
		{"fund with nothing", func(o *GrantOwner) (string, error) { return o.Fund(ctx, "9", 0, 0) }, nil, "", "nothing", nil},
		{"fund a revoked grant", func(o *GrantOwner) (string, error) { return o.Fund(ctx, "9", 7, 8) },
			func(f *fakeOwnerChain) { f.g.Active = false }, "", "is revoked", nil},
		{"fund another's grant", func(o *GrantOwner) (string, error) { return o.Fund(ctx, "9", 7, 8) },
			func(f *fakeOwnerChain) { f.g.Owner = "OTHER" }, "", "OTHER", ErrNotGrantOwner},
		{"fund no grant", func(o *GrantOwner) (string, error) { return o.Fund(ctx, "9", 7, 8) },
			func(f *fakeOwnerChain) { f.g = nil }, "", "9", ErrGrantNotFound},

		{"update", func(o *GrantOwner) (string, error) { return o.Update(ctx, "9", terms) }, nil, "update 9 5", "", nil},
		{"update a revoked grant", func(o *GrantOwner) (string, error) { return o.Update(ctx, "9", terms) },
			func(f *fakeOwnerChain) { f.g.Active = false }, "", "is revoked", nil},
		{"update with no daily limit", func(o *GrantOwner) (string, error) {
			return o.Update(ctx, "9", grant.Terms{ExpiresAt: 1_800_000_001})
		}, nil, "", "can't be 0", nil},

		{"withdraw all of both", func(o *GrantOwner) (string, error) { return o.Withdraw(ctx, "9", 100, 50) }, nil, "withdraw 9 100 50", "", nil},
		{"withdraw from a revoked grant", func(o *GrantOwner) (string, error) { return o.Withdraw(ctx, "9", 100, 0) },
			func(f *fakeOwnerChain) { f.g.Active = false }, "withdraw 9 100 0", "", nil},
		{"withdraw USDC in tickets", func(o *GrantOwner) (string, error) { return o.Withdraw(ctx, "9", 101, 0) }, nil, "", "holds 100 micro-USDC", nil},
		{"withdraw deposit in tickets", func(o *GrantOwner) (string, error) { return o.Withdraw(ctx, "9", 0, 51) }, nil, "", "has 50 of its deposit", nil},
		{"withdraw nothing", func(o *GrantOwner) (string, error) { return o.Withdraw(ctx, "9", 0, 0) }, nil, "", "nothing", nil},

		{"revoke", func(o *GrantOwner) (string, error) { return o.Revoke(ctx, "9") }, nil, "revoke 9", "", nil},
		{"revoke twice", func(o *GrantOwner) (string, error) { return o.Revoke(ctx, "9") },
			func(f *fakeOwnerChain) { f.g.Active = false }, "", "", nil},

		{"close deletes the keys with the grant", closeIt, func(f *fakeOwnerChain) { f.g.OpenTickets = 0 }, "close 9 A B", "", nil},
		{"close a revoked grant", closeIt, func(f *fakeOwnerChain) { f.g.Active, f.g.OpenTickets = false, 0 }, "close 9 A B", "", nil},
		{"close deletes a revoked key too", closeIt, func(f *fakeOwnerChain) { f.g.OpenTickets, f.g.Keys[0].Active = 0, false }, "close 9 A B", "", nil},
		{"close a grant with no keys", closeIt, func(f *fakeOwnerChain) { f.manyKeys(0) }, "close 9", "", nil},
		{"close with a ticket open", closeIt, nil, "", "2 on spending grant 9", ErrGrantHasTickets},
		{"close refused", closeIt, func(f *fakeOwnerChain) { f.g.OpenTickets, f.refuse = 0, "close" }, "close 9 A B", "refused", nil},
		{"close sent and failed", closeIt, func(f *fakeOwnerChain) { f.g.OpenTickets, f.fail = 0, "close" }, "close 9 A B", "refused", nil},

		{"close with as many keys as fit", closeIt, func(f *fakeOwnerChain) { f.manyKeys(16); f.g.Keys = f.g.Keys[1:] }, "close 9" + fifteen, "", nil},
		{"close with one key too many", closeIt, func(f *fakeOwnerChain) { f.manyKeys(16) }, "revoke 9|deleteKey 9 K01|close 9" + fifteen, "", nil},
		{"close a revoked grant with one key too many", closeIt, func(f *fakeOwnerChain) { f.manyKeys(16); f.g.Active = false },
			"deleteKey 9 K01|close 9" + fifteen, "", nil},
		{"close many keys goes by the ones left after the revoke", closeIt, func(f *fakeOwnerChain) {
			f.manyKeys(16)
			f.onSend = func(string) { g := *f.g; g.Keys = g.Keys[1:]; f.g = &g }
		}, "revoke 9|close 9" + fifteen, "", nil},
		{"close many keys with a ticket opened before the revoke landed", closeIt, func(f *fakeOwnerChain) {
			f.manyKeys(16)
			f.onSend = func(string) { f.g.OpenTickets = 1 }
		}, "revoke 9", "1 on spending grant 9", ErrGrantHasTickets},
		{"close many keys stops when the revoke fails", closeIt, func(f *fakeOwnerChain) { f.manyKeys(16); f.fail = "revoke" }, "revoke 9", "refused", nil},
		{"close many keys stops at one it can't delete", closeIt, func(f *fakeOwnerChain) { f.manyKeys(17); f.fail = "deleteKey 9 K02" },
			"revoke 9|deleteKey 9 K01|deleteKey 9 K02", "refused", nil},

		{"add a key", func(o *GrantOwner) (string, error) { return o.AddKey(ctx, "9", "C", limits) }, nil, "addKey 9 C 3", "", nil},
		{"add a listed key", func(o *GrantOwner) (string, error) { return o.AddKey(ctx, "9", "A", limits) }, nil, "", "already has agent key A", nil},
		{"add a bad address", func(o *GrantOwner) (string, error) { return o.AddKey(ctx, "9", "bad", limits) }, nil, "", "bad address", nil},
		{"add a key to a revoked grant", func(o *GrantOwner) (string, error) { return o.AddKey(ctx, "9", "C", limits) },
			func(f *fakeOwnerChain) { f.g.Active = false }, "", "is revoked", nil},
		{"add a key with no limit per ticket", func(o *GrantOwner) (string, error) {
			return o.AddKey(ctx, "9", "C", with(func(l *grant.Limits) { l.MaxPerTicket = 0 }))
		}, nil, "", "can't be 0", nil},
		{"add a key with no daily limit", func(o *GrantOwner) (string, error) {
			return o.AddKey(ctx, "9", "C", with(func(l *grant.Limits) { l.DailyLimit = 0 }))
		}, nil, "", "can't be 0", nil},
		{"add a key with no total limit", func(o *GrantOwner) (string, error) {
			return o.AddKey(ctx, "9", "C", with(func(l *grant.Limits) { l.TotalLimit = 0 }))
		}, nil, "", "can't be 0", nil},
		{"add a key with no ticket limit", func(o *GrantOwner) (string, error) {
			return o.AddKey(ctx, "9", "C", with(func(l *grant.Limits) { l.MaxOpenTickets = 0 }))
		}, nil, "", "can't be 0", nil},
		{"add an expired key", func(o *GrantOwner) (string, error) {
			return o.AddKey(ctx, "9", "C", with(func(l *grant.Limits) { l.ExpiresAt = 1 }))
		}, nil, "", "agent key's expiry", nil},

		{"update a key", func(o *GrantOwner) (string, error) { return o.UpdateKey(ctx, "9", "A", limits) }, nil, "updateKey 9 A 3", "", nil},
		{"update a revoked key", func(o *GrantOwner) (string, error) { return o.UpdateKey(ctx, "9", "A", limits) },
			func(f *fakeOwnerChain) { f.g.Keys[0].Active = false }, "", "agent key A is revoked", nil},
		{"update an unlisted key", func(o *GrantOwner) (string, error) { return o.UpdateKey(ctx, "9", "C", limits) }, nil, "", "has no agent key C", nil},

		{"revoke a key", func(o *GrantOwner) (string, error) { return o.RevokeKey(ctx, "9", "A") }, nil, "revokeKey 9 A", "", nil},
		{"revoke a key twice", func(o *GrantOwner) (string, error) { return o.RevokeKey(ctx, "9", "A") },
			func(f *fakeOwnerChain) { f.g.Keys[0].Active = false }, "", "", nil},
		{"delete a key", func(o *GrantOwner) (string, error) { return o.DeleteKey(ctx, "9", "A") }, nil, "deleteKey 9 A", "", nil},
		{"delete a key with a ticket open", func(o *GrantOwner) (string, error) { return o.DeleteKey(ctx, "9", "B") }, nil, "", "2 of agent key B", ErrGrantHasTickets},

		{"end a refundable ticket", func(o *GrantOwner) (string, error) {
			return o.EndTicket(ctx, GrantTicket{ID: "T", Verdict: settle.VerdictRefund})
		}, nil, "end T", "", nil},
		{"end a lapsed ticket", func(o *GrantOwner) (string, error) {
			return o.EndTicket(ctx, GrantTicket{ID: "T", Verdict: settle.VerdictLapse})
		}, nil, "end T", "", nil},
		{"end a live ticket", func(o *GrantOwner) (string, error) {
			return o.EndTicket(ctx, GrantTicket{ID: "T", Verdict: settle.VerdictWait})
		}, nil, "", "nothing can end ticket T now (wait)", nil},
		{"end a frozen ticket", func(o *GrantOwner) (string, error) {
			return o.EndTicket(ctx, GrantTicket{ID: "T", Verdict: settle.VerdictArbitrate})
		}, nil, "", "nothing can end ticket T now", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			run := func(unsigned bool) (*fakeOwnerChain, string, error) {
				f := &fakeOwnerChain{unsigned: unsigned, g: &OwnedGrant{
					ID: "9", Owner: "OWNER", Grant: grant.Grant{Active: true, Balance: 100}, OpenTickets: 2, FreeDeposit: 50,
					Keys: []OwnedGrantKey{{"A", grant.Key{Active: true}}, {"B", grant.Key{Active: true, OpenTickets: 2}}},
				}}
				if tc.edit != nil {
					tc.edit(f)
				}
				tx, err := tc.call(&GrantOwner{chain: f, now: func() time.Time { return now }})
				return f, tx, err
			}
			f, tx, err := run(false)
			if got := strings.Join(f.sent, "|"); got != tc.want {
				t.Errorf("sent %q, want %q", got, tc.want)
			}
			switch {
			case tc.err != "":
				if err == nil || !strings.Contains(err.Error(), tc.err) || tc.is != nil && !errors.Is(err, tc.is) {
					t.Errorf("err = %v, want %q", err, tc.err)
				}
				// A call that went out and failed is the caller's to look up.
				if want := map[bool]string{true: "FAILEDTX"}[f.fail != ""]; tx != want {
					t.Errorf("returned transaction %q, want %q", tx, want)
				}
			case err != nil:
				t.Error(err)
			case (tx == "") != (tc.want == ""):
				t.Errorf("returned transaction %q for %q", tx, tc.want)
			}
			// Reading needs no key, and nothing else is done without one.
			if f, _, err := run(true); err == nil || len(f.sent) != 0 {
				t.Errorf("with no signer: %v, sent %q", err, f.sent)
			}
		})
	}
}

// grantAlgod serves an app's boxes and keeps the calls it is sent.
type grantAlgod struct {
	boxes map[string][]byte
	calls []types.Transaction
	// unconfirmed leaves each call in the pool.
	unconfirmed bool
}

func (a *grantAlgod) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	b64 := base64.StdEncoding.EncodeToString
	switch p := r.URL.Path; {
	case strings.HasSuffix(p, "/v2/transactions/params"):
		fmt.Fprintf(w, `{"fee":0,"genesis-id":"dev-v1","genesis-hash":%q,"last-round":100,"min-fee":1000}`, b64(make([]byte, 32)))
	case r.Method == http.MethodPost:
		body, _ := io.ReadAll(r.Body)
		dec := msgpack.NewDecoder(bytes.NewReader(body))
		for {
			var stx types.SignedTxn
			if dec.Decode(&stx) != nil {
				break
			}
			if stx.Txn.Type == types.ApplicationCallTx {
				a.calls = append(a.calls, stx.Txn)
			}
		}
		fmt.Fprint(w, `{"txId":"TX"}`)
	case strings.Contains(p, "/v2/transactions/pending/"):
		info := models.PendingTransactionInfoResponse{ConfirmedRound: 101}
		if a.unconfirmed {
			info.ConfirmedRound = 0
		}
		_, _ = w.Write(msgpack.Encode(info))
	case strings.Contains(p, "/v2/status"):
		fmt.Fprint(w, `{"last-round":101}`)
	case strings.HasSuffix(p, "/box"):
		name, _ := base64.StdEncoding.DecodeString(strings.TrimPrefix(r.URL.Query().Get("name"), "b64:"))
		v, ok := a.boxes[string(name)]
		if !ok {
			http.Error(w, `{"message":"box not found"}`, http.StatusNotFound)
			return
		}
		fmt.Fprintf(w, `{"name":%q,"value":%q}`, b64(name), b64(v))
	case strings.HasSuffix(p, "/boxes"):
		prefix, _ := base64.StdEncoding.DecodeString(strings.TrimPrefix(r.URL.Query().Get("prefix"), "b64:"))
		out := []map[string]string{}
		for name, v := range a.boxes {
			if strings.HasPrefix(name, string(prefix)) {
				out = append(out, map[string]string{"name": b64([]byte(name)), "value": b64(v)})
			}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"boxes": out})
	default:
		fmt.Fprint(w, `{"id":1234,"params":{"global-state":[]}}`)
	}
}

func TestAlgorandGrantOwner(t *testing.T) {
	acct, agent, operator := crypto.GenerateAccount(), crypto.GenerateAccount().Address, crypto.GenerateAccount().Address
	u := func(vs ...uint64) (b []byte) {
		for _, v := range vs {
			b = binary.BigEndian.AppendUint64(b, v)
		}
		return b
	}
	// Two open tickets hold 2 of the deposit's 5 slots and a half.
	grantBox := slices.Concat(acct.Address[:], []byte{1}, u(900, 5*34_100+17_000, 2, 1, 1_900_000_000, 77, 0, 0), make([]byte, 64+32))
	keyBox := slices.Concat([]byte{1}, u(1_900_000_000, 11, 22, 0, 0, 33, 4, 5, 2), make([]byte, 32))
	const expires, grace = 1_800_000_000, 100
	ticket := func(grantID uint64) []byte {
		b := make([]byte, 264)
		copy(b, slices.Concat(agent[:], u(7, 3), operator[:], operator[:], u(5_000, expires-60, expires, grace), []byte{byte(escrow.StatusOpen)}))
		binary.BigEndian.PutUint64(b[241:], grantID)
		return b
	}
	mine, others := bytes.Repeat([]byte{1}, 16), bytes.Repeat([]byte{2}, 16)
	a := &grantAlgod{boxes: map[string][]byte{
		string(escrow.GrantBoxKey(42)): grantBox, string(escrow.GrantKeyBoxKey(42, agent)): keyBox,
		string(escrow.TicketBoxKey(mine)): ticket(42), string(escrow.TicketBoxKey(others)): ticket(43),
	}}
	srv := httptest.NewServer(a)
	t.Cleanup(srv.Close)
	ac, err := algod.NewClient(srv.URL, "")
	if err != nil {
		t.Fatal(err)
	}
	c, err := escrow.NewClient(1234, ac)
	if err != nil {
		t.Fatal(err)
	}
	c.TicketMbr, c.UsdcAssetID, c.Treasury = 34_100, 5, operator.String()
	signer := transaction.BasicAccountTransactionSigner{Account: acct}
	if _, err := NewGrantOwner(c, acct.Address.String(), signer); !errors.Is(err, escrow.ErrNoGrants) {
		t.Errorf("an app with no grants: %v", err)
	}
	c.HasGrants = true
	o, err := NewGrantOwner(c, acct.Address.String(), signer)
	if err != nil {
		t.Fatal(err)
	}

	want := OwnedGrant{
		ID: "42", Owner: acct.Address.String(), OpenTickets: 2, FreeDeposit: 3*34_100 + 17_000,
		Grant: grant.Grant{Active: true, ExpiresAt: 1_900_000_000, DailyLimit: 77, Balance: 900, FreeSlots: 3},
		Keys: []OwnedGrantKey{{agent.String(), grant.Key{Active: true, ExpiresAt: 1_900_000_000, MaxPerTicket: 11,
			DailyLimit: 22, TotalLimit: 33, TotalSpent: 4, MaxOpenTickets: 5, OpenTickets: 2}}},
	}
	g, err := o.Grant(t.Context(), "42")
	if err != nil {
		t.Fatal(err)
	}
	if fmt.Sprintf("%+v", *g) != fmt.Sprintf("%+v", want) {
		t.Errorf("grant = %+v\nwant    %+v", *g, want)
	}
	if list, err := o.Grants(t.Context()); err != nil || len(list) != 1 || fmt.Sprintf("%+v", list[0]) != fmt.Sprintf("%+v", want) {
		t.Errorf("grants = %+v, %v", list, err)
	}
	if _, err := o.Grant(t.Context(), "7"); !errors.Is(err, ErrGrantNotFound) {
		t.Errorf("no such grant: %v", err)
	}
	if got, err := o.Costs(t.Context()); err != nil || got != (GrantCosts{83_700, 61_300, 34_100}) {
		t.Errorf("costs = %+v, %v", got, err)
	}

	// Keys are in the order of their addresses, not of the boxes' bytes: base32
	// writes the highest values as digits, which sort before its letters.
	low, high := types.Address{}, types.Address(bytes.Repeat([]byte{0xff}, 32))
	a.boxes[string(escrow.GrantBoxKey(44))] = grantBox
	a.boxes[string(escrow.GrantKeyBoxKey(44, low))], a.boxes[string(escrow.GrantKeyBoxKey(44, high))] = keyBox, keyBox
	g, err = o.Grant(t.Context(), "44")
	if err != nil {
		t.Fatal(err)
	}
	if len(g.Keys) != 2 || g.Keys[0].Agent != high.String() || g.Keys[1].Agent != low.String() {
		t.Errorf("keys = %+v, want %s first", g.Keys, high)
	}

	// Every call goes out under the owner's number and agent.
	terms := grant.Terms{ExpiresAt: math.MaxUint64, DailyLimit: 1}
	limits := grant.Limits{ExpiresAt: math.MaxUint64, MaxPerTicket: 1, DailyLimit: 1, TotalLimit: 1, MaxOpenTickets: 1}
	other := crypto.GenerateAccount().Address
	for _, tc := range []struct {
		selector string
		agent    *types.Address
		call     func() (string, error)
	}{
		{"\x23\xfe\x80\x62", nil, func() (string, error) { return o.Fund(t.Context(), "42", 1, 1) }},
		{"\xbc\xd7\xcf\xac", nil, func() (string, error) { return o.Update(t.Context(), "42", terms) }},
		{"\x16\xa5\x03\x5e", nil, func() (string, error) { return o.Withdraw(t.Context(), "42", 1, 1) }},
		{"\xb7\x82\x12\x88", nil, func() (string, error) { return o.Revoke(t.Context(), "42") }},
		{"\xec\xf5\xac\x4d", &other, func() (string, error) { return o.AddKey(t.Context(), "42", other.String(), limits) }},
		{"\xde\xce\xba\xc4", &agent, func() (string, error) { return o.UpdateKey(t.Context(), "42", agent.String(), limits) }},
		{"\x14\xfe\xcc\x69", &agent, func() (string, error) { return o.RevokeKey(t.Context(), "42", agent.String()) }},
		{"\x8a\x44\xc3\x10", &agent, func() (string, error) { return o.chain.deleteKey(t.Context(), "42", agent.String()) }},
		{"\x16\xf0\x2c\x4e", nil, func() (string, error) { return o.chain.close(t.Context(), "42", nil) }},
	} {
		a.calls = nil
		tx, err := tc.call()
		if err != nil || tx == "" || len(a.calls) != 1 {
			t.Errorf("%x: %q, %v; %d calls", tc.selector, tx, err, len(a.calls))
			continue
		}
		args := a.calls[0].ApplicationArgs
		if string(args[0]) != tc.selector || !bytes.Equal(args[1], u(42)) || tc.agent != nil && !bytes.Equal(args[2], tc.agent[:]) {
			t.Errorf("sent %x, want %x on 42 for %v", args, tc.selector, tc.agent)
		}
	}
	a.calls = nil
	if _, err := o.chain.close(t.Context(), "42", []string{agent.String(), other.String()}); err != nil || len(a.calls) != 3 {
		t.Fatalf("close with two keys: %v; %d calls", err, len(a.calls))
	}
	for i, k := range []types.Address{agent, other} {
		if args := a.calls[i].ApplicationArgs; string(args[0]) != "\x8a\x44\xc3\x10" || !bytes.Equal(args[2], k[:]) {
			t.Errorf("close sent %x, want key %s deleted", args, k)
		}
	}

	// A create not seen to confirm may still land, so its transaction is named.
	if id, tx, err := o.Create(t.Context(), terms, 1, 1); err != nil || id != "1" || tx == "" {
		t.Errorf("Create = %q, %q, %v; want the counter's first number", id, tx, err)
	}
	a.unconfirmed = true
	if id, tx, err := o.Create(t.Context(), terms, 1, 1); err == nil || id != "" || tx == "" {
		t.Errorf("Create unconfirmed = %q, %q, %v; want the transaction and an error", id, tx, err)
	}
	a.unconfirmed = false

	// Only this grant's tickets, each ended with the call its state allows.
	deadline := time.Unix(expires+grace, 0)
	for _, tc := range []struct {
		now     time.Time
		claimed bool
		verdict settle.Verdict
	}{
		{deadline.Add(reconcileSkew), false, settle.VerdictWait},
		{deadline.Add(reconcileSkew + time.Second), false, settle.VerdictRefund},
		{deadline.Add(reconcileSkew + time.Second), true, settle.VerdictLapse},
	} {
		o.now = func() time.Time { return tc.now }
		if tc.claimed {
			b := a.boxes[string(escrow.TicketBoxKey(mine))]
			b[144], b[153] = byte(escrow.StatusPendingSettle), byte(escrow.PendingByOperator)
		}
		tickets, err := o.Tickets(t.Context(), "42")
		if err != nil || len(tickets) != 1 {
			t.Fatalf("tickets = %+v, %v; want one", tickets, err)
		}
		tk := tickets[0]
		if tk.ID != base64.StdEncoding.EncodeToString(mine) || tk.Agent != agent.String() || !tk.Deadline.Equal(deadline) || tk.Verdict != tc.verdict {
			t.Errorf("ticket = %+v, want %v", tk, tc.verdict)
		}
		if tc.verdict == settle.VerdictWait {
			continue
		}
		a.calls = nil
		if _, err := o.EndTicket(t.Context(), rebuilt(t, tk)); err == nil || !strings.Contains(err.Error(), "didn't come from Tickets") || len(a.calls) != 0 {
			t.Errorf("a rebuilt ticket: %v", err)
		}
		if tx, err := o.EndTicket(t.Context(), tk); err != nil || tx == "" || len(a.calls) != 1 {
			t.Fatalf("EndTicket = %q, %v; %d calls", tx, err, len(a.calls))
		}
		var names []string
		for _, b := range a.calls[0].BoxReferences {
			names = append(names, string(b.Name))
		}
		if a.calls[0].Sender != acct.Address || !slices.Contains(names, string(escrow.GrantBoxKey(42))) || !slices.Contains(names, string(escrow.GrantKeyBoxKey(42, agent))) {
			t.Errorf("the ending from %s names %q, want the owner's, naming the grant and the agent's key", a.calls[0].Sender, names)
		}
		if paid := slices.Contains(a.calls[0].Accounts, operator); paid != tc.claimed {
			t.Errorf("%v names the operator's payout account = %v", tc.verdict, paid)
		}
		// An owner closes the grant next, so one not seen to confirm says so.
		a.unconfirmed = true
		if tx, err := o.EndTicket(t.Context(), tk); err == nil || tx == "" {
			t.Errorf("%v unconfirmed: %q, %v; want the transaction and an error", tc.verdict, tx, err)
		}
		a.unconfirmed = false
	}
}

// The soonest deadline is first, whatever order the chain listed them in.
func TestGrantOwner_TicketsInOrder(t *testing.T) {
	at := func(id string, sec int64) GrantTicket { return GrantTicket{ID: id, Deadline: time.Unix(sec, 0)} }
	f := &fakeOwnerChain{g: &OwnedGrant{ID: "9", Owner: "OWNER"}, listed: []GrantTicket{at("late", 30), at("b", 20), at("soon", 10), at("a", 20)}}
	got, err := (&GrantOwner{chain: f, now: time.Now}).Tickets(t.Context(), "9")
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, tk := range got {
		ids = append(ids, tk.ID)
	}
	if want := []string{"soon", "a", "b", "late"}; !slices.Equal(ids, want) {
		t.Errorf("order %v, want %v", ids, want)
	}
}

// ownerCluster is programAccounts, landing whatever it is sent.
type ownerCluster struct {
	*programAccounts
	sent []*solana.Transaction
	// sendErr is what a send answers once its transaction has landed.
	sendErr error
	// unseen is a cluster past the transaction's last height without it.
	unseen bool
	// txErr is what each transaction fails with once landed.
	txErr json.RawMessage
}

func (c *ownerCluster) GetMinimumBalanceForRentExemption(_ context.Context, n uint64, _ rpc.Commitment) (uint64, error) {
	return (128 + n) * 6_960, nil
}
func (c *ownerCluster) GetLatestBlockhash(context.Context, rpc.Commitment) (rpc.Blockhash, error) {
	return rpc.Blockhash{Hash: solana.Hash{9}, LastValidBlockHeight: 500}, nil
}
func (c *ownerCluster) GetBlockHeight(context.Context, rpc.Commitment) (uint64, error) {
	if c.unseen {
		return 501, nil
	}
	return 1, nil
}
func (c *ownerCluster) SendTransaction(_ context.Context, raw []byte, _ rpc.SendOptions) (solana.Signature, error) {
	tx, err := solana.ParseTransaction(raw)
	if err != nil {
		return solana.Signature{}, err
	}
	c.sent = append(c.sent, tx)
	if c.sendErr != nil {
		return solana.Signature{}, c.sendErr
	}
	return tx.Signatures[0], tx.VerifySignatures()
}
func (c *ownerCluster) GetSignatureStatuses(_ context.Context, sigs []solana.Signature, _ bool) ([]*rpc.SignatureStatus, error) {
	if c.unseen {
		return []*rpc.SignatureStatus{nil}, nil
	}
	return []*rpc.SignatureStatus{{Slot: 5, ConfirmationStatus: rpc.Confirmed, Err: c.txErr}}, nil
}

func TestSolanaGrantOwner(t *testing.T) {
	world, d, _, named := payerTicketWorld(t)
	cfg, err := zsescrow.DecodeConfig(world.accounts[d.Config()].Data)
	if err != nil {
		t.Fatal(err)
	}
	d.Mint = cfg.USDCMint
	c := &ownerCluster{programAccounts: world}
	signer := newTestSolanaSigner()
	owner := signer.pub()
	key := named["ticket_from_grant"]
	tk, err := zsescrow.DecodeTicket(world.accounts[key].Data)
	if err != nil {
		t.Fatal(err)
	}
	// The program's own grant, active again and handed to this owner.
	id, agent := tk.Grant(d), tk.Payer
	rec := world.accounts[id]
	rec.Data = slices.Clone(rec.Data)
	copy(rec.Data[zsescrow.GrantOwnerOffset:], owner[:])
	rec.Data[10] = byte(zsescrow.GrantActive)
	binary.LittleEndian.PutUint64(rec.Data[51:], 1) // open_tickets
	const grantRent, ticketRent = (128 + zsescrow.GrantSize) * 6_960, (128 + zsescrow.TicketSize) * 6_960
	rec.Lamports = grantRent + 2*ticketRent + 5
	world.accounts[d.TokenAccount(id)] = payerTokenAccount(d.Mint, id, zsescrow.TokenInitialized)

	o, err := NewSolanaGrantOwner(SolanaGrantOwnerConfig{RPC: c, Deployment: d, Owner: owner, Signer: signer,
		Confirm: rpc.ConfirmOptions{Poll: time.Millisecond, HeightCheck: time.Millisecond}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewSolanaGrantOwner(SolanaGrantOwnerConfig{RPC: c, Deployment: d, Owner: agent, Signer: signer}); err == nil {
		t.Error("took a signer that isn't the owner's")
	}

	g, err := o.Grant(t.Context(), id.String())
	if err != nil {
		t.Fatal(err)
	}
	if g.ID != id.String() || g.Owner != owner.String() || !g.Active || g.Balance != 1_000_000 || g.FreeSlots != 2 || g.FreeDeposit != 2*ticketRent+5 ||
		g.OpenTickets != 1 || len(g.Keys) != 1 || g.Keys[0].Agent != agent.String() || g.Keys[0].MaxPerTicket == 0 {
		t.Errorf("grant = %+v", g)
	}
	if list, err := o.Grants(t.Context()); err != nil || len(list) != 1 || list[0].ID != g.ID || len(list[0].Keys) != 1 {
		t.Errorf("grants = %+v, %v", list, err)
	}
	if got, err := o.Costs(t.Context()); err != nil || got != (GrantCosts{grantRent + (128+165)*6_960, (128 + zsescrow.GrantKeySize) * 6_960, ticketRent}) {
		t.Errorf("costs = %+v, %v", got, err)
	}

	// Keys are in the order of their addresses, whatever order the RPC lists
	// them in.
	agents := []string{agent.String()}
	for i := range byte(8) {
		k := solana.PublicKey{i + 1}
		acct := *world.accounts[d.GrantKey(id, agent)]
		acct.Data = slices.Clone(acct.Data)
		copy(acct.Data[zsescrow.GrantKeyGrantOffset+32:], k[:])
		world.accounts[d.GrantKey(id, k)] = &acct
		agents = append(agents, k.String())
	}
	slices.Sort(agents)
	if g, err = o.Grant(t.Context(), id.String()); err != nil {
		t.Fatal(err)
	}
	var listed []string
	for _, k := range g.Keys {
		listed = append(listed, k.Agent)
	}
	if !slices.Equal(listed, agents) {
		t.Errorf("keys of %q, want %q", listed, agents)
	}

	terms := grant.Terms{ExpiresAt: math.MaxUint64, DailyLimit: 3, Operators: [grant.MaxOperators]uint64{1}}
	pTerms := zsescrow.GrantTerms{ExpiresAt: math.MaxInt64, DailyLimit: 3, Operators: [grant.MaxOperators]uint64{1}}
	limits := grant.Limits{ExpiresAt: 1_900_000_000, MaxPerTicket: 1, DailyLimit: 2, TotalLimit: 3, MaxOpenTickets: 4}
	pLimits := zsescrow.GrantKeyLimits{ExpiresAt: 1_900_000_000, MaxPerTicket: 1, DailyLimit: 2, TotalLimit: 3, MaxOpenTickets: 4}
	made := time.UnixMilli(1_790_000_000_123)
	o.chain.(*solanaGrantOwner).w.now = func() time.Time { return made }
	created := d.Grant(owner, uint64(made.UnixMilli()))
	fund := func(to solana.PublicKey) []solana.Instruction {
		return []solana.Instruction{
			solana.CreateAssociatedTokenAccountIdempotent(owner, to, d.Mint),
			solana.TransferChecked(d.TokenAccount(owner), d.Mint, d.TokenAccount(to), owner, 7, cfg.USDCDecimals),
			solana.SystemTransfer(owner, to, 8),
		}
	}
	ownUSDC := solana.CreateAssociatedTokenAccountIdempotent(owner, owner, d.Mint)
	other := solana.PublicKey{42}
	var fifteen []string
	var closeAll []solana.Instruction
	for i := range byte(GrantCloseKeys) {
		k := solana.PublicKey{i + 1}
		fifteen, closeAll = append(fifteen, k.String()), append(closeAll, d.DeleteGrantKey(owner, id, k))
	}
	closeAll = append(closeAll, ownUSDC, d.CloseGrant(owner, id))
	ctx, gid := t.Context(), id.String()
	for _, tc := range []struct {
		name string
		call func() (string, error)
		want []solana.Instruction
	}{
		{"create", func() (string, error) {
			got, tx, err := o.Create(ctx, terms, 7, 8)
			if got != created.String() {
				t.Errorf("created %s, want %s", got, created)
			}
			return tx, err
		}, append([]solana.Instruction{d.CreateGrant(owner, uint64(made.UnixMilli()), pTerms)}, fund(created)...)},
		{"fund", func() (string, error) { return o.Fund(ctx, gid, 7, 8) }, fund(id)},
		{"fund with USDC alone", func() (string, error) { return o.Fund(ctx, gid, 7, 0) }, fund(id)[:2]},
		{"update", func() (string, error) { return o.Update(ctx, gid, terms) }, []solana.Instruction{d.UpdateGrant(owner, id, pTerms)}},
		{"withdraw", func() (string, error) { return o.Withdraw(ctx, gid, 7, 8) }, []solana.Instruction{ownUSDC, d.WithdrawGrant(owner, id, 7, 8)}},
		{"revoke", func() (string, error) { return o.Revoke(ctx, gid) }, []solana.Instruction{d.RevokeGrant(owner, id)}},
		{"close", func() (string, error) { return o.chain.close(ctx, gid, nil) }, []solana.Instruction{ownUSDC, d.CloseGrant(owner, id)}},
		// A transaction has a size limit, and as many keys as Close puts in one
		// must stay under it.
		{"close with fifteen keys", func() (string, error) { return o.chain.close(ctx, gid, fifteen) }, closeAll},
		{"add key", func() (string, error) { return o.AddKey(ctx, gid, other.String(), limits) }, []solana.Instruction{d.AddGrantKey(owner, id, other, pLimits)}},
		{"update key", func() (string, error) { return o.UpdateKey(ctx, gid, agent.String(), limits) }, []solana.Instruction{d.UpdateGrantKey(owner, id, agent, pLimits)}},
		{"revoke key", func() (string, error) { return o.RevokeKey(ctx, gid, agent.String()) }, []solana.Instruction{d.RevokeGrantKey(owner, id, agent)}},
		{"delete key", func() (string, error) { return o.chain.deleteKey(ctx, gid, agent.String()) }, []solana.Instruction{d.DeleteGrantKey(owner, id, agent)}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c.sent = nil
			sig, err := tc.call()
			if err != nil {
				t.Fatal(err)
			}
			wantSent(t, c, owner, sig, tc.want)
		})
	}

	// A send whose answer was lost may have made the grant, and a second create
	// would make another, so it is looked for by its signature. One the RPC
	// refused has none.
	preflight := func(err string) error {
		return &rpc.Error{Method: "sendTransaction", Code: rpc.CodePreflightFailure, Message: "m", Data: json.RawMessage(`{"err":"` + err + `"}`)}
	}
	for name, lost := range map[string]error{"reset": errors.New("connection reset"), "resent": preflight("AlreadyProcessed")} {
		c.sent, c.sendErr = nil, lost
		got, sig, err := o.Create(ctx, terms, 7, 8)
		if err != nil || got != created.String() || len(c.sent) != 1 || sig != c.sent[0].Signatures[0].String() {
			t.Errorf("%s: grant %q (%s) after %d sends, %v", name, got, sig, len(c.sent), err)
		}
		c.unseen = true
		if _, sig, err = o.Create(ctx, terms, 7, 8); err == nil || sig != c.sent[1].Signatures[0].String() || !strings.Contains(err.Error(), "may have been sent") {
			t.Errorf("%s, never seen: %q, %v; want the transaction named", name, sig, err)
		}
		c.unseen = false
	}
	c.sendErr = preflight("InsufficientFundsForFee")
	if _, sig, err := o.Create(ctx, terms, 7, 8); err == nil || sig != "" {
		t.Errorf("refused: %q, %v; want no transaction", sig, err)
	}
	c.sendErr = nil

	// A ticket opened since the grant was read stops a close, or a key's
	// deletion, in the preflight, or, when that didn't see it yet, once landed.
	for name, call := range map[string]func() (string, error){
		"close":      func() (string, error) { return o.chain.close(ctx, gid, fifteen) },
		"delete key": func() (string, error) { return o.chain.deleteKey(ctx, gid, agent.String()) },
	} {
		for code, tickets := range map[uint32]bool{zsescrow.ErrGrantHasOpenTickets: true, zsescrow.ErrKeyHasOpenTickets: true, zsescrow.ErrPastDeadline: false} {
			txErr := fmt.Sprintf(`{"InstructionError":[1,{"Custom":%d}]}`, code)
			refused := &rpc.Error{Method: "sendTransaction", Code: rpc.CodePreflightFailure, Message: "m", Data: json.RawMessage(`{"err":` + txErr + `}`)}
			c.sent, c.sendErr = nil, refused
			if sig, err := call(); !errors.Is(err, refused) || sig != "" || errors.Is(err, ErrGrantHasTickets) != tickets {
				t.Errorf("%s refused with %d: %q, %v; want the RPC's error with no transaction, and tickets open = %v", name, code, sig, err, tickets)
			}
			c.sent, c.sendErr, c.txErr = nil, nil, json.RawMessage(txErr)
			if sig, err := call(); err == nil || sig != c.sent[0].Signatures[0].String() || errors.Is(err, ErrGrantHasTickets) != tickets {
				t.Errorf("%s landed and failed with %d: %q, %v; want its transaction, and tickets open = %v", name, code, sig, err, tickets)
			}
			c.txErr = nil
		}
	}

	// The grant's own ticket, refunded by the owner once its deadline is past.
	deadline := time.Unix(tk.Deadline(), 0)
	o.now = func() time.Time { return deadline.Add(reconcileSkew + time.Second) }
	tickets, err := o.Tickets(ctx, gid)
	if err != nil || len(tickets) != 1 {
		t.Fatalf("tickets = %+v, %v; want one", tickets, err)
	}
	if got := tickets[0]; got.Agent != agent.String() || got.ID != base64.StdEncoding.EncodeToString(tk.TicketID[:]) || got.Verdict != settle.VerdictRefund {
		t.Errorf("ticket = %+v", got)
	}
	c.sent = nil
	if _, err := o.EndTicket(ctx, rebuilt(t, tickets[0])); err == nil || !strings.Contains(err.Error(), "didn't come from Tickets") || len(c.sent) != 0 {
		t.Errorf("a rebuilt ticket: %v", err)
	}
	sig, err := o.EndTicket(ctx, tickets[0])
	if err != nil {
		t.Fatal(err)
	}
	wantSent(t, c, owner, sig, []solana.Instruction{d.RefundInactive(zsescrow.Ending{
		Submitter: owner, OperatorID: tickets[0].OperatorID, NodeID: tickets[0].NodeID, TicketID: tk.TicketID,
		RentPayer: id, Payer: agent, Grant: id,
	})})
}

// rebuilt is tk through a host's JSON.
func rebuilt(t *testing.T, tk GrantTicket) (out GrantTicket) {
	t.Helper()
	b, err := json.Marshal(tk)
	if err == nil {
		err = json.Unmarshal(b, &out)
	}
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// wantSent checks that c was sent want alone, paid for by owner.
func wantSent(t *testing.T, c *ownerCluster, owner solana.PublicKey, sig string, want []solana.Instruction) {
	t.Helper()
	msg, err := solana.Compile(owner, solana.Hash{9}, want, solana.Legacy)
	if err != nil {
		t.Fatal(err)
	}
	wantMsg, _ := msg.MarshalBinary()
	if len(c.sent) != 1 || c.sent[0].Signatures[0].String() != sig {
		t.Fatalf("%d sent, returned %q", len(c.sent), sig)
	}
	if got, _ := c.sent[0].Message.MarshalBinary(); !bytes.Equal(got, wantMsg) {
		t.Errorf("sent %+v\nwant %+v", c.sent[0].Message.Instructions, want)
	}
}
