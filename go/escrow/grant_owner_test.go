/*
 * Copyright (c) 2026. TxnLab Inc.
 * SPDX-License-Identifier: Apache-2.0
 */

package escrow

import (
	"bytes"
	"cmp"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/algorand/go-algorand-sdk/v2/abi"
	"github.com/algorand/go-algorand-sdk/v2/client/v2/common/models"
	"github.com/algorand/go-algorand-sdk/v2/crypto"
	"github.com/algorand/go-algorand-sdk/v2/encoding/msgpack"
	"github.com/algorand/go-algorand-sdk/v2/transaction"
	"github.com/algorand/go-algorand-sdk/v2/types"

	protoalgod "github.com/TxnLab/zerosignal/go/algod"
	"github.com/TxnLab/zerosignal/go/grant"
)

// ownerAlgod is an algod that confirms each group it is sent and keeps it. A
// create that lands moves the counter, as the app does.
type ownerAlgod struct {
	mu     sync.Mutex
	boxes  map[string][]byte
	nextID uint64 // 0: the counter isn't set
	groups [][]types.SignedTxn
	// refuse answers a submit, nil to accept it.
	refuse func(n int) error
	// refuseResend answers a group it already has, in place of naming it a
	// duplicate: algod checks a few things before it looks for one, and another
	// node behind the endpoint may not have it.
	refuseResend string
	// loseAnswers is how many groups it accepts and answers with a gateway's
	// 502.
	loseAnswers int
	// unconfirmed leaves each transaction in the pool.
	unconfirmed bool
	round       uint64
	// noValues is an algod too old to list box values.
	noValues bool
	// closing is a box deleted between its listing and its own read.
	closing string
	// program is the approval bytecode the app runs.
	program []byte
	// readingApp, when set, runs before each read of the app is answered.
	readingApp func(*http.Request)
}

func (a *ownerAlgod) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	a.mu.Lock()
	defer a.mu.Unlock()
	b64 := base64.StdEncoding.EncodeToString
	w.Header().Set("Content-Type", "application/json")
	switch p := r.URL.Path; {
	case strings.HasSuffix(p, "/v2/transactions/params"):
		fmt.Fprintf(w, `{"consensus-version":"v42","fee":0,"genesis-id":"dev-v1","genesis-hash":%q,"last-round":100,"min-fee":1000}`, b64(make([]byte, 32)))
	case r.Method == http.MethodPost && strings.HasSuffix(p, "/v2/transactions"):
		refuse := func(why string) {
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]string{"message": "TransactionPool.Remember: " + why})
		}
		body, _ := io.ReadAll(r.Body)
		var group []types.SignedTxn
		dec := msgpack.NewDecoder(bytes.NewReader(body))
		for {
			var stx types.SignedTxn
			if err := dec.Decode(&stx); err != nil {
				break
			}
			group = append(group, stx)
		}
		txid := crypto.GetTxID(group[0].Txn)
		for _, landed := range a.groups {
			if crypto.GetTxID(landed[0].Txn) == txid {
				refuse(cmp.Or(a.refuseResend, "transaction already in ledger: "+txid))
				return
			}
		}
		if a.refuse != nil {
			if err := a.refuse(len(a.groups)); err != nil {
				refuse(err.Error())
				return
			}
		}
		a.groups = append(a.groups, group)
		if bytes.Equal(group[len(group)-1].Txn.ApplicationArgs[0], createGrantMethod.GetSelector()) {
			a.nextID = max(a.nextID, 1) + 1
		}
		if a.loseAnswers > 0 {
			a.loseAnswers--
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		fmt.Fprintf(w, `{"txId":%q}`, txid)
	case strings.Contains(p, "/v2/transactions/pending/"):
		var info models.PendingTransactionInfoResponse
		if !a.unconfirmed {
			info.ConfirmedRound = 101
		}
		_, _ = w.Write(msgpack.Encode(info))
	case strings.Contains(p, "/v2/status"):
		a.round++
		fmt.Fprintf(w, `{"last-round":%d}`, 100+a.round)
	case strings.HasSuffix(p, "/box"):
		name, _ := base64.StdEncoding.DecodeString(strings.TrimPrefix(r.URL.Query().Get("name"), "b64:"))
		value, ok := a.boxes[string(name)]
		if !ok || string(name) == a.closing {
			noBox(w)
			return
		}
		fmt.Fprintf(w, `{"name":%q,"value":%q,"round":100}`, b64(name), b64(value))
	case strings.HasSuffix(p, "/boxes"):
		prefix, _ := base64.StdEncoding.DecodeString(strings.TrimPrefix(r.URL.Query().Get("prefix"), "b64:"))
		out := []map[string]string{}
		for name, value := range a.boxes {
			if !strings.HasPrefix(name, string(prefix)) {
				continue
			}
			b := map[string]string{"name": b64([]byte(name))}
			if !a.noValues {
				b["value"] = b64(value)
			}
			out = append(out, b)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"boxes": out})
	case strings.Contains(p, "/v2/applications/"):
		if a.readingApp != nil {
			a.readingApp(r)
		}
		state := "[]"
		if a.nextID != 0 {
			state = fmt.Sprintf(`[{"key":"bmdpZA==","value":{"type":2,"uint":%d,"bytes":""}}]`, a.nextID)
		}
		fmt.Fprintf(w, `{"id":1234,"params":{"creator":"","approval-program":%q,"clear-state-program":"","global-state":%s}}`, b64(a.program), state)
	default:
		http.NotFound(w, r)
	}
}

func ownerClient(t *testing.T, a *ownerAlgod) *Client {
	t.Helper()
	srv := httptest.NewServer(a)
	t.Cleanup(srv.Close)
	ac, err := protoalgod.NewClient(srv.URL, "test-token")
	if err != nil {
		t.Fatal(err)
	}
	c, err := NewClient(1234, ac)
	if err != nil {
		t.Fatal(err)
	}
	c.UsdcAssetID, c.HasGrants = 31566704, true
	return c
}

// The selectors as literals, from the compiled contract: a signature that
// drifted from it would build a call no app routes.
func TestGrantOwnerSelectors(t *testing.T) {
	for _, c := range []struct {
		m    abi.Method
		want string
	}{
		{createGrantMethod, "361dec87"}, {fundGrantMethod, "23fe8062"}, {updateGrantMethod, "bcd7cfac"},
		{withdrawGrantMethod, "16a5035e"}, {revokeGrantMethod, "b7821288"}, {closeGrantMethod, "16f02c4e"},
		{addGrantKeyMethod, "ecf5ac4d"}, {updateGrantKeyMethod, "decebac4"}, {revokeGrantKeyMethod, "14fecc69"},
		{deleteGrantKeyMethod, "8a44c310"},
	} {
		if got := hex.EncodeToString(c.m.GetSelector()); got != c.want {
			t.Errorf("%s selector = %s, want %s", c.m.Name, got, c.want)
		}
	}
}

// Each of an owner's calls: its payments to the app, its arguments, the boxes
// and assets it names, and one fee that covers the group and what the app
// sends.
func TestGrantOwnerCalls(t *testing.T) {
	acct := crypto.GenerateAccount()
	owner, signer := acct.Address.String(), transaction.BasicAccountTransactionSigner{Account: acct}
	agent := crypto.GenerateAccount().Address
	terms := grant.Terms{ExpiresAt: 1_900_000_000, DailyLimit: 5_000_000, Operators: [grant.MaxOperators]uint64{7, 0, 9}}
	limits := grant.Limits{ExpiresAt: 1_800_000_000, MaxPerTicket: 11, DailyLimit: 22, TotalLimit: 33, MaxOpenTickets: math.MaxUint64}
	u := func(v uint64) []byte { return binary.BigEndian.AppendUint64(nil, v) }
	ops := slices.Concat(u(7), u(0), u(9), u(0), u(0), u(0), u(0), u(0))
	grantBox, keyBox := GrantBoxKey(42), GrantKeyBoxKey(42, agent)
	ctx := t.Context()

	type pay struct{ algo, usdc uint64 }
	for _, tc := range []struct {
		name     string
		call     func(c *Client) (string, error)
		pays     []pay
		selector string
		args     [][]byte
		boxes    [][]byte
		usdcRef  bool
		fee      uint64
	}{
		{"create", func(c *Client) (string, error) {
			id, txid, err := c.CreateGrant(ctx, terms, 9_000_000, 200_000, signer, owner)
			if err == nil && id != 42 {
				t.Errorf("created grant %d, want the counter's 42", id)
			}
			return txid, err
		}, []pay{{algo: 83_700 + 200_000}, {usdc: 9_000_000}}, "361dec87",
			[][]byte{u(terms.ExpiresAt), u(5_000_000), ops}, [][]byte{grantBox}, false, 3000},
		{"fund", func(c *Client) (string, error) { return c.FundGrant(ctx, 42, 5, 6, signer, owner) },
			[]pay{{algo: 6}, {usdc: 5}}, "23fe8062", [][]byte{u(42)}, [][]byte{grantBox}, false, 3000},
		{"update", func(c *Client) (string, error) { return c.UpdateGrant(ctx, 42, terms, signer, owner) },
			nil, "bcd7cfac", [][]byte{u(42), u(terms.ExpiresAt), u(5_000_000), ops}, [][]byte{grantBox}, false, 1000},
		{"withdraw", func(c *Client) (string, error) { return c.WithdrawGrant(ctx, 42, 5, 6, signer, owner) },
			nil, "16a5035e", [][]byte{u(42), u(5), u(6)}, [][]byte{grantBox}, true, 3000},
		{"revoke", func(c *Client) (string, error) { return c.RevokeGrant(ctx, 42, signer, owner) },
			nil, "b7821288", [][]byte{u(42)}, [][]byte{grantBox}, false, 1000},
		{"close", func(c *Client) (string, error) { return c.CloseGrant(ctx, 42, nil, signer, owner) },
			nil, "16f02c4e", [][]byte{u(42)}, [][]byte{grantBox}, true, 3000},
		{"add key", func(c *Client) (string, error) { return c.AddGrantKey(ctx, 42, agent, limits, signer, owner) },
			[]pay{{algo: 61_300}}, "ecf5ac4d",
			[][]byte{u(42), agent[:], u(limits.ExpiresAt), u(11), u(22), u(33), u(math.MaxUint64)}, [][]byte{grantBox, keyBox}, false, 2000},
		{"update key", func(c *Client) (string, error) { return c.UpdateGrantKey(ctx, 42, agent, limits, signer, owner) },
			nil, "decebac4",
			[][]byte{u(42), agent[:], u(limits.ExpiresAt), u(11), u(22), u(33), u(math.MaxUint64)}, [][]byte{grantBox, keyBox}, false, 1000},
		{"revoke key", func(c *Client) (string, error) { return c.RevokeGrantKey(ctx, 42, agent, signer, owner) },
			nil, "14fecc69", [][]byte{u(42), agent[:]}, [][]byte{grantBox, keyBox}, false, 1000},
		{"delete key", func(c *Client) (string, error) { return c.DeleteGrantKey(ctx, 42, agent, signer, owner) },
			nil, "8a44c310", [][]byte{u(42), agent[:]}, [][]byte{grantBox, keyBox}, false, 2000},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := &ownerAlgod{nextID: 42}
			c := ownerClient(t, a)
			txid, err := tc.call(c)
			if err != nil {
				t.Fatal(err)
			}
			if len(a.groups) != 1 || len(a.groups[0]) != len(tc.pays)+1 {
				t.Fatalf("sent %d groups, the first of %d; want 1 of %d", len(a.groups), len(a.groups[0]), len(tc.pays)+1)
			}
			group := a.groups[0]
			for i, stx := range group {
				if stx.Txn.Sender != acct.Address || stx.Sig == (types.Signature{}) || stx.Txn.LastValid != 100+ownerCallRounds ||
					stx.Txn.RekeyTo != (types.Address{}) {
					t.Errorf("gtxn[%d]: %+v, want the owner's, signed, valid for %d rounds", i, stx.Txn.Header, ownerCallRounds)
				}
			}
			for i, p := range tc.pays {
				txn := group[i].Txn
				if txn.Fee != 0 || txn.CloseRemainderTo != (types.Address{}) || txn.AssetCloseTo != (types.Address{}) {
					t.Errorf("payment %d: fee %d, or it closes the account", i, txn.Fee)
				}
				if p.usdc > 0 {
					if txn.Type != types.AssetTransferTx || uint64(txn.XferAsset) != c.UsdcAssetID || txn.AssetAmount != p.usdc || txn.AssetReceiver != c.AppAddr {
						t.Errorf("payment %d: %+v, want %d micro-USDC to the app", i, txn, p.usdc)
					}
				} else if txn.Type != types.PaymentTx || uint64(txn.Amount) != p.algo || txn.Receiver != c.AppAddr {
					t.Errorf("payment %d: %+v, want %d µALGO to the app", i, txn, p.algo)
				}
			}
			call := group[len(group)-1].Txn
			if crypto.GetTxID(call) != txid {
				t.Errorf("returned %s, not the call", txid)
			}
			if call.Type != types.ApplicationCallTx || uint64(call.ApplicationID) != 1234 || call.OnCompletion != types.NoOpOC || uint64(call.Fee) != tc.fee {
				t.Errorf("call: type %s app %d fee %d, want fee %d", call.Type, call.ApplicationID, call.Fee, tc.fee)
			}
			if got := hex.EncodeToString(call.ApplicationArgs[0]); got != tc.selector {
				t.Errorf("selector %s, want %s", got, tc.selector)
			}
			if !slices.EqualFunc(call.ApplicationArgs[1:], tc.args, bytes.Equal) {
				t.Errorf("args %x, want %x", call.ApplicationArgs[1:], tc.args)
			}
			var names [][]byte
			for _, b := range call.BoxReferences {
				if len(b.Name) > 0 {
					names = append(names, b.Name)
				}
			}
			if !slices.EqualFunc(names, tc.boxes, bytes.Equal) || len(call.BoxReferences) != readBudgetRefs {
				t.Errorf("boxes %x of %d references, want %x of %d", names, len(call.BoxReferences), tc.boxes, readBudgetRefs)
			}
			if got := len(call.ForeignAssets) == 1 && uint64(call.ForeignAssets[0]) == c.UsdcAssetID; got != tc.usdcRef {
				t.Errorf("assets %v, want USDC referenced = %v", call.ForeignAssets, tc.usdcRef)
			}
		})
	}
}

// A grant and as many keys as a group holds go together, each call paying for
// what it does and naming what it touches, under the close's own id.
func TestCloseGrant_DeletesItsKeysInOneGroup(t *testing.T) {
	acct := crypto.GenerateAccount()
	closing := func(a *ownerAlgod, keys int) ([]types.Address, string, error) {
		agents := make([]types.Address, keys)
		for i := range agents {
			agents[i] = types.Address{byte(i + 1)}
		}
		txid, err := ownerClient(t, a).CloseGrant(t.Context(), 42, agents, transaction.BasicAccountTransactionSigner{Account: acct}, acct.Address.String())
		return agents, txid, err
	}
	a := &ownerAlgod{}
	agents, txid, err := closing(a, 15)
	if err != nil {
		t.Fatal(err)
	}
	if len(a.groups) != 1 || len(a.groups[0]) != 16 {
		t.Fatalf("sent %d groups, the first of %d; want 1 of 16", len(a.groups), len(a.groups[0]))
	}
	group := a.groups[0]
	for i, stx := range group {
		method, fee, boxes := closeGrantMethod, types.MicroAlgos(3000), [][]byte{GrantBoxKey(42)}
		args := [][]byte{binary.BigEndian.AppendUint64(nil, 42)}
		if i < 15 {
			method, fee = deleteGrantKeyMethod, 2000
			boxes, args = append(boxes, GrantKeyBoxKey(42, agents[i])), append(args, agents[i][:])
		}
		txn := stx.Txn
		if txn.Group == (types.Digest{}) || txn.Group != group[0].Txn.Group || stx.Sig == (types.Signature{}) || txn.Sender != acct.Address || txn.Fee != fee {
			t.Errorf("gtxn[%d]: group %x, fee %d; want the one group, signed by the owner for %d", i, txn.Group, txn.Fee, fee)
		}
		if !bytes.Equal(txn.ApplicationArgs[0], method.GetSelector()) || !slices.EqualFunc(txn.ApplicationArgs[1:], args, bytes.Equal) {
			t.Errorf("gtxn[%d]: args %x, want %s of %x", i, txn.ApplicationArgs, method.Name, args)
		}
		for j, name := range boxes {
			if !bytes.Equal(txn.BoxReferences[j].Name, name) {
				t.Errorf("gtxn[%d]: box %x, want %x", i, txn.BoxReferences[j].Name, name)
			}
		}
	}
	if got := crypto.GetTxID(group[15].Txn); got != txid {
		t.Errorf("returned %s, not the close", txid)
	}

	a = &ownerAlgod{}
	if _, txid, err := closing(a, 16); err == nil || txid != "" || len(a.groups) != 0 {
		t.Errorf("one key too many: %q, %v, sent %d groups", txid, err, len(a.groups))
	}
}

// The first grant of an app gets 1, and a create that another beat to its
// number takes the next one rather than fail.
func TestCreateGrant_TakesTheCountersNumber(t *testing.T) {
	acct := crypto.GenerateAccount()
	create := func(a *ownerAlgod) (uint64, string, error) {
		return ownerClient(t, a).CreateGrant(t.Context(), grant.Terms{ExpiresAt: 1, DailyLimit: 1}, 0, 0,
			transaction.BasicAccountTransactionSigner{Account: acct}, acct.Address.String())
	}
	if id, _, err := create(&ownerAlgod{}); err != nil || id != 1 {
		t.Errorf("the first grant = %d, %v; want 1", id, err)
	}

	raced := &ownerAlgod{nextID: 5}
	tries := 0
	raced.refuse = func(int) error {
		if tries++; tries == 1 {
			raced.nextID = 6
			return errors.New("logic eval error: invalid Box reference")
		}
		return nil
	}
	if id, _, err := create(raced); err != nil || id != 6 || tries != 2 {
		t.Errorf("raced: grant %d after %d tries, %v; want 6 after 2", id, tries, err)
	}
	if got := raced.groups[0][2].Txn.BoxReferences[0].Name; !bytes.Equal(got, GrantBoxKey(6)) {
		t.Errorf("the second try names box %x", got)
	}

	// A refusal that isn't the counter's is the caller's to read, once and at
	// once: it names no transaction to look for.
	for _, why := range []string{
		"transaction ABC: overspend",
		"fee 0 below threshold 253 (1 per byte * 253 bytes)",
		"transaction pool has reached capacity",
		"txn dead: round 121 outside of 100--120",
	} {
		tries = 0
		refused := &ownerAlgod{nextID: 5, refuse: func(int) error { tries++; return errors.New(why) }}
		if id, txid, err := create(refused); err == nil || !strings.Contains(err.Error(), why) || id != 0 || txid != "" || tries != 1 {
			t.Errorf("refused: grant %d (%s) after %d tries, %v; want algod's own answer after 1", id, txid, tries, err)
		}
	}
}

// The owner reads which of the app's asserts refused a call, not the program
// counter algod reports.
func TestOwnerCall_NamesTheAssertThatRefusedIt(t *testing.T) {
	spec := MustSpec()
	program := []byte("an app with grants")
	t.Cleanup(func() { delete(spec.approvalErrors, programHash(program)) })
	known := spec.ApprovalErrorMessages()

	acct := crypto.GenerateAccount()
	c := ownerClient(t, &ownerAlgod{program: program, refuse: func(int) error { return errors.New("logic eval error: assert failed pc=77") }})
	for msg, tickets := range map[string]bool{"grant has open tickets": true, "key has open tickets": true, "grant still has keys": false} {
		if !slices.Contains(known, msg) {
			t.Errorf("no known program raises %q", msg)
		}
		spec.approvalErrors[programHash(program)] = map[uint64]string{77: msg}
		signer, owner := transaction.BasicAccountTransactionSigner{Account: acct}, acct.Address.String()
		for method, call := range map[string]func() (string, error){
			// A group is named for its last call, not for a key's deletion.
			"closeGrant":     func() (string, error) { return c.CloseGrant(t.Context(), 5, []types.Address{{1}}, signer, owner) },
			"deleteGrantKey": func() (string, error) { return c.DeleteGrantKey(t.Context(), 5, types.Address{1}, signer, owner) },
		} {
			txid, err := call()
			revert, ok := errors.AsType[*ApprovalError](err)
			if !ok || revert.Method != method || revert.Message != msg || txid != "" {
				t.Errorf("%q, %v; want %s refused with the app's own words", txid, err, method)
			}
			if got := errors.Is(err, ErrGrantHasTickets); got != tickets {
				t.Errorf("%s: %q is ErrGrantHasTickets: %v, want %v", method, msg, got, tickets)
			}
		}
	}
}

func TestOwnerCall_StopsNamingWhenTheCallerGivesUp(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	a := &ownerAlgod{}
	a.refuse = func(int) error {
		a.readingApp = func(r *http.Request) {
			cancel()
			<-r.Context().Done()
		}
		return errors.New("logic eval error: assert failed pc=77")
	}
	acct := crypto.GenerateAccount()
	start := time.Now()
	_, err := ownerClient(t, a).CloseGrant(ctx, 5, nil, transaction.BasicAccountTransactionSigner{Account: acct}, acct.Address.String())
	if revert, ok := errors.AsType[*ApprovalError](err); !ok || revert.PC != 77 || revert.Message != "" {
		t.Errorf("close: %v, want an unnamed revert at pc 77", err)
	}
	if took := time.Since(start); took >= programReadTimeout {
		t.Errorf("held the caller for %v after its cancel", took)
	}
}

// A create whose answer was lost made its grant and moved the counter, which
// looks like losing the race for the number. It is one grant, however the
// transport's second send is refused, or if it is never answered.
func TestCreateGrant_OnceWhenTheAnswerIsLost(t *testing.T) {
	acct := crypto.GenerateAccount()
	create := func(ctx context.Context, a *ownerAlgod) (uint64, string, error) {
		return ownerClient(t, a).CreateGrant(ctx, grant.Terms{ExpiresAt: 1, DailyLimit: 1}, 20, 0,
			transaction.BasicAccountTransactionSigner{Account: acct}, acct.Address.String())
	}
	callID := func(a *ownerAlgod) string { return crypto.GetTxID(a.groups[0][2].Txn) }

	for _, resend := range []string{
		"", // a duplicate
		"txn dead: round 121 outside of 100--120",
		"fee 1000 below threshold 2000 (1000 per byte * 1 bytes)",
		"transaction pool has reached capacity",
		"transaction ABC: logic eval error: invalid Box reference", // another node's
	} {
		a := &ownerAlgod{nextID: 5, loseAnswers: 1, refuseResend: resend}
		id, txid, err := create(t.Context(), a)
		if err != nil || id != 5 || len(a.groups) != 1 || txid != callID(a) {
			t.Errorf("resend refused with %q: grant %d (%s) after %d groups, %v; want 5 after 1", resend, id, txid, len(a.groups), err)
		}
	}

	// It landed, and nothing said so before the caller gave up.
	a := &ownerAlgod{nextID: 5, loseAnswers: math.MaxInt}
	ctx, cancel := context.WithTimeout(t.Context(), 300*time.Millisecond)
	defer cancel()
	id, txid, err := create(ctx, a)
	if err == nil || !strings.Contains(err.Error(), "may have been sent") || id != 0 || len(a.groups) != 1 || txid != callID(a) {
		t.Errorf("grant %d (%s) after %d groups, %v; want the one that landed named", id, txid, len(a.groups), err)
	}
}

// Declining to sign is the owner's answer, whatever the counter did meanwhile.
func TestCreateGrant_AsksForOneSignature(t *testing.T) {
	a := &ownerAlgod{nextID: 5}
	signer := &decliningSigner{asked: func() { a.nextID++ }}
	_, txid, err := ownerClient(t, a).CreateGrant(t.Context(), grant.Terms{ExpiresAt: 1, DailyLimit: 1}, 0, 0, signer, crypto.GenerateAccount().Address.String())
	if !errors.Is(err, errDeclined) || txid != "" || signer.n != 1 {
		t.Errorf("asked %d times, %q, %v; want once, declined", signer.n, txid, err)
	}
}

var errDeclined = errors.New("declined")

type decliningSigner struct {
	n     int
	asked func()
}

func (s *decliningSigner) SignTransactions([]types.Transaction, []int) ([][]byte, error) {
	s.n++
	s.asked()
	return nil, errDeclined
}

func (s *decliningSigner) Equals(other transaction.TransactionSigner) bool { return other == s }

func TestGrantOwnerCall_Refusals(t *testing.T) {
	acct := crypto.GenerateAccount()
	signer := transaction.BasicAccountTransactionSigner{Account: acct}
	a := &ownerAlgod{}
	c := ownerClient(t, a)
	c.HasGrants = false
	if _, err := c.RevokeGrant(t.Context(), 42, signer, acct.Address.String()); !errors.Is(err, ErrNoGrants) || len(a.groups) != 0 {
		t.Errorf("an app with no grants: %v after %d sends, want ErrNoGrants before one", err, len(a.groups))
	}

	// One that never confirms names the transaction, and isn't created twice.
	a.unconfirmed, c.HasGrants, a.nextID = true, true, 42
	id, txid, err := c.CreateGrant(t.Context(), grant.Terms{}, 0, 0, signer, acct.Address.String())
	if err == nil || txid == "" || !strings.Contains(err.Error(), txid) || id != 0 || len(a.groups) != 1 {
		t.Errorf("unconfirmed: grant %d, txid %q, %v after %d sends", id, txid, err, len(a.groups))
	}
}

func TestFetchGrants(t *testing.T) {
	owner, other, agent := crypto.GenerateAccount().Address, crypto.GenerateAccount().Address, crypto.GenerateAccount().Address
	grantBox := func(owner types.Address, balance uint64) []byte {
		b := make([]byte, grantRecordSize)
		copy(b, owner[:])
		b[32] = byte(GrantStatusActive)
		binary.BigEndian.PutUint64(b[33:], balance)
		return b
	}
	key := make([]byte, grantKeyRecordSize)
	binary.BigEndian.PutUint64(key[9:], 77)
	boxes := map[string][]byte{
		string(GrantBoxKey(300)): grantBox(owner, 3), string(GrantBoxKey(2)): grantBox(owner, 2), string(GrantBoxKey(1)): grantBox(other, 1),
		// Another owner's box in a layout this build can't read.
		string(GrantBoxKey(4)):           other[:],
		string(GrantKeyBoxKey(2, agent)): key, string(GrantKeyBoxKey(300, agent)): key,
		string(OperatorBoxKey(2)): make([]byte, 8),
	}
	for name, a := range map[string]*ownerAlgod{"values listed": {boxes: boxes}, "names only": {boxes: boxes, noValues: true}} {
		t.Run(name, func(t *testing.T) {
			c := ownerClient(t, a)
			got, err := c.FetchGrants(t.Context(), owner.String())
			if err != nil {
				t.Fatal(err)
			}
			if len(got) != 2 || got[0].ID != 2 || got[0].UsdcBalance != 2 || got[1].ID != 300 || got[1].UsdcBalance != 3 {
				t.Errorf("grants = %+v, want 2 and 300", got)
			}
			keys, err := c.FetchGrantKeys(t.Context(), 2)
			if err != nil {
				t.Fatal(err)
			}
			if len(keys) != 1 || keys[0].GrantID != 2 || keys[0].AgentAddr != agent.String() || keys[0].MaxPerTicket != 77 {
				t.Errorf("keys = %+v, want the agent's on 2", keys)
			}
		})
	}
	// A grant that closes during the listing hides none of the others.
	closing := ownerClient(t, &ownerAlgod{boxes: boxes, noValues: true, closing: string(GrantBoxKey(300))})
	if got, err := closing.FetchGrants(t.Context(), owner.String()); err != nil || len(got) != 1 || got[0].ID != 2 {
		t.Errorf("with 300 closing: %+v, %v; want 2 alone", got, err)
	}
	// The owner's own box in a layout it can't read is not skipped.
	short := ownerClient(t, &ownerAlgod{boxes: map[string][]byte{string(GrantBoxKey(9)): owner[:]}})
	if _, err := short.FetchGrants(t.Context(), owner.String()); err == nil || !strings.Contains(err.Error(), "too short") {
		t.Errorf("unreadable grant: %v", err)
	}
}
