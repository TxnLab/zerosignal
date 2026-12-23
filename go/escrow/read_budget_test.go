/*
 * Copyright (c) 2026. TxnLab Inc.
 * SPDX-License-Identifier: Apache-2.0
 */

package escrow

import (
	"bytes"
	"context"
	"encoding/base64"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/algorand/go-algorand-sdk/v2/client/v2/common/models"
	"github.com/algorand/go-algorand-sdk/v2/crypto"
	"github.com/algorand/go-algorand-sdk/v2/encoding/msgpack"
	"github.com/algorand/go-algorand-sdk/v2/transaction"
	"github.com/algorand/go-algorand-sdk/v2/types"

	protoalgod "github.com/TxnLab/zerosignal/go/algod"
)

// checkBoxRefs checks that tx names exactly these boxes, in order, then empty
// references up to total.
func checkBoxRefs(t *testing.T, what string, tx types.Transaction, total int, named ...[]byte) {
	t.Helper()
	got := tx.BoxReferences
	if len(got) != total {
		t.Fatalf("%s carries %d box references, want %d (%+v)", what, len(got), total, got)
	}
	for i, ref := range got {
		var want []byte
		if i < len(named) {
			want = named[i]
		}
		if ref.ForeignAppIdx != 0 || !bytes.Equal(ref.Name, want) {
			t.Errorf("%s: box reference %d = {%d, %q}, want {0, %q}", what, i, ref.ForeignAppIdx, ref.Name, want)
		}
	}
}

func TestWithReadBudget(t *testing.T) {
	box := func(names ...string) []types.AppBoxReference {
		var refs []types.AppBoxReference
		for _, n := range names {
			refs = append(refs, types.AppBoxReference{Name: []byte(n)})
		}
		return refs
	}
	for _, tc := range []struct {
		name  string
		refs  []types.AppBoxReference
		other int
		want  []string
	}{
		{"no box", nil, 0, []string{"", "", "", "", ""}},
		{"no box beside three references", nil, 3, []string{"", "", "", "", ""}},
		{"one box", box("a"), 1, []string{"a", "", "", "", ""}},
		{"three boxes beside four references: only one more fits", box("a", "b", "c"), 4, []string{"a", "b", "c", ""}},
		{"three boxes beside five references: none fits", box("a", "b", "c"), 5, []string{"a", "b", "c"}},
		{"already five", box("a", "b", "c", "d", "e"), 0, []string{"a", "b", "c", "d", "e"}},
		{"already more", box("a", "b", "c", "d", "e", "f"), 0, []string{"a", "b", "c", "d", "e", "f"}},
		{"more references than the AVM takes: left for algod to refuse", box("a"), 9, []string{"a"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := WithReadBudget(tc.refs, tc.other)
			if len(got) != len(tc.want) {
				t.Fatalf("got %d references, want %d (%+v)", len(got), len(tc.want), got)
			}
			for i, want := range tc.want {
				if got[i].AppID != 0 || string(got[i].Name) != want {
					t.Errorf("reference %d = %+v, want %q", i, got[i], want)
				}
			}
		})
	}
}

// Every escrow call must carry the box references a program larger than
// today's needs: algod refuses one whose group has too little read budget,
// simulated or sent, so a call left out breaks when the contract next grows.
func TestEscrowCallsCarryAReadBudget(t *testing.T) {
	const appID = uint64(1234)
	var simulated []types.Transaction
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/v2/transactions/params"):
			w.Header().Set("Content-Type", "application/json")
			gh := base64.StdEncoding.EncodeToString(make([]byte, 32))
			_, _ = io.WriteString(w, `{"consensus-version":"v30","fee":1000,"genesis-id":"dev-v1","genesis-hash":"`+gh+`","last-round":100,"min-fee":1000}`)
		case strings.HasSuffix(r.URL.Path, "/v2/transactions/simulate"):
			body, _ := io.ReadAll(r.Body)
			var req models.SimulateRequest
			if err := msgpack.Decode(body, &req); err != nil || len(req.TxnGroups) != 1 {
				t.Errorf("simulate request: %v", err)
			} else {
				for _, stx := range req.TxnGroups[0].Txns {
					simulated = append(simulated, stx.Txn)
				}
			}
			http.Error(w, `{"message":"stop here"}`, http.StatusBadRequest)
		case strings.HasSuffix(r.URL.Path, "/v2/transactions"):
			_, _ = io.Copy(io.Discard, r.Body)
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"txId":"FAKETXID"}`)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	ac, err := protoalgod.NewClient(srv.URL, "test-token")
	if err != nil {
		t.Fatal(err)
	}
	c, err := NewClient(appID, ac)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	acct := crypto.GenerateAccount()
	addr := acct.Address.String()
	c.TicketMbr = 115_300
	c.UsdcAssetID = 31566704
	c.Treasury = crypto.GenerateAccount().Address.String()
	owner := crypto.GenerateAccount().Address.String()

	// The fake refuses each simulate after recording it, so these reads
	// fail; the count below catches one that returned before simulating.
	_, _ = c.readMbrForTicket(ctx, addr)
	_, _ = c.ReadPayerDeposit(ctx, addr)
	_, _ = c.readFreeQuotaMbr(ctx, addr)
	_, _ = NextOperatorID(ctx, appID, ac, addr)
	_, _ = c.ReadFreeAllowance(ctx, addr, addr)
	if len(simulated) != 5 {
		t.Fatalf("simulated %d calls, want 5", len(simulated))
	}
	for i, tx := range simulated[:4] {
		checkBoxRefs(t, "simulated call "+string(rune('0'+i)), tx, 5)
	}
	checkBoxRefs(t, "freeTicketAllowance", simulated[4], 5, FreeQuotaBoxKey(acct.Address))

	id := make([]byte, 16)
	signer := transaction.BasicAccountTransactionSigner{Account: acct}
	escrowBoxes := [][]byte{TicketBoxKey(id), OperatorBoxKey(7), NodeBoxKey(7, 3)}
	settle := SettleArgs{
		TicketIDRaw: id, AmountCharged: 5, MaxPrice: 9, OutputUsageType: 1,
		PayerAddr: addr, OperatorOwnerAddr: owner, OperatorID: 7, NodeID: 3,
	}
	for _, tc := range []struct {
		name  string
		total int
		boxes [][]byte
		call  func() (CallResult, error)
	}{
		{"depositMbr", 5, nil, func() (CallResult, error) { return c.ComposeDepositMbr(ctx, 100_000, true, signer, addr) }},
		{"withdrawMbr", 5, nil, func() (CallResult, error) { return c.ComposeWithdrawMbr(ctx, 100_000, signer, addr) }},
		{"closeDeposit", 5, nil, func() (CallResult, error) { return c.ComposeCloseDeposit(ctx, signer, addr) }},
		{"updateNodeUrl", 5, [][]byte{OperatorBoxKey(7), NodeBoxKey(7, 3)}, func() (CallResult, error) {
			return c.ComposeUpdateNodeURL(ctx, UpdateNodeURLArgs{OperatorID: 7, NodeID: 3, BaseURL: "https://n.example"}, signer, addr)
		}},
		// Three accounts and USDC beside the boxes: 8 references in all.
		{"settle", 4, escrowBoxes, func() (CallResult, error) { return c.ComposeSettleStandalone(ctx, settle, signer, addr) }},
		{"settleLapsed", 4, escrowBoxes, func() (CallResult, error) {
			return c.ComposeSettleLapsed(ctx, SettleLapsedArgs{TicketIDRaw: id, OperatorID: 7, NodeID: 3, OperatorOwnerAddr: owner, PayerAddr: addr}, signer, addr)
		}},
		{"refundInactive", 5, escrowBoxes, func() (CallResult, error) {
			return c.ComposeRefundInactive(ctx, RefundInactiveArgs{TicketIDRaw: id, OperatorID: 7, NodeID: 3, PayerAddr: addr}, signer, addr)
		}},
		{"protest", 5, escrowBoxes, func() (CallResult, error) {
			return c.ComposeProtest(ctx, ProtestArgs{TicketIDRaw: id, ReceiptSig: make([]byte, 64), ReasonCode: 1, OperatorID: 7, NodeID: 3}, signer, addr)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res, err := tc.call()
			if err != nil {
				t.Fatal(err)
			}
			var stx types.SignedTxn
			if err := msgpack.Decode(res.SignedTxn, &stx); err != nil {
				t.Fatalf("decode: %v", err)
			}
			checkBoxRefs(t, tc.name, stx.Txn, tc.total, tc.boxes...)
			if n := len(stx.Txn.BoxReferences) + len(stx.Txn.Accounts) + len(stx.Txn.ForeignAssets) + len(stx.Txn.ForeignApps); n > 8 {
				t.Errorf("%d references in all, and the AVM takes 8", n)
			}
		})
	}

	// The co-signed settle has no padding: its two calls name three boxes
	// each, six references for the group.
	group, err := c.ComposeSettleGroup(ctx, settle, signer, addr)
	if err != nil {
		t.Fatal(err)
	}
	for i, stx := range group {
		checkBoxRefs(t, "settle group call "+string(rune('0'+i)), stx.Txn, 3, escrowBoxes...)
	}
}
