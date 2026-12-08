/*
 * Copyright (c) 2026. TxnLab Inc.
 * SPDX-License-Identifier: Apache-2.0
 */

package escrow

import (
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

func TestWithReadBudget(t *testing.T) {
	if got := WithReadBudget(nil); len(got) != 1 || got[0].AppID != 0 || len(got[0].Name) != 0 {
		t.Errorf("WithReadBudget(nil) = %+v, want one empty reference", got)
	}
	named := []types.AppBoxReference{{Name: []byte("t:x")}}
	if got := WithReadBudget(named); len(got) != 1 || string(got[0].Name) != "t:x" {
		t.Errorf("WithReadBudget(named) = %+v, want it unchanged", got)
	}
}

// Every escrow call that names no box of its own must still carry a box
// reference: the escrow's programs exceed 8,192 bytes, and algod refuses a
// group that reaches it with no read budget, simulated or sent.
func TestCallsWithoutBoxesCarryAReadBudget(t *testing.T) {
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

	// The fake refuses each simulate after recording it, so these reads
	// fail; the count below catches one that returned before simulating.
	_, _ = c.readMbrForTicket(ctx, addr)
	_, _ = c.ReadPayerDeposit(ctx, addr)
	_, _ = c.readFreeQuotaMbr(ctx, addr)
	_, _ = NextOperatorID(ctx, appID, ac, addr)
	if len(simulated) != 4 {
		t.Fatalf("simulated %d calls, want 4", len(simulated))
	}
	budgetRef := func(tx types.Transaction) bool {
		return len(tx.BoxReferences) == 1 && tx.BoxReferences[0].ForeignAppIdx == 0 && len(tx.BoxReferences[0].Name) == 0
	}
	for i, tx := range simulated {
		if !budgetRef(tx) {
			t.Errorf("simulated call %d carries %+v, want one empty box reference", i, tx.BoxReferences)
		}
	}

	signer := transaction.BasicAccountTransactionSigner{Account: acct}
	deposit, err := c.ComposeDepositMbr(ctx, 100_000, true, signer, addr)
	if err != nil {
		t.Fatalf("ComposeDepositMbr: %v", err)
	}
	withdraw, err := c.ComposeWithdrawMbr(ctx, 100_000, signer, addr)
	if err != nil {
		t.Fatalf("ComposeWithdrawMbr: %v", err)
	}
	closeOut, err := c.ComposeCloseDeposit(ctx, signer, addr)
	if err != nil {
		t.Fatalf("ComposeCloseDeposit: %v", err)
	}
	for name, res := range map[string]CallResult{"depositMbr": deposit, "withdrawMbr": withdraw, "closeDeposit": closeOut} {
		var stx types.SignedTxn
		if err := msgpack.Decode(res.SignedTxn, &stx); err != nil {
			t.Fatalf("%s: decode: %v", name, err)
		}
		if !budgetRef(stx.Txn) {
			t.Errorf("%s carries %+v, want one empty box reference", name, stx.Txn.BoxReferences)
		}
	}
}
