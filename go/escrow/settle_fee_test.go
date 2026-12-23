/*
 * Copyright (c) 2026. TxnLab Inc.
 * SPDX-License-Identifier: Apache-2.0
 */

package escrow

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/algorand/go-algorand-sdk/v2/crypto"
	"github.com/algorand/go-algorand-sdk/v2/transaction"

	protoalgod "github.com/TxnLab/zerosignal/go/algod"
)

// algodServingBoxes is newFakeAlgodForCompose with boxes to read.
func algodServingBoxes(t *testing.T, boxes map[string][]byte) protoalgod.Client {
	t.Helper()
	b64 := base64.StdEncoding.EncodeToString
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.HasSuffix(r.URL.Path, "/v2/transactions/params"):
			fmt.Fprintf(w, `{"consensus-version":"v42","fee":1000,"genesis-id":"dev-v1","genesis-hash":%q,"last-round":100,"min-fee":1000}`,
				b64(make([]byte, 32)))
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/v2/transactions"):
			fmt.Fprint(w, `{"txId":"FAKETXID"}`)
		case strings.HasSuffix(r.URL.Path, "/box"):
			name, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(r.URL.Query().Get("name"), "b64:"))
			value, ok := boxes[string(name)]
			if err != nil || !ok {
				http.NotFound(w, r)
				return
			}
			fmt.Fprintf(w, `{"name":%q,"value":%q,"round":100}`, b64(name), b64(value))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	c, err := protoalgod.NewClient(srv.URL, "test-token")
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// ringBoxes are the node 7/1 and operator 7 boxes, their revenue rings last
// written on the given days.
func ringBoxes(t *testing.T, nodeDay, operatorDay uint64) map[string][]byte {
	t.Helper()
	node, operator := make([]byte, nodeRecordSize), make([]byte, operatorRecordSize)
	binary.BigEndian.PutUint64(node[386:], nodeDay)
	binary.BigEndian.PutUint64(operator[161:], operatorDay)
	n, err := parseNodeRecord(7, 1, node)
	if err != nil || n.BucketsLastDay != nodeDay {
		t.Fatalf("node box fixture: %v, day %d, want %d", err, n.BucketsLastDay, nodeDay)
	}
	o, err := parseOperatorRecord(7, operator)
	if err != nil || o.BucketsLastDay != operatorDay {
		t.Fatalf("operator box fixture: %v, day %d, want %d", err, o.BucketsLastDay, operatorDay)
	}
	return map[string][]byte{
		string(NodeBoxKey(7, 1)):  node,
		string(OperatorBoxKey(7)): operator,
	}
}

// A settle sent alone reads both boxes and funds their rings' catch-up; a short
// fee reverts every retry. TS: "sizes the settle fee to what it disburses and to
// the revenue-ring catch-up" and "funds the revenue-ring catch-up".
func TestSoloSettleFeesFundTheRings(t *testing.T) {
	today := uint64(time.Now().Unix()) / SecondsPerDay
	caller := crypto.GenerateAccount()
	signer := transaction.BasicAccountTransactionSigner{Account: caller}
	other := crypto.GenerateAccount().Address.String()
	ticketID := []byte("ticket-id-16byte")

	compose := map[string]func(c *Client) (CallResult, error){
		// Three disbursements, the outer call and the base op-up come to 5.
		"settle": func(c *Client) (CallResult, error) {
			return c.ComposeSettleStandalone(context.Background(), SettleArgs{
				TicketIDRaw: ticketID, AmountCharged: 50_000, MaxPrice: 80_000, OutputUsageType: 1,
				PayerAddr: other, OperatorOwnerAddr: other, OperatorID: 7, NodeID: 1,
			}, signer, caller.Address.String())
		},
		// No ticket box to read, so it assumes the same three.
		"settleLapsed": func(c *Client) (CallResult, error) {
			return c.ComposeSettleLapsed(context.Background(), SettleLapsedArgs{
				TicketIDRaw: ticketID, OperatorID: 7, NodeID: 1, OperatorOwnerAddr: other, PayerAddr: other,
			}, signer, caller.Address.String())
		},
	}
	for name, call := range compose {
		for _, tc := range []struct {
			name           string
			nodeDay, opDay uint64
			wantMinFees    uint64
			omitBoxes      bool
		}{
			// A day ahead reads as today, and still does if midnight passes.
			{name: "both today", nodeDay: today + 1, opDay: today + 1, wantMinFees: 5},
			{name: "node 20 days idle: 760 opcodes", nodeDay: today - 20, opDay: today + 1, wantMinFees: 7},
			{name: "operator 20 days idle: 760 opcodes", nodeDay: today + 1, opDay: today - 20, wantMinFees: 7},
			{name: "both 20 days idle: 1520 opcodes", nodeDay: today - 20, opDay: today - 20, wantMinFees: 8},
			{name: "no box to read", omitBoxes: true, wantMinFees: 5},
		} {
			t.Run(name+"/"+tc.name, func(t *testing.T) {
				boxes := map[string][]byte{}
				if !tc.omitBoxes {
					boxes = ringBoxes(t, tc.nodeDay, tc.opDay)
				}
				c, err := NewClient(1234, algodServingBoxes(t, boxes))
				if err != nil {
					t.Fatal(err)
				}
				c.UsdcAssetID = 31566704
				c.Treasury = other
				res, err := call(c)
				if err != nil {
					t.Fatal(err)
				}
				if res.FeeMicroalgos != tc.wantMinFees*1000 {
					t.Errorf("fee = %d, want %d", res.FeeMicroalgos, tc.wantMinFees*1000)
				}
			})
		}
	}
}
