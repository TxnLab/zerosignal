/*
 * Copyright (c) 2026. TxnLab Inc.
 * SPDX-License-Identifier: Apache-2.0
 */

package escrow

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/algorand/go-algorand-sdk/v2/crypto"
	"github.com/algorand/go-algorand-sdk/v2/encoding/msgpack"
	"github.com/algorand/go-algorand-sdk/v2/transaction"
	"github.com/algorand/go-algorand-sdk/v2/types"
)

// recordingSigner keeps what it was asked to sign.
type recordingSigner struct {
	transaction.TransactionSigner
	group   []types.Transaction
	indexes []int
	err     error
}

func (s *recordingSigner) SignTransactions(group []types.Transaction, indexes []int) ([][]byte, error) {
	s.group, s.indexes = group, indexes
	if s.err != nil {
		return nil, s.err
	}
	return s.TransactionSigner.SignTransactions(group, indexes)
}

func (s *recordingSigner) Equals(other transaction.TransactionSigner) bool {
	return other == transaction.TransactionSigner(s)
}

// A fee payer adds its payment of nothing to itself after the caller's call,
// carrying the fee the caller would have paid and one more for the payment, so
// a caller holding no ALGO at all can send any of the four.
func TestFeePayer_PaysForTheCallersCall(t *testing.T) {
	agent, sponsor := crypto.GenerateAccount(), crypto.GenerateAccount()
	agentAddr, owner := agent.Address.String(), crypto.GenerateAccount().Address.String()
	id := []byte("ticket-id-16byte")
	ctx := context.Background()
	signer := transaction.BasicAccountTransactionSigner{Account: agent}
	for _, tc := range []struct {
		name string
		call func(c *Client, p *FeePayer) (CallResult, error)
	}{
		{"settle", func(c *Client, p *FeePayer) (CallResult, error) {
			return c.ComposeSettleStandalone(ctx, SettleArgs{
				TicketIDRaw: id, AmountCharged: 50_000, MaxPrice: 80_000, OutputUsageType: 1,
				PayerAddr: agentAddr, OperatorOwnerAddr: owner, OperatorID: 7, NodeID: 1, GrantID: testGrantID, FeePayer: p,
			}, signer, agentAddr)
		}},
		{"protest", func(c *Client, p *FeePayer) (CallResult, error) {
			return c.ComposeProtest(ctx, ProtestArgs{
				TicketIDRaw: id, AmountCharged: 50_000, ReceiptSig: make([]byte, 64), ReasonCode: ProtestReasonBodyHash,
				OperatorID: 7, NodeID: 1, FeePayer: p,
			}, signer, agentAddr)
		}},
		{"settleLapsed", func(c *Client, p *FeePayer) (CallResult, error) {
			return c.ComposeSettleLapsed(ctx, SettleLapsedArgs{
				TicketIDRaw: id, OperatorID: 7, NodeID: 1, OperatorOwnerAddr: owner, PayerAddr: agentAddr, GrantID: testGrantID, FeePayer: p,
			}, signer, agentAddr)
		}},
		{"refundInactive, a grant's", func(c *Client, p *FeePayer) (CallResult, error) {
			return c.ComposeRefundInactive(ctx, RefundInactiveArgs{
				TicketIDRaw: id, OperatorID: 7, NodeID: 1, PayerAddr: agentAddr, GrantID: testGrantID, FeePayer: p,
			}, signer, agentAddr)
		}},
		{"refundInactive, a wallet's", func(c *Client, p *FeePayer) (CallResult, error) {
			return c.ComposeRefundInactive(ctx, RefundInactiveArgs{
				TicketIDRaw: id, OperatorID: 7, NodeID: 1, PayerAddr: agentAddr, FeePayer: p,
			}, signer, agentAddr)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			alone, err := tc.call(grantClient(t, nil), nil)
			if err != nil {
				t.Fatal(err)
			}
			rec := &recordingSigner{TransactionSigner: transaction.BasicAccountTransactionSigner{Account: sponsor}}
			payer := &FeePayer{Addr: sponsor.Address.String(), Signer: rec}
			res, err := tc.call(grantClient(t, nil), payer)
			if err != nil {
				t.Fatal(err)
			}
			if len(rec.group) != 2 || len(rec.indexes) != 1 || rec.indexes[0] != 1 {
				t.Fatalf("the fee payer was asked to sign %v of %d transactions, want only the second of 2", rec.indexes, len(rec.group))
			}
			call, pay := rec.group[0], rec.group[1]
			wantFee := alone.FeeMicroalgos + 1000
			if call.Sender != agent.Address || call.Type != types.ApplicationCallTx || call.Fee != 0 {
				t.Errorf("first transaction: %s from %s at fee %d, want the agent's call at 0", call.Type, call.Sender, call.Fee)
			}
			if pay.Type != types.PaymentTx || pay.Sender != sponsor.Address || pay.Receiver != sponsor.Address || pay.Amount != 0 ||
				pay.CloseRemainderTo != (types.Address{}) || pay.RekeyTo != (types.Address{}) || uint64(pay.Fee) != wantFee {
				t.Errorf("the fee payer's transaction = %+v, want 0 to itself at fee %d", pay, wantFee)
			}
			if call.Group == (types.Digest{}) || call.Group != pay.Group {
				t.Error("the two transactions are not one group")
			}
			if res.FeeMicroalgos != wantFee || res.PayerFeeMicroalgos != 0 {
				t.Errorf("fees: total %d, payer %d; want %d and 0", res.FeeMicroalgos, res.PayerFeeMicroalgos, wantFee)
			}
			var stx types.SignedTxn
			if err := msgpack.Decode(res.SignedTxn, &stx); err != nil {
				t.Fatal(err)
			}
			if res.TxID != crypto.GetTxID(call) || crypto.GetTxID(stx.Txn) != res.TxID || stx.Sig == (types.Signature{}) {
				t.Errorf("the result is transaction %s, want the agent's signed call", res.TxID)
			}
		})
	}
}

// A fee payer that won't sign leaves the call unsent, and one that can't is
// refused by name.
func TestFeePayer_Refusals(t *testing.T) {
	agent, sponsor := crypto.GenerateAccount(), crypto.GenerateAccount()
	refund := func(p *FeePayer) error {
		_, err := grantClient(t, nil).ComposeRefundInactive(context.Background(), RefundInactiveArgs{
			TicketIDRaw: []byte("ticket-id-16byte"), OperatorID: 7, NodeID: 1, PayerAddr: agent.Address.String(), GrantID: testGrantID, FeePayer: p,
		}, transaction.BasicAccountTransactionSigner{Account: agent}, agent.Address.String())
		return err
	}
	refused := errors.New("over budget")
	if err := refund(&FeePayer{Addr: sponsor.Address.String(), Signer: &recordingSigner{err: refused}}); !errors.Is(err, refused) {
		t.Errorf("err = %v, want the fee payer's own refusal", err)
	}
	if err := refund(&FeePayer{Addr: sponsor.Address.String()}); err == nil || !strings.Contains(err.Error(), "no signer") {
		t.Errorf("err = %v, want a refusal of a fee payer with no signer", err)
	}
	if err := refund(&FeePayer{Addr: "nobody", Signer: &recordingSigner{}}); err == nil || !strings.Contains(err.Error(), "fee payer's payment") {
		t.Errorf("err = %v, want a refusal of a fee payer with no address", err)
	}
}
