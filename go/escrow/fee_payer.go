/*
 * Copyright (c) 2026. TxnLab Inc.
 * SPDX-License-Identifier: Apache-2.0
 */

package escrow

import (
	"fmt"

	"github.com/algorand/go-algorand-sdk/v2/transaction"
	"github.com/algorand/go-algorand-sdk/v2/types"
)

// FeePayer is an account that pays the network fee of another account's call,
// such as one a spending grant's agent sends while holding nothing. Its payment
// of 0 to itself joins the call's group and carries the fee of the whole group.
// Signer is handed the whole group and signs only that payment, so one that
// lives elsewhere can check what it is paying for.
type FeePayer struct {
	Addr   string
	Signer transaction.TransactionSigner
}

// payment is the FeePayer's transaction in a group that costs fee.
func (p *FeePayer) payment(sp types.SuggestedParams, fee uint64) (transaction.TransactionWithSigner, error) {
	if p.Signer == nil {
		return transaction.TransactionWithSigner{}, fmt.Errorf("escrow: fee payer %q has no signer", p.Addr)
	}
	sp.FlatFee, sp.Fee = true, types.MicroAlgos(fee)
	txn, err := transaction.MakePaymentTxn(p.Addr, p.Addr, 0, nil, "", sp)
	if err != nil {
		return transaction.TransactionWithSigner{}, fmt.Errorf("escrow: fee payer's payment: %w", err)
	}
	return transaction.TransactionWithSigner{Txn: txn, Signer: p.Signer}, nil
}
