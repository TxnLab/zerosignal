/*
 * Copyright (c) 2026. TxnLab Inc.
 * SPDX-License-Identifier: Apache-2.0
 */

package zs

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/TxnLab/zerosignal/go/solana"
	"github.com/TxnLab/zerosignal/go/solana/rpc"
	"github.com/TxnLab/zerosignal/go/solana/zsescrow"
	"github.com/TxnLab/zerosignal/go/ticket"
	"github.com/TxnLab/zerosignal/go/wire"
)

// solanaAck is the payer's own ack transaction once sent.
type solanaAck struct {
	Sig string
	// FeeLamports is what the payer paid for it. A transaction that landed
	// and failed paid its fee too, so it is set beside that error.
	FeeLamports uint64
	// TxErr is the TransactionError a landed failure carries, whose custom
	// code tells a deadline the ack lost to apart from a refund it couldn't
	// route.
	TxErr json.RawMessage
}

// solanaAckSettle is AckSettle on a Solana ticket, through Algorand's decision
// (ackSettle). slot is the node's open_seq, or "" for none. The node's half is
// its settle_cooperative, which only it can submit, so the payer hands it the
// ack: its signature over the receipt's ack digest, as payment_settle. With no
// slot, or no relay to carry the ack, the payer sends its own ack transaction
// instead, as Algorand's standalone settle: over the node's claim it settles
// the ticket or freezes it, and on an open ticket it is the payer's first
// half. The ticket account read for the claim is the one that ack names.
func (h *OpenHandle) solanaAckSettle(ctx context.Context, receipt *ticket.UsageReceipt, slot string) (AckResult, error) {
	w := h.solana
	raw, err := decodeTicketID(h.TicketID)
	if err != nil {
		return AckResult{}, fmt.Errorf("wallet: ack-settle: decode ticket id: %w", err)
	}
	id := [16]byte(raw)
	opID, nodeID := h.Operator.ID, h.Operator.NodeID
	a := settleArgsOf(receipt)
	// As on Algorand: what follows a failed delivery runs on a budget of its
	// own.
	followCtx, cancelFollow := ctx, context.CancelFunc(func() {})
	defer func() { cancelFollow() }()
	var (
		tk     *zsescrow.Ticket
		readOK bool
	)
	read := func() (ClaimVerdict, error) {
		var err error
		if tk, err = w.readTicket(followCtx, opID, nodeID, id); err != nil {
			return ClaimUnreadable, err
		}
		readOK = true
		return judgeSolanaClaim(a, tk), nil
	}
	ack := func() (ackSubmission, error) {
		// An unreadable claim is acked anyway, as on Algorand, which needs the
		// account it couldn't read.
		if !readOK {
			if _, err := read(); err != nil {
				return ackSubmission{}, err
			}
		}
		r, err := w.sendAck(followCtx, tk, opID, nodeID, id, a)
		return ackSubmission{TxID: r.Sig, Fee: r.FeeLamports}, err
	}
	return ackSettle(slot != "", ackSettleDeps[uint64]{
		// The caller checked that it parses (checkSettleSlot).
		spec: func() (uint64, error) { return zsescrow.ParseOpenSeq(slot) },
		submitGroup: func(openSeq uint64) (_ ackSubmission, err error) {
			// With no route nothing was sent, so the standalone ack keeps the
			// caller's budget, as with no slot.
			defer func() {
				if err != nil && !errors.Is(err, errNoSettleAckRoute) {
					followCtx, cancelFollow = followUpCtx(ctx)
				}
			}()
			if h.deliverAck == nil {
				return ackSubmission{}, errNoSettleAckRoute
			}
			sig, err := zsescrow.SignReceiptAck(ctx, w.signer, w.payer, w.deployment, w.genesis, opID, nodeID, id, openSeq, receipt)
			if err != nil {
				return ackSubmission{}, err
			}
			h.solanaSettleBaseline(ctx)
			// The node submits its settle with the ack and pays its fee.
			return ackSubmission{}, h.deliverAck(ctx, wire.SettleAck{TicketID: h.TicketID, SettleGroup: sig})
		},
		claim:      read,
		standalone: ack,
		freeze:     ack,
		half:       ack,
		// The program always has resolve_frozen.
		freezes: true,
		log:     w.logger().With("operator_id", opID, "node_id", nodeID),
	})
}

// solanaSettleBaselineTimeout bounds the read before an ack goes to the node,
// which holds up the delivery. A var so a test can shorten it.
var solanaSettleBaselineTimeout = 2 * time.Second

// solanaSettleBaseline reads h's ticket account before its ack goes to the
// node, so the settle watch has seen it open even when the node's settle lands
// before the watch's first read. The node cannot settle cooperatively without
// the ack, so an account open now is one only an ending can close. A failed or
// slow read leaves the watch to see it itself.
func (h *OpenHandle) solanaSettleBaseline(ctx context.Context) {
	if !h.solana.slotReads() {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, solanaSettleBaselineTimeout)
	defer cancel()
	_, _ = h.solanaSettleOutcome(ctx)
}

// errNoSlotRead is an RPC client without the slot-aware account read, which
// the settle watch needs to trust an account's absence.
var errNoSlotRead = errors.New("solana wallet: rpc client has no slot-aware account read")

// solanaSettleOutcome is where the node's settle of a delivered ack stands,
// read off the ticket account, since the node builds that transaction and the
// payer never learns its signature. An account closed after the watch saw it
// open is landed: the settle closed it, or another ending did, and either way
// the row has nothing left to finish. One not seen yet is pending: the node
// serves on an open still confirming, which can land after the reply, so an
// account not there yet may be one about to open, and dropping its row then
// would leave nothing to refund it. There is no dropped: a settle that never
// lands leaves the account open, and the watch times out.
//
// Closed means missing as of a slot after the one the watch saw it at: each
// read asks for that slot as its minContextSlot, and an answer as of it or
// earlier is pending. A provider balances reads across nodes slots apart, so a
// node behind the one that showed the account can answer that it is missing.
func (h *OpenHandle) solanaSettleOutcome(ctx context.Context) (SettleOutcome, error) {
	id, err := solanaTicketID("settle outcome", h.TicketID)
	if err != nil {
		return SettlePending, err
	}
	seen := h.ticketSeenSlot.Load()
	t, slot, err := h.solana.readTicketAt(ctx, h.Operator.ID, h.Operator.NodeID, id, seen)
	switch {
	case err != nil:
		return SettlePending, err
	case t == nil && seen != 0 && slot > seen:
		return SettleLanded, nil
	case t != nil && t.Payer == h.solana.payer && slot > seen:
		h.ticketSeenSlot.Store(slot)
	}
	return SettlePending, nil
}

// readTicket reads the ticket account for id at the node, nil when there is
// none: never opened, or ended and closed. An account the program doesn't own
// is no ticket either, since only the program can write one at the address.
func (w *SolanaWallet) readTicket(ctx context.Context, operatorID, nodeID uint64, id [16]byte) (*zsescrow.Ticket, error) {
	acct, err := getAccount(ctx, w.rpc, w.ticketAddr(operatorID, nodeID, id))
	if err != nil {
		return nil, fmt.Errorf("solana wallet: read ticket: %w", err)
	}
	return w.ticketOf(acct)
}

// slotReads is whether the RPC client has the read readTicketAt makes.
func (w *SolanaWallet) slotReads() bool {
	_, ok := w.rpc.(rpc.AccountAtReader)
	return ok
}

// readTicketAt is readTicket from a node at minContextSlot or later (0 asks
// for none), with the slot the answer is as of. It reads at confirmed, as
// readTicket does: an open seen only at processed could be on a fork that is
// dropped, and its absence later would drop the row of an open still to land.
func (w *SolanaWallet) readTicketAt(ctx context.Context, operatorID, nodeID uint64, id [16]byte, minContextSlot uint64) (*zsescrow.Ticket, uint64, error) {
	r, ok := w.rpc.(rpc.AccountAtReader)
	if !ok {
		return nil, 0, errNoSlotRead
	}
	acct, slot, err := r.GetAccountInfoAt(ctx, w.ticketAddr(operatorID, nodeID, id), rentCommitment, minContextSlot)
	if errors.Is(err, rpc.ErrNotFound) {
		acct, err = nil, nil
	}
	if err != nil {
		return nil, 0, fmt.Errorf("solana wallet: read ticket: %w", err)
	}
	t, err := w.ticketOf(acct)
	return t, slot, err
}

func (w *SolanaWallet) ticketAddr(operatorID, nodeID uint64, id [16]byte) solana.PublicKey {
	return w.deployment.Ticket(w.deployment.Node(operatorID, nodeID), id)
}

// ticketOf decodes a ticket account read, nil for none.
func (w *SolanaWallet) ticketOf(acct *rpc.Account) (*zsescrow.Ticket, error) {
	if acct == nil || acct.Owner != w.deployment.Program {
		return nil, nil
	}
	t, err := zsescrow.DecodeTicket(acct.Data)
	if err != nil {
		return nil, fmt.Errorf("solana wallet: read ticket: %w", err)
	}
	return t, nil
}

// sendAck sends the payer's half at a on t, the ticket account for id at the
// node, and waits for it to confirm: Algorand's standalone settle. On a node's
// claim it settles the ticket when a matches and freezes it when not; on an
// open ticket it is the first half, which the node answers or
// refund_inactive refunds. What to send is the caller's decision; this only
// refuses a ticket that isn't the payer's before asking the signer, since the
// program refuses it.
func (w *SolanaWallet) sendAck(ctx context.Context, t *zsescrow.Ticket, operatorID, nodeID uint64, id [16]byte, a SettleArgs) (solanaAck, error) {
	e, err := w.ending(ctx, "ack", t, operatorID, nodeID, id)
	if err != nil {
		return solanaAck{}, err
	}
	return w.send(ctx, "ack", []solana.Instruction{w.deployment.Ack(e, solanaClaimFields(a))}, solanaSignatureFee)
}

// ending is the Ending of t, the ticket account for id at the node, for the
// payer to submit, with the treasury fallback a refund to the payer needs. It
// refuses a ticket that isn't the payer's, since the program refuses the
// payer's ack or protest there and a refund or lapse there is not this
// wallet's to pay for.
func (w *SolanaWallet) ending(ctx context.Context, what string, t *zsescrow.Ticket, operatorID, nodeID uint64, id [16]byte) (zsescrow.Ending, error) {
	if err := w.ownsTicket(what, t); err != nil {
		return zsescrow.Ending{}, err
	}
	e := zsescrow.Ending{
		Submitter:  w.payer,
		OperatorID: operatorID,
		NodeID:     nodeID,
		TicketID:   id,
		RentPayer:  t.RentPayer,
		Payer:      w.payer,
		Grant:      t.Grant(w.deployment),
	}
	if err := w.refundFallback(ctx, what, &e); err != nil {
		return zsescrow.Ending{}, err
	}
	return e, nil
}

func (w *SolanaWallet) ownsTicket(what string, t *zsescrow.Ticket) error {
	if t == nil {
		return fmt.Errorf("solana wallet: %s: no ticket account", what)
	}
	if t.Payer != w.payer {
		return fmt.Errorf("solana wallet: %s: the ticket's payer is %s, not this wallet's %s", what, t.Payer, w.payer)
	}
	return nil
}

// send signs ixs as the payer's own transaction, sends it and waits for it to
// confirm. fee is what the transaction costs the payer: it sets no priority
// fee, so it is the signature fee for each signature the runtime verifies, its
// own and any precompile's. A fee payer signs the same message beside the payer
// and pays instead, so it is then 0. A transaction that went out, or may have,
// and wasn't seen to confirm returns its signature beside the error, so a caller
// can look before it sends another; rpc.ErrExpired in the chain says it never
// can land. The wait ends by solanaEndingTimeout, since on a node whose height
// stands still nothing else would end it.
func (w *SolanaWallet) send(ctx context.Context, what string, ixs []solana.Instruction, fee uint64) (solanaAck, error) {
	if err := w.canPayFee(ctx); err != nil {
		return solanaAck{}, fmt.Errorf("solana wallet: %s: %w", what, err)
	}
	bh, err := w.rpc.GetLatestBlockhash(ctx, rentCommitment)
	if err != nil {
		return solanaAck{}, fmt.Errorf("solana wallet: %s: blockhash: %w", what, err)
	}
	pays := w.payer
	if w.feePayer != nil {
		pays, fee = w.feePayer.Key, 0
	}
	msg, err := solana.Compile(pays, bh.Hash, ixs, solana.Legacy)
	if err != nil {
		return solanaAck{}, fmt.Errorf("solana wallet: %s: %w", what, err)
	}
	tx := solana.NewTransaction(msg)
	if err := tx.SignWith(ctx, w.payer, w.signer); err != nil {
		return solanaAck{}, fmt.Errorf("solana wallet: %s: %w", what, err)
	}
	if w.feePayer != nil {
		if err := tx.SignWith(ctx, pays, w.feePayer.Signer); err != nil {
			return solanaAck{}, fmt.Errorf("solana wallet: %s: fee payer: %w", what, err)
		}
	}
	raw, err := tx.MarshalBinary()
	if err != nil {
		return solanaAck{}, fmt.Errorf("solana wallet: %s: %w", what, err)
	}
	ctx, cancel := context.WithTimeout(ctx, solanaEndingTimeout)
	defer cancel()
	// Preflight at the commitment the ticket was read at, which the RPC's
	// finalized default may not have reached.
	_, sent := w.rpc.SendTransaction(ctx, raw, rpc.SendOptions{PreflightCommitment: rentCommitment})
	if sent != nil && rpc.SendRefused(sent) {
		return solanaAck{}, fmt.Errorf("solana wallet: send %s: %w", what, sent)
	}
	// The first signature names a transaction, so one whose answer was lost
	// can still be looked for.
	sig := tx.Signatures[0]
	r, err := rpc.Confirm(ctx, w.rpc, sig, bh.LastValidBlockHeight, rentCommitment, w.confirm)
	if err != nil {
		if sent != nil {
			return solanaAck{Sig: sig.String()}, fmt.Errorf("solana wallet: %s %s may have been sent: %w; looking for it: %w", what, sig, sent, err)
		}
		return solanaAck{Sig: sig.String()}, fmt.Errorf("solana wallet: %s %s: %w", what, sig, err)
	}
	res := solanaAck{Sig: sig.String(), FeeLamports: fee}
	if r.Err != nil {
		res.TxErr = r.Err
		return res, fmt.Errorf("solana wallet: %s %s failed: %s %s", what, sig, rpc.TxErrName(r.Err), r.Err)
	}
	return res, nil
}

// refundFallback passes the treasury's USDC account, writable, when the token
// account a refund goes to (the payer's, or that of the grant that paid) can't
// take one, so the refund is forfeited to it as Algorand's payOrForfeit
// forfeits it. Otherwise the ending leaves it out: a write lock on the one
// protocol-wide account would put every settle in one lane. The treasury comes
// from the Config, which set_config can change.
func (w *SolanaWallet) refundFallback(ctx context.Context, what string, e *zsescrow.Ending) error {
	owner, usdc := w.payer, w.payerUSDC
	if !e.Grant.IsZero() {
		owner, usdc = e.Grant, w.deployment.TokenAccount(e.Grant)
	}
	acct, err := getAccount(ctx, w.rpc, usdc)
	if err != nil {
		return fmt.Errorf("solana wallet: %s: read the token account the refund goes to: %w", what, err)
	}
	if canReceiveRefund(acct, w.deployment.Mint, owner) {
		return nil
	}
	cfg, err := getAccount(ctx, w.rpc, w.deployment.Config())
	if err != nil {
		return fmt.Errorf("solana wallet: %s: read config: %w", what, err)
	}
	if cfg == nil || cfg.Owner != w.deployment.Program {
		return fmt.Errorf("solana wallet: %s: program %s has no Config", what, w.deployment.Program)
	}
	c, err := zsescrow.DecodeConfig(cfg.Data)
	if err != nil {
		return fmt.Errorf("solana wallet: %s: %w", what, err)
	}
	e.Treasury, e.Fallback = c.Treasury, zsescrow.FallbackWritable
	return nil
}

// canReceiveRefund is the program's can_receive: a token account of mint,
// owned by owner and not frozen, which the token program owns.
func canReceiveRefund(acct *rpc.Account, mint, owner solana.PublicKey) bool {
	if acct == nil || acct.Owner != solana.TokenProgramID {
		return false
	}
	t, err := zsescrow.DecodeTokenAccount(acct.Data)
	return err == nil && t.Mint == mint && t.Owner == owner && t.State == zsescrow.TokenInitialized
}
