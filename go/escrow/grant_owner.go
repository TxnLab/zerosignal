/*
 * Copyright (c) 2026. TxnLab Inc.
 * SPDX-License-Identifier: Apache-2.0
 */

package escrow

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/algorand/go-algorand-sdk/v2/abi"
	"github.com/algorand/go-algorand-sdk/v2/crypto"
	"github.com/algorand/go-algorand-sdk/v2/transaction"
	"github.com/algorand/go-algorand-sdk/v2/types"

	protoalgod "github.com/TxnLab/zerosignal/go/algod"
	"github.com/TxnLab/zerosignal/go/grant"
)

// A grant owner's calls (SPEC.md § 3a "The owner's calls"). Their signatures
// are written out for the reason OpenFromGrantSignature is. Each call waits for
// its transaction to confirm, since an owner makes them in sequence and the
// next one reads what the last wrote.

var (
	createGrantMethod    = mustMethod("createGrant(pay,axfer,uint64,uint64,uint64[8])uint64")
	fundGrantMethod      = mustMethod("fundGrant(uint64,pay,axfer)void")
	updateGrantMethod    = mustMethod("updateGrant(uint64,uint64,uint64,uint64[8])void")
	withdrawGrantMethod  = mustMethod("withdrawGrant(uint64,uint64,uint64)void")
	revokeGrantMethod    = mustMethod("revokeGrant(uint64)void")
	closeGrantMethod     = mustMethod("closeGrant(uint64)void")
	addGrantKeyMethod    = mustMethod("addGrantKey(uint64,address,pay,uint64,uint64,uint64,uint64,uint64)void")
	updateGrantKeyMethod = mustMethod("updateGrantKey(uint64,address,uint64,uint64,uint64,uint64,uint64)void")
	revokeGrantKeyMethod = mustMethod("revokeGrantKey(uint64,address)void")
	deleteGrantKeyMethod = mustMethod("deleteGrantKey(uint64,address)void")
)

const (
	boxMbrBase    = 2_500
	boxMbrPerByte = 400
	// GrantMbr and GrantKeyMbr are the µALGO a grant's box and a key's lock
	// up, which closing the grant and deleting the key return.
	GrantMbr    = boxMbrBase + boxMbrPerByte*(10+grantRecordSize)
	GrantKeyMbr = boxMbrBase + boxMbrPerByte*(42+grantKeyRecordSize)
	// nextGrantIDKeyB64 is base64("ngid"), the global the next grant's id is
	// in, absent until the first.
	nextGrantIDKeyB64 = "bmdpZA=="
	// ownerCallRounds is how long an owner's call is valid and waited for, so
	// one that hasn't confirmed by then never will.
	ownerCallRounds = 20
)

// ErrNoGrants is an owner's call on an escrow app deployed before spending
// grants.
var ErrNoGrants = errors.New("escrow: the deployed app has no spending grants")

// algoIn and usdcIn are ABI transaction arguments of an owner's call: a payment
// of µALGO, or of micro-USDC, from the owner to the app.
type (
	algoIn uint64
	usdcIn uint64
)

// CreateGrant creates a grant holding usdc and a ticket-storage deposit of
// deposit µALGO, and returns its id. The owner also pays GrantMbr.
//
// The app numbers grants from a counter, and a call can touch only the box it
// names, so a create that another one beat to its number reverts whole; that is
// tried again on the next number, once it is known to have been refused
// (refusedByAlgod): this owner's own create moves the counter too, so after a
// lost answer a moved counter can mean the grant was made.
func (c *Client) CreateGrant(ctx context.Context, t grant.Terms, usdc, deposit uint64, signer transaction.TransactionSigner, owner string) (id uint64, txid string, err error) {
	for range 3 {
		if id, err = c.nextGrantID(ctx); err != nil {
			return 0, "", err
		}
		txid, err = c.sendOwnerCall(ctx, ownerCall{
			method: createGrantMethod, boxes: boxRefs(GrantBoxKey(id)),
			args: []any{algoIn(GrantMbr + deposit), usdcIn(usdc), t.ExpiresAt, t.DailyLimit, t.Operators[:]},
		}, signer, owner)
		if err == nil {
			return id, txid, nil
		}
		if _, refused := errors.AsType[*refusedCallError](err); !refused {
			break
		}
		if next, rerr := c.nextGrantID(ctx); rerr != nil || next == id {
			break
		}
	}
	return 0, txid, err
}

// FundGrant adds usdc to the grant's balance and deposit µALGO to its ticket
// storage. Anyone may, so owner is whoever pays.
func (c *Client) FundGrant(ctx context.Context, id, usdc, deposit uint64, signer transaction.TransactionSigner, owner string) (string, error) {
	return c.sendOwnerCall(ctx, ownerCall{
		method: fundGrantMethod, boxes: boxRefs(GrantBoxKey(id)),
		args: []any{id, algoIn(deposit), usdcIn(usdc)},
	}, signer, owner)
}

// UpdateGrant changes an active grant's terms.
func (c *Client) UpdateGrant(ctx context.Context, id uint64, t grant.Terms, signer transaction.TransactionSigner, owner string) (string, error) {
	return c.sendOwnerCall(ctx, ownerCall{
		method: updateGrantMethod, boxes: boxRefs(GrantBoxKey(id)),
		args: []any{id, t.ExpiresAt, t.DailyLimit, t.Operators[:]},
	}, signer, owner)
}

// WithdrawGrant sends the owner usdc from the grant's balance and deposit µALGO
// of ticket storage no open ticket holds, whatever the grant's status.
func (c *Client) WithdrawGrant(ctx context.Context, id, usdc, deposit uint64, signer transaction.TransactionSigner, owner string) (string, error) {
	return c.sendOwnerCall(ctx, ownerCall{
		method: withdrawGrantMethod, boxes: boxRefs(GrantBoxKey(id)),
		args: []any{id, usdc, deposit}, assets: filterNonZero(c.UsdcAssetID), inners: 2,
	}, signer, owner)
}

// RevokeGrant stops new tickets from the grant for good. It moves no money.
func (c *Client) RevokeGrant(ctx context.Context, id uint64, signer transaction.TransactionSigner, owner string) (string, error) {
	return c.sendOwnerCall(ctx, ownerCall{
		method: revokeGrantMethod, boxes: boxRefs(GrantBoxKey(id)), args: []any{id},
	}, signer, owner)
}

// CloseGrant deletes a grant with no open tickets and the keys of agents, which
// must be all it has, and sends the owner everything they hold. It is one group,
// so a refused close leaves every key as it was. A group has room for 15 keys.
func (c *Client) CloseGrant(ctx context.Context, id uint64, agents []types.Address, signer transaction.TransactionSigner, owner string) (string, error) {
	calls := make([]ownerCall, 0, len(agents)+1)
	for _, agent := range agents {
		calls = append(calls, deleteGrantKeyCall(id, agent))
	}
	return c.sendOwnerCalls(ctx, append(calls, ownerCall{
		method: closeGrantMethod, boxes: boxRefs(GrantBoxKey(id)),
		args: []any{id}, assets: filterNonZero(c.UsdcAssetID), inners: 2,
	}), signer, owner)
}

// AddGrantKey lets agent spend from the grant within l. The owner pays
// GrantKeyMbr, which DeleteGrantKey returns.
func (c *Client) AddGrantKey(ctx context.Context, id uint64, agent types.Address, l grant.Limits, signer transaction.TransactionSigner, owner string) (string, error) {
	return c.sendOwnerCall(ctx, ownerCall{
		method: addGrantKeyMethod, boxes: boxRefs(GrantBoxKey(id), GrantKeyBoxKey(id, agent)),
		args: []any{id, agent, algoIn(GrantKeyMbr), l.ExpiresAt, l.MaxPerTicket, l.DailyLimit, l.TotalLimit, l.MaxOpenTickets},
	}, signer, owner)
}

// UpdateGrantKey changes an active key's limits. What it has spent still
// counts.
func (c *Client) UpdateGrantKey(ctx context.Context, id uint64, agent types.Address, l grant.Limits, signer transaction.TransactionSigner, owner string) (string, error) {
	return c.sendOwnerCall(ctx, ownerCall{
		method: updateGrantKeyMethod, boxes: boxRefs(GrantBoxKey(id), GrantKeyBoxKey(id, agent)),
		args: []any{id, agent, l.ExpiresAt, l.MaxPerTicket, l.DailyLimit, l.TotalLimit, l.MaxOpenTickets},
	}, signer, owner)
}

// RevokeGrantKey stops a key opening tickets. sender is the grant's owner or
// the agent, so an agent that knows its key leaked can cut itself off.
func (c *Client) RevokeGrantKey(ctx context.Context, id uint64, agent types.Address, signer transaction.TransactionSigner, sender string) (string, error) {
	return c.sendOwnerCall(ctx, ownerCall{
		method: revokeGrantKeyMethod, boxes: boxRefs(GrantBoxKey(id), GrantKeyBoxKey(id, agent)), args: []any{id, agent},
	}, signer, sender)
}

// DeleteGrantKey removes a key with no open tickets, in any status.
func (c *Client) DeleteGrantKey(ctx context.Context, id uint64, agent types.Address, signer transaction.TransactionSigner, owner string) (string, error) {
	return c.sendOwnerCall(ctx, deleteGrantKeyCall(id, agent), signer, owner)
}

func deleteGrantKeyCall(id uint64, agent types.Address) ownerCall {
	return ownerCall{
		method: deleteGrantKeyMethod, boxes: boxRefs(GrantBoxKey(id), GrantKeyBoxKey(id, agent)), args: []any{id, agent}, inners: 1,
	}
}

type ownerCall struct {
	method abi.Method
	args   []any
	boxes  []types.AppBoxReference
	assets []uint64
	inners uint64 // transactions the app sends, whose fees this call covers
}

// refusedCallError is a call algod refused, so nothing of it is on chain or will
// be.
type refusedCallError struct{ err error }

// ErrGrantHasTickets is a grant's close, or a key's deletion, while a ticket it
// opened is live. The contract's refusal wraps it too, since a ticket can open
// after the owner's read, and a fresh read may not show it yet.
var ErrGrantHasTickets = errors.New("escrow: tickets are still open")

// The asserts behind that refusal. They aren't among the Assert constants, which
// every known program must raise: the first to have grants is newer.
var assertsOpenTickets = []string{"grant has open tickets", "key has open tickets"}

func (e *refusedCallError) Error() string { return e.err.Error() }
func (e *refusedCallError) Unwrap() error { return e.err }

// refusedByAlgod is whether a failed submit was refused on every attempt, so the
// group isn't on chain and won't be. A gateway's 502, a reset or a deadline can
// have lost the answer to one that landed, and what the transport's next send is
// told doesn't settle it: algod can refuse that one for its last valid round,
// its fee or a full pool before it looks for a duplicate, and another node
// behind the same endpoint may not have the group to find. A refusal that names
// a duplicate says that algod has it.
func refusedByAlgod(err error, attempts *protoalgod.Attempts) bool {
	return attempts.Refused() && !strings.Contains(err.Error(), "already in ledger")
}

func (c *Client) sendOwnerCall(ctx context.Context, call ownerCall, signer transaction.TransactionSigner, owner string) (string, error) {
	return c.sendOwnerCalls(ctx, []ownerCall{call}, signer, owner)
}

// sendOwnerCalls sends calls from owner in one group and waits for it to
// confirm. The last call names the group, in its id and in an error, and each
// pays its own fees and its payments'. A group that went out, or may have, and
// wasn't seen to confirm returns its id beside the error, for the caller to look
// up.
func (c *Client) sendOwnerCalls(ctx context.Context, calls []ownerCall, signer transaction.TransactionSigner, owner string) (string, error) {
	name := calls[len(calls)-1].method.Name
	if !c.HasGrants {
		return "", ErrNoGrants
	}
	sender, err := types.DecodeAddress(owner)
	if err != nil {
		return "", fmt.Errorf("escrow: %s sender: %w", name, err)
	}
	sp, err := c.Algod.SuggestedParams(ctx)
	if err != nil {
		return "", fmt.Errorf("escrow: suggested params: %w", err)
	}
	sp.FlatFee, sp.Fee = true, 0
	sp.LastRoundValid = sp.FirstRoundValid + ownerCallRounds
	atc := transaction.AtomicTransactionComposer{}
	for _, call := range calls {
		args := slices.Clone(call.args)
		size := uint64(1)
		for i, a := range args {
			var txn types.Transaction
			switch amount := a.(type) {
			case algoIn:
				txn, err = transaction.MakePaymentTxn(owner, c.AppAddr.String(), uint64(amount), nil, "", sp)
			case usdcIn:
				txn, err = transaction.MakeAssetTransferTxn(owner, c.AppAddr.String(), uint64(amount), nil, sp, "", c.UsdcAssetID)
			default:
				continue
			}
			if err != nil {
				return "", fmt.Errorf("escrow: %s payment: %w", name, err)
			}
			args[i] = transaction.TransactionWithSigner{Txn: txn, Signer: signer}
			size++
		}
		paying := sp
		paying.Fee = types.MicroAlgos(sp.MinFee * (size + call.inners))
		if err := atc.AddMethodCall(transaction.AddMethodCallParams{
			AppID: c.AppID, Method: call.method, Sender: sender, SuggestedParams: paying, OnComplete: types.NoOpOC,
			Signer: signer, MethodArgs: args, ForeignAssets: call.assets,
			BoxReferences: WithReadBudget(call.boxes, len(call.assets)),
		}); err != nil {
			return "", fmt.Errorf("escrow: build %s: %w", name, err)
		}
	}
	group, err := atc.BuildGroup()
	if err != nil {
		return "", fmt.Errorf("escrow: build %s: %w", name, err)
	}
	if _, err := atc.GatherSignatures(); err != nil {
		return "", fmt.Errorf("escrow: sign %s: %w", name, err)
	}
	// Taken from the group itself, since an answer that is lost names none.
	txid := crypto.GetTxID(group[len(group)-1].Txn)
	sendCtx, attempts := protoalgod.WithAttempts(ctx)
	_, sent := atc.Submit(c.Algod.SDKClient(), sendCtx)
	if sent != nil && refusedByAlgod(sent, attempts) {
		err := c.submitError(ctx, name, sent)
		if revert, ok := errors.AsType[*ApprovalError](err); ok && slices.Contains(assertsOpenTickets, revert.Message) {
			err = fmt.Errorf("%w: %w", ErrGrantHasTickets, err)
		}
		return "", &refusedCallError{err}
	}
	if _, err := c.confirmOwnerCall(ctx, name, txid); err != nil {
		if sent != nil {
			err = fmt.Errorf("escrow: %s %s may have been sent, and wasn't seen to confirm: %w", name, txid, sent)
		}
		return txid, err
	}
	return txid, nil
}

func (c *Client) confirmOwnerCall(ctx context.Context, name, txid string) (string, error) {
	if _, err := transaction.WaitForConfirmation(c.Algod.SDKClient(), txid, ownerCallRounds, ctx); err != nil {
		return txid, fmt.Errorf("escrow: %s %s was sent and not confirmed: %w", name, txid, err)
	}
	return txid, nil
}

// EndGrantTicket ends a grant's ticket for sender, who may be anyone, and waits
// for it to confirm, unlike the payer's endings: an owner closes the grant next.
// lapse pays the operator's claim (settleLapsed); without it the ticket is
// refunded (refundInactive). What the box allows is the caller's to know.
func (c *Client) EndGrantTicket(ctx context.Context, b *TicketBox, lapse bool, signer transaction.TransactionSigner, sender string) (string, error) {
	r := &b.Record
	var res CallResult
	var err error
	name := "refundInactive"
	if lapse {
		name = "settleLapsed"
		res, err = c.ComposeSettleLapsed(ctx, SettleLapsedArgs{
			TicketIDRaw: b.IDRaw, OperatorID: r.OperatorID, NodeID: r.NodeID,
			OperatorOwnerAddr: r.OperatorOwnerAddr, PayerAddr: r.PayerAddr, GrantID: r.GrantID,
		}, signer, sender)
	} else {
		res, err = c.ComposeRefundInactive(ctx, RefundInactiveArgs{
			TicketIDRaw: b.IDRaw, OperatorID: r.OperatorID, NodeID: r.NodeID, PayerAddr: r.PayerAddr, GrantID: r.GrantID,
		}, signer, sender)
	}
	if err != nil {
		return "", err
	}
	return c.confirmOwnerCall(ctx, name, res.TxID)
}

func (c *Client) nextGrantID(ctx context.Context) (uint64, error) {
	app, err := c.Algod.SDKClient().GetApplicationByID(c.AppID).Do(ctx)
	if err != nil {
		return 0, fmt.Errorf("escrow: get application %d: %w", c.AppID, err)
	}
	for _, kv := range app.Params.GlobalState {
		if kv.Key == nextGrantIDKeyB64 {
			return kv.Value.Uint, nil
		}
	}
	return 1, nil
}

// FetchGrants returns every grant owner holds, by id. An app keeps no index by
// owner, so this reads every grant there is.
func (c *Client) FetchGrants(ctx context.Context, owner string) ([]GrantRecord, error) {
	addr, err := types.DecodeAddress(owner)
	if err != nil {
		return nil, fmt.Errorf("escrow: decode grant owner: %w", err)
	}
	boxes, err := c.listBoxes(ctx, grantBoxPrefix)
	if err != nil {
		return nil, fmt.Errorf("escrow: list grants: %w", err)
	}
	var out []GrantRecord
	for _, b := range boxes {
		// The owner leads the record, so another's box this build can't
		// parse hides nothing of owner's.
		if len(b.Name) != len(grantBoxPrefix)+8 || !bytes.HasPrefix(b.Value, addr[:]) {
			continue
		}
		g, err := parseGrantRecord(binary.BigEndian.Uint64(b.Name[len(grantBoxPrefix):]), b.Value)
		if err != nil {
			return nil, fmt.Errorf("escrow: %w", err)
		}
		out = append(out, *g)
	}
	return out, nil
}

// FetchGrantKeys returns every agent key on a grant, by the agent's public key.
func (c *Client) FetchGrantKeys(ctx context.Context, id uint64) ([]GrantKeyRecord, error) {
	prefix := GrantKeyBoxPrefixForGrant(id)
	boxes, err := c.listBoxes(ctx, prefix)
	if err != nil {
		return nil, fmt.Errorf("escrow: list the keys of grant %d: %w", id, err)
	}
	var out []GrantKeyRecord
	for _, b := range boxes {
		var agent types.Address
		if copy(agent[:], b.Name[len(prefix):]) != len(agent) {
			continue
		}
		k, err := parseGrantKeyRecord(id, agent, b.Value)
		if err != nil {
			return nil, fmt.Errorf("escrow: %w", err)
		}
		out = append(out, *k)
	}
	return out, nil
}

// listBoxes returns the app's boxes whose names start with prefix, by name. An
// algod too old to list values is asked for the names, then for each box.
func (c *Client) listBoxes(ctx context.Context, prefix []byte) ([]protoalgod.Box, error) {
	var out []protoalgod.Box
	err := protoalgod.ErrBoxValuesUnsupported
	if bl, ok := c.Algod.(protoalgod.BoxLister); ok {
		out, err = bl.ListApplicationBoxes(ctx, c.AppID, prefix)
	}
	if errors.Is(err, protoalgod.ErrBoxValuesUnsupported) {
		out = nil
		names, lerr := c.Algod.SDKClient().GetApplicationBoxes(c.AppID).Do(ctx)
		if lerr != nil {
			return nil, lerr
		}
		for _, n := range names.Boxes {
			if !bytes.HasPrefix(n.Name, prefix) {
				continue
			}
			b, rerr := c.Algod.SDKClient().GetApplicationBoxByName(c.AppID, n.Name).Do(ctx)
			if rerr != nil {
				if isNotFound(rerr) {
					continue // deleted since the listing
				}
				return nil, rerr
			}
			out = append(out, protoalgod.Box{Name: n.Name, Value: b.Value})
		}
		err = nil
	}
	if err != nil {
		return nil, err
	}
	slices.SortFunc(out, func(a, b protoalgod.Box) int { return bytes.Compare(a.Name, b.Name) })
	return out, nil
}
