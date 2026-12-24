/*
 * Copyright (c) 2026. TxnLab Inc.
 * SPDX-License-Identifier: Apache-2.0
 */

package escrow

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"slices"
	"strings"
	"testing"

	"github.com/algorand/go-algorand-sdk/v2/crypto"
	"github.com/algorand/go-algorand-sdk/v2/encoding/msgpack"
	"github.com/algorand/go-algorand-sdk/v2/transaction"
	"github.com/algorand/go-algorand-sdk/v2/types"

	"github.com/TxnLab/zerosignal/go/grant"
)

const testGrantID = 9

// grantIDSpellings are texts a reserve's grant_id could hold, with the id each
// names, empty for one refused. TestEscrowVectors writes them for the TS twin,
// whose number parsing accepts more than Go's.
var grantIDSpellings = []struct{ text, id string }{
	{"1", "1"}, {"42", "42"}, {"18446744073709551615", "18446744073709551615"},
	{"", ""}, {"0", ""}, {"007", ""}, {"+7", ""}, {"-7", ""}, {" 7", ""}, {"7\n", ""},
	{"7.0", ""}, {"0x7", ""}, {"1_000", ""}, {"1e3", ""}, {"٧", ""},
	{"18446744073709551616", ""}, {"100000000000000000000", ""},
}

func TestParseGrantID(t *testing.T) {
	for _, c := range grantIDSpellings {
		id, err := ParseGrantID(c.text)
		if got := u64(id); err == nil && got != c.id {
			t.Errorf("ParseGrantID(%q) = %s, want %q", c.text, got, c.id)
		} else if (err != nil) != (c.id == "") {
			t.Errorf("ParseGrantID(%q) error = %v, want id %q", c.text, err, c.id)
		}
	}
}

// grantClient is a client over an algod serving boxes, its config loaded.
func grantClient(t *testing.T, boxes map[string][]byte) *Client {
	t.Helper()
	c, err := NewClient(1234, algodServingBoxes(t, boxes))
	if err != nil {
		t.Fatal(err)
	}
	c.TicketMbr, c.UsdcAssetID = 34_100, 31566704
	c.Treasury = crypto.GenerateAccount().Address.String()
	return c
}

// The selectors as literals, since the TS twin derives its own from the same
// signatures and a derived constant is checked against nothing.
func TestGrantSelectors(t *testing.T) {
	if got := hex.EncodeToString(approveGrantSpendMethod.GetSelector()); got != "c93c7637" {
		t.Errorf("approveGrantSpend selector = %s, want c93c7637", got)
	}
	if got := hex.EncodeToString(openFromGrantMethod.GetSelector()); got != "eff87af1" {
		t.Errorf("openFromGrant selector = %s, want eff87af1", got)
	}
}

// The agent's member costs it nothing and names nothing; the node's pays for
// both and names the five boxes the contract touches.
func TestComposeOpenGroup_FromAGrant(t *testing.T) {
	c := grantClient(t, nil)
	node, agent := crypto.GenerateAccount(), crypto.GenerateAccount()
	id := []byte("ticket-id-16byte")
	args := OpenArgs{
		TicketIDRaw: id, OperatorID: 7, NodeID: 3, PayerAddr: agent.Address.String(),
		GrantID: testGrantID, MaxPrice: 4040, ExpiresAt: 1_900_000_000,
	}
	signer := transaction.BasicAccountTransactionSigner{Account: node}
	group, err := c.ComposeOpenGroup(context.Background(), args, signer, node.Address.String())
	if err != nil {
		t.Fatal(err)
	}
	approval, open := group[0], group[1]
	if approval.Sig != (types.Signature{}) || open.Sig == (types.Signature{}) {
		t.Error("want the node's member signed and the agent's not")
	}
	if approval.Txn.Fee != 0 || open.Txn.Fee != 2000 {
		t.Errorf("fees = %d and %d, want 0 and 2000", approval.Txn.Fee, open.Txn.Fee)
	}
	checkBoxRefs(t, "approveGrantSpend", approval.Txn, 0)
	checkBoxRefs(t, "openFromGrant", open.Txn, 5,
		OperatorBoxKey(7), NodeBoxKey(7, 3), TicketBoxKey(id), GrantBoxKey(testGrantID), GrantKeyBoxKey(testGrantID, agent.Address))
	if len(open.Txn.Accounts)+len(open.Txn.ForeignAssets)+len(open.Txn.ForeignApps) != 0 {
		t.Errorf("openFromGrant names accounts %v, assets %v, apps %v; want none", open.Txn.Accounts, open.Txn.ForeignAssets, open.Txn.ForeignApps)
	}

	args.MaxPrice = 0
	if _, err := c.ComposeOpenGroup(context.Background(), args, signer, node.Address.String()); err == nil || !strings.Contains(err.Error(), "free ticket") {
		t.Errorf("a free ticket from a grant: err = %v, want a refusal", err)
	}
}

// ComposeOpen checks its own group before sending it, against the grant too.
func TestComposeOpen_FromAGrant(t *testing.T) {
	c := grantClient(t, nil)
	node, agent := crypto.GenerateAccount(), crypto.GenerateAccount()
	res, err := c.ComposeOpen(context.Background(), OpenArgs{
		TicketIDRaw: []byte("ticket-id-16byte"), OperatorID: 7, NodeID: 3, PayerAddr: agent.Address.String(),
		GrantID: testGrantID, MaxPrice: 4040, ExpiresAt: 1_900_000_000,
	}, transaction.BasicAccountTransactionSigner{Account: node}, node.Address.String(), transaction.BasicAccountTransactionSigner{Account: agent})
	if err != nil {
		t.Fatal(err)
	}
	if res.PayerFeeMicroalgos != 0 || res.TotalFeeMicroalgos != 2000 {
		t.Errorf("fees: payer %d, total %d; want 0 and 2000", res.PayerFeeMicroalgos, res.TotalFeeMicroalgos)
	}
}

// Every call that ends a grant ticket names the grant and the agent's key on
// it and no agent account, and funds the op-up releasing them needs. The lapse
// takes the grant from the ticket's box where it can read one.
func TestGrantTicketEndings(t *testing.T) {
	agent, caller := crypto.GenerateAccount(), crypto.GenerateAccount()
	agentAddr, callerAddr := agent.Address.String(), caller.Address.String()
	owner := crypto.GenerateAccount().Address
	id := []byte("ticket-id-16byte")
	ctx := context.Background()
	signer := transaction.BasicAccountTransactionSigner{Account: caller}
	named := [][]byte{TicketBoxKey(id), OperatorBoxKey(7), NodeBoxKey(7, 1), GrantBoxKey(testGrantID), GrantKeyBoxKey(testGrantID, agent.Address)}

	ticket := make([]byte, ticketRecordSize)
	copy(ticket, agent.Address[:])
	copy(ticket[48:], owner[:])
	binary.BigEndian.PutUint64(ticket[112:], 80_000) // maxPrice
	binary.BigEndian.PutUint64(ticket[145:], 50_000) // pendingAmount
	binary.BigEndian.PutUint64(ticket[241:], testGrantID)

	settle := SettleArgs{
		TicketIDRaw: id, AmountCharged: 50_000, MaxPrice: 80_000, OutputUsageType: 1,
		PayerAddr: agentAddr, OperatorOwnerAddr: owner.String(), OperatorID: 7, NodeID: 1, GrantID: testGrantID,
	}
	lapse := SettleLapsedArgs{TicketIDRaw: id, OperatorID: 7, NodeID: 1, OperatorOwnerAddr: owner.String(), PayerAddr: agentAddr}
	lapseWithGrant := lapse
	lapseWithGrant.GrantID = testGrantID
	for _, tc := range []struct {
		name         string
		boxes        map[string][]byte
		call         func(c *Client) (CallResult, error)
		wantMinFees  uint64
		wantAccounts bool // the owner's and the treasury's, and USDC
	}{
		// Two disbursements, two op-ups and the call itself.
		{"settle", nil, func(c *Client) (CallResult, error) {
			return c.ComposeSettleStandalone(ctx, settle, signer, callerAddr)
		}, 5, true},
		{"settleLapsed, box read", map[string][]byte{string(TicketBoxKey(id)): ticket}, func(c *Client) (CallResult, error) {
			return c.ComposeSettleLapsed(ctx, lapse, signer, callerAddr)
		}, 5, true},
		// Not knowing the charge, it funds a third disbursement.
		{"settleLapsed, no box", nil, func(c *Client) (CallResult, error) {
			return c.ComposeSettleLapsed(ctx, lapseWithGrant, signer, callerAddr)
		}, 6, true},
		{"refundInactive", nil, func(c *Client) (CallResult, error) {
			return c.ComposeRefundInactive(ctx, RefundInactiveArgs{TicketIDRaw: id, OperatorID: 7, NodeID: 1, PayerAddr: agentAddr, GrantID: testGrantID}, signer, callerAddr)
		}, 1, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := grantClient(t, tc.boxes)
			res, err := tc.call(c)
			if err != nil {
				t.Fatal(err)
			}
			var stx types.SignedTxn
			if err := msgpack.Decode(res.SignedTxn, &stx); err != nil {
				t.Fatal(err)
			}
			checkGrantEnding(t, c, stx.Txn, named, tc.wantAccounts, owner)
			if res.FeeMicroalgos != tc.wantMinFees*1000 {
				t.Errorf("fee = %d, want %d", res.FeeMicroalgos, tc.wantMinFees*1000)
			}
		})
	}

	t.Run("co-signed settle", func(t *testing.T) {
		c := grantClient(t, nil)
		for gapOpUps, wantFee := range map[uint64]types.MicroAlgos{0: 5000, 2: 7000} {
			settle.GapOpUps = gapOpUps
			group, err := c.ComposeSettleGroup(ctx, settle, signer, callerAddr)
			if err != nil {
				t.Fatal(err)
			}
			for _, stx := range group {
				checkGrantEnding(t, c, stx.Txn, named, true, owner)
			}
			if group[0].Txn.Fee != wantFee || group[1].Txn.Fee != 0 {
				t.Errorf("fees with %d gap op-ups = %d and %d, want %d and 0", gapOpUps, group[0].Txn.Fee, group[1].Txn.Fee, wantFee)
			}
		}
	})
}

func checkGrantEnding(t *testing.T, c *Client, tx types.Transaction, boxes [][]byte, accounts bool, owner types.Address) {
	t.Helper()
	checkBoxRefs(t, "the ending", tx, len(boxes), boxes...)
	var wantAccounts []types.Address
	var wantAssets []types.AssetIndex
	if accounts {
		treasury, err := types.DecodeAddress(c.Treasury)
		if err != nil {
			t.Fatal(err)
		}
		wantAccounts = []types.Address{owner, treasury}
		wantAssets = []types.AssetIndex{types.AssetIndex(c.UsdcAssetID)}
	}
	if !slices.Equal(tx.Accounts, wantAccounts) || !slices.Equal(tx.ForeignAssets, wantAssets) {
		t.Errorf("names accounts %v and assets %v, want %v and %v", tx.Accounts, tx.ForeignAssets, wantAccounts, wantAssets)
	}
	if n := len(tx.BoxReferences) + len(tx.Accounts) + len(tx.ForeignAssets) + len(tx.ForeignApps); n > maxAppCallRefs {
		t.Errorf("%d references in all, and the AVM takes %d", n, maxAppCallRefs)
	}
}

// CheckGrant reads both boxes and tells an absent one from a limit.
func TestCheckGrant(t *testing.T) {
	const now = 1_800_000_000
	agent := crypto.GenerateAccount().Address
	put := func(b []byte, off int, v uint64) { binary.BigEndian.PutUint64(b[off:], v) }
	grantBox := make([]byte, grantRecordSize)
	grantBox[32] = byte(GrantStatusActive)
	put(grantBox, 33, 500_000)   // usdcBalance
	put(grantBox, 41, 68_200)    // algoBalance: two ticket boxes
	put(grantBox, 49, 1)         // openTickets
	put(grantBox, 65, now+3600)  // expiresAt
	put(grantBox, 73, 1_000_000) // dailyLimit
	keyBox := make([]byte, grantKeyRecordSize)
	keyBox[0] = byte(GrantStatusActive)
	put(keyBox, 1, now+3600)   // expiresAt
	put(keyBox, 9, 200_000)    // maxPerTicket
	put(keyBox, 17, 1_000_000) // dailyLimit
	put(keyBox, 41, 1_000_000) // totalLimit
	put(keyBox, 57, 2)         // maxOpenTickets
	full := slices.Clone(grantBox)
	put(full, 49, 2)
	grantName, keyName := string(GrantBoxKey(testGrantID)), string(GrantKeyBoxKey(testGrantID, agent))
	ticket := grant.Ticket{OperatorID: 7, MaxPrice: 200_000, ExpiresAt: now + 600}

	for _, tc := range []struct {
		name  string
		boxes map[string][]byte
		want  grant.Reason
	}{
		{"allowed", map[string][]byte{grantName: grantBox, keyName: keyBox}, grant.Allowed},
		{"no grant", map[string][]byte{keyName: keyBox}, grant.ReasonGrantNotFound},
		{"no key", map[string][]byte{grantName: grantBox}, grant.ReasonKeyNotFound},
		{"deposit backs no more tickets", map[string][]byte{grantName: full, keyName: keyBox}, grant.ReasonDepositTooLow},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := grantClient(t, tc.boxes)
			got, err := c.CheckGrant(context.Background(), testGrantID, agent.String(), ticket, now)
			if err != nil || got != tc.want {
				t.Errorf("CheckGrant = %q, %v; want %q", got, err, tc.want)
			}
		})
	}

	c := grantClient(t, map[string][]byte{grantName: grantBox[:100], keyName: keyBox})
	if reason, err := c.CheckGrant(context.Background(), testGrantID, agent.String(), ticket, now); err == nil {
		t.Errorf("an unreadable grant box gives %q and no error", reason)
	}
}
