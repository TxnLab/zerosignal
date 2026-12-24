/*
 * Copyright (c) 2026. TxnLab Inc.
 * SPDX-License-Identifier: Apache-2.0
 */

package escrow

import (
	"bytes"
	"encoding/binary"
	"fmt"

	"github.com/algorand/go-algorand-sdk/v2/types"
)

// Box key prefixes mirror the contract's BoxMap declarations in
// algorand/contracts/ZeroSignalEscrow.algo.ts — `t:` for the ticket map keyed by the
// 16-byte ticket id, `o:` for the operator map keyed by the 8-byte
// big-endian uint64 operator id assigned by ZeroSignalEscrow.createOperator,
// `n:` for the node map keyed by the compound 16-byte (operatorId ‖ nodeId)
// big-endian pair. Kept as unexported slices so callers go through the
// TicketBoxKey / OperatorBoxKey / NodeBoxKey helpers and nobody builds a key
// by hand.
// `q:` is the free-ticket quota map, keyed by the payer's raw 32-byte public
// key (an Algorand address decodes to exactly that).
// `r` (one byte, no colon) is the tombstone map, keyed by the 32-byte public
// key of the account whose tombstone it is.
// `g:` is the spending-grant map, keyed by the 8-byte big-endian grant id, and
// `k:` the agent keys on them, keyed by grant id ‖ 32-byte agent public key.
var (
	ticketBoxPrefix    = []byte("t:")
	operatorBoxPrefix  = []byte("o:")
	nodeBoxPrefix      = []byte("n:")
	freeQuotaBoxPrefix = []byte("q:")
	tombstoneBoxPrefix = []byte("r")
	grantBoxPrefix     = []byte("g:")
	grantKeyBoxPrefix  = []byte("k:")
)

// TicketBoxKey returns the full box key for a ticket: `"t:" +
// ticketIDRaw`. Callers must pass the 16-byte raw id — the contract's
// MBR accounting and the on-wire BoxReferences array both assume that
// exact length.
func TicketBoxKey(ticketIDRaw []byte) []byte {
	k := make([]byte, 0, len(ticketBoxPrefix)+len(ticketIDRaw))
	k = append(k, ticketBoxPrefix...)
	return append(k, ticketIDRaw...)
}

// OperatorBoxKey returns the full box key for an operator: `"o:" +
// operator_id_be8` (10 bytes total). The contract's BoxMap is keyed by
// uint64; the on-wire encoding is 8-byte big-endian — matching what
// puya emits for uint64 BoxMap keys.
func OperatorBoxKey(operatorID uint64) []byte {
	k := make([]byte, 0, len(operatorBoxPrefix)+8)
	k = append(k, operatorBoxPrefix...)
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], operatorID)
	return append(k, buf[:]...)
}

// NodeBoxKey returns the full box key for a node: `"n:" + operator_id_be8 +
// node_id_be8` (18 bytes total). The compound key matches what the contract's
// nodeKey() helper builds (itob(operatorId) ‖ itob(nodeId)) under the `n:`
// BoxMap prefix. operatorId comes first so NodeBoxPrefixForOperator can
// prefix-scan a single operator's nodes.
func NodeBoxKey(operatorID, nodeID uint64) []byte {
	k := make([]byte, 0, len(nodeBoxPrefix)+16)
	k = append(k, nodeBoxPrefix...)
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], operatorID)
	k = append(k, buf[:]...)
	binary.BigEndian.PutUint64(buf[:], nodeID)
	return append(k, buf[:]...)
}

// FreeQuotaBoxKey returns the full box key for a payer's free-ticket quota:
// `"q:" + payer_pubkey_32` (34 bytes total). The contract's BoxMap is keyed by
// Account, whose native encoding is the raw 32-byte public key underlying the
// address — not the 58-char base32 form.
//
// This box is app-owned on purpose: the quota it holds must survive a payer
// opting out (CloseOut, or a unilateral ClearState), which payer local state
// cannot. A FREE (maxPrice == 0) open() references it — whether or not the payer
// has one yet, since the reference is what lets the contract create it — but a
// PAID open() does not: the contract touches freeQuotas[payer] only inside its
// `maxPrice == 0` guard, so on a paid open the reference is dead weight and
// needlessly writes a payer-derived box name onto the chain. OpenBoxReferences
// encodes that rule for both open() composers.
func FreeQuotaBoxKey(payer types.Address) []byte {
	k := make([]byte, 0, len(freeQuotaBoxPrefix)+len(payer))
	k = append(k, freeQuotaBoxPrefix...)
	return append(k, payer[:]...)
}

// TombstoneBoxKey returns the full box key for the tombstone of the account
// `key`: `"r" + pubkey_32` (33 bytes). setTombstone writes it only for a call
// that account signed, and nothing in the contract deletes it.
func TombstoneBoxKey(key types.Address) []byte {
	k := make([]byte, 0, len(tombstoneBoxPrefix)+len(key))
	k = append(k, tombstoneBoxPrefix...)
	return append(k, key[:]...)
}

// GrantBoxKey returns the full box key for a spending grant: `"g:" +
// grant_id_be8` (10 bytes).
func GrantBoxKey(grantID uint64) []byte {
	k := make([]byte, 0, len(grantBoxPrefix)+8)
	k = append(k, grantBoxPrefix...)
	return binary.BigEndian.AppendUint64(k, grantID)
}

// GrantKeyBoxKey returns the full box key for an agent's key on a grant:
// `"k:" + grant_id_be8 + agent_pubkey_32` (42 bytes). The grant id comes first
// so GrantKeyBoxPrefixForGrant can prefix-scan one grant's keys.
func GrantKeyBoxKey(grantID uint64, agent types.Address) []byte {
	return append(GrantKeyBoxPrefixForGrant(grantID), agent[:]...)
}

// GrantKeyBoxPrefixForGrant returns `"k:" + grant_id_be8`, the box-name prefix
// every agent key on grantID shares.
func GrantKeyBoxPrefixForGrant(grantID uint64) []byte {
	k := make([]byte, 0, len(grantKeyBoxPrefix)+8+len(types.Address{}))
	k = append(k, grantKeyBoxPrefix...)
	return binary.BigEndian.AppendUint64(k, grantID)
}

// boxRefs names boxes of the called app.
func boxRefs(names ...[]byte) []types.AppBoxReference {
	refs := make([]types.AppBoxReference, len(names))
	for i, n := range names {
		refs[i].Name = n
	}
	return refs
}

// endingBoxReferences returns the boxes a call that ends a ticket names: the
// ticket, and the operator and node records it writes metrics on. A grant
// ticket's ending also returns the payer's share to the grant and releases the
// agent key's slot, so it names those two. payer is the ticket's, the agent on
// a grant ticket; grantID is 0 for a ticket a wallet paid for.
func endingBoxReferences(ticketIDRaw []byte, operatorID, nodeID, grantID uint64, payer types.Address) []types.AppBoxReference {
	refs := boxRefs(TicketBoxKey(ticketIDRaw), OperatorBoxKey(operatorID), NodeBoxKey(operatorID, nodeID))
	if grantID != 0 {
		refs = append(refs, boxRefs(GrantBoxKey(grantID), GrantKeyBoxKey(grantID, payer))...)
	}
	return refs
}

// endingAccounts returns the accounts a settle names: those its USDC transfers
// go to, and on a wallet ticket the payer, whose pool slot it releases. A grant
// ticket sends the agent nothing, and leaving it out is what fits the call's
// five boxes: 2 accounts, USDC and 5 boxes are the 8 references an app call
// can hold.
func endingAccounts(payer, operatorOwner, treasury string, grantID uint64) []string {
	if grantID != 0 {
		return []string{operatorOwner, treasury}
	}
	return []string{payer, operatorOwner, treasury}
}

const (
	// readBudgetRefs is the box references every escrow call carries: four
	// cover a program at the AVM's 16 KB cap, and the fifth the boxes a call
	// reads, which together fit in one reference's share.
	readBudgetRefs = 5
	// maxAppCallRefs is the AVM's limit on one app call's references of every
	// kind: accounts, assets, apps and boxes together.
	maxAppCallRefs = 8
)

// WithReadBudget returns refs followed by enough empty box references to make
// readBudgetRefs, or as many as fit beside otherRefs, the call's account, asset
// and app references.
//
// The escrow's programs exceed the 8,192 bytes an app had before consensus v42
// let an update add pages, and algod charges every byte past that, and every
// byte of the boxes read, against the read budget of each group that can reach
// the app. That budget is 2,048 bytes per box reference in the group,
// empty-named ones included, so a call with too few is refused with "read
// budget exceeded", simulated or not. The count is fixed at what the largest
// program needs rather than sized to today's: the contract then grows without
// breaking payers and nodes that haven't upgraded.
//
// An unused reference costs nothing. A settle that names three accounts and
// USDC has room for only four, which cover a program of 14,836 bytes.
func WithReadBudget(refs []types.AppBoxReference, otherRefs int) []types.AppBoxReference {
	want := min(readBudgetRefs, maxAppCallRefs-otherRefs)
	if len(refs) >= want {
		return refs
	}
	out := make([]types.AppBoxReference, want)
	copy(out, refs)
	return out
}

// OpenBoxReferences returns the boxes an open() app call names; the composers
// pad them with WithReadBudget. operators[operatorID], nodes[operatorID,nodeID]
// and tickets[ticketIDRaw] are always present — open() reads or writes all
// three, and a missing one is a hard admission failure. The free-quota box is
// added ONLY on a free (maxPrice == 0) open, because the contract touches
// freeQuotas[payer] exclusively inside its `maxPrice == 0` guard: on a paid
// open the reference is unused, and omitting it keeps the payer-derived `q:`
// box name (a stable payer pseudonym) off the chain. Conditioning is safe
// because VerifyOpenAppCall / VerifyOpenGroup validate ABI args only, never
// box references.
func OpenBoxReferences(operatorID, nodeID uint64, ticketIDRaw []byte, payer types.Address, maxPrice uint64) []types.AppBoxReference {
	refs := []types.AppBoxReference{
		{AppID: 0, Name: OperatorBoxKey(operatorID)},
		{AppID: 0, Name: NodeBoxKey(operatorID, nodeID)},
		{AppID: 0, Name: TicketBoxKey(ticketIDRaw)},
	}
	if maxPrice == 0 {
		refs = append(refs, types.AppBoxReference{AppID: 0, Name: FreeQuotaBoxKey(payer)})
	}
	return refs
}

// FreeQuotaBoxKeyFromAddr is FreeQuotaBoxKey for a base32 address string.
func FreeQuotaBoxKeyFromAddr(payerAddr string) ([]byte, error) {
	addr, err := types.DecodeAddress(payerAddr)
	if err != nil {
		return nil, fmt.Errorf("escrow: decode payer addr for quota box key: %w", err)
	}
	return FreeQuotaBoxKey(addr), nil
}

// ticketIDFromBoxName parses the raw 16-byte ticket id out of a full
// `t:`-prefixed ticket box name — the inverse of TicketBoxKey, used to decode
// names returned by a box listing. ok is false for a name that isn't a
// well-formed ticket box (wrong prefix, or a suffix that isn't a 16-byte id);
// such a box is not one this contract writes, so callers skip it rather than
// guess at it. The returned id is a copy, safe to retain after the listing
// buffer is reused.
func ticketIDFromBoxName(name []byte) ([]byte, bool) {
	if len(name) != len(ticketBoxPrefix)+16 || !bytes.HasPrefix(name, ticketBoxPrefix) {
		return nil, false
	}
	id := make([]byte, 16)
	copy(id, name[len(ticketBoxPrefix):])
	return id, true
}

// operatorIDFromBoxName parses the operator id out of a full `o:`-prefixed
// operator box name (`o:` + operator_id_be8). ok is false for a name that
// isn't a well-formed operator box (wrong prefix or length) — the inverse of
// OperatorBoxKey, used to decode names returned by a box listing.
func operatorIDFromBoxName(name []byte) (uint64, bool) {
	if len(name) != len(operatorBoxPrefix)+8 || !bytes.HasPrefix(name, operatorBoxPrefix) {
		return 0, false
	}
	return binary.BigEndian.Uint64(name[len(operatorBoxPrefix):]), true
}

// nodeIDsFromBoxName parses (operatorId, nodeId) out of a full `n:`-prefixed
// node box name (`n:` + operator_id_be8 + node_id_be8) — the inverse of
// NodeBoxKey.
func nodeIDsFromBoxName(name []byte) (operatorID, nodeID uint64, ok bool) {
	if len(name) != len(nodeBoxPrefix)+16 || !bytes.HasPrefix(name, nodeBoxPrefix) {
		return 0, 0, false
	}
	body := name[len(nodeBoxPrefix):]
	return binary.BigEndian.Uint64(body[:8]), binary.BigEndian.Uint64(body[8:16]), true
}

// NodeBoxPrefixForOperator returns `"n:" + operator_id_be8` — the box-name
// prefix shared by every node under operatorID. Pass it to a box listing to
// enumerate just that operator's nodes (when the algod build supports the
// box-name prefix filter); otherwise iterate node ids 1..nextNodeId from the
// operator record.
func NodeBoxPrefixForOperator(operatorID uint64) []byte {
	k := make([]byte, 0, len(nodeBoxPrefix)+8)
	k = append(k, nodeBoxPrefix...)
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], operatorID)
	return append(k, buf[:]...)
}
