/*
 * Copyright (c) 2026. TxnLab Inc.
 * SPDX-License-Identifier: Apache-2.0
 */

package zsescrow

import (
	"strconv"

	"github.com/TxnLab/zerosignal/go/grant"
	"github.com/TxnLab/zerosignal/go/solana"
)

// Spending grants, Algorand's on this rail: an owner's USDC and ticket rent,
// for agent keys that hold nothing to spend. A grant is named by its address,
// and its two balances are its accounts' own: the USDC in the grant's
// associated token account, and the lamports it holds above its own rent.
// Anyone funds it by plain transfers, so there is no fund instruction.

const (
	GrantSize    = 227
	GrantKeySize = 179
)

// Grant is the owner's grant with the id the owner chose for it.
func (d Deployment) Grant(owner solana.PublicKey, id uint64) solana.PublicKey {
	k, _ := d.pda([]byte(GrantSeed), owner[:], u64le(id))
	return k
}

// GrantKey is the agent's key on a grant, where its limits are kept.
func (d Deployment) GrantKey(grant, agent solana.PublicKey) solana.PublicKey {
	k, _ := d.pda([]byte(GrantKeySeed), grant[:], agent[:])
	return k
}

// GrantStatus is a grant's status, and an agent key's on one. It keeps an
// unknown variant's byte rather than failing, as OperatorStatus does.
type GrantStatus uint8

const (
	GrantActive GrantStatus = iota
	GrantRevoked
)

func (s GrantStatus) String() string {
	switch s {
	case GrantActive:
		return "Active"
	case GrantRevoked:
		return "Revoked"
	}
	return "GrantStatus(" + strconv.Itoa(int(s)) + ")"
}

// Grant is Algorand's GrantRecord, without the two balances its accounts hold.
type Grant struct {
	Version     uint8            `json:"version"`
	Bump        uint8            `json:"bump"`
	Status      GrantStatus      `json:"status"`
	Owner       solana.PublicKey `json:"owner"`
	ID          uint64           `json:"id"`
	OpenTickets uint64           `json:"open_tickets"`
	KeyCount    uint64           `json:"key_count"`
	ExpiresAt   int64            `json:"expires_at"`
	DailyLimit  uint64           `json:"daily_limit"`
	WindowStart int64            `json:"window_start"`
	WindowSpent uint64           `json:"window_spent"`
	// Operators are the approved operator ids, 0 for an empty slot; all zeros
	// approves every operator.
	Operators [grant.MaxOperators]uint64 `json:"operators"`
	Reserve   [64]byte                   `json:"_reserve"`
}

func DecodeGrant(data []byte) (*Grant, error) {
	r, err := accountReader("Grant", data, GrantSize)
	if err != nil {
		return nil, err
	}
	g := &Grant{
		Version: r.u8(), Bump: r.u8(), Status: GrantStatus(r.u8()), Owner: r.key(), ID: r.u64(),
		OpenTickets: r.u64(), KeyCount: r.u64(), ExpiresAt: r.i64(), DailyLimit: r.u64(),
		WindowStart: r.i64(), WindowSpent: r.u64(),
	}
	for i := range g.Operators {
		g.Operators[i] = r.u64()
	}
	r.array(g.Reserve[:])
	return g, r.err
}

// GrantKey is Algorand's GrantKeyRecord: one agent's limits on one grant.
type GrantKey struct {
	Version        uint8            `json:"version"`
	Bump           uint8            `json:"bump"`
	Status         GrantStatus      `json:"status"`
	Grant          solana.PublicKey `json:"grant"`
	Agent          solana.PublicKey `json:"agent"`
	ExpiresAt      int64            `json:"expires_at"`
	MaxPerTicket   uint64           `json:"max_per_ticket"`
	DailyLimit     uint64           `json:"daily_limit"`
	WindowStart    int64            `json:"window_start"`
	WindowSpent    uint64           `json:"window_spent"`
	TotalLimit     uint64           `json:"total_limit"`
	TotalSpent     uint64           `json:"total_spent"`
	MaxOpenTickets uint64           `json:"max_open_tickets"`
	OpenTickets    uint64           `json:"open_tickets"`
	Reserve        [32]byte         `json:"_reserve"`
}

func DecodeGrantKey(data []byte) (*GrantKey, error) {
	r, err := accountReader("GrantKey", data, GrantKeySize)
	if err != nil {
		return nil, err
	}
	k := &GrantKey{
		Version: r.u8(), Bump: r.u8(), Status: GrantStatus(r.u8()), Grant: r.key(), Agent: r.key(),
		ExpiresAt: r.i64(), MaxPerTicket: r.u64(), DailyLimit: r.u64(), WindowStart: r.i64(), WindowSpent: r.u64(),
		TotalLimit: r.u64(), TotalSpent: r.u64(), MaxOpenTickets: r.u64(), OpenTickets: r.u64(),
	}
	r.array(k.Reserve[:])
	return k, r.err
}

// View is the grant as grant.Check reads it. usdc is its token account's
// balance, 0 for one that doesn't exist; freeTickets is how many tickets' rent
// its lamports above its own rent cover, which is what the open draws on.
func (g *Grant) View(usdc, freeTickets uint64) *grant.Grant {
	return &grant.Grant{
		Active:      g.Status == GrantActive,
		ExpiresAt:   unixSeconds(g.ExpiresAt),
		DailyLimit:  g.DailyLimit,
		WindowStart: unixSeconds(g.WindowStart),
		WindowSpent: g.WindowSpent,
		Operators:   g.Operators,
		Balance:     usdc,
		FreeSlots:   freeTickets,
	}
}

// View is the key as grant.Check reads it.
func (k *GrantKey) View() *grant.Key {
	return &grant.Key{
		Active:         k.Status == GrantActive,
		ExpiresAt:      unixSeconds(k.ExpiresAt),
		MaxPerTicket:   k.MaxPerTicket,
		DailyLimit:     k.DailyLimit,
		WindowStart:    unixSeconds(k.WindowStart),
		WindowSpent:    k.WindowSpent,
		TotalLimit:     k.TotalLimit,
		TotalSpent:     k.TotalSpent,
		MaxOpenTickets: k.MaxOpenTickets,
		OpenTickets:    k.OpenTickets,
	}
}

// unixSeconds reads a time before 1970 as 0. The program takes any expiry an
// owner sets, and a negative one read as unsigned would never pass.
func unixSeconds(v int64) uint64 { return uint64(max(v, 0)) }

// Grant is the grant that paid for the ticket, or the zero key for one a
// wallet paid for. The program records it only as the rent payer, which is
// otherwise the payer's rent pool or, from before pools, the node's key.
func (t *Ticket) Grant(d Deployment) solana.PublicKey {
	if t.RentPayer == d.RentPool(t.Payer) || t.RentPayer == t.NodeSigning {
		return solana.PublicKey{}
	}
	return t.RentPayer
}

// GrantTerms are what the owner sets on a grant, and can change.
type GrantTerms struct {
	ExpiresAt  int64
	DailyLimit uint64
	Operators  [grant.MaxOperators]uint64
}

func (a GrantTerms) put(w *writer) {
	w.i64(a.ExpiresAt)
	w.u64(a.DailyLimit)
	for _, id := range a.Operators {
		w.u64(id)
	}
}

// GrantKeyLimits are what the owner sets on an agent key, and can change. The
// program refuses a 0, which would read as either "nothing" or "no limit": an
// owner who wants no cap passes the largest u64.
type GrantKeyLimits struct {
	ExpiresAt      int64  `json:"expires_at"`
	MaxPerTicket   uint64 `json:"max_per_ticket"`
	DailyLimit     uint64 `json:"daily_limit"`
	TotalLimit     uint64 `json:"total_limit"`
	MaxOpenTickets uint64 `json:"max_open_tickets"`
}

func (l GrantKeyLimits) put(w *writer) {
	w.i64(l.ExpiresAt)
	w.u64(l.MaxPerTicket)
	w.u64(l.DailyLimit)
	w.u64(l.TotalLimit)
	w.u64(l.MaxOpenTickets)
}

// CreateGrant creates the owner's grant id, which must be unused. It holds
// nothing until someone sends it money.
func (d Deployment) CreateGrant(owner solana.PublicKey, id uint64, a GrantTerms) solana.Instruction {
	w := writer{}
	w.u64(id)
	a.put(&w)
	return d.ix("create_grant", w.b,
		payer(owner),
		readonly(d.Config()),
		writable(d.Grant(owner, id)),
		readonly(solana.SystemProgramID),
	)
}

// UpdateGrant changes an active grant's terms. What the current window spent
// still counts.
func (d Deployment) UpdateGrant(owner, grant solana.PublicKey, a GrantTerms) solana.Instruction {
	w := writer{}
	a.put(&w)
	return d.ix("update_grant", w.b, signer(owner), writable(grant))
}

// RevokeGrant stops new tickets from the grant for good. It moves no money.
func (d Deployment) RevokeGrant(owner, grant solana.PublicKey) solana.Instruction {
	return d.ix("revoke_grant", nil, signer(owner), writable(grant))
}

func (d Deployment) grantFunds(owner, grant solana.PublicKey) []solana.AccountMeta {
	return []solana.AccountMeta{
		payer(owner),
		readonly(d.Config()),
		writable(grant),
		writable(d.TokenAccount(grant)),
		writable(d.TokenAccount(owner)),
		readonly(d.Mint),
		readonly(solana.TokenProgramID),
	}
}

// WithdrawGrant sends the owner USDC from the grant's balance, and lamports no
// open ticket uses. Allowed whatever the grant's status.
func (d Deployment) WithdrawGrant(owner, grant solana.PublicKey, usdc, lamports uint64) solana.Instruction {
	w := writer{}
	w.u64(usdc)
	w.u64(lamports)
	return d.ix("withdraw_grant", w.b, d.grantFunds(owner, grant)...)
}

// CloseGrant closes a grant with no open tickets and no keys, and sends the
// owner everything it holds.
func (d Deployment) CloseGrant(owner, grant solana.PublicKey) solana.Instruction {
	return d.ix("close_grant", nil, d.grantFunds(owner, grant)...)
}

// AddGrantKey lets agent spend from the grant within limits. The owner pays
// the key's rent, which DeleteGrantKey returns.
func (d Deployment) AddGrantKey(owner, grant, agent solana.PublicKey, l GrantKeyLimits) solana.Instruction {
	w := writer{}
	w.key(agent)
	l.put(&w)
	return d.ix("add_grant_key", w.b,
		payer(owner),
		writable(grant),
		writable(d.GrantKey(grant, agent)),
		readonly(solana.SystemProgramID),
	)
}

func (d Deployment) ownGrantKey(owner, grant, agent solana.PublicKey) []solana.AccountMeta {
	return []solana.AccountMeta{payer(owner), writable(grant), writable(d.GrantKey(grant, agent))}
}

// UpdateGrantKey changes an active key's limits. What it has spent still
// counts.
func (d Deployment) UpdateGrantKey(owner, grant, agent solana.PublicKey, l GrantKeyLimits) solana.Instruction {
	w := writer{}
	l.put(&w)
	return d.ix("update_grant_key", w.b, d.ownGrantKey(owner, grant, agent)...)
}

// DeleteGrantKey removes a key with no open tickets, in any status.
func (d Deployment) DeleteGrantKey(owner, grant, agent solana.PublicKey) solana.Instruction {
	return d.ix("delete_grant_key", nil, d.ownGrantKey(owner, grant, agent)...)
}

// RevokeGrantKey stops a key opening tickets. authority is the grant's owner
// or the agent, so an agent that knows its key leaked can cut itself off.
func (d Deployment) RevokeGrantKey(authority, grant, agent solana.PublicKey) solana.Instruction {
	return d.ix("revoke_grant_key", nil, signer(authority), readonly(grant), writable(d.GrantKey(grant, agent)))
}

// OpenFromGrant is Open for a ticket a grant pays for. a.Payer is the agent,
// which signs beside the node and pays nothing: the escrow and the ticket's
// rent both come from the grant, so no transfer rides beside it.
func (d Deployment) OpenFromGrant(nodeSigner solana.PublicKey, operatorID, nodeID uint64, grant solana.PublicKey, a OpenArgs) solana.Instruction {
	w := writer{}
	w.bytes(a.TicketID[:])
	w.u64(a.MaxPrice)
	w.i64(a.ExpiresAt)
	w.u32(a.Grace)
	node := d.Node(operatorID, nodeID)
	return d.ix("open_from_grant", w.b,
		payer(nodeSigner),
		signer(a.Payer),
		readonly(d.Config()),
		readonly(d.Operator(operatorID)),
		writable(node),
		writable(d.Vault(node)),
		writable(d.Ticket(node, a.TicketID)),
		writable(grant),
		writable(d.GrantKey(grant, a.Payer)),
		writable(d.TokenAccount(grant)),
		readonly(d.Mint),
		readonly(solana.TokenProgramID),
		readonly(solana.SystemProgramID),
		readonly(solana.SysvarInstructionsID),
	)
}

// openRefusals are the program errors that name a grant's own reason for not
// paying. The program raises the first from open too, for the payer's rent
// pool, so a code reads as a reason only when open_from_grant failed with it.
var openRefusals = map[uint32]grant.Reason{
	6054: grant.ReasonDepositTooLow, // InsufficientRentDeposit
	6059: grant.ReasonGrantRevoked,
	6060: grant.ReasonGrantExpired,
	6061: grant.ReasonKeyRevoked,
	6062: grant.ReasonKeyExpired,
	6063: grant.ReasonOverTicketLimit,
	6064: grant.ReasonOperatorNotApproved,
	6065: grant.ReasonOverGrantDailyLimit,
	6066: grant.ReasonOverKeyDailyLimit,
	6067: grant.ReasonOverKeyTotalLimit,
	6068: grant.ReasonTooManyOpenTickets,
	6069: grant.ReasonBalanceTooLow,
	6078: grant.ReasonTicketTooLong,
}

// GrantOpenRefusal is the reason in the custom code an open_from_grant failed
// with (rpc.TxCustomError), and whether the code names one. A node that lands
// the open answers its payer with it. Go only: a payer never reads the code,
// since the open it signs is the node's to send.
func GrantOpenRefusal(code uint32) (grant.Reason, bool) {
	r, ok := openRefusals[code]
	return r, ok
}
