/*
 * Copyright (c) 2026. TxnLab Inc.
 * SPDX-License-Identifier: Apache-2.0
 */

package escrow

// Cross-impl golden vectors for the pure half of this package: box keys, the
// fixed-offset ticket / operator / node record decoders, the revenue-ring
// window, Classify over the box encoding, and the settle inner-count / op-up
// math (the fee itself is settle_vectors.json's). Generates
// proto/testdata/escrow_vectors.json; proto/ts/test/escrow-vectors.test.ts
// replays it against proto/ts/src/escrow.
//
// The decoders matter most. Both sides parse the contract's boxes by hand-written
// byte offset, so a layout change can break Go and TS identically wrongly — and
// a TS decoder that drifts from Go's mis-reads a box silently rather than
// failing. The record inputs are filled from a non-repeating byte stream rather
// than realistic values, so no two fields decode to the same value: a decoder
// that reads any field from another field's offset gets a different answer.
//
// Regenerate after an intentional change with:
//
//	cd proto/go && go test ./escrow -run TestEscrowVectors -update

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"flag"
	"os"
	"strconv"
	"testing"
	"time"

	"github.com/algorand/go-algorand-sdk/v2/types"
)

var updateEscrowVectors = flag.Bool("update", false, "regenerate proto/testdata/escrow_vectors.json")

const escrowVectorsPath = "../../testdata/escrow_vectors.json"

// u64 renders a uint64 as a decimal string: JSON numbers lose precision above
// 2^53 in JS, and the pattern-filled records hit that range routinely.
func u64(v uint64) string { return strconv.FormatUint(v, 10) }

func u64s(vs []uint64) []string {
	out := make([]string, len(vs))
	for i, v := range vs {
		out[i] = u64(v)
	}
	return out
}

// patternBytes returns n bytes of a SHA-256 counter stream keyed by seed. A
// simple arithmetic fill repeats every 256 bytes, which made fields 32 u64s
// apart decode identically and let a decoder read one from the other's slot.
func patternBytes(n int, seed byte) []byte {
	b := make([]byte, 0, n+sha256.Size)
	for block := uint32(0); len(b) < n; block++ {
		var in [5]byte
		in[0] = seed
		binary.BigEndian.PutUint32(in[1:], block)
		sum := sha256.Sum256(in[:])
		b = append(b, sum[:]...)
	}
	return b[:n]
}

type boxKeyVectors struct {
	Ticket []struct {
		IDHex  string `json:"ticket_id_hex"`
		KeyHex string `json:"key_hex"`
	} `json:"ticket"`
	Operator []struct {
		OperatorID string `json:"operator_id"`
		KeyHex     string `json:"key_hex"`
	} `json:"operator"`
	Node []struct {
		OperatorID string `json:"operator_id"`
		NodeID     string `json:"node_id"`
		KeyHex     string `json:"key_hex"`
		PrefixHex  string `json:"operator_prefix_hex"`
	} `json:"node"`
	FreeQuota []struct {
		Payer  string `json:"payer"`
		KeyHex string `json:"key_hex"`
	} `json:"free_quota"`
	Tombstone []struct {
		Account string `json:"account"`
		KeyHex  string `json:"key_hex"`
	} `json:"tombstone"`
	Grant []struct {
		GrantID string `json:"grant_id"`
		KeyHex  string `json:"key_hex"`
	} `json:"grant"`
	// GrantIDs are spellings of a reserve's grant_id: the id each names, empty
	// for one refused.
	GrantIDs []struct {
		Text    string `json:"text"`
		GrantID string `json:"grant_id"`
	} `json:"grant_ids"`
	GrantKey []struct {
		GrantID   string `json:"grant_id"`
		Agent     string `json:"agent"`
		KeyHex    string `json:"key_hex"`
		PrefixHex string `json:"grant_prefix_hex"`
	} `json:"grant_key"`
	EndingRefs []endingRefsVector `json:"ending_references"`
	OpenRefs   []struct {
		Name        string   `json:"name"`
		OperatorID  string   `json:"operator_id"`
		NodeID      string   `json:"node_id"`
		TicketIDHex string   `json:"ticket_id_hex"`
		Payer       string   `json:"payer"`
		MaxPrice    string   `json:"max_price"`
		KeysHex     []string `json:"keys_hex"`
	} `json:"open_box_references"`
}

// endingRefsVector is what a call that ends a ticket names: its boxes, and the
// accounts a settle adds.
type endingRefsVector struct {
	Name          string   `json:"name"`
	TicketIDHex   string   `json:"ticket_id_hex"`
	OperatorID    string   `json:"operator_id"`
	NodeID        string   `json:"node_id"`
	GrantID       string   `json:"grant_id"`
	Payer         string   `json:"payer"`
	OperatorOwner string   `json:"operator_owner"`
	Treasury      string   `json:"treasury"`
	KeysHex       []string `json:"keys_hex"`
	Accounts      []string `json:"accounts"`
}

type metricsVector struct {
	LastActivityAt            string   `json:"last_activity_at"`
	TicketsOpened             string   `json:"tickets_opened"`
	TicketsSettled            string   `json:"tickets_settled"`
	TicketsLapsedSettled      string   `json:"tickets_lapsed_settled"`
	TicketsRefundedInactive   string   `json:"tickets_refunded_inactive"`
	TotalRefundedInactiveUsdc string   `json:"total_refunded_inactive_usdc"`
	TicketsProtested          string   `json:"tickets_protested"`
	TotalProtestedUsdc        string   `json:"total_protested_usdc"`
	TicketsFrozenDispute      string   `json:"tickets_frozen_dispute"`
	TotalFrozenDisputeUsdc    string   `json:"total_frozen_dispute_usdc"`
	LatencyTotalMs            string   `json:"latency_total_ms"`
	LatencyEwmaMs             string   `json:"latency_ewma_ms"`
	TotalRevenueGross         string   `json:"total_revenue_gross"`
	BucketsLastDay            string   `json:"buckets_last_day"`
	RevenueBuckets            []string `json:"revenue_buckets"`
	TotalInputTokens          string   `json:"total_input_tokens"`
	OutputUnits               []string `json:"output_units"`
	TokensPerSecEwma          string   `json:"tokens_per_sec_ewma"`
}

func metricsOf(m RecordMetrics) metricsVector {
	return metricsVector{
		LastActivityAt:            u64(m.LastActivityAt),
		TicketsOpened:             u64(m.TicketsOpened),
		TicketsSettled:            u64(m.TicketsSettled),
		TicketsLapsedSettled:      u64(m.TicketsLapsedSettled),
		TicketsRefundedInactive:   u64(m.TicketsRefundedInactive),
		TotalRefundedInactiveUsdc: u64(m.TotalRefundedInactiveUsdc),
		TicketsProtested:          u64(m.TicketsProtested),
		TotalProtestedUsdc:        u64(m.TotalProtestedUsdc),
		TicketsFrozenDispute:      u64(m.TicketsFrozenDispute),
		TotalFrozenDisputeUsdc:    u64(m.TotalFrozenDisputeUsdc),
		LatencyTotalMs:            u64(m.LatencyTotalMs),
		LatencyEwmaMs:             u64(m.LatencyEwmaMs),
		TotalRevenueGross:         u64(m.TotalRevenueGross),
		BucketsLastDay:            u64(m.BucketsLastDay),
		RevenueBuckets:            u64s(m.RevenueBuckets[:]),
		TotalInputTokens:          u64(m.TotalInputTokens),
		OutputUnits:               u64s(m.OutputUnits[:]),
		TokensPerSecEwma:          u64(m.TokensPerSecEwma),
	}
}

type ticketRecordVector struct {
	PayerAddr                 string `json:"payer_addr"`
	OperatorID                string `json:"operator_id"`
	NodeID                    string `json:"node_id"`
	OperatorOwnerAddr         string `json:"operator_owner_addr"`
	NodeSigningAddr           string `json:"node_signing_addr"`
	MaxPrice                  string `json:"max_price"`
	OpenedAt                  string `json:"opened_at"`
	ExpiresAt                 string `json:"expires_at"`
	SettlementGraceSeconds    string `json:"settlement_grace_seconds"`
	Status                    string `json:"status"`
	PendingAmount             string `json:"pending_amount"`
	PendingBy                 string `json:"pending_by"`
	PendingDigestHex          string `json:"pending_digest_hex"`
	PendingTtftMs             string `json:"pending_ttft_ms"`
	PendingDecodeMs           string `json:"pending_decode_ms"`
	PendingInputCount         string `json:"pending_input_count"`
	PendingOutputCount        string `json:"pending_output_count"`
	PendingOutputUsageType    string `json:"pending_output_usage_type"`
	PendingAuxOutputUsageType string `json:"pending_aux_output_usage_type"`
	PendingAuxOutputCount     string `json:"pending_aux_output_count"`
	FeeBps                    string `json:"fee_bps"`
	DiscountBps               string `json:"discount_bps"`
	FrozenAt                  string `json:"frozen_at"`
	FreezeOrigin              string `json:"freeze_origin"`
	GrantID                   string `json:"grant_id"`
	ReservedSlotsHex          string `json:"reserved_slots_hex"`
}

type grantRecordVector struct {
	ID               string   `json:"id"`
	OwnerAddr        string   `json:"owner_addr"`
	Status           string   `json:"status"`
	UsdcBalance      string   `json:"usdc_balance"`
	AlgoBalance      string   `json:"algo_balance"`
	OpenTickets      string   `json:"open_tickets"`
	KeyCount         string   `json:"key_count"`
	ExpiresAt        string   `json:"expires_at"`
	DailyLimit       string   `json:"daily_limit"`
	WindowStart      string   `json:"window_start"`
	WindowSpent      string   `json:"window_spent"`
	Operators        []string `json:"operators"`
	ReservedSlotsHex string   `json:"reserved_slots_hex"`
}

type grantKeyRecordVector struct {
	GrantID          string `json:"grant_id"`
	AgentAddr        string `json:"agent_addr"`
	Status           string `json:"status"`
	ExpiresAt        string `json:"expires_at"`
	MaxPerTicket     string `json:"max_per_ticket"`
	DailyLimit       string `json:"daily_limit"`
	WindowStart      string `json:"window_start"`
	WindowSpent      string `json:"window_spent"`
	TotalLimit       string `json:"total_limit"`
	TotalSpent       string `json:"total_spent"`
	MaxOpenTickets   string `json:"max_open_tickets"`
	OpenTickets      string `json:"open_tickets"`
	ReservedSlotsHex string `json:"reserved_slots_hex"`
}

// grantViewCase is a grant or key box as the limit check reads it
// (testdata/grant_vectors.json has the check itself).
type grantViewCase struct {
	Name      string `json:"name"`
	Status    string `json:"status"`
	Active    bool   `json:"active"`
	KeyActive bool   `json:"key_active"`
	// The grant's deposit, what one ticket box takes of it, and the tickets
	// already open.
	AlgoBalance string `json:"algo_balance"`
	TicketMbr   string `json:"ticket_mbr"`
	OpenTickets string `json:"open_tickets"`
	FreeSlots   string `json:"free_slots"`
}

type operatorRecordVector struct {
	ID                   string        `json:"id"`
	OwnerAddr            string        `json:"owner_addr"`
	Status               string        `json:"status"`
	NFDAppID             string        `json:"nfd_app_id"`
	NextNodeID           string        `json:"next_node_id"`
	LiveNodeCount        string        `json:"live_node_count"`
	Metrics              metricsVector `json:"metrics"`
	UsdcEscrowed         string        `json:"usdc_escrowed"`
	TicketsResolvedAdmin string        `json:"tickets_resolved_admin"`
	TotalResolvedUsdc    string        `json:"total_resolved_usdc"`
	ReservedSlotsHex     string        `json:"reserved_slots_hex"`
	LatencySamples       string        `json:"latency_samples"`
}

type nodeRecordVector struct {
	OperatorID           string        `json:"operator_id"`
	NodeID               string        `json:"node_id"`
	Status               string        `json:"status"`
	SigningAddr          string        `json:"signing_addr"`
	BaseURL              string        `json:"base_url"`
	Metrics              metricsVector `json:"metrics"`
	UsdcEscrowed         string        `json:"usdc_escrowed"`
	Staging              string        `json:"staging"`
	TicketsResolvedAdmin string        `json:"tickets_resolved_admin"`
	TotalResolvedUsdc    string        `json:"total_resolved_usdc"`
	ReservedSlotsHex     string        `json:"reserved_slots_hex"`
	LatencySamples       string        `json:"latency_samples"`
}

// recordCase is one decode input. Exactly one of the record fields is set on
// success; Error is true when the decoder must refuse the bytes, and
// ErrorMessage is the exact refusal, so a decoder that drops its guard and
// fails later on an out-of-bounds read does not count as refusing.
type recordCase struct {
	Name         string                `json:"name"`
	OperatorID   string                `json:"operator_id,omitempty"`
	NodeID       string                `json:"node_id,omitempty"`
	DataHex      string                `json:"data_hex"`
	Error        bool                  `json:"error"`
	ErrorMessage string                `json:"error_message,omitempty"`
	Ticket       *ticketRecordVector   `json:"ticket,omitempty"`
	Operator     *operatorRecordVector `json:"operator,omitempty"`
	Node         *nodeRecordVector     `json:"node,omitempty"`
	GrantID      string                `json:"grant_id,omitempty"`
	Agent        string                `json:"agent,omitempty"`
	Grant        *grantRecordVector    `json:"grant,omitempty"`
	GrantKey     *grantKeyRecordVector `json:"grant_key,omitempty"`
}

type recordVectors struct {
	TicketSize   int             `json:"ticket_record_size"`
	OperatorSize int             `json:"operator_record_size"`
	NodeSize     int             `json:"node_record_size"`
	GrantSize    int             `json:"grant_record_size"`
	GrantKeySize int             `json:"grant_key_record_size"`
	Tickets      []recordCase    `json:"tickets"`
	Operators    []recordCase    `json:"operators"`
	Nodes        []recordCase    `json:"nodes"`
	Grants       []recordCase    `json:"grants"`
	GrantKeys    []recordCase    `json:"grant_keys"`
	GrantViews   []grantViewCase `json:"grant_views"`
}

type revenueCase struct {
	Name           string   `json:"name"`
	BucketsLastDay string   `json:"buckets_last_day"`
	RevenueBuckets []string `json:"revenue_buckets"`
	CurrentDay     string   `json:"current_day"`
	WindowDays     string   `json:"window_days"`
	Want           string   `json:"want"`
}

type classifyCase struct {
	Name      string `json:"name"`
	Status    string `json:"status"`
	PendingBy string `json:"pending_by"`
	ExpiresAt string `json:"expires_at"`
	Grace     string `json:"settlement_grace_seconds"`
	NowUnixMs string `json:"now_unix_ms"`
	Verdict   string `json:"verdict"`
}

// feeVectors pins the settle-group sizing. The fee itself is rail-neutral and
// pinned by testdata/settle_vectors.json.
type feeVectors struct {
	SettleInnerCount []struct {
		AmountCharged string `json:"amount_charged"`
		MaxPrice      string `json:"max_price"`
		GrantID       string `json:"grant_id"`
		Want          string `json:"want"`
	} `json:"settle_inner_count"`
	GrantSettleOpUps []struct {
		GrantID string `json:"grant_id"`
		Want    string `json:"want"`
	} `json:"grant_settle_op_ups"`
	Ring []struct {
		LastDay    string `json:"last_day"`
		CurrentDay string `json:"current_day"`
		Exact      string `json:"ring_opcodes"`
		Bounded    string `json:"bounded_ring_opcodes"`
	} `json:"ring"`
	RingOpUps []struct {
		Opcodes string `json:"opcodes"`
		Want    string `json:"want"`
	} `json:"op_ups_for_ring_opcodes"`
}

type escrowVectorsFile struct {
	Version   int               `json:"version"`
	Comment   string            `json:"comment"`
	Constants map[string]string `json:"constants"`
	BoxKeys   boxKeyVectors     `json:"box_keys"`
	Records   recordVectors     `json:"records"`
	Revenue   []revenueCase     `json:"revenue_windows"`
	Classify  []classifyCase    `json:"classify"`
	Fees      feeVectors        `json:"fees"`
}

func vectorAddr(seed byte) types.Address {
	var a types.Address
	copy(a[:], patternBytes(32, seed))
	return a
}

func buildBoxKeyVectors() boxKeyVectors {
	var v boxKeyVectors
	for _, id := range [][]byte{bytes.Repeat([]byte{0}, 16), patternBytes(16, 0x11)} {
		v.Ticket = append(v.Ticket, struct {
			IDHex  string `json:"ticket_id_hex"`
			KeyHex string `json:"key_hex"`
		}{hex.EncodeToString(id), hex.EncodeToString(TicketBoxKey(id))})
	}
	for _, id := range []uint64{0, 1, 258, 1<<53 + 1, ^uint64(0)} {
		v.Operator = append(v.Operator, struct {
			OperatorID string `json:"operator_id"`
			KeyHex     string `json:"key_hex"`
		}{u64(id), hex.EncodeToString(OperatorBoxKey(id))})
	}
	for _, p := range [][2]uint64{{1, 1}, {7, 300}, {^uint64(0), 1<<53 + 3}} {
		v.Node = append(v.Node, struct {
			OperatorID string `json:"operator_id"`
			NodeID     string `json:"node_id"`
			KeyHex     string `json:"key_hex"`
			PrefixHex  string `json:"operator_prefix_hex"`
		}{u64(p[0]), u64(p[1]), hex.EncodeToString(NodeBoxKey(p[0], p[1])), hex.EncodeToString(NodeBoxPrefixForOperator(p[0]))})
	}
	for _, seed := range []byte{0x01, 0x80} {
		a := vectorAddr(seed)
		v.FreeQuota = append(v.FreeQuota, struct {
			Payer  string `json:"payer"`
			KeyHex string `json:"key_hex"`
		}{a.String(), hex.EncodeToString(FreeQuotaBoxKey(a))})
	}
	for _, seed := range []byte{0x01, 0x80} {
		a := vectorAddr(seed)
		v.Tombstone = append(v.Tombstone, struct {
			Account string `json:"account"`
			KeyHex  string `json:"key_hex"`
		}{a.String(), hex.EncodeToString(TombstoneBoxKey(a))})
	}
	for _, id := range []uint64{1, 258, 1<<53 + 1} {
		v.Grant = append(v.Grant, struct {
			GrantID string `json:"grant_id"`
			KeyHex  string `json:"key_hex"`
		}{u64(id), hex.EncodeToString(GrantBoxKey(id))})
		a := vectorAddr(byte(id))
		v.GrantKey = append(v.GrantKey, struct {
			GrantID   string `json:"grant_id"`
			Agent     string `json:"agent"`
			KeyHex    string `json:"key_hex"`
			PrefixHex string `json:"grant_prefix_hex"`
		}{u64(id), a.String(), hex.EncodeToString(GrantKeyBoxKey(id, a)), hex.EncodeToString(GrantKeyBoxPrefixForGrant(id))})
	}
	for _, c := range grantIDSpellings {
		got := ""
		if id, err := ParseGrantID(c.text); err == nil {
			got = u64(id)
		}
		v.GrantIDs = append(v.GrantIDs, struct {
			Text    string `json:"text"`
			GrantID string `json:"grant_id"`
		}{c.text, got})
	}
	payer := vectorAddr(0x42)
	ticketID := patternBytes(16, 0x33)
	owner, treasury := vectorAddr(0x43), vectorAddr(0x44)
	for _, c := range []struct {
		name    string
		grantID uint64
	}{{"wallet_ticket", 0}, {"grant_ticket_names_its_grant_and_no_payer", 9}} {
		var keys []string
		for _, r := range endingBoxReferences(ticketID, 12, 3, c.grantID, payer) {
			keys = append(keys, hex.EncodeToString(r.Name))
		}
		v.EndingRefs = append(v.EndingRefs, endingRefsVector{
			Name: c.name, TicketIDHex: hex.EncodeToString(ticketID), OperatorID: "12", NodeID: "3", GrantID: u64(c.grantID),
			Payer: payer.String(), OperatorOwner: owner.String(), Treasury: treasury.String(),
			KeysHex: keys, Accounts: endingAccounts(payer.String(), owner.String(), treasury.String(), c.grantID),
		})
	}
	for _, c := range []struct {
		name     string
		maxPrice uint64
	}{{"paid_open_omits_quota_box", 1_500_000}, {"free_open_references_quota_box", 0}} {
		refs := OpenBoxReferences(12, 3, ticketID, payer, c.maxPrice)
		keys := make([]string, len(refs))
		for i, r := range refs {
			keys[i] = hex.EncodeToString(r.Name)
		}
		v.OpenRefs = append(v.OpenRefs, struct {
			Name        string   `json:"name"`
			OperatorID  string   `json:"operator_id"`
			NodeID      string   `json:"node_id"`
			TicketIDHex string   `json:"ticket_id_hex"`
			Payer       string   `json:"payer"`
			MaxPrice    string   `json:"max_price"`
			KeysHex     []string `json:"keys_hex"`
		}{c.name, "12", "3", hex.EncodeToString(ticketID), payer.String(), u64(c.maxPrice), keys})
	}
	return v
}

func ticketVector(r *TicketRecord) *ticketRecordVector {
	return &ticketRecordVector{
		PayerAddr: r.PayerAddr, OperatorID: u64(r.OperatorID), NodeID: u64(r.NodeID),
		OperatorOwnerAddr: r.OperatorOwnerAddr, NodeSigningAddr: r.NodeSigningAddr,
		MaxPrice: u64(r.MaxPrice), OpenedAt: u64(r.OpenedAt), ExpiresAt: u64(r.ExpiresAt),
		SettlementGraceSeconds: u64(r.SettlementGraceSeconds), Status: u64(r.Status),
		PendingAmount: u64(r.PendingAmount), PendingBy: u64(r.PendingBy),
		PendingDigestHex: hex.EncodeToString(r.PendingDigest[:]),
		PendingTtftMs:    u64(r.PendingTtftMs), PendingDecodeMs: u64(r.PendingDecodeMs),
		PendingInputCount: u64(r.PendingInputCount), PendingOutputCount: u64(r.PendingOutputCount),
		PendingOutputUsageType:    u64(r.PendingOutputUsageType),
		PendingAuxOutputUsageType: u64(r.PendingAuxOutputUsageType),
		PendingAuxOutputCount:     u64(r.PendingAuxOutputCount),
		FeeBps:                    u64(r.FeeBps), DiscountBps: u64(r.DiscountBps),
		FrozenAt: u64(r.FrozenAt), FreezeOrigin: u64(r.FreezeOrigin), GrantID: u64(r.GrantID),
		ReservedSlotsHex: hex.EncodeToString(r.ReservedSlots[:]),
	}
}

func buildGrantVectors(v *recordVectors) {
	for _, in := range []struct {
		name string
		data []byte
	}{
		{"pattern_exact_size", patternBytes(grantRecordSize, 0x71)},
		{"pattern_trailing_bytes_ignored", patternBytes(grantRecordSize+4, 0x72)},
		{"one_byte_short", patternBytes(grantRecordSize-1, 0x71)},
	} {
		c := recordCase{Name: in.name, GrantID: "9", DataHex: hex.EncodeToString(in.data)}
		if r, err := parseGrantRecord(9, in.data); err != nil {
			c.Error, c.ErrorMessage = true, err.Error()
		} else {
			c.Grant = &grantRecordVector{
				ID: u64(r.ID), OwnerAddr: r.OwnerAddr, Status: u64(r.Status),
				UsdcBalance: u64(r.UsdcBalance), AlgoBalance: u64(r.AlgoBalance),
				OpenTickets: u64(r.OpenTickets), KeyCount: u64(r.KeyCount), ExpiresAt: u64(r.ExpiresAt),
				DailyLimit: u64(r.DailyLimit), WindowStart: u64(r.WindowStart), WindowSpent: u64(r.WindowSpent),
				Operators: u64s(r.Operators[:]), ReservedSlotsHex: hex.EncodeToString(r.ReservedSlots[:]),
			}
		}
		v.Grants = append(v.Grants, c)
	}
	agent := vectorAddr(0x73)
	for _, in := range []struct {
		name string
		data []byte
	}{
		{"pattern_exact_size", patternBytes(grantKeyRecordSize, 0x74)},
		{"pattern_trailing_bytes_ignored", patternBytes(grantKeyRecordSize+4, 0x75)},
		{"one_byte_short", patternBytes(grantKeyRecordSize-1, 0x74)},
	} {
		c := recordCase{Name: in.name, GrantID: "9", Agent: agent.String(), DataHex: hex.EncodeToString(in.data)}
		if r, err := parseGrantKeyRecord(9, agent, in.data); err != nil {
			c.Error, c.ErrorMessage = true, err.Error()
		} else {
			c.GrantKey = &grantKeyRecordVector{
				GrantID: u64(r.GrantID), AgentAddr: r.AgentAddr, Status: u64(r.Status), ExpiresAt: u64(r.ExpiresAt),
				MaxPerTicket: u64(r.MaxPerTicket), DailyLimit: u64(r.DailyLimit),
				WindowStart: u64(r.WindowStart), WindowSpent: u64(r.WindowSpent),
				TotalLimit: u64(r.TotalLimit), TotalSpent: u64(r.TotalSpent),
				MaxOpenTickets: u64(r.MaxOpenTickets), OpenTickets: u64(r.OpenTickets),
				ReservedSlotsHex: hex.EncodeToString(r.ReservedSlots[:]),
			}
		}
		v.GrantKeys = append(v.GrantKeys, c)
	}
	for _, c := range []struct {
		name                    string
		status, algo, mbr, open uint64
	}{
		{"active", GrantStatusActive, 100_000, 34_100, 0},
		{"revoked", GrantStatusRevoked, 100_000, 34_100, 0},
		{"unknown_status", 3, 100_000, 34_100, 0},
		{"some_slots_taken", GrantStatusActive, 102_300, 34_100, 2},
		{"every_slot_taken", GrantStatusActive, 102_300, 34_100, 3},
		{"more_open_than_the_deposit_backs", GrantStatusActive, 102_299, 34_100, 3},
		{"deposit_size_not_loaded", GrantStatusActive, 102_300, 0, 0},
	} {
		g := (&GrantRecord{Status: c.status, AlgoBalance: c.algo, OpenTickets: c.open}).View(c.mbr)
		v.GrantViews = append(v.GrantViews, grantViewCase{
			Name: c.name, Status: u64(c.status), Active: g.Active, KeyActive: (&GrantKeyRecord{Status: c.status}).View().Active,
			AlgoBalance: u64(c.algo), TicketMbr: u64(c.mbr), OpenTickets: u64(c.open), FreeSlots: u64(g.FreeSlots),
		})
	}
}

func buildRecordVectors(t *testing.T) recordVectors {
	t.Helper()
	v := recordVectors{
		TicketSize: ticketRecordSize, OperatorSize: operatorRecordSize, NodeSize: nodeRecordSize,
		GrantSize: grantRecordSize, GrantKeySize: grantKeyRecordSize,
	}
	buildGrantVectors(&v)

	ticketInputs := []struct {
		name string
		data []byte
	}{
		{"pattern_exact_size", patternBytes(ticketRecordSize, 0x05)},
		{"pattern_trailing_bytes_ignored", patternBytes(ticketRecordSize+6, 0x9b)},
		{"one_byte_short", patternBytes(ticketRecordSize-1, 0x05)},
	}
	for _, in := range ticketInputs {
		c := recordCase{Name: in.name, DataHex: hex.EncodeToString(in.data)}
		if r, err := parseTicketRecord(in.data); err != nil {
			c.Error, c.ErrorMessage = true, err.Error()
		} else {
			c.Ticket = ticketVector(r)
		}
		v.Tickets = append(v.Tickets, c)
	}

	opInputs := []struct {
		name string
		id   uint64
		data []byte
	}{
		{"pattern_exact_size", 9, patternBytes(operatorRecordSize, 0x07)},
		{"pattern_trailing_bytes_ignored", 1<<53 + 5, patternBytes(operatorRecordSize+3, 0xc4)},
		{"one_byte_short", 9, patternBytes(operatorRecordSize-1, 0x07)},
	}
	for _, in := range opInputs {
		c := recordCase{Name: in.name, OperatorID: u64(in.id), DataHex: hex.EncodeToString(in.data)}
		if r, err := parseOperatorRecord(in.id, in.data); err != nil {
			c.Error, c.ErrorMessage = true, err.Error()
		} else {
			c.Operator = &operatorRecordVector{
				ID: u64(r.ID), OwnerAddr: r.OwnerAddr, Status: u64(r.Status), NFDAppID: u64(r.NFDAppID),
				NextNodeID: u64(r.NextNodeID), LiveNodeCount: u64(r.LiveNodeCount),
				Metrics: metricsOf(r.RecordMetrics), UsdcEscrowed: u64(r.UsdcEscrowed),
				TicketsResolvedAdmin: u64(r.TicketsResolvedAdmin), TotalResolvedUsdc: u64(r.TotalResolvedUsdc),
				ReservedSlotsHex: hex.EncodeToString(r.ReservedSlots[:]), LatencySamples: u64(r.LatencySamples),
			}
		}
		v.Operators = append(v.Operators, c)
	}

	// Node boxes carry a length-prefixed, zero-padded base URL, so the pattern
	// fill is overwritten there with a real URL to exercise the length byte and
	// the trailing-NUL trim.
	withURL := func(seed byte, url string, declaredLen int, extra int) []byte {
		b := patternBytes(nodeRecordSize+extra, seed)
		b[33] = byte(declaredLen)
		for i := 34; i < 34+BaseURLMax; i++ {
			b[i] = 0
		}
		copy(b[34:], url)
		return b
	}
	const bomURL = "\xef\xbb\xbfhttps://bom.example"
	nodeInputs := []struct {
		name         string
		opID, nodeID uint64
		data         []byte
	}{
		{"pattern_with_url", 4, 2, withURL(0x0d, "https://node.example.com:9090", len("https://node.example.com:9090"), 0)},
		{"declared_length_covers_trailing_nuls", 4, 3, withURL(0x2e, "https://n.example", len("https://n.example")+4, 5)},
		{"url_at_max_length", 1<<53 + 1, 9, withURL(0x61, string(bytes.Repeat([]byte("a"), BaseURLMax)), BaseURLMax, 0)},
		// The contract never clears the slack after the declared length when a
		// shorter URL replaces a longer one, so a decoder must stop at the length
		// byte rather than at the first NUL.
		{"bytes_past_declared_length_ignored", 4, 5, func() []byte {
			b := withURL(0x3a, "https://short.example", len("https://short.example"), 0)
			copy(b[34+len("https://short.example"):34+BaseURLMax], patternBytes(BaseURLMax, 0x3b))
			return b
		}()},
		// A leading U+FEFF is part of the stored URL; a UTF-8 decoder that strips
		// a BOM by default would hand back a different string than Go does.
		{"leading_bom_preserved", 4, 6, withURL(0x4c, bomURL, len(bomURL), 0)},
		{"declared_range_all_nul", 4, 8, withURL(0x5e, "", 4, 0)},
		{"declared_length_over_max", 4, 2, withURL(0x0d, "https://x", BaseURLMax+1, 0)},
		{"one_byte_short", 4, 2, withURL(0x0d, "https://x", 9, 0)[:nodeRecordSize-1]},
	}
	for _, in := range nodeInputs {
		c := recordCase{Name: in.name, OperatorID: u64(in.opID), NodeID: u64(in.nodeID), DataHex: hex.EncodeToString(in.data)}
		if r, err := parseNodeRecord(in.opID, in.nodeID, in.data); err != nil {
			c.Error, c.ErrorMessage = true, err.Error()
		} else {
			c.Node = &nodeRecordVector{
				OperatorID: u64(r.OperatorID), NodeID: u64(r.NodeID), Status: u64(r.Status),
				SigningAddr: r.SigningAddr, BaseURL: r.BaseURL, Metrics: metricsOf(r.RecordMetrics),
				UsdcEscrowed: u64(r.UsdcEscrowed), Staging: u64(r.Staging),
				TicketsResolvedAdmin: u64(r.TicketsResolvedAdmin), TotalResolvedUsdc: u64(r.TotalResolvedUsdc),
				ReservedSlotsHex: hex.EncodeToString(r.ReservedSlots[:]), LatencySamples: u64(r.LatencySamples),
			}
		}
		v.Nodes = append(v.Nodes, c)
	}

	for _, set := range [][]recordCase{v.Tickets, v.Operators, v.Nodes, v.Grants, v.GrantKeys} {
		var ok, bad int
		for _, c := range set {
			if c.Error {
				bad++
			} else {
				ok++
			}
		}
		if ok == 0 || bad == 0 {
			t.Fatalf("every record kind needs both decoded and refused cases (ok=%d refused=%d)", ok, bad)
		}
	}
	return v
}

func buildRevenueVectors() []revenueCase {
	var buckets [RevenueBucketCount]uint64
	for i := range buckets {
		buckets[i] = uint64(1000 + i*7)
	}
	const last = 20_000 // a day index; slot = day % 30
	// 20_011 sits on slot 1, so a 7-day window ending there walks back across
	// the slot-0 / slot-29 seam.
	const lastNearWrap = 20_011
	cases := []struct {
		name               string
		lastDay, day, days uint64
	}{
		{"window_crosses_ring_wrap", lastNearWrap, lastNearWrap, 7},
		{"window_crosses_ring_wrap_after_gap", lastNearWrap, lastNearWrap + 2, 7},
		{"same_day_24h", last, last, 1},
		{"same_day_7d", last, last, 7},
		{"same_day_30d", last, last, 30},
		{"three_days_later_7d", last, last + 3, 7},
		{"window_entirely_after_last_write", last, last + 40, 7},
		{"clock_behind_last_write", last, last - 1, 7},
		{"never_written", 0, last, 30},
		{"window_zero", last, last, 0},
		{"window_over_ring", last, last, 31},
		{"early_epoch_current_day_below_window", 3, 4, 30},
	}
	out := make([]revenueCase, 0, len(cases))
	for _, c := range cases {
		b := buckets
		out = append(out, revenueCase{
			Name: c.name, BucketsLastDay: u64(c.lastDay), RevenueBuckets: u64s(b[:]),
			CurrentDay: u64(c.day), WindowDays: u64(c.days),
			Want: u64(windowedRingRevenue(c.lastDay, &b, c.day, c.days)),
		})
	}
	return out
}

func buildClassifyVectors() []classifyCase {
	const expires, grace = 1_800_000_000, 600
	deadlineMs := int64(expires+grace) * 1000
	type sc struct {
		name              string
		status, pendingBy uint64
	}
	states := []sc{
		{"open", StatusOpen, PendingNone},
		{"pending_by_payer", StatusPendingSettle, PendingByPayer},
		{"pending_by_operator", StatusPendingSettle, PendingByOperator},
		{"pending_no_side", StatusPendingSettle, PendingNone},
		{"frozen", StatusFrozen, PendingNone},
		{"frozen_with_operator_claim", StatusFrozen, PendingByOperator},
		{"settled_never_written", StatusSettled, PendingNone},
		{"refunded_never_written", StatusRefunded, PendingNone},
		{"future_status", 9, PendingByPayer},
	}
	clocks := []struct {
		name string
		ms   int64
	}{
		{"before_deadline", deadlineMs - 60_000},
		{"at_deadline", deadlineMs},
		{"one_ms_after_deadline", deadlineMs + 1},
		{"long_after_deadline", deadlineMs + 86_400_000},
	}
	var out []classifyCase
	for _, s := range states {
		for _, c := range clocks {
			rec := &TicketRecord{Status: s.status, PendingBy: s.pendingBy, ExpiresAt: expires, SettlementGraceSeconds: grace}
			out = append(out, classifyCase{
				Name: s.name + "/" + c.name, Status: u64(s.status), PendingBy: u64(s.pendingBy),
				ExpiresAt: u64(expires), Grace: u64(grace), NowUnixMs: strconv.FormatInt(c.ms, 10),
				Verdict: Classify(rec, time.UnixMilli(c.ms)).String(),
			})
		}
	}
	return out
}

func buildFeeVectors() feeVectors {
	var v feeVectors
	for _, grantID := range []uint64{0, 3} {
		for _, c := range [][2]uint64{{0, 0}, {0, 5}, {5, 5}, {5, 9}, {9, 5}} {
			v.SettleInnerCount = append(v.SettleInnerCount, struct {
				AmountCharged string `json:"amount_charged"`
				MaxPrice      string `json:"max_price"`
				GrantID       string `json:"grant_id"`
				Want          string `json:"want"`
			}{u64(c[0]), u64(c[1]), u64(grantID), u64(SettleInnerCount(c[0], c[1], grantID))})
		}
		v.GrantSettleOpUps = append(v.GrantSettleOpUps, struct {
			GrantID string `json:"grant_id"`
			Want    string `json:"want"`
		}{u64(grantID), u64(grantSettleOpUps(grantID))})
	}
	for _, c := range [][2]uint64{{0, 0}, {0, 100}, {100, 100}, {100, 99}, {100, 101}, {100, 104}, {100, 105}, {100, 129}, {100, 130}, {100, 131}, {100, 500}} {
		v.Ring = append(v.Ring, struct {
			LastDay    string `json:"last_day"`
			CurrentDay string `json:"current_day"`
			Exact      string `json:"ring_opcodes"`
			Bounded    string `json:"bounded_ring_opcodes"`
		}{u64(c[0]), u64(c[1]), u64(ringOpcodes(c[0], c[1])), u64(BoundedRingOpcodes(c[0], c[1]))})
	}
	for _, n := range []uint64{0, 1, 120, 240, 669, 670, 1348, 1349, 1360, 2027, 2028, 2080, 2240, 2320} {
		v.RingOpUps = append(v.RingOpUps, struct {
			Opcodes string `json:"opcodes"`
			Want    string `json:"want"`
		}{u64(n), u64(OpUpsForRingOpcodes(n))})
	}
	return v
}

func buildEscrowVectors(t *testing.T) escrowVectorsFile {
	return escrowVectorsFile{
		Version: 1,
		Comment: "Cross-impl golden vectors for proto/go/escrow's pure half: box keys, fixed-offset record " +
			"decoders, revenue windows, Classify, settle sizing. uint64 values are decimal strings. Generated by " +
			"proto/go/escrow/vectors_test.go; regenerate with `cd proto/go && go test ./escrow -run TestEscrowVectors -update`.",
		Constants: buildConstantVectors(),
		BoxKeys:   buildBoxKeyVectors(),
		Records:   buildRecordVectors(t),
		Revenue:   buildRevenueVectors(),
		Classify:  buildClassifyVectors(),
		Fees:      buildFeeVectors(),
	}
}

// buildConstantVectors pins the exported constants no vectored function reads
// — a consumer filtering evicted operators by a drifted value would otherwise
// be wrong with every other case green. Keyed by the TS export name.
func buildConstantVectors() map[string]string {
	return map[string]string{
		"STATUS_OPEN":                   u64(StatusOpen),
		"STATUS_SETTLED":                u64(StatusSettled),
		"STATUS_REFUNDED":               u64(StatusRefunded),
		"STATUS_FROZEN":                 u64(StatusFrozen),
		"STATUS_PENDING_SETTLE":         u64(StatusPendingSettle),
		"PENDING_NONE":                  u64(PendingNone),
		"PENDING_BY_OPERATOR":           u64(PendingByOperator),
		"PENDING_BY_PAYER":              u64(PendingByPayer),
		"FREEZE_ORIGIN_NONE":            u64(FreezeOriginNone),
		"FREEZE_ORIGIN_SETTLE_MISMATCH": u64(FreezeOriginSettleMismatch),
		"FREEZE_ORIGIN_PROTEST":         u64(FreezeOriginProtest),
		"OPERATOR_STATUS_ACTIVE":        u64(OperatorStatusActive),
		"OPERATOR_STATUS_EVICTED":       u64(OperatorStatusEvicted),
		"NODE_STATUS_ACTIVE":            u64(NodeStatusActive),
		"GRANT_STATUS_ACTIVE":           u64(GrantStatusActive),
		"GRANT_STATUS_REVOKED":          u64(GrantStatusRevoked),
		"BPS_DENOMINATOR":               u64(BpsDenominator),
		"REVENUE_BUCKET_COUNT":          u64(RevenueBucketCount),
		"OUTPUT_UNITS_LEN":              u64(OutputUnitsLen),
		"SECONDS_PER_DAY":               u64(SecondsPerDay),
		"BASE_URL_MAX":                  u64(BaseURLMax),
	}
}

func TestEscrowVectors(t *testing.T) {
	got, err := json.MarshalIndent(buildEscrowVectors(t), "", "  ")
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	got = append(got, '\n')
	if *updateEscrowVectors {
		if err := os.WriteFile(escrowVectorsPath, got, 0o644); err != nil {
			t.Fatalf("write %s: %v", escrowVectorsPath, err)
		}
		t.Logf("wrote %s", escrowVectorsPath)
		return
	}
	want, err := os.ReadFile(escrowVectorsPath)
	if err != nil {
		t.Fatalf("read %s (regenerate with -update): %v", escrowVectorsPath, err)
	}
	if !bytes.Equal(want, got) {
		t.Fatalf("%s is stale: escrow output changed. If intentional, run "+
			"`cd proto/go && go test ./escrow -run TestEscrowVectors -update` "+
			"and port the same change to proto/ts/src/escrow.", escrowVectorsPath)
	}
}
