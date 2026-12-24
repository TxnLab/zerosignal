/*
 * Copyright (c) 2026. TxnLab Inc.
 * SPDX-License-Identifier: Apache-2.0
 */

package zs

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/algorand/go-algorand-sdk/v2/crypto"
	"github.com/algorand/go-algorand-sdk/v2/types"

	"github.com/TxnLab/zerosignal/go/algo"
	"github.com/TxnLab/zerosignal/go/algod"
	"github.com/TxnLab/zerosignal/go/escrow"
	"github.com/TxnLab/zerosignal/go/solana"
	"github.com/TxnLab/zerosignal/go/solana/zsescrow"
	"github.com/TxnLab/zerosignal/go/ticket"
)

// algorandFeePayer signs for a new address with no key behind it.
func algorandFeePayer() *escrow.FeePayer {
	addr := crypto.GenerateAccount().Address.String()
	return &escrow.FeePayer{Addr: addr, Signer: algo.SignWithAccountForATC(encodingSigner{fakeSigner{addr: addr}}, addr)}
}

func newSolanaSponsor() (*SolanaFeePayer, *countingSolanaSigner) {
	s := &countingSolanaSigner{testSolanaSigner: testSolanaSigner{ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x5a}, 32))}}
	return &SolanaFeePayer{Key: s.pub(), Signer: s}, s
}

// New refuses a fee payer that would never be used or could never sign, rather
// than leave the host to find out when a dispute can't be filed.
func TestNew_RefusesAFeePayerThatCannotPay(t *testing.T) {
	agent := crypto.GenerateAccount().Address.String()
	good := algorandFeePayer()
	sponsor, _ := newSolanaSponsor()
	algorand := Config{Signer: fakeSigner{addr: agent}, GrantID: "7", FeePayer: good}
	algorand.Network = Network{Algod: algod.Config{Endpoint: "http://algod.invalid"}, EscrowAppID: 1}
	sol := Config{SolanaSigner: newTestSolanaSigner(), GrantID: testGrantAccount, SolanaFeePayer: sponsor, Network: SolanaLocalnet()}
	with := func(c Config, edit func(*Config)) Config {
		edit(&c)
		return c
	}
	for _, tc := range []struct {
		name string
		cfg  Config
		want string
	}{
		{"for a payer with its own funds", with(algorand, func(c *Config) { c.GrantID = "" }), "set GrantID"},
		{"beside a supplied wallet", with(algorand, func(c *Config) { c.Wallet = newGrantWallet() }), "goes on the wallet you build"},
		{"with no address", with(algorand, func(c *Config) { c.FeePayer = &escrow.FeePayer{Signer: good.Signer} }), "no valid address"},
		{"with a Solana address", with(algorand, func(c *Config) { c.FeePayer = &escrow.FeePayer{Addr: testGrantAccount, Signer: good.Signer} }), "no valid address"},
		{"with no signer", with(algorand, func(c *Config) { c.FeePayer = &escrow.FeePayer{Addr: good.Addr} }), "no signer"},
		{"that is the agent", with(algorand, func(c *Config) { c.FeePayer = &escrow.FeePayer{Addr: agent, Signer: good.Signer} }), "agent key itself"},
		{"of the other rail, on Algorand", with(algorand, func(c *Config) { c.FeePayer, c.SolanaFeePayer = nil, sponsor }), "takes FeePayer"},
		{"of the other rail, on Solana", with(sol, func(c *Config) { c.FeePayer, c.SolanaFeePayer = good, nil }), "takes SolanaFeePayer"},
		{"on Solana with no key", with(sol, func(c *Config) { c.SolanaFeePayer = &SolanaFeePayer{Signer: sponsor.Signer} }), "no valid address"},
		{"on Solana with no signer", with(sol, func(c *Config) { c.SolanaFeePayer = &SolanaFeePayer{Key: sponsor.Key} }), "no signer"},
		{"that is the agent, on Solana", with(sol, func(c *Config) {
			c.SolanaFeePayer = &SolanaFeePayer{Key: newTestSolanaSigner().pub(), Signer: sponsor.Signer}
		}), "agent key itself"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := New(t.Context(), tc.cfg)
			var e *Error
			if !errors.As(err, &e) || e.Code != "invalid_config" || !strings.Contains(e.Message, tc.want) {
				t.Fatalf("err = %v, want invalid_config %q", err, tc.want)
			}
		})
	}
}

// An agent New built with a fee payer sends each call of its own at fee 0, the
// fee payer's payment beside it, without its empty balance being read first:
// this algod answers no account read.
func TestNew_FeePayerPaysForAnUnfundedAgent(t *testing.T) {
	url, _, submitted := fakeEscrowAlgod(t, 123_400)
	agent, sponsor := crypto.GenerateAccount().Address, algorandFeePayer()
	cfg := suppliedParts(t)
	cfg.Signer = encodingSigner{fakeSigner{addr: agent.String()}}
	cfg.Network.Algod = algod.Config{Network: "testnet", Endpoint: url}
	cfg.Wallet, cfg.GrantID, cfg.FeePayer = nil, "7", sponsor
	c, err := New(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.Close)
	rec := TicketRecord{TicketID: "NkImzFiSJz3WK6cx7PFU1Q==", Target: NodeRef{Op: 3, Node: 4}, MaxPrice: 99}
	h := walletChain{c.Config().Wallet.(*Wallet)}.handle(rec, &escrow.TicketRecord{OperatorOwnerAddr: testSignerAddr, GrantID: 7})
	receipt := &ticket.UsageReceipt{AmountCharged: 11, Sig: base64.StdEncoding.EncodeToString(make([]byte, 64))}
	for _, tc := range []struct {
		method string
		call   func() (uint64, error)
	}{
		{"settle", func() (uint64, error) {
			res, err := h.AckSettle(t.Context(), receipt, "")
			return res.FeeMicroalgos, err
		}},
		{"protest", func() (uint64, error) {
			_, fee, err := h.Protest(t.Context(), receipt, escrow.ProtestReasonBodyHash)
			return fee, err
		}},
		{"refundInactive", func() (uint64, error) { _, err := h.RefundInactive(t.Context()); return 0, err }},
		{"settleLapsed", func() (uint64, error) { _, err := h.SettleLapsed(t.Context()); return 0, err }},
	} {
		before := len(submitted())
		fee, err := tc.call()
		if err != nil {
			t.Fatalf("%s: %v", tc.method, err)
		}
		sent := submitted()[before:]
		if len(sent) != 2 || len(escrowCalls(t, sent[:1], tc.method)) != 1 {
			t.Fatalf("%s: sent %+v, want the call and the fee payer's payment", tc.method, sent)
		}
		if sent[0].Sender != agent || sent[0].Fee != 0 || fee != 0 {
			t.Errorf("%s: from %s at fee %d, reported %d; want the agent's, free", tc.method, sent[0].Sender, sent[0].Fee, fee)
		}
		if sent[1].Sender.String() != sponsor.Addr || sent[1].Fee < 2_000 || sent[1].Group == (types.Digest{}) || sent[1].Group != sent[0].Group {
			t.Errorf("%s: second transaction %+v, want the fee payer's in the same group", tc.method, sent[1])
		}
	}
}

// On Solana the fee payer takes the transaction's first signature and the
// agent the next, over the instructions the agent alone would have sent. The
// cluster checks both signatures.
func TestSolanaHandle_FeePayerPaysForAnUnfundedAgent(t *testing.T) {
	f := newSolanaGrantFixture(t, 0)
	sponsor, signer := newSolanaSponsor()
	f.wallet.feePayer = sponsor
	h := f.handle()
	receipt := &ticket.UsageReceipt{TicketID: f.ticket.TicketID, AmountCharged: 11, Sig: base64.StdEncoding.EncodeToString(make([]byte, 64))}
	e := zsescrow.Ending{Submitter: f.wallet.payer, OperatorID: 1, NodeID: 1, TicketID: [16]byte(bytes.Repeat([]byte{0x70}, 16)),
		RentPayer: f.grant, Payer: f.wallet.payer, Grant: f.grant}
	d := f.cluster.d
	for _, tc := range []struct {
		name string
		call func() (string, uint64, error)
		ixs  []solana.Instruction // nil where another test compares them
	}{
		{"refund", func() (string, uint64, error) { s, err := h.RefundInactive(t.Context()); return s, 0, err }, []solana.Instruction{d.RefundInactive(e)}},
		{"lapse", func() (string, uint64, error) { s, err := h.SettleLapsed(t.Context()); return s, 0, err }, []solana.Instruction{d.SettleLapsed(e)}},
		{"ack", func() (string, uint64, error) {
			r, err := h.AckSettle(t.Context(), receipt, "")
			return r.TxID, r.FeeMicroalgos, err
		}, []solana.Instruction{d.Ack(e, solanaClaimFields(settleArgsOf(receipt)))}},
		{"protest", func() (string, uint64, error) {
			return h.Protest(t.Context(), receipt, escrow.ProtestReasonBodyHash)
		}, nil},
	} {
		n := len(f.cluster.acks)
		sig, fee, err := tc.call()
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if len(f.cluster.acks) != n+1 {
			t.Fatalf("%s: %d transactions sent, want 1", tc.name, len(f.cluster.acks)-n)
		}
		tx := f.cluster.acks[n]
		if len(tx.Signatures) != 2 || tx.Message.AccountKeys[0] != sponsor.Key || tx.Message.AccountKeys[1] != f.wallet.payer {
			t.Errorf("%s: %d signatures by %v, want the fee payer's and then the agent's", tc.name, len(tx.Signatures), tx.Message.AccountKeys[:2])
		}
		if sig != tx.Signatures[0].String() || fee != 0 {
			t.Errorf("%s: reported %s at fee %d, want the transaction's first signature and 0", tc.name, sig, fee)
		}
		if tc.ixs == nil {
			continue
		}
		want, err := solana.Compile(sponsor.Key, solana.Hash{9}, tc.ixs, solana.Legacy)
		if err != nil {
			t.Fatal(err)
		}
		wantBytes, _ := want.MarshalBinary()
		if got, _ := tx.Message.MarshalBinary(); !bytes.Equal(got, wantBytes) {
			t.Errorf("%s: not the message that ends the grant's ticket", tc.name)
		}
	}
	if got := signer.asked.Load(); got != 4 {
		t.Errorf("the fee payer signed %d times, want 4", got)
	}
}

type refusingSolanaSigner struct{ err error }

func (s refusingSolanaSigner) SignTransactionMessage(context.Context, string, []byte) ([]byte, error) {
	return nil, s.err
}

func TestSolanaWallet_FeePayerRefusalSendsNothing(t *testing.T) {
	f := newSolanaGrantFixture(t, 0)
	sponsor, _ := newSolanaSponsor()
	over := errors.New("over budget")
	f.wallet.feePayer = &SolanaFeePayer{Key: sponsor.Key, Signer: refusingSolanaSigner{over}}
	if _, err := f.handle().RefundInactive(t.Context()); !errors.Is(err, over) || errors.Is(err, ErrAgentUnfunded) {
		t.Errorf("err = %v, want the fee payer's own refusal", err)
	}
	if len(f.cluster.acks) != 0 {
		t.Errorf("%d transactions sent", len(f.cluster.acks))
	}
	if _, err := NewSolanaWallet(t.Context(), SolanaWalletConfig{RPC: f.cluster, Deployment: f.cluster.d, Signer: f.signer, Grant: f.grant,
		FeePayer: &SolanaFeePayer{Key: sponsor.Key}}); err == nil || !strings.Contains(err.Error(), "no Signer") {
		t.Errorf("err = %v, want a refusal of a fee payer with no signer", err)
	}
}

// An agent key is given no USDC account, by itself or by a fee payer: the
// grant's own pays and takes the refunds, and the rent would come from a key
// that holds nothing.
func TestSolanaWallet_AgentNeedsNoUSDCAccount(t *testing.T) {
	f := newSolanaGrantFixture(t, 1_000_000)
	f.wallet.feePayer, _ = newSolanaSponsor()
	if sig, err := f.wallet.EnsureUSDCAccount(t.Context()); err != nil || sig != "" || len(f.cluster.acks) != 0 {
		t.Errorf("EnsureUSDCAccount = %q, %v; %d sent, want nothing done", sig, err, len(f.cluster.acks))
	}
}

func TestNew_HandsTheSolanaWalletItsFeePayer(t *testing.T) {
	addr, acct, _ := solanaConfigAccount(t, zsescrow.ProgramID)
	srv := httptest.NewServer(&fakeSolanaRPC{genesis: solana.Hash{9}, accounts: map[string]solanaRegistryAccount{addr: acct}})
	t.Cleanup(srv.Close)
	network := SolanaLocalnet()
	network.Solana.RPCEndpoint, network.Solana.Program = srv.URL, zsescrow.ProgramID
	sponsor, _ := newSolanaSponsor()
	c, err := New(t.Context(), Config{SolanaSigner: newTestSolanaSigner(), Network: network, DisableTEE: true, GrantID: testGrantAccount, SolanaFeePayer: sponsor})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.Close)
	if w := c.Config().Wallet.(*SolanaWallet); w.feePayer != sponsor || w.grant.String() != testGrantAccount {
		t.Errorf("wallet fee payer %+v on grant %s", w.feePayer, w.grant)
	}
}
