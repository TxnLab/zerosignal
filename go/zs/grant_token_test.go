/*
 * Copyright (c) 2026. TxnLab Inc.
 * SPDX-License-Identifier: Apache-2.0
 */

package zs

// Generates / verifies proto/testdata/grant_token_vectors.json, which
// sdk/test/grant-token.test.ts replays: what a grant token reads as, the ones
// refused, the network each makes of the one configured, and what a new one
// names.
//
//	cd proto/go && go test ./zs -run TestGrantTokenVectors -update

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/algorand/go-algorand-sdk/v2/crypto"

	"github.com/TxnLab/zerosignal/go/algod"
	"github.com/TxnLab/zerosignal/go/keystore"
	"github.com/TxnLab/zerosignal/go/solana/zsescrow"
	"github.com/TxnLab/zerosignal/go/ticket"
)

const grantTokenVectorsPath = "../../testdata/grant_token_vectors.json"

type grantTokenVector struct {
	Name    string `json:"name"`
	Token   string `json:"token"`
	Network string `json:"network"`
	Escrow  string `json:"escrow"`
	GrantID string `json:"grant_id"`
	Seed    string `json:"seed_hex"`
	Address string `json:"address"`
}

type grantTokenRefusal struct {
	Name  string `json:"name"`
	Token string `json:"token"`
	Error string `json:"error"`
}

// grantTokenNetwork is On: Configured nil is a Network left unset.
type grantTokenNetwork struct {
	Name       string                   `json:"name"`
	Token      string                   `json:"token"`
	Configured *vocabularyNetworkConfig `json:"configured"`
	Want       *vocabularyNetworkConfig `json:"want,omitempty"`
	Error      string                   `json:"error,omitempty"`
}

type grantTokenMade struct {
	Name    string                  `json:"name"`
	Network vocabularyNetworkConfig `json:"network"`
	GrantID string                  `json:"grant_id"`
	// Public is the token up to its secret.
	Public string `json:"public,omitempty"`
	Error  string `json:"error,omitempty"`
}

// grantTokenLook is LooksLikeGrantToken.
type grantTokenLook struct {
	Name  string `json:"name"`
	Value string `json:"value"`
	Looks bool   `json:"looks"`
}

type grantTokenVectors struct {
	Comment   string              `json:"comment"`
	Tokens    []grantTokenVector  `json:"tokens"`
	Refused   []grantTokenRefusal `json:"refused"`
	LooksLike []grantTokenLook    `json:"looks_like"`
	Networks  []grantTokenNetwork `json:"networks"`
	Made      []grantTokenMade    `json:"made"`
}

// A seed whose base64url has both of the characters standard base64 spells
// another way.
var tokenSeed = append([]byte{0xfb, 0xef, 0xff, 0xff, 0xbe}, bytes.Repeat([]byte{7}, 27)...)

func tokenOf(public string) string {
	return public + base64.RawURLEncoding.EncodeToString(tokenSeed)
}

var (
	tokenMainnet      = tokenOf("zsg1:mainnet:3628061142:42:")
	tokenTestnet      = tokenOf("zsg1:testnet:765860477:18446744073709551615:")
	tokenLocalnet     = tokenOf("zsg1:localnet:1006:1:")
	tokenCustom       = tokenOf("zsg1:custom:1006:1:")
	tokenDevnet       = tokenOf("zsg1:solana-devnet:" + devnetProgram() + ":" + testGrantAccount + ":")
	tokenSolanaCustom = tokenOf("zsg1:solana-custom:" + zsescrow.ProgramID.String() + ":" + testGrantAccount + ":")
)

func devnetProgram() string {
	p, ok := zsescrow.ClusterPreset(zsescrow.ClusterDevnet)
	if !ok {
		panic("no devnet preset")
	}
	return p.Program.String()
}

func errText(err error) string {
	if e, ok := errors.AsType[*Error](err); ok {
		return e.Message
	}
	return err.Error()
}

func networkConfigOf(n Network) *vocabularyNetworkConfig {
	if n.Rail == ticket.RailSolana {
		return &vocabularyNetworkConfig{Rail: "solana", Network: n.Solana.Cluster, RPCEndpoint: n.Solana.RPCEndpoint, Program: n.Solana.Program.String()}
	}
	return &vocabularyNetworkConfig{Rail: "algorand", Network: n.Algod.Network, AlgodEndpoint: n.Algod.Endpoint, EscrowAppID: n.EscrowAppID}
}

func buildGrantTokenVectors(t *testing.T) grantTokenVectors {
	t.Helper()
	v := grantTokenVectors{Comment: "Grant tokens (SPEC.md § 3a). refused errors and networks errors are the whole message in both languages. " +
		"Regenerate via: cd proto/go && go test ./zs -run TestGrantTokenVectors -update."}

	for _, c := range []struct{ name, token string }{
		{"mainnet", tokenMainnet},
		{"testnet, the largest grant id", tokenTestnet},
		{"localnet", tokenLocalnet},
		{"an endpoint alone", tokenCustom},
		{"solana devnet", tokenDevnet},
		{"a solana endpoint alone", tokenSolanaCustom},
		{"white space around it", " \t" + tokenMainnet + "\r\n"},
		{"the largest escrow id", tokenOf("zsg1:custom:18446744073709551615:42:")},
	} {
		tok, err := ParseGrantToken(c.token)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		v.Tokens = append(v.Tokens, grantTokenVector{
			Name: c.name, Token: c.token, Network: tok.network, Escrow: tok.app, GrantID: tok.GrantID(),
			Seed: hex.EncodeToString(tok.seed()), Address: tok.Address(),
		})
	}

	secret := base64.RawURLEncoding.EncodeToString(tokenSeed)
	for _, c := range []struct{ name, token string }{
		{"empty", ""},
		{"a recovery phrase", "abandon abandon abandon"},
		{"a grant id alone", "42"},
		{"the prefix in capitals", "ZSG1" + tokenMainnet[4:]},
		{"a later kind", "zsg2" + tokenMainnet[4:]},
		{"a kind of two digits", "zsg10" + tokenMainnet[4:]},
		{"the prefix alone", "zsg1:"},
		{"no secret field", "zsg1:mainnet:3628061142:42"},
		{"an empty secret", "zsg1:mainnet:3628061142:42:"},
		{"one field too many", tokenMainnet + ":x"},
		{"the last character missing", tokenMainnet[:len(tokenMainnet)-1]},
		{"half the secret missing", tokenMainnet[:len(tokenMainnet)-20]},
		{"one character over", tokenMainnet + "A"},
		{"a non-breaking space before it", "\u00a0" + tokenMainnet},
		{"a padded secret", tokenMainnet + "="},
		{"the secret in standard base64", "zsg1:mainnet:3628061142:42:" + base64.RawStdEncoding.EncodeToString(tokenSeed)},
		// Its last character carries two bits that are no part of the key.
		{"a second spelling of the secret", tokenMainnet[:len(tokenMainnet)-1] + "d"},
		{"a line break inside the secret", "zsg1:mainnet:3628061142:42:" + secret[:20] + "\n" + secret[20:]},
		{"a line break in place of a character", "zsg1:mainnet:3628061142:42:" + secret[:20] + "\n" + secret[21:]},
		// As long as a whole one, and it decodes to a byte less.
		{"a line break in place of the last character", "zsg1:mainnet:3628061142:42:" + secret[:20] + "\n" + secret[20:42]},
		{"a network this version doesn't know", tokenOf("zsg1:betanet:1:42:")},
		{"a network as long as one is quoted", tokenOf("zsg1:" + strings.Repeat("a", 32) + ":1:42:")},
		{"a longer network", tokenOf("zsg1:" + strings.Repeat("a", 33) + ":1:42:")},
		{"a network no name is spelled as", tokenOf("zsg1:test_net:1:42:")},
		{"a solana cluster it doesn't know", tokenOf("zsg1:solana-testnet:" + devnetProgram() + ":" + testGrantAccount + ":")},
		{"a network in capitals", tokenOf("zsg1:Mainnet:3628061142:42:")},
		{"no network", tokenOf("zsg1::3628061142:42:")},
		{"the secret in the network's place", "zsg1:" + secret + ":3628061142:42:" + secret},
		{"no escrow", tokenOf("zsg1:mainnet::42:")},
		{"escrow 0", tokenOf("zsg1:mainnet:0:42:")},
		{"an escrow with a leading zero", tokenOf("zsg1:mainnet:03628061142:42:")},
		{"an escrow past a u64", tokenOf("zsg1:mainnet:18446744073709551616:42:")},
		{"a signed escrow", tokenOf("zsg1:mainnet:+3628061142:42:")},
		{"a solana program on algorand", tokenOf("zsg1:mainnet:" + devnetProgram() + ":42:")},
		{"an app id on solana", tokenOf("zsg1:solana-devnet:765860477:" + testGrantAccount + ":")},
		{"the zero program", tokenOf("zsg1:solana-devnet:11111111111111111111111111111111:" + testGrantAccount + ":")},
		{"no grant", tokenOf("zsg1:mainnet:3628061142::")},
		{"grant 0", tokenOf("zsg1:mainnet:3628061142:0:")},
		{"a grant with a leading zero", tokenOf("zsg1:mainnet:3628061142:042:")},
		{"a solana grant on algorand", tokenOf("zsg1:mainnet:3628061142:" + testGrantAccount + ":")},
		{"an algorand grant on solana", tokenOf("zsg1:solana-devnet:" + devnetProgram() + ":42:")},
	} {
		_, err := ParseGrantToken(c.token)
		if err == nil {
			t.Fatalf("%s: read", c.name)
		}
		if strings.Contains(err.Error(), secret[:12]) {
			t.Errorf("%s: the error quotes the secret: %v", c.name, err)
		}
		v.Refused = append(v.Refused, grantTokenRefusal{Name: c.name, Token: c.token, Error: err.Error()})
	}

	for _, c := range []grantTokenLook{
		{"a token", tokenMainnet, true},
		{"white space before it", " \n\t" + tokenDevnet, true},
		{"quotes around it", `"` + tokenMainnet + `"`, true},
		{"its variable's name before it", "ZS_GRANT_TOKEN=" + tokenMainnet, true},
		{"a byte order mark before it", "\ufeff" + tokenMainnet, true},
		{"in capitals", "ZSG1" + tokenMainnet[4:], true},
		{"a later kind", "zsg10" + tokenMainnet[4:], true},
		{"cut short", tokenMainnet[:40], true},
		{"nothing", "", false},
		{"a grant's number", "42", false},
		{"a grant's account", testGrantAccount, false},
		{"an address", testPayerAddr, false},
		{"an address with the prefix in it", "zsg1" + testGrantAccount[4:], false},
	} {
		if got := LooksLikeGrantToken(c.Value); got != c.Looks {
			t.Errorf("%s looks like a token: %t", c.Name, got)
		}
		v.LooksLike = append(v.LooksLike, c)
	}

	algorand := func(n vocabularyNetworkConfig) *vocabularyNetworkConfig { n.Rail = "algorand"; return &n }
	onSolana := func(n vocabularyNetworkConfig) *vocabularyNetworkConfig { n.Rail = "solana"; return &n }
	for _, c := range []struct {
		name, token string
		n           *vocabularyNetworkConfig
	}{
		{"mainnet, unset", tokenMainnet, nil},
		{"testnet, unset", tokenTestnet, nil},
		{"localnet, unset", tokenLocalnet, nil},
		{"solana devnet, unset", tokenDevnet, nil},
		{"an endpoint alone, unset", tokenCustom, nil},
		{"a solana endpoint alone, unset", tokenSolanaCustom, nil},
		{"the same network named", tokenTestnet, algorand(vocabularyNetworkConfig{Network: "testnet"})},
		{"the same network in capitals", tokenTestnet, algorand(vocabularyNetworkConfig{Network: "TestNet"})},
		{"the same network and escrow", tokenTestnet, algorand(vocabularyNetworkConfig{Network: "testnet", EscrowAppID: 765860477})},
		{"another network", tokenTestnet, algorand(vocabularyNetworkConfig{Network: "mainnet"})},
		{"another escrow", tokenTestnet, algorand(vocabularyNetworkConfig{Network: "testnet", EscrowAppID: 7})},
		{"the escrow alone", tokenTestnet, algorand(vocabularyNetworkConfig{EscrowAppID: 765860477})},
		{"another escrow alone", tokenTestnet, algorand(vocabularyNetworkConfig{EscrowAppID: 7})},
		{"an endpoint of its own", tokenMainnet, algorand(vocabularyNetworkConfig{AlgodEndpoint: "https://algod.example"})},
		{"the network at an endpoint of its own", tokenMainnet, algorand(vocabularyNetworkConfig{Network: "mainnet", AlgodEndpoint: "https://algod.example"})},
		{"an endpoint for the token's", tokenCustom, algorand(vocabularyNetworkConfig{AlgodEndpoint: "https://algod.example"})},
		{"an endpoint and another escrow", tokenCustom, algorand(vocabularyNetworkConfig{AlgodEndpoint: "https://algod.example", EscrowAppID: 7})},
		{"a name for the token's endpoint", tokenCustom, algorand(vocabularyNetworkConfig{Network: "localnet"})},
		{"solana for an algorand token", tokenMainnet, onSolana(vocabularyNetworkConfig{Network: "devnet"})},
		{"algorand for a solana token", tokenDevnet, algorand(vocabularyNetworkConfig{Network: "mainnet"})},
		{"solana with no cluster", tokenDevnet, onSolana(vocabularyNetworkConfig{})},
		{"the same cluster", tokenDevnet, onSolana(vocabularyNetworkConfig{Network: "devnet"})},
		{"the same cluster in capitals", tokenDevnet, onSolana(vocabularyNetworkConfig{Network: "DevNet"})},
		{"the escrow alone for a token that needs an endpoint", tokenCustom, algorand(vocabularyNetworkConfig{EscrowAppID: 1006})},
		{"another cluster", tokenDevnet, onSolana(vocabularyNetworkConfig{Network: "localnet"})},
		{"another program", tokenDevnet, onSolana(vocabularyNetworkConfig{Network: "devnet", Program: zsescrow.ProgramID.String()})},
		{"a localnet at an endpoint of its own", tokenLocalnet, algorand(vocabularyNetworkConfig{AlgodEndpoint: "http://127.0.0.1:4002"})},
		{"a solana endpoint of its own", tokenDevnet, onSolana(vocabularyNetworkConfig{RPCEndpoint: "https://rpc.example"})},
		{"a solana endpoint, its rail unsaid", tokenDevnet, &vocabularyNetworkConfig{RPCEndpoint: "https://rpc.example"}},
		{"a solana endpoint for an algorand token that needs one", tokenCustom, &vocabularyNetworkConfig{RPCEndpoint: "https://rpc.example"}},
		{"an app id for a solana token, its rail unsaid", tokenDevnet, &vocabularyNetworkConfig{EscrowAppID: 7}},
		{"an algorand endpoint for a solana token, its rail unsaid", tokenDevnet, &vocabularyNetworkConfig{AlgodEndpoint: "https://algod.example"}},
		{"a solana endpoint for the token's", tokenSolanaCustom, onSolana(vocabularyNetworkConfig{RPCEndpoint: "https://rpc.example"})},
	} {
		tok, err := ParseGrantToken(c.token)
		if err != nil {
			t.Fatal(err)
		}
		var n Network
		if c.n != nil {
			n = c.n.network()
		}
		out := grantTokenNetwork{Name: c.name, Token: c.token, Configured: c.n}
		if got, err := tok.On(n); err != nil {
			out.Error = errText(err)
		} else {
			out.Want = networkConfigOf(got)
			if _, _, err := ResolveNetwork(got); err != nil {
				t.Errorf("%s: %+v doesn't resolve: %v", c.name, got, err)
			}
		}
		v.Networks = append(v.Networks, out)
	}

	for _, c := range []struct {
		name string
		n    vocabularyNetworkConfig
		id   string
	}{
		{"mainnet", vocabularyNetworkConfig{Rail: "algorand", Network: "mainnet"}, "42"},
		{"testnet at an endpoint", vocabularyNetworkConfig{Rail: "algorand", Network: "testnet", AlgodEndpoint: "https://algod.example"}, "42"},
		{"localnet", vocabularyNetworkConfig{Rail: "algorand", Network: "localnet", EscrowAppID: 1006}, "42"},
		// The escrow says which network an endpoint alone reaches.
		{"an endpoint with mainnet's escrow", vocabularyNetworkConfig{Rail: "algorand", AlgodEndpoint: "https://algod.example", EscrowAppID: 3628061142}, "42"},
		// The network said outranks the one the escrow is known on.
		{"testnet with mainnet's escrow", vocabularyNetworkConfig{Rail: "algorand", Network: "testnet", EscrowAppID: 3628061142}, "42"},
		{"an endpoint with an escrow of its own", vocabularyNetworkConfig{Rail: "algorand", AlgodEndpoint: "https://algod.example", EscrowAppID: 7}, "42"},
		{"solana devnet", vocabularyNetworkConfig{Rail: "solana", Network: "devnet"}, testGrantAccount},
		{"a solana endpoint", vocabularyNetworkConfig{Rail: "solana", RPCEndpoint: "https://rpc.example", Program: zsescrow.ProgramID.String()}, testGrantAccount},
		{"no such grant id", vocabularyNetworkConfig{Rail: "algorand", Network: "mainnet"}, "0"},
		{"another rail's grant", vocabularyNetworkConfig{Rail: "solana", Network: "devnet"}, "42"},
	} {
		m := grantTokenMade{Name: c.name, Network: c.n, GrantID: c.id}
		if tok, err := NewGrantToken(c.n.network(), c.id); err != nil {
			m.Error = errText(err)
		} else {
			m.Public = tok.public()
		}
		v.Made = append(v.Made, m)
	}
	return v
}

func TestGrantTokenVectors(t *testing.T) {
	got, err := json.MarshalIndent(buildGrantTokenVectors(t), "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	got = append(got, '\n')
	if *updateVectors {
		if err := os.WriteFile(grantTokenVectorsPath, got, 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(grantTokenVectorsPath)
	if err != nil {
		t.Fatalf("read %s: %v (run with -update to create it)", grantTokenVectorsPath, err)
	}
	if !bytes.Equal(got, want) {
		t.Errorf("%s is stale; run: go test ./zs -run TestGrantTokenVectors -update", grantTokenVectorsPath)
	}
}

// Each new token is another key, reads back as itself, and signs as the address
// it names on its own rail.
func TestNewGrantToken_IsAKeyOfItsOwn(t *testing.T) {
	for _, c := range []struct {
		n  Network
		id string
	}{{Testnet(), "42"}, {SolanaDevnet(), testGrantAccount}} {
		a, err := NewGrantToken(c.n, c.id)
		if err != nil {
			t.Fatal(err)
		}
		b, err := NewGrantToken(c.n, c.id)
		if err != nil {
			t.Fatal(err)
		}
		if a.Address() == b.Address() || a.Encode() == b.Encode() {
			t.Errorf("two tokens for grant %s share the key %s", c.id, a.Address())
		}
		back, err := ParseGrantToken(a.Encode())
		if err != nil || back.Encode() != a.Encode() || back.Address() != a.Address() {
			t.Errorf("%s reads back as %s, %v", a, back, err)
		}
		cfg, err := Config{GrantToken: a.Encode()}.withGrantToken(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		if cfg.GrantToken != "" || cfg.GrantID != c.id || cfg.payerSigner().Address() != a.Address() {
			t.Errorf("the config holds token %q, grant %q, signer %s", cfg.GrantToken, cfg.GrantID, cfg.payerSigner().Address())
		}
		if _, err := cfg.payerSigner().SignBytes(t.Context(), a.Address(), []byte("x")); err != nil {
			t.Errorf("sign as %s: %v", a.Address(), err)
		}
		if _, _, err := cfg.withDefaults().validate(); err != nil {
			t.Errorf("the config it makes: %v", err)
		}
	}
}

func TestGrantToken_PrintsNoSecret(t *testing.T) {
	tok, err := ParseGrantToken(tokenMainnet)
	if err != nil {
		t.Fatal(err)
	}
	var log bytes.Buffer
	printed := []string{}
	for _, v := range []any{
		tok, *tok,
		struct{ T *GrantToken }{tok}, struct{ T GrantToken }{*tok},
		// fmt can't call a method on these.
		struct{ t *GrantToken }{tok}, struct{ t GrantToken }{*tok},
	} {
		slog.New(slog.NewTextHandler(&log, nil)).Info("x", "v", v)
		slog.New(slog.NewJSONHandler(&log, nil)).Info("x", "v", v)
		printed = append(printed, fmt.Sprint(v), fmt.Sprintf("%v %+v %s %#v", v, v, v, v))
	}
	secret := base64.RawURLEncoding.EncodeToString(tokenSeed)
	for _, s := range append(printed, log.String()) {
		// The seed's bytes as text, and as the numbers %v prints a slice in.
		if strings.Contains(s, secret[:12]) || strings.Contains(s, "239 255") || strings.Contains(s, "0xef") {
			t.Errorf("printed the secret: %s", s)
		}
	}
	if tok.String() != "zsg1:mainnet:3628061142:42:…" {
		t.Errorf("String = %s", tok)
	}
}

func TestConfig_GrantTokenTakesTheKeysPlace(t *testing.T) {
	for _, c := range []struct {
		name string
		cfg  Config
		want string
	}{
		{"beside a grant id", Config{GrantID: "42"}, "leave GrantID, Signer and SolanaSigner unset"},
		{"beside a signer", Config{Signer: fakeSigner{addr: testPayerAddr}}, "leave GrantID, Signer and SolanaSigner unset"},
		{"beside a solana signer", Config{SolanaSigner: newTestSolanaSigner()}, "leave GrantID, Signer and SolanaSigner unset"},
		{"on another network", Config{Network: Testnet()}, "the grant token is for mainnet, and Network names testnet"},
	} {
		c.cfg.GrantToken = tokenMainnet
		if _, err := New(t.Context(), c.cfg); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want %q", c.name, err, c.want)
		}
	}
	if _, err := New(t.Context(), Config{GrantToken: "zsg1:mainnet"}); err == nil || !strings.Contains(err.Error(), "GrantToken: the grant token is incomplete") {
		t.Errorf("a cut token: %v", err)
	}
}

// An agent holds no ALGO, so nothing New reads may be simulated from it. With
// only an endpoint configured, the token still says which network's fee sink to
// use, and a network with no name leaves the app's own account.
func TestNew_FromAGrantToken(t *testing.T) {
	url, senders, _ := fakeEscrowAlgod(t, 123_400)
	for _, c := range []struct {
		name, token, network, sender string
	}{
		{"an endpoint alone", tokenTestnet, "", algod.FeeSink("testnet")},
		{"the network and an endpoint", tokenTestnet, "testnet", algod.FeeSink("testnet")},
		{"a network with no name", tokenCustom, "", crypto.GetApplicationAddress(1006).String()},
	} {
		before := len(senders())
		cfg := suppliedParts(t)
		cfg.Signer, cfg.Wallet = nil, nil
		cfg.Network = Network{Algod: algod.Config{Network: c.network, Endpoint: url}}
		cfg.GrantToken = c.token
		client, err := New(t.Context(), cfg)
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		tok, err := ParseGrantToken(c.token)
		if err != nil {
			t.Fatal(err)
		}
		if w, ok := client.Config().Wallet.(*Wallet); !ok || w.PayerAddr() != tok.Address() || w.GrantID() != tok.GrantID() {
			t.Errorf("%s: wallet %+v; want the token's agent on its grant", c.name, client.Config().Wallet)
		}
		client.Close()
		seen := senders()[before:]
		if len(seen) == 0 || slices.ContainsFunc(seen, func(s string) bool { return s != c.sender }) {
			t.Errorf("%s: simulated from %v, want %s", c.name, seen, c.sender)
		}
	}
}

// Every refusal of a grant id or an address quotes it, and a host logs that, so
// a whole token there is refused in other words.
func TestGrantToken_InTheWrongField(t *testing.T) {
	secret := base64.RawURLEncoding.EncodeToString(tokenSeed)
	refused := func(name string, err error) {
		t.Helper()
		if err == nil || !strings.Contains(err.Error(), "holds a whole grant token") || strings.Contains(err.Error(), secret[:12]) {
			t.Errorf("%s: %v", name, err)
		}
	}
	for _, token := range []string{tokenMainnet, "\n" + tokenDevnet, "zsg2" + tokenMainnet[4:], `"` + tokenMainnet + `"`, "ZSG1" + tokenMainnet[4:]} {
		_, err := New(t.Context(), Config{GrantID: token, Signer: fakeSigner{addr: testPayerAddr}})
		refused("GrantID", err)
		_, err = New(t.Context(), Config{GrantID: token, Network: SolanaDevnet(), SolanaSigner: newTestSolanaSigner()})
		refused("GrantID on Solana", err)
		for _, cfg := range []Config{{}, {Network: SolanaDevnet()}, {GrantToken: tokenMainnet}} {
			_, err = Diagnose(t.Context(), cfg, token)
			refused("the doctor's address", err)
		}
	}
}

// The doctor needs no address beside a token, and refuses one that is another
// key's.
func TestDiagnose_ReadsTheGrantToken(t *testing.T) {
	down := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusForbidden) }))
	defer down.Close()
	tok, err := ParseGrantToken(tokenMainnet)
	if err != nil {
		t.Fatal(err)
	}
	cfg := Config{GrantToken: tokenMainnet, DisableTEE: true, Network: Network{Algod: algod.Config{Endpoint: down.URL}}}
	for _, address := range []string{"", tok.Address()} {
		if rep, err := Diagnose(t.Context(), cfg, address); err != nil || rep.Address != tok.Address() {
			t.Errorf("Diagnose(%q) = %s, %v", address, rep.Address, err)
		}
	}
	if _, err := Diagnose(t.Context(), cfg, testPayerAddr); err == nil || !strings.Contains(err.Error(), "is not the grant token's") {
		t.Errorf("another key's address: %v", err)
	}
	// It takes no signer, so one left in the config is no conflict.
	cfg.Signer, cfg.SolanaSigner = fakeSigner{addr: testPayerAddr}, newTestSolanaSigner()
	if rep, err := Diagnose(t.Context(), cfg, ""); err != nil || rep.Address != tok.Address() {
		t.Errorf("beside signers: %s, %v", rep.Address, err)
	}
}

// The vectors' configs have no algod token, which names the rail as its endpoint
// does.
func TestGrantToken_AnAlgodTokenNamesTheRail(t *testing.T) {
	tok, err := ParseGrantToken(tokenDevnet)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tok.On(Network{Algod: algod.Config{Token: "x"}}); err == nil || errText(err) != "the grant token is for solana-devnet, and Network is on algorand" {
		t.Errorf("err %v", err)
	}
}

var _ keystore.SecretProvider = (*GrantToken)(nil)
