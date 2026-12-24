/*
 * Copyright (c) 2026. TxnLab Inc.
 * SPDX-License-Identifier: Apache-2.0
 */

package zs

import (
	"cmp"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/algorand/go-algorand-sdk/v2/mnemonic"
	"github.com/algorand/go-algorand-sdk/v2/types"

	"github.com/TxnLab/zerosignal/go/algod"
	"github.com/TxnLab/zerosignal/go/keystore"
	"github.com/TxnLab/zerosignal/go/solana"
	"github.com/TxnLab/zerosignal/go/ticket"
)

const (
	grantTokenPrefix = "zsg1:"
	// customNetwork is a token's network when its owner reaches the chain by an
	// endpoint alone, so the agent has to be given one too.
	customNetwork   = "custom"
	solanaNetPrefix = "solana-"
)

// GrantToken is all an agent needs to spend from a grant, as the one string its
// owner hands over (SPEC.md § 3a "The grant token"):
//
//	zsg1:<network>:<escrow>:<grant>:<secret>
//
// The secret is the agent key's. NewGrantToken makes one and ParseGrantToken
// reads one, and Config.GrantToken runs a Client on one. Only Encode, and
// Mnemonics for a keystore, give the secret away; printing or logging a
// GrantToken leaves it out.
type GrantToken struct {
	rail ticket.Rail
	// network is a NetworkNames entry, or custom or solana-custom.
	network string
	app     string // the app id, or the zs_escrow program's address
	grantID string // as Config.GrantID
	// A function, which prints as an address: fmt can't call String on a token
	// in another struct's unexported field, and prints what it holds instead,
	// following a pointer for some verbs.
	seed func() []byte
}

var (
	grantTokenField = regexp.MustCompile(`^[0-9A-Za-z-]+$`)
	grantTokenKind  = regexp.MustCompile(`^zsg[0-9]+:`)
	// Anywhere and in any case, since an env file can leave quotes around one.
	// No grant id or address holds a colon.
	grantTokenAnywhere = regexp.MustCompile(`[Zz][Ss][Gg][0-9]+:`)
)

// NewGrantToken makes a new agent key for grant grantID on n. The owner lists
// its Address on the grant (GrantOwner.AddKey) and gives the agent its Encode.
// Nothing else holds the key.
func NewGrantToken(n Network, grantID string) (*GrantToken, error) {
	d, _, err := ResolveNetwork(n)
	if err != nil {
		return nil, err
	}
	t := &GrantToken{rail: d.Rail, grantID: grantID}
	if d.Rail == ticket.RailSolana {
		t.network, t.app = solanaNetPrefix+d.Network, d.Solana.Program.String()
	} else {
		// The chain the owner reaches, and only failing that the label, which
		// follows the app id.
		t.network, t.app = string(d.Algod.ResolvedNetwork), strconv.FormatUint(d.EscrowAppID, 10)
		if t.network == "" {
			t.network = d.Network
		}
	}
	if err := t.check(); err != nil {
		return nil, err
	}
	seed := make([]byte, ed25519.SeedSize)
	_, _ = rand.Read(seed) // never fails
	t.seed = func() []byte { return seed }
	return t, nil
}

// ParseGrantToken reads a grant token, with any white space a paste left around
// it. No error quotes it.
func ParseGrantToken(s string) (*GrantToken, error) {
	s = strings.Trim(s, " \t\r\n")
	body, ok := strings.CutPrefix(s, grantTokenPrefix)
	if !ok {
		if grantTokenKind.MatchString(s) {
			return nil, errors.New("this grant token is of a newer kind than this version reads")
		}
		return nil, errors.New("not a grant token, which starts with " + grantTokenPrefix)
	}
	f := strings.Split(body, ":")
	if len(f) != 4 {
		return nil, errors.New("the grant token is incomplete: copy all of it, from zsg1 to the end")
	}
	t := &GrantToken{network: f[0], app: f[1], grantID: f[2]}
	if strings.HasPrefix(t.network, solanaNetPrefix) {
		t.rail = ticket.RailSolana
	} else {
		t.rail = ticket.RailAlgorand
	}
	if err := t.check(); err != nil {
		return nil, err
	}
	seed, err := base64.RawURLEncoding.Strict().DecodeString(f[3])
	// The length of the text too: the decoder skips line breaks inside it.
	if err != nil || len(seed) != ed25519.SeedSize || len(f[3]) != base64.RawURLEncoding.EncodedLen(ed25519.SeedSize) {
		return nil, errors.New("the grant token's secret is cut short or altered: copy all of it, to the end")
	}
	t.seed = func() []byte { return seed }
	return t, nil
}

// check is the three public fields. Each has one spelling, so two tokens for
// one key are the same string.
func (t *GrantToken) check() error {
	if _, ok := NetworkNamed(t.network); !ok && !t.NeedsEndpoint() {
		// Quoted only when it can't be some other part of a mangled token.
		if grantTokenField.MatchString(t.network) && len(t.network) <= 32 {
			return fmt.Errorf("the grant token names a network this version doesn't know: %s", t.network)
		}
		return errors.New("the grant token names no network")
	}
	if t.rail == ticket.RailSolana {
		if p, err := solana.ParsePublicKey(t.app); err != nil || p.IsZero() {
			return errors.New("the grant token names no escrow program")
		}
	} else if id, err := strconv.ParseUint(t.app, 10, 64); err != nil || id == 0 || strconv.FormatUint(id, 10) != t.app {
		return errors.New("the grant token names no escrow app")
	}
	if _, _, err := parseGrantID(t.rail, t.grantID); err != nil {
		return errors.New("the grant token names no grant")
	}
	return nil
}

// NeedsEndpoint is whether the agent has to configure an endpoint beside the
// token, because its owner reaches the network by one and by no name.
func (t *GrantToken) NeedsEndpoint() bool {
	return t.network == customNetwork || t.network == solanaNetPrefix+customNetwork
}

// Encode is the token as the agent is given it, its secret included.
func (t *GrantToken) Encode() string {
	return t.public() + base64.RawURLEncoding.EncodeToString(t.seed())
}

func (t GrantToken) public() string {
	return grantTokenPrefix + t.network + ":" + t.app + ":" + t.grantID + ":"
}

// String is the token without its secret. It and GoString are on the value, so
// that one printed without a pointer is covered too.
func (t GrantToken) String() string { return t.public() + "…" }

// GoString keeps the secret out of %#v.
func (t GrantToken) GoString() string { return t.String() }

// GrantID is the grant, as Config.GrantID names it.
func (t *GrantToken) GrantID() string { return t.grantID }

// Address is the agent key's, which the grant's owner lists on the grant.
func (t *GrantToken) Address() string {
	pub := t.key().Public().(ed25519.PublicKey)
	if t.rail == ticket.RailSolana {
		return solana.PublicKey(pub).String()
	}
	return types.Address(pub).String()
}

func (t *GrantToken) key() ed25519.PrivateKey { return ed25519.NewKeyFromSeed(t.seed()) }

// Mnemonics makes the token a keystore.SecretProvider of its one key, in the
// form its rail's keystore loads.
func (t *GrantToken) Mnemonics(context.Context) ([]keystore.MnemonicEntry, error) {
	if t.rail == ticket.RailSolana {
		// A secret key and a signature are both 64 bytes, in base58.
		return []keystore.MnemonicEntry{{Name: "grant token", Mnemonic: solana.Signature(t.key()).String()}}, nil
	}
	words, err := mnemonic.FromKey(t.seed())
	if err != nil {
		return nil, err
	}
	return []keystore.MnemonicEntry{{Name: "grant token", Mnemonic: words}}, nil
}

// On is n with the token's network and escrow filled in where n leaves them
// unset, so a zero Network becomes the token's and an endpoint alone is taken
// to serve the token's network. It refuses an n that names another network or
// escrow: the key is on no grant there.
func (t *GrantToken) On(n Network) (Network, error) {
	if n.Rail == 0 && n.Algod == (algod.Config{}) && n.EscrowAppID == 0 {
		n.Rail = t.rail
	}
	if (n.Rail == ticket.RailSolana) != (t.rail == ticket.RailSolana) {
		return Network{}, configError(fmt.Sprintf("the grant token is for %s, and Network is on %s", t.network, RailName(cmp.Or(n.Rail, ticket.RailAlgorand))))
	}
	name, endpoint := n.Algod.Network, n.Algod.Endpoint
	if t.rail == ticket.RailSolana {
		name, endpoint = n.Solana.Cluster, n.Solana.RPCEndpoint
	}
	name = strings.ToLower(name)
	want := strings.TrimPrefix(t.network, solanaNetPrefix)
	switch {
	case t.NeedsEndpoint():
		if name == "" && endpoint == "" {
			return Network{}, configError("the grant token's network has no name here: set Network to its endpoint, which the grant's owner has")
		}
	case name == "":
		name = want
	case name != want:
		return Network{}, configError(fmt.Sprintf("the grant token is for %s, and Network names %s", t.network, name))
	}
	if t.rail == ticket.RailSolana {
		program, err := solana.ParsePublicKey(t.app)
		if err != nil {
			return Network{}, err
		}
		if p := n.Solana.Program; !p.IsZero() && p != program {
			return Network{}, configError(fmt.Sprintf("the grant token is for escrow %s, and Network names %s", t.app, p))
		}
		n.Solana.Cluster, n.Solana.Program = name, program
		return n, nil
	}
	app, err := strconv.ParseUint(t.app, 10, 64)
	if err != nil {
		return Network{}, err
	}
	if n.EscrowAppID != 0 && n.EscrowAppID != app {
		return Network{}, configError(fmt.Sprintf("the grant token is for escrow %s, and Network names %d", t.app, n.EscrowAppID))
	}
	n.Algod.Network, n.EscrowAppID = name, app
	return n, nil
}

// LooksLikeGrantToken is whether s holds a grant token, whole or mangled, so
// that a host can refuse it where it doesn't belong without quoting it.
func LooksLikeGrantToken(s string) bool { return grantTokenAnywhere.MatchString(s) }

// misplacedGrantToken refuses a token put in field, whose own refusal would
// quote it. "" and any other value pass.
func misplacedGrantToken(field, value string) error {
	if !LooksLikeGrantToken(value) {
		return nil
	}
	return configError(field + " holds a whole grant token, which is a secret: set it as GrantToken instead")
}

// withGrantToken is c with GrantToken read into the settings it stands for, and
// no longer holding it.
func (c Config) withGrantToken(ctx context.Context) (Config, error) {
	if c.GrantToken == "" {
		return c, nil
	}
	if c.GrantID != "" || c.Signer != nil || c.SolanaSigner != nil {
		return c, configError("GrantToken holds the grant and the agent's key: leave GrantID, Signer and SolanaSigner unset")
	}
	t, err := ParseGrantToken(c.GrantToken)
	if err != nil {
		return c, configError("GrantToken: " + err.Error())
	}
	if c.Network, err = t.On(c.Network); err != nil {
		return c, err
	}
	c.GrantToken, c.GrantID = "", t.grantID
	if t.rail == ticket.RailSolana {
		keys, err := keystore.NewSolanaKeys(ctx, t)
		if err != nil {
			return c, err
		}
		c.SolanaSigner = keys.Signer(t.Address())
		return c, nil
	}
	keys, err := keystore.New(ctx, t)
	if err != nil {
		return c, err
	}
	c.Signer = keys.Signer(t.Address())
	return c, nil
}
