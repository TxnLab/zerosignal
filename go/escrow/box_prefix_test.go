/*
 * Copyright (c) 2026. TxnLab Inc.
 * SPDX-License-Identifier: Apache-2.0
 */

package escrow

import (
	"encoding/base64"
	"encoding/json"
	"testing"
)

// The box key helpers build every name from a hand-written prefix, and the
// escrow vectors TS replays are built from those same helpers, so a prefix
// and its vectors can agree with each other and still name a box the contract
// never writes. A read of such a name answers "absent" rather than failing.
// The ARC-56 is the one input here the compiler wrote, so each
// prefix is checked against the BoxMap it declares, and every declared map
// must have a helper here.
func TestBoxPrefixes_MatchARC56(t *testing.T) {
	var spec struct {
		State struct {
			Maps struct {
				Box map[string]struct {
					Prefix string `json:"prefix"`
				} `json:"box"`
			} `json:"maps"`
		} `json:"state"`
	}
	if err := json.Unmarshal(ZeroSignalEscrowARC56, &spec); err != nil {
		t.Fatalf("decode ARC-56: %v", err)
	}
	ours := map[string][]byte{
		"tickets":    ticketBoxPrefix,
		"operators":  operatorBoxPrefix,
		"nodes":      nodeBoxPrefix,
		"freeQuotas": freeQuotaBoxPrefix,
		"tombstones": tombstoneBoxPrefix,
		"grants":     grantBoxPrefix,
		"grantKeys":  grantKeyBoxPrefix,
	}
	declared := spec.State.Maps.Box
	if len(declared) != len(ours) {
		t.Errorf("ARC-56 declares %d box maps, this package has prefixes for %d", len(declared), len(ours))
	}
	for name, m := range declared {
		want, err := base64.StdEncoding.DecodeString(m.Prefix)
		if err != nil {
			t.Fatalf("map %s: prefix %q: %v", name, m.Prefix, err)
		}
		got, ok := ours[name]
		if !ok {
			t.Errorf("ARC-56 map %s (prefix %q) has no key helper here", name, want)
			continue
		}
		if string(got) != string(want) {
			t.Errorf("map %s: prefix %q, ARC-56 declares %q", name, got, want)
		}
	}
}
