/*
 * Copyright (c) 2026. TxnLab Inc.
 * SPDX-License-Identifier: Apache-2.0
 */

package zs

// Generates / verifies proto/testdata/equivalent_model_vectors.json: which
// wire ids name the same model. groups is groupModels (the catalog's one entry
// per model, its listed id and its capability fold); matches is, per id,
// modelIdentityMatcher's verdict on every other (node, id) and poolSpellings,
// the nodes dispatch presents to selection under that id. The TS SDK replays
// it against sdk/src/routing/equivalent.ts and sdk/src/registry/aggregate.ts.
//
//	cd proto/go && go test ./zs -run TestEquivalentModelVectors -update

import (
	"bytes"
	"encoding/json"
	"os"
	"reflect"
	"slices"
	"testing"

	"github.com/TxnLab/zerosignal/go/inject"
)

const equivalentModelVectorsPath = "../../testdata/equivalent_model_vectors.json"

// equivalentNode is a node as identity reads it: who owns it, whether it is
// reachable, and its catalog as its /v1/zs/details advertised it. The groups
// are taken over the reachable nodes, the catalog's gate; the matcher reads
// every node.
type equivalentNode struct {
	ID        uint64                        `json:"id"`
	NodeID    uint64                        `json:"node_id"`
	Owner     string                        `json:"owner"`
	Reachable bool                          `json:"reachable"`
	Models    []inject.OperatorDetailsModel `json:"models"`
}

func (n equivalentNode) operator() Operator {
	op := Operator{ID: n.ID, NodeID: n.NodeID, OwnerAddr: n.Owner, Reachable: n.Reachable}
	for _, m := range n.Models {
		op.Models = append(op.Models, m.ID)
		if op.ModelCapacities == nil {
			op.ModelCapacities = make(map[string]ModelCapacity)
		}
		op.ModelCapacities[m.ID] = modelCapacityOf(m)
	}
	return op
}

type equivalentGroup struct {
	ID      string                       `json:"id"`
	Members []string                     `json:"members"`
	Details *inject.OperatorDetailsModel `json:"details"`
}

type equivalentAdmit struct {
	Operator uint64 `json:"operator"`
	Node     uint64 `json:"node"`
	Model    string `json:"model"`
}

type equivalentMatch struct {
	Model string `json:"model"`
	// Admitted is every (node, id) the matcher admits, id other than Model,
	// in node then catalog order. Pooled is poolSpellings: a node serving Model
	// itself isn't pooled, and one serving two matching ids is pooled under
	// the first.
	Admitted []equivalentAdmit `json:"admitted"`
	Pooled   []equivalentAdmit `json:"pooled"`
}

type equivalentCase struct {
	Name    string            `json:"name"`
	Nodes   []equivalentNode  `json:"nodes"`
	Groups  []equivalentGroup `json:"groups"`
	Matches []equivalentMatch `json:"matches"`
}

func eqModel(id, source, digest, canonical string) inject.OperatorDetailsModel {
	return inject.OperatorDetailsModel{
		ID: id, Source: source, WeightsDigest: digest, CanonicalID: canonical,
		InputRateUSDPer1M: 1, OutputRateUSDPer1M: 2,
	}
}

func eqNode(id uint64, owner string, reachable bool, models ...inject.OperatorDetailsModel) equivalentNode {
	return equivalentNode{ID: id, NodeID: 1, Owner: owner, Reachable: reachable, Models: models}
}

func equivalentCases() []equivalentCase {
	priced := func(m inject.OperatorDetailsModel, in, out float64, window uint64, tags ...string) inject.OperatorDetailsModel {
		m.InputRateUSDPer1M, m.OutputRateUSDPer1M, m.ContextWindow, m.Tags = in, out, window, tags
		return m
	}
	const ds = "hf:deepseek-ai/DeepSeek-V4.1-Flash-1017"
	return []equivalentCase{
		{
			// The case that motivated this: one model from a Tinfoil-fronted node and
			// an OpenRouter-fronted one, the second under two spellings, sources
			// spelled with different case and a revision.
			Name: "three spellings of one declared source merge",
			Nodes: []equivalentNode{
				eqNode(1, "OWNER1", true, priced(eqModel("deepseek-v4-1-flash", ds, "", ""), 0.66, 1.595, 1048576, "conversational")),
				eqNode(4, "OWNER4", true,
					priced(eqModel("deepseek/deepseek-v4.1-flash-1017", "hf:deepseek-ai/deepseek-v4.1-flash-1017@main", "", ""), 0.4, 1.58, 1024000, "vllm"),
					priced(eqModel("deepseek/deepseek-v4.1-flash", ds, "", ""), 0.4, 1.58, 1024000)),
			},
		},
		{
			Name: "the spelling most owners serve is listed",
			Nodes: []equivalentNode{
				eqNode(1, "A", true, eqModel("z-spelling", "hf:org/m", "", "")),
				eqNode(2, "B", true, eqModel("z-spelling", "hf:org/m", "", "")),
				eqNode(3, "B", true, eqModel("a-spelling", "hf:org/m", "", "")),
				eqNode(4, "", true, eqModel("a-spelling", "hf:org/m", "", "")),
				eqNode(5, "", true, eqModel("a-spelling", "hf:org/m", "", "")),
			},
		},
		{
			Name: "two operators of one owner count once",
			Nodes: []equivalentNode{
				eqNode(1, "A", true, eqModel("x", "hf:org/m", "", "")),
				eqNode(2, "A", true, eqModel("x", "hf:org/m", "", "")),
				eqNode(3, "B", true, eqModel("y", "hf:org/m", "", "")),
			},
		},
		{
			Name: "one digest merges spellings whatever their sources say",
			Nodes: []equivalentNode{
				eqNode(1, "A", true, eqModel("q4", "hf:org/one", "sha256:aa", "")),
				eqNode(2, "B", true, eqModel("q4-alt", "hf:org/two", "sha256:aa", "")),
			},
		},
		{
			Name: "two digests for one id keep it apart",
			Nodes: []equivalentNode{
				eqNode(1, "A", true, eqModel("m", "hf:org/m", "sha256:aa", "")),
				eqNode(2, "B", true, eqModel("m", "hf:org/m", "sha256:bb", "")),
				eqNode(3, "C", true, eqModel("m-alt", "hf:org/m", "sha256:aa", "")),
			},
		},
		{
			Name: "a digest owns identity, so a sourced spelling stays apart",
			Nodes: []equivalentNode{
				eqNode(1, "A", true, eqModel("m", "hf:org/m", "sha256:aa", "")),
				eqNode(2, "B", true, eqModel("m-alt", "hf:org/m", "", "")),
			},
		},
		{
			Name: "a silent node abstains from its id's vote",
			Nodes: []equivalentNode{
				eqNode(1, "A", true, eqModel("m", "hf:org/m", "", "")),
				eqNode(2, "B", true, eqModel("m", "", "", "")),
				eqNode(3, "C", true, eqModel("m-alt", "hf:Org/M@v2", "", "")),
			},
		},
		{
			Name: "two sources for one id keep it apart",
			Nodes: []equivalentNode{
				eqNode(1, "A", true, eqModel("m", "hf:org/m", "", "")),
				eqNode(2, "B", true, eqModel("m", "hf:org/other", "", "")),
				eqNode(3, "C", true, eqModel("m-alt", "hf:org/m", "", "")),
			},
		},
		{
			Name: "a degenerate source dissents and names nothing",
			Nodes: []equivalentNode{
				eqNode(1, "A", true, eqModel("m", "hf:", "", "")),
				eqNode(2, "B", true, eqModel("m-alt", "hf:", "", "")),
				eqNode(3, "C", true, eqModel("n", "hf:org/n", "", ""), eqModel("n-alt", "hf:", "", "")),
			},
		},
		{
			Name: "frontier canonicals merge sourceless spellings, case-insensitively",
			Nodes: []equivalentNode{
				eqNode(1, "A", true, eqModel("gpt-x", "", "", "gpt-x")),
				eqNode(2, "B", true, eqModel("openai/gpt-x", "", "", "GPT-X")),
				eqNode(3, "C", true, eqModel("gpt-x-sourced", "hf:openai/gpt-x", "", "gpt-x")),
			},
		},
		{
			Name: "ids with no identity never merge",
			Nodes: []equivalentNode{
				eqNode(1, "A", true, eqModel("a", "", "", "")),
				eqNode(2, "B", true, eqModel("b", "", "", "")),
			},
		},
		{
			// The matcher's reachable-first vote: the reachable node's source wins
			// over an unreachable node's, and an unreachable node's still counts
			// when it is the only one with an opinion.
			Name: "reachable nodes vote first, the rest when they are silent",
			Nodes: []equivalentNode{
				eqNode(1, "A", true, eqModel("m", "hf:org/m", "", "")),
				eqNode(2, "B", false, eqModel("m", "hf:org/stale", "", "")),
				eqNode(3, "C", true, eqModel("m-alt", "hf:org/m", "", "")),
				eqNode(4, "D", false, eqModel("gone", "hf:org/g", "", "")),
				eqNode(5, "E", true, eqModel("gone-alt", "hf:org/g", "", "")),
			},
		},
		{
			// The listing describes a request for its listed id: node 1 serves
			// m-a itself, so its m-b terms are never reached under m-a.
			Name: "a node serving two spellings folds once",
			Nodes: []equivalentNode{
				eqNode(1, "A", true,
					priced(eqModel("m-b", "hf:org/m", "", ""), 3, 4, 2000),
					priced(eqModel("m-a", "hf:org/m", "", ""), 1, 2, 1000)),
				eqNode(2, "B", true, priced(eqModel("m-a", "hf:org/m", "", ""), 5, 6, 4000)),
			},
		},
		{
			// Node 3 is silent, so it abstains and b still groups with a; but no
			// request for a reaches it, so its price and window stay off a's entry.
			Name: "a silent node lends the listing nothing a request can't reach",
			Nodes: []equivalentNode{
				eqNode(1, "X", true, priced(eqModel("a", "hf:org/m", "", ""), 1, 1, 100000)),
				eqNode(4, "Y", true, priced(eqModel("a", "hf:org/m", "", ""), 1, 1, 100000)),
				eqNode(2, "Z", true, priced(eqModel("b", "hf:org/m", "", ""), 0.4, 0.4, 100000)),
				eqNode(3, "W", true, priced(eqModel("b", "", "", ""), 0.01, 0.01, 2000000)),
			},
		},
		{
			// Pooled under the first matching id it lists, not the smallest.
			Name: "a node serving two other spellings is pooled under its first",
			Nodes: []equivalentNode{
				eqNode(1, "A", true, eqModel("x", "hf:org/x", "", "")),
				eqNode(2, "B", true, eqModel("x-z", "hf:org/x", "", ""), eqModel("x-a", "hf:org/x", "", "")),
			},
		},
	}
}

func buildEquivalentModelVectors(t *testing.T) []byte {
	t.Helper()
	cases := equivalentCases()
	for i := range cases {
		c := &cases[i]
		ops := make([]Operator, len(c.Nodes))
		for j, n := range c.Nodes {
			ops[j] = n.operator()
		}
		c.Groups = []equivalentGroup{}
		for _, g := range groupModels(ops, func(op Operator) bool { return op.Reachable }) {
			c.Groups = append(c.Groups, equivalentGroup{ID: g.ID, Members: g.Members, Details: g.Details})
		}
		c.Matches = []equivalentMatch{}
		for _, model := range aggregateModels(ops, func(Operator) bool { return true }) {
			matches := modelIdentityMatcher(ops, model)
			m := equivalentMatch{Model: model, Admitted: []equivalentAdmit{}, Pooled: []equivalentAdmit{}}
			if matches != nil {
				for _, op := range ops {
					for _, id := range op.Models {
						if id != model && matches(op, id) {
							m.Admitted = append(m.Admitted, equivalentAdmit{Operator: op.ID, Node: op.NodeID, Model: id})
						}
					}
				}
			}
			p := poolSpellings(ops, model)
			for _, a := range p.aliases {
				orig := ops[slices.IndexFunc(ops, func(o Operator) bool { return RefOf(o) == RefOf(a) })]
				if !a.ServesModel(model) || !reflect.DeepEqual(a.ModelCapacities[model], orig.ModelCapacities[p.wireIDs[RefOf(a)]]) {
					t.Fatalf("%s: alias of node %d for %s doesn't carry its own id's capacity", c.Name, a.ID, model)
				}
				m.Pooled = append(m.Pooled, equivalentAdmit{Operator: a.ID, Node: a.NodeID, Model: p.wireIDs[RefOf(a)]})
			}
			c.Matches = append(c.Matches, m)
		}
	}
	f := struct {
		Comment string           `json:"comment"`
		Cases   []equivalentCase `json:"cases"`
	}{
		Comment: "Generated by proto/go/zs TestEquivalentModelVectors. groups is the catalog over the reachable nodes: one entry per model, listed under the spelling the most distinct owners serve (a node with no owner counts as its operator), ties to the smallest id, with details the capability fold across every member. matches is, for each id any node serves, every other (node, id) the identity matcher admits, and pooled the nodes dispatch presents to selection as serving that id, each with the id it is sent under: never a node serving the id itself, and a node with two matching ids under the first it lists.",
		Cases:   cases,
	}
	out, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	return append(out, '\n')
}

func TestEquivalentModelVectors(t *testing.T) {
	got := buildEquivalentModelVectors(t)
	if *updateVectors {
		if err := os.WriteFile(equivalentModelVectorsPath, got, 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(equivalentModelVectorsPath)
	if err != nil {
		t.Fatalf("read %s (run with -update): %v", equivalentModelVectorsPath, err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("%s is stale; run: go test ./zs -run TestEquivalentModelVectors -update", equivalentModelVectorsPath)
	}
}
