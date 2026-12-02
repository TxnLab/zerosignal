package zs

import (
	"context"
	"maps"
	"slices"
	"strconv"
	"strings"

	"github.com/TxnLab/zerosignal/go/inject"
)

// The same model under different wire ids. Operators spell one model
// differently ("deepseek-v4-1-flash" from a Tinfoil-fronted node,
// "deepseek/deepseek-v4.1-flash" from an OpenRouter-fronted one), and a payer
// that keyed everything on the wire id would list the model twice and route a
// request for one spelling past every node serving the other.
//
// Identity is layered: a published weights digest, else a declared HuggingFace
// source, else the node's curated frontier canonical id. Never a name-parser
// guess: two ids sharing a family is taxonomy, not interchangeability. The TS
// twin is sdk/src/routing/equivalent.ts; testdata/equivalent_model_vectors.json
// pins both.
//
// None of this lets a node attract traffic it couldn't already: a node can
// advertise any wire id it likes, and a declared source is no weaker a claim
// than a declared id. Two different digests always keep ids apart.

// ModelGroup is one model the catalog lists: ID is the spelling listed for it,
// and Members every wire id the advertisable nodes serve it under, ID included,
// sorted. A model no other id matches is a group of one.
type ModelGroup struct {
	ID      string
	Members []string
	// Details is the capability aggregate across every member, as
	// AllModelDetails folds one id across nodes, under ID. Nil when no node
	// declares capability info for any member.
	Details *inject.OperatorDetailsModel
}

// ModelGroupsProvider is the optional RegistryProvider method that groups
// AllModels by identity, over the same gate. The handler lists one entry per
// group when the registry has it, and one per id otherwise.
type ModelGroupsProvider interface {
	ModelGroups(ctx context.Context) []ModelGroup
}

// ModelGroups is the catalog grouped by identity, and false when it is listed
// one model per id: the registry can't group, or Config.SplitEquivalentModels.
func (s *Client) ModelGroups(ctx context.Context) ([]ModelGroup, bool) {
	g, ok := s.registryProvider.(ModelGroupsProvider)
	if !ok || s.cfg.SplitEquivalentModels {
		return nil, false
	}
	return g.ModelGroups(ctx), true
}

// spellingPool is the nodes that serve model under another wire id whose
// declaration for it matches model's identity, each as an alias serving model
// (aliasAs), with each one's own id by node. Empty when the payer keeps ids
// apart or no node matches.
//
// The aliases join model's own nodes in one SelectTargets, so a pooled node
// meets every rule of the request under its own capacities: sizing, the price
// ceilings, the caller's only / ignore / order, the tool partitions and either
// affinity policy, a pin on the pooled node included. Ranking each id apart and
// merging the lists by price would undo every step selection takes after its
// price sort. A node serving model itself is never aliased; one serving two
// other matching ids is aliased under the first it lists.
type spellingPool struct {
	aliases []Operator
	wireIDs map[NodeRef]string
	orig    map[NodeRef]Operator
}

// original is the registry's own record for an alias, and op itself for any
// other node.
func (p spellingPool) original(op Operator) Operator {
	if o, ok := p.orig[RefOf(op)]; ok {
		return o
	}
	return op
}

func (s *Client) spellingPool(ctx context.Context, model string) spellingPool {
	if s.cfg.SplitEquivalentModels {
		return spellingPool{}
	}
	return poolSpellings(s.withoutExcluded(s.registryProvider.AllOperators(ctx)), model)
}

// poolSpellings is spellingPool over the fleet all, the excluded nodes already
// out: what equivalent_model_vectors.json pins as "pooled".
func poolSpellings(all []Operator, model string) spellingPool {
	matches := modelIdentityMatcher(all, model)
	if matches == nil {
		return spellingPool{}
	}
	var p spellingPool
	for _, op := range all {
		if op.ServesModel(model) {
			continue
		}
		for _, id := range op.Models {
			if id == model || !matches(op, id) {
				continue
			}
			if p.wireIDs == nil {
				p.wireIDs = make(map[NodeRef]string)
				p.orig = make(map[NodeRef]Operator)
			}
			p.aliases = append(p.aliases, aliasAs(op, id, model))
			p.wireIDs[RefOf(op)] = id
			p.orig[RefOf(op)] = op
			break
		}
	}
	return p
}

// alias is op's alias in the pool, and false when op isn't pooled.
func (p spellingPool) alias(op Operator) (Operator, bool) {
	if _, ok := p.wireIDs[RefOf(op)]; !ok {
		return Operator{}, false
	}
	for _, a := range p.aliases {
		if RefOf(a) == RefOf(op) {
			return a, true
		}
	}
	return Operator{}, false
}

// aliasAs is op presented as serving model with the capacities it declares for
// id, in id's place in its catalog, so catalog breadth, the weights vote and
// the ranking log read the node as it is. Selection alone sees an alias:
// pickCandidates hands dispatch the registry's own record and the id to send.
func aliasAs(op Operator, id, model string) Operator {
	a := op
	a.Models = slices.Clone(op.Models)
	for i, m := range a.Models {
		if m == id {
			a.Models[i] = model
		}
	}
	a.ModelCapacities = maps.Clone(op.ModelCapacities)
	if c, ok := op.ModelCapacities[id]; ok {
		a.ModelCapacities[model] = c
	}
	delete(a.ModelCapacities, id)
	return a
}

// modelFor is op's wire id for the requested model: its own spelling when it
// was pooled in under one, else model.
func modelFor(wireIDs map[NodeRef]string, op Operator, model string) string {
	if id, ok := wireIDs[RefOf(op)]; ok {
		return id
	}
	return model
}

// withoutExcluded is ops less the nodes proven to have handed a fraudulent
// settle group, in a new slice.
func (s *Client) withoutExcluded(ops []Operator) []Operator {
	if s.nodeExcluder == nil {
		return ops
	}
	out := make([]Operator, 0, len(ops))
	for _, op := range ops {
		if !s.nodeExcluder.NodeExcluded(RefOf(op)) {
			out = append(out, op)
		}
	}
	return out
}

// modelIdentity is the three identity fields one node advertises for one id, with
// the source reduced to its identity key and the canonical lowercased; empty
// means the node left the field out.
type modelIdentity struct {
	digest, source, canonical string
	// sourced is set when the node declared a source at all, even one whose
	// identity key is empty ("hf:"): a degenerate source still dissents.
	sourced bool
}

func identityOf(c ModelCapacity) modelIdentity {
	return modelIdentity{
		digest:    c.WeightsDigest,
		source:    sourceIdentityKey(c.Source),
		sourced:   c.Source != "",
		canonical: strings.ToLower(c.CanonicalID),
	}
}

// servedIdentity is op's identity for id, and false when op doesn't serve it.
func servedIdentity(op Operator, id string) (modelIdentity, bool) {
	if !op.ServesModel(id) {
		return modelIdentity{}, false
	}
	return identityOf(op.ModelCapacities[id]), true
}

// identityTier names which field an identity rests on.
type identityTier int

const (
	tierDigest identityTier = iota
	tierSource
	tierCanonical
)

func (t identityTier) value(i modelIdentity) (string, bool) {
	switch t {
	case tierDigest:
		return i.digest, i.digest != ""
	case tierSource:
		return i.source, i.sourced
	default:
		return i.canonical, i.canonical != ""
	}
}

// distinctValues is the set of values ops serving id declare at tier.
func distinctValues(ops []Operator, id string, tier identityTier) map[string]struct{} {
	out := make(map[string]struct{})
	for _, op := range ops {
		if i, ok := servedIdentity(op, id); ok {
			if v, ok := tier.value(i); ok {
				out[v] = struct{}{}
			}
		}
	}
	return out
}

// reachableFirstConsensus is the one value the reachable nodes serving id agree
// on at tier; when no reachable node has an opinion, the one value across all of
// them. A disagreement among the reachable ones has no consensus rather than
// widening to the rest.
//
// The fallback to unreachable nodes is the case that matters most: a model's
// only server under one spelling just went down, which is when a request needs
// the other spellings, and that server's last details are still cached. Identity
// is a property of the weights, not of freshness.
func reachableFirstConsensus(ops []Operator, id string, tier identityTier) (string, bool) {
	var reachable []Operator
	for _, op := range ops {
		if op.Reachable {
			reachable = append(reachable, op)
		}
	}
	if vals := distinctValues(reachable, id, tier); len(vals) > 0 {
		return single(vals)
	}
	return single(distinctValues(ops, id, tier))
}

func single(vals map[string]struct{}) (string, bool) {
	if len(vals) != 1 {
		return "", false
	}
	for v := range vals {
		return v, true
	}
	return "", false
}

// modelIdentityMatcher is the identity of model across ops, as a predicate on
// one node's advertisement of some id: whether it names the same model. Nil when
// no tier yields an identity.
//
// A digest is proof, so an id any node publishes a digest for never matches
// through a weaker tier, and a node publishing a digest never matches one. Each
// node is checked on its own: an id can qualify because one node matched, and a
// peer serving that id under a stale digest or another source must not ride
// along.
func modelIdentityMatcher(ops []Operator, model string) func(op Operator, id string) bool {
	tier := tierDigest
	value, ok := reachableFirstConsensus(ops, model, tierDigest)
	if !ok && len(distinctValues(ops, model, tierDigest)) == 0 {
		tier = tierSource
		value, ok = reachableFirstConsensus(ops, model, tierSource)
		if !ok && len(distinctValues(ops, model, tierSource)) == 0 {
			tier = tierCanonical
			value, ok = reachableFirstConsensus(ops, model, tierCanonical)
		}
	}
	// A source whose identity key is empty names no model.
	if !ok || value == "" {
		return nil
	}
	return func(op Operator, id string) bool {
		i, ok := servedIdentity(op, id)
		if !ok {
			return false
		}
		switch tier {
		case tierDigest:
			return i.digest == value
		case tierSource:
			return i.digest == "" && i.sourced && i.source == value
		default:
			return i.digest == "" && !i.sourced && i.canonical == value
		}
	}
}

// groupIdentityKey is the identity the nodes serving id vote for it: digest,
// then source, then canonical, then the bare id. Silence abstains, so a node
// that publishes nothing can't veto a merge its peers agree on; two distinct
// values at a tier withdraw the claim, since two digests are a real weights
// mismatch that no declared source may paper over. Dispatch's matcher uses the
// same tier order.
func groupIdentityKey(ops []Operator, id string) string {
	bare := "id:" + id
	if d := distinctValues(ops, id, tierDigest); len(d) > 0 {
		if v, ok := single(d); ok {
			return "digest:" + v
		}
		return bare
	}
	if s := distinctValues(ops, id, tierSource); len(s) > 0 {
		if v, ok := single(s); ok && v != "" {
			return "src:" + v
		}
		return bare
	}
	if v, ok := single(distinctValues(ops, id, tierCanonical)); ok {
		return "canonical:" + v
	}
	return bare
}

// groupModels groups the ids of every node keep admits by identity, in the
// order aggregateModels lists the first member of each group.
//
// A group lists the spelling the most distinct owners serve it under, ties to
// the smallest id. Tools save the id they were shown, so the rule is one a price
// change can't move; and every member stays requestable, so a saved id that
// stops being the listed one keeps working.
func groupModels(ops []Operator, keep func(Operator) bool) []ModelGroup {
	var kept []Operator
	for _, op := range ops {
		if keep(op) {
			kept = append(kept, op)
		}
	}
	ids := aggregateModels(kept, func(Operator) bool { return true })
	var order []string
	members := make(map[string][]string)
	for _, id := range ids {
		key := groupIdentityKey(kept, id)
		if _, ok := members[key]; !ok {
			order = append(order, key)
		}
		members[key] = append(members[key], id)
	}
	out := make([]ModelGroup, 0, len(order))
	for _, key := range order {
		m := slices.Clone(members[key])
		slices.Sort(m)
		out = append(out, ModelGroup{ID: listedID(kept, m), Members: m})
	}
	// Each group describes what a request for its listed id reaches: the
	// listed id's own nodes and the nodes routing pools for it, folded by the
	// rules that fold one id across nodes. The vote groups more loosely than
	// routing matches (a silent node abstains, so its id can join a group its
	// node is never pooled into), and a node the request can't reach mustn't
	// lend the listing its price or window.
	for i := range out {
		id := out[i].ID
		reach := slices.Concat(kept, poolSpellings(kept, id).aliases)
		for _, d := range aggregateModelDetails(reach, func(op Operator) bool { return op.ServesModel(id) }) {
			if d.ID == id {
				out[i].Details = &d
				break
			}
		}
	}
	return out
}

// listedID is the member served by the most distinct owners, ties to the
// smallest; members is sorted.
func listedID(ops []Operator, members []string) string {
	best, bestOwners := "", -1
	for _, id := range members {
		owners := make(map[string]struct{})
		for _, op := range ops {
			if op.ServesModel(id) {
				owners[ownerKey(op)] = struct{}{}
			}
		}
		if len(owners) > bestOwners {
			best, bestOwners = id, len(owners)
		}
	}
	return best
}

// ownerKey is who answers for a node: its on-chain owner, else its operator id.
func ownerKey(op Operator) string {
	if op.OwnerAddr != "" {
		return op.OwnerAddr
	}
	return "operator:" + strconv.FormatUint(op.ID, 10)
}
