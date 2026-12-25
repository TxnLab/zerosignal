/*
 * Copyright (c) 2026. TxnLab Inc.
 * SPDX-License-Identifier: Apache-2.0
 */

package zs

import (
	"cmp"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net/http"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"filippo.io/age"

	"github.com/algorand/go-algorand-sdk/v2/client/v2/common/models"

	"github.com/TxnLab/zerosignal/go/escrow"
	"github.com/TxnLab/zerosignal/go/freecredit"
	"github.com/TxnLab/zerosignal/go/grant"
	"github.com/TxnLab/zerosignal/go/inject"
	"github.com/TxnLab/zerosignal/go/pricing"
	protorelay "github.com/TxnLab/zerosignal/go/relay"
	"github.com/TxnLab/zerosignal/go/selection"
	"github.com/TxnLab/zerosignal/go/steering"
	"github.com/TxnLab/zerosignal/go/ticket"
	"github.com/TxnLab/zerosignal/go/transient"
	"github.com/TxnLab/zerosignal/go/wire"
	"github.com/TxnLab/zerosignal/go/zs/internal/cryptotimer"
	"github.com/TxnLab/zerosignal/go/zs/tokenize"
)

// maxImageToolBudgetPerRequest caps a single request's zs image-tool
// budget (total images per tool across the whole /v1/responses turn). It
// bounds the untrusted client max_n before it sizes the reserve: the node
// delegates this clamp to the proxy (it records the raw counts verbatim and
// honors them in its tool loop — see node reserve.go "the proxy already ...
// validated" and handlers.go "budgets are tiny (proxy clamps max_n)"). Left
// unbounded, a hostile max_n would (a) overflow the synthetic-token multiply
// in the reserve loop, wrapping MaxOutputTokens — and thus the escrowed
// MaxPrice — down to a tiny value while the node still produces the huge
// image budget (free image generation), and (b) let a client size an absurd
// escrow. Generous for legitimate agentic image use (most turns produce a
// handful); the node applies its own per-call max_n underneath. Defense-in-
// depth, not a product limit — lift to config if a real workload needs more.
const maxImageToolBudgetPerRequest uint64 = 64

// dispatch runs the two-phase admission flow, sending its outcome to em:
//
//  1. Select candidate operators from the registry, preferring an
//     affinity-matched operator when the request contains tool_call_id
//     continuations (§ 3a "Operator affinity").
//  2. For each candidate: POST /v1/zs/reserve; on 429 move on (per
//     affinity policy); on success verify the ticket signature + shape.
//  3. Compose + submit a Payment + escrow.open group via the wallet.
//     Submit the sealed request to the chosen operator's BaseURL carrying
//     the returned ticket_id and the app-call txid.
//  4. On response decrypt: verify commit_k == sha256(K), and scan the
//     plaintext for tool_calls[].id to record the operator in the
//     affinity cache for the next turn.
//
// If every candidate is at capacity, the turn fails unpaid with an operators_busy
// Error carrying the operators' Retry-After hint — the admission layer is
// doing its job and no payment has happened.
func (s *Client) dispatch(ctx context.Context, em emitter, t turn) {
	endpoint, body := t.endpoint, t.body
	ctx = withNote(ctx, em.note)

	isImage := endpoint == endpointImages
	isImageEdit := endpoint == endpointImageEdits

	// Parse the caller's OpenRouter-style routing preferences from the body's
	// `provider` object (advisory — absent/malformed ⇒ defaults, never fails the
	// request). Parsed from the ORIGINAL body, BEFORE any pre-seal mutation
	// strips/rewrites it, so pickCandidates can guide selection while the sealed
	// body never carries `provider` to the node/upstream. Image-edit bodies are
	// multipart (not JSON), so this no-ops to defaults there — provider routing
	// isn't offered on that route yet.
	routingPrefs := selection.ExtractRoutingPreferences(body)

	// Default `store` to false when the client omitted it; preserve
	// any explicit caller value (true or false). Caller-controlled per
	// SPEC.md "Upstream retention". Doing it here means the AAD and
	// admission tag commit to the post-mutation body. The node applies
	// the same default. Fail-open on parse failure — the node will
	// reject malformed bodies anyway.
	//
	// Skipped for image-edits: the body is multipart/form-data, not
	// JSON, so DefaultStoreFalse would silently no-op (parse-fail). Per
	// SPEC.md "Upstream retention" the store knob only applies to
	// chat/responses anyway — image routes have no upstream retention
	// concept.
	if !isImageEdit {
		// Strip `provider` pre-seal: it's a proxy-only routing hint and must not
		// reach the node/upstream, which would reject the unknown field (strict
		// vLLM/SGLang pydantic) — same pre-seal discipline as the mutators below,
		// so the AAD/admission tag commit to the cleaned body. Run first so the
		// remarshaling mutators don't carry `provider` forward.
		if stripped, err := inject.DropRoutingPreferences(body); err != nil {
			s.log.Warn("routing-preferences strip failed; forwarding body unchanged", slog.Any("err", err))
		} else {
			body = stripped
		}
		if augmented, err := inject.DefaultStoreFalse(body); err != nil {
			s.log.Warn("store default injection failed; forwarding body unchanged", slog.Any("err", err))
		} else {
			body = augmented
		}
		// Normalize an empty `tools: []` (and a dangling tool_choice) out of the
		// body before sealing. OpenAI tolerates it, but stricter upstreams
		// (vLLM/SGLang pydantic validation) reject it — JetBrains/Koog sends it
		// on a plain chat turn, which would otherwise 422 at the node. Pre-seal,
		// like DefaultStoreFalse, so the AAD/admission tag commit to the cleaned
		// body. Empty tools ≡ no tools, so this is semantically a no-op.
		if stripped, err := inject.DropEmptyTools(body); err != nil {
			s.log.Warn("empty-tools normalization failed; forwarding body unchanged", slog.Any("err", err))
		} else {
			body = stripped
		}
		// Strip `prompt_cache_key` pre-seal. It is a client-chosen upstream cache
		// hint, but clients derive it from what does NOT change across a
		// conversation (Hermes Agent: a digest of session id + system prompt +
		// tool schemas), so one value is stable for a session and identical
		// whichever operator serves a given turn. Not a closed channel reopened —
		// target selection here is deterministic, and an operator that serves a
		// turn already sees the history and the payer — but an exact-match token
		// that survives truncation and compaction is a cheaper join than either,
		// and nothing past this point needs it. See inject.DropPromptCacheKey.
		if stripped, err := inject.DropPromptCacheKey(body); err != nil {
			s.log.Warn("prompt-cache-key strip failed; forwarding body unchanged", slog.Any("err", err))
		} else {
			body = stripped
		}
	}

	var model string
	var imageN int
	var imageSize, imageQuality string
	var imageEditStream bool
	switch {
	case isImageEdit:
		m, n, size, quality, stream, err := parseImageEditMultipart(t.contentType, body)
		if err != nil {
			em.fail(newError("bad_image_edit_request", err.Error()))
			return
		}
		model = m
		imageN = n
		imageSize, imageQuality = size, quality
		imageEditStream = stream
	case isImage:
		model = ExtractModel(body)
		if model == "" {
			em.fail(newError("missing_model", "request body has no model field"))
			return
		}
		n, size, quality, err := parseImageRequestN(body)
		if err != nil {
			em.fail(newError("bad_image_request", err.Error()))
			return
		}
		imageN = n
		imageSize, imageQuality = size, quality
	default:
		model = ExtractModel(body)
		if model == "" {
			em.fail(newError("missing_model", "request body has no model field"))
			return
		}
	}

	// Note the model as in-demand so the background refresh prioritizes probing
	// its servers under bounded probing. Advisory; no-op on static
	// registries.
	s.registryProvider.RecordModelDemand(model)

	// Streaming is opt-in via stream:true (OpenAI-compatible). For JSON
	// bodies (chat/responses/image-generations) streamableRequest peeks the
	// field; the image-edit body is multipart, so its stream flag comes from
	// the multipart parse above. When set, the SSE-pump branch forwards the
	// node's sealed image progress/preview/completed frames unchanged.
	var wantsStream bool
	switch {
	case isImageEdit:
		wantsStream = imageEditStream
	default:
		wantsStream = streamableRequest(body)
	}

	// TEE requirement: per-request opt-in via the X-Zs-Require-TEE
	// header (a client-supplied transport-time signal — does not
	// traverse the sealed envelope) plus a config-driven blanket
	// policy for sensitive models. The strictest source wins, and
	// pickCandidates drops the operators below it after sizing.
	//
	// Resolved here, ahead of the estimate, because the max_output clamp below
	// has to know which operators this request could actually reach before it
	// reads their declared ceilings.
	requireTEE := max(t.tee, s.cfg.teeFor(model))
	// The gate names a model, which the catalog may list under another of its
	// spellings: a request that can reach a gated spelling is gated whichever
	// one it named.
	if requireTEE < teeEnclave && !isImageEdit {
		for _, id := range s.spellingPool(ctx, model).wireIDs {
			requireTEE = max(requireTEE, s.cfg.teeFor(id))
		}
	}

	var est tokenize.Estimate
	if !isImage && !isImageEdit {
		// Lower an over-large caller ceiling to what the pool can actually serve,
		// BEFORE the estimate reads it. `max_tokens` is an upper BOUND on
		// generation, not a demand, so a caller asking for more than any operator
		// caps at is still served correctly by the most generous one — it gets at
		// most what it asked for, and the escrow shrinks rather than grows. Left
		// unclamped the bound acts as an eligibility predicate instead: a tool
		// shipping a model card more generous than anything advertised (a
		// third-party chat app sending max_tokens=65536 at a pool capped at 32768)
		// can never route at all, and the pool-wide miss reports
		// context_length_exceeded — "your conversation is too long" — for a request
		// with abundant context headroom.
		//
		// Pre-seal like the mutators above, so the AAD/admission tag commit to the
		// clamped body and the node forwards the clamped number upstream. Skipping
		// that half would leave the ticket sized for the clamp while the provider
		// is still asked for the original, which either bounces off the provider's
		// own cap or leaves the operator to subsidize the difference.
		//
		// Fails open on a remarshal error — the estimate and Fits then behave
		// exactly as they did before this clamp existed.
		ceiling := s.poolMaxOutput(ctx, model, requireTEE, routingPrefs)
		if clamped, requested, err := inject.ClampMaxOutput(body, ceiling); err != nil {
			s.log.Warn("max_output clamp failed; forwarding body unchanged",
				slog.String("model", model), slog.Any("err", err))
		} else if requested > 0 {
			body = clamped
			// Tell the caller its ceiling moved. Without this the only symptom is
			// a reply that stops at finish_reason:"length" below the budget the
			// tool set, which is indistinguishable from the model simply choosing
			// to stop — and the tool has no way to tell that the proxy, not the
			// model, drew the line. Set before any write (including the error
			// paths below), so a request that gets clamped and STILL misses on
			// context window reports both facts.
			em.clamped(ceiling)
			// Debug, not Info: a tool that hardcodes an over-large ceiling in its
			// model card sends one on every single request, so this fires per
			// request for the entire life of that integration. The response header
			// above is the per-request signal; this is for when someone is already
			// looking.
			s.log.Debug("lowered caller max_output_tokens to the pool ceiling",
				slog.String("model", model),
				slog.Uint64("requested", requested),
				slog.Uint64("clamped_to", ceiling))
		}
		var err error
		est, err = s.estimateTokens(model, endpoint, body)
		if err != nil {
			// estimateTokens writes its own structured error response so the
			// client gets unsupported_model / max_output_required shapes that
			// match the reserve endpoint's own errors.
			s.writeTokenizeError(em, endpoint, model, err)
			return
		}
	}

	// Image-tool budgets: a /v1/responses (or chat) client opts the
	// zs image tools in with a tool_budgets object. We size the reserve
	// to include max_n × the OUTER chat model's synthetic-token factor and
	// pass the raw counts to the node. Parsed and clamped once here, then
	// threaded into pickCandidates (the in-loop image-tool partition) and
	// consumed again by the reserve loop (the per-operator factor lookup) —
	// one parse, one clamp, one source of truth.
	var toolBudgets selection.ImageToolBudgets
	if !isImage && !isImageEdit {
		toolBudgets = selection.ParseToolBudgets(body)
		// Clamp the untrusted client max_n to the proxy's per-request
		// ceiling before it sizes anything — see maxImageToolBudgetPerRequest
		// for why this clamp is the proxy's responsibility and what an
		// unbounded value would do (overflow + free-image extraction).
		if toolBudgets.GenerationMaxN > maxImageToolBudgetPerRequest {
			toolBudgets.GenerationMaxN = maxImageToolBudgetPerRequest
		}
		if toolBudgets.EditMaxN > maxImageToolBudgetPerRequest {
			toolBudgets.EditMaxN = maxImageToolBudgetPerRequest
		}
	}

	sizing := SizingRequest{
		Model:           model,
		InputTokens:     est.InputTokens,
		MaxOutputTokens: est.MaxOutputTokens,
		// The same body under bound v2, so the sizing filter charges a 9.2
		// operator the real image cost instead of v1's flat 2048x2048 fallback.
		// Without it the filter and the reserve leg disagree: an image request
		// gets routed away from an operator whose window the reserve would then
		// have fit comfortably.
		InputTokensV2: tokenize.InputTokenBoundVersion(body, tokenize.BoundVersion2),
		// When the caller omitted max_output_tokens (and no per-model default
		// applies), size the reserve PER-OPERATOR from each operator's declared
		// capacity rather than the flat fallback — so a small-window operator
		// isn't excluded on a guessed ceiling. Fits, the previous_response_id pin
		// check, and the reserve loop all read these off sizing so they agree.
		DeriveMaxOutput:  est.DeriveMaxOutput,
		MaxOutputCeiling: est.MaxOutputCeiling,
	}
	// Transport-privacy decision (route through a relay, or send direct) is
	// per-request: the config default (Config.Privacy) can be overridden by
	// the caller via `provider.relay` (body) or the X-Zs-Relay header — body
	// wins, header is the fallback for clients that can't set body fields.
	//   - "required" → force a relay (or hard-fail with no_relay_available);
	//     always honored, since it can only strengthen privacy.
	//   - "off"      → skip the relay, send direct (lower latency; the target
	//     sees the proxy's IP); honored only when the operator permits caller
	//     overrides (Config.AllowPrivacyOverride).
	//   - "auto"/absent → keep the config default.
	// The resolved decision governs the SINGLE relay hop chosen per candidate,
	// which carries BOTH the reserve and the inference forward, so `off` is
	// consistent end-to-end. Background discovery probes are unaffected (they're
	// not per-request).
	relayPref := routingPrefs.Relay
	if relayPref == "" {
		relayPref = t.relay
	}
	usePrivacy := resolveUsePrivacy(s.cfg.relayByDefault(), s.cfg.AllowPrivacyOverride, relayPref)
	if relayPref == selection.RelayOff && !s.cfg.AllowPrivacyOverride {
		s.log.Debug("ignoring relay=off override; allow_privacy_override is disabled",
			slog.String("endpoint", endpoint))
	}
	// Forward secrecy is mandatory and unconditional — Reserve always seals only
	// to a verified fresh ephemeral recipient (no anchor fallback, no
	// retry-to-anchor), the candidate loop skips any operator that lacks one,
	// and an all-skip outcome surfaces 503 no_ephemeral_capacity.
	pick, err := s.pickCandidates(ctx, endpoint, model, body, sizing, requireTEE, toolBudgets, routingPrefs)
	if err != nil {
		s.log.Error("operator selection failed",
			slog.String("endpoint", endpoint),
			slog.String("model", model),
			slog.Any("err", err))
		em.fail(newError("registry", "operator selection failed"))
		return
	}
	if len(pick.Operators) == 0 {
		switch {
		case pick.VersionBlocked:
			// Wire-protocol incompatibility — registry had operators
			// for this model but none advertise a proto_version major
			// matching this build's wire.ProtoVersion. The request shape
			// is fine, but a retry against the same fleet keeps failing
			// until either side upgrades, so it is not retryable and the
			// HTTP adapter answers 400, not a 5xx a client would resend.
			// Distinct from no_operator / no_tee_capacity so a caller can
			// recognize "upgrade required".
			em.fail(newError("no_compatible_operator",
				"no operator advertises a compatible wire protocol version ("+wire.ProtoVersion+")"))
		case pick.TEEBlocked:
			// Required TEE level — none of the otherwise-fitting
			// operators meets it (teeRequirement.admits). 503 (not 400)
			// because this is a pool-availability failure: the request
			// is well-formed, the proxy just has nothing attested to
			// route it to right now. Distinct from no_operator so the
			// client can retry on a different cadence (TEE recovery
			// usually means a node refreshing its evidence rather
			// than provisioning new capacity).
			msg := pick.TEEBlockedReason
			switch {
			case msg != "":
			case requireTEE == teeEnclave:
				msg = "no operator that keeps the prompt inside attested enclaves can serve this request"
			default:
				msg = "no operator with current TEE attestation can serve this request"
			}
			em.fail(newError("no_tee_capacity", msg))
		case pick.StagingBlocked:
			// Operators advertise the model but every otherwise-fitting node is
			// flagged on-chain as `staging` and this proxy isn't configured to use
			// them. Nothing changes until the payer enables allow_staging, so it is
			// not retryable (the HTTP adapter answers 400). Distinct code so the
			// owner sees the actionable hint rather than a generic no_operator.
			em.fail(newError("no_production_operator",
				fmt.Sprintf("the model %q is only served by staging nodes; allow routing to staging nodes to reach them", model)))
		case pick.SignerUnderfundedBlocked:
			// Every otherwise-eligible node (or the strict-affinity pin) has a
			// signing account too low to pay the fees of the open/settle it would
			// sign. 503: nothing is wrong with the request, and it clears on its
			// own when an operator tops up — unlike no_production_operator there is
			// no knob the payer can turn.
			msg := pick.SignerUnderfundedReason
			if msg == "" {
				msg = fmt.Sprintf("every node serving the model %q has less than %s spendable in its signing account to pay network fees; retry later or pick another model",
					model, signerFloorText(s.deployment.Rail))
			}
			em.fail(newError("no_funded_operator", msg))
		case pick.RegistryCount == 0:
			// Name the model — this is the most common no-route error (a client like
			// Codex asking for a model id no operator in the pool serves), and
			// the model id is loggable/surfaceable (not prompt content), so
			// saying which one turns "no idea why" into a one-line diagnosis.
			em.fail(newError("no_operator",
				fmt.Sprintf("no operator is currently advertising the model %q", model)))
		case pick.ImageEndpointUnsupported:
			// Operators advertise the model id but none publish the
			// matching image factor — typically a model that serves
			// edits only being requested for generation (or vice versa).
			// no_operator because, from the client's perspective, there
			// is no operator serving this endpoint for this model; a
			// different endpoint or a different model may succeed.
			var which string
			if endpoint == endpointImages {
				which = "image generation"
			} else {
				which = "image edits"
			}
			em.fail(newError("no_operator",
				fmt.Sprintf("no operator advertises %s for %s", model, which)))
		case pick.AffinityBlocked:
			// Strict affinity pinned this conversation to a specific
			// operator that can no longer serve it (size, registry
			// expiry, or unknown previous_response_id). Other operators
			// may be willing and able, but relocating a tool-calling
			// conversation or Responses API session silently would
			// corrupt state — so we surface the real reason instead of
			// misrepresenting it as a pool-wide context_length_exceeded.
			//
			// AffinityBlockReason is set when the underlying cause isn't
			// "size doesn't fit" (e.g. previous_response_id miss).
			msg := pick.AffinityBlockReason
			if msg == "" {
				msg = fmt.Sprintf("strict affinity target cannot serve %s with input_tokens=%d max_output_tokens=%d; "+
					"reduce prompt size or switch affinity_policy to \"prefer\"",
					model, sizing.InputTokens, sizing.MaxOutputTokens)
			}
			em.fail(newError("context_length_exceeded", msg))
		case pick.PinConflict:
			// A previous_response_id continuation resolves to an operator the
			// caller's hard preferences exclude — a client contradiction (serve
			// EITHER the continuation OR the pin, not both). 400: retrying the
			// same body can't resolve it; the client drops the pin or starts a
			// new conversation. Distinct from no_pinned_operator (availability).
			em.fail(newError("pin_conflicts_with_continuation", pick.PinConflictReason))
		case pick.ProviderPinBlocked:
			// A caller routing preference (`provider.only`, or `provider.order`
			// with allow_fallbacks=false) matched no operator that can serve
			// this model right now. The request is well-formed — a malformed
			// ref is skipped at parse time and never reaches here — but a pinned
			// node returning is not something an automatic retry should wait
			// on, so it is not retryable (the HTTP adapter answers 400) and the
			// caller drops or changes the pin. Distinct code so a client can
			// tell "my pin is unsatisfiable right now" from a generic pool gap.
			em.fail(newError("no_pinned_operator",
				fmt.Sprintf("no operator matching your provider preferences is currently available "+
					"to serve %s; adjust provider.only / provider.order or remove the pin", model)))
		case pick.PriceBlocked:
			// A caller `max_price` ceiling excluded every otherwise-eligible
			// operator (operators with an undeclared rate count as too
			// expensive). 400, like OpenRouter's "no provider meets the
			// price cap" — the request can't execute as priced; the client
			// raises the ceiling or removes it.
			em.fail(newError("price_ceiling_exceeded",
				fmt.Sprintf("no operator serves %s within your provider.max_price ceiling; "+
					"raise or remove the ceiling", model)))
		case pick.ToolUnsupported:
			// require_tools was set and no operator advertises every
			// requested zs_* tool. 503 (like no_tee_capacity): this is a
			// required-capability gap in the pool, not a malformed request —
			// a retry may succeed once a capable operator appears.
			em.fail(newError("no_tool_capacity",
				fmt.Sprintf("no operator advertises every requested built-in tool for %s "+
					"(provider.require_tools is set)", model)))
		default:
			// Registry has operators for the model but none fits the
			// request size. This is a client-side problem (prompt too
			// big), not an availability problem — 400, not 503. The
			// per-operator breakdown turns "nobody fits" into a
			// directly actionable error: the client sees which limit
			// is being blown out and by how much for each candidate.
			em.fail(newError("context_length_exceeded", formatNoFitMessage(model, sizing, pick.SizingMisses)))
		}
		return
	}
	candidates := pick.Operators
	// A candidate pooled in under another spelling is reserved, sealed and
	// checked under its own id (modelFor).
	wireIDs := pick.wireIDs
	em.note(routeCandidates(model, candidates))

	// Admit before any reserve, so a request over the cap costs no node a
	// reservation. Image routes are priced per image, not from token rates, and
	// skip it; Reserve checks every route's signed max_price.
	if s.spend != nil && !isImage && !isImageEdit {
		modelOf := func(op Operator) string { return modelFor(wireIDs, op, model) }
		if est, ok := s.admitEstimateFor(candidates, modelOf, body, sizing); ok {
			if err := s.spend.Admit(est); err != nil {
				s.log.Warn("spend cap reached before reserve; refusing request",
					slog.String("endpoint", endpoint),
					slog.Uint64("estimate_microusdc", est),
					slog.Any("err", err))
				em.fail(newError("spend_cap_exceeded",
					"spend cap reached ("+err.Error()+"): the cheapest available operator would escrow more than the limit allows. No reservation was made. To fix it, "+s.remedies().RaiseSpendCap+"."))
				return
			}
		}
	}
	if !s.prepareDeposit(ctx, em, endpoint) {
		return
	}
	// grants is what the candidates came to under the spending grant that pays,
	// if one does. A grant no node could be paid from ends the request here,
	// before one holds a slot for it.
	grants := grantTurn{id: s.grant.id()}
	if s.grant != nil {
		g, refusal := s.grant.standing(ctx)
		if refusal != grant.Allowed {
			em.fail(grantError(grants.id, model, refusal))
			return
		}
		grants.grant = g
	}

	var busyHint time.Duration
	// anyBusy records that SOME candidate answered 429, sticky across sweeps.
	// Deliberately separate from busyHint, which is only the largest Retry-After
	// seen: a 429 without that header is still a capacity answer, so busyHint == 0
	// does NOT mean "nobody was busy". Every terminal branch below that means to
	// ask "was anyone at capacity?" reads this; busyHint is only ever read for the
	// header value it names. Conflating the two meant a hint-less 429 alongside one
	// ephemeral-gapped candidate reported no_ephemeral_capacity — a hard posture
	// gap — when the truthful answer was that the pool was full.
	var anyBusy bool
	// Per-operator sizing rejections collected from the reserve loop.
	// The proxy pre-filter (Fits) already drops operators whose
	// *advertised* capacities don't fit, but operators can refuse on
	// stricter node-side limits the advertisement didn't expose — that
	// shows up here as an HTTP 400 context_length_exceeded. We capture
	// each one so that, if every surviving candidate refuses for sizing,
	// the client gets the actionable 400 with a per-operator breakdown
	// instead of a misleading 503 operators_busy.
	var reserveSizeRejections []reserveSizeRejection
	// relayUnavailable is set when transport-privacy mode is on but a
	// candidate has no eligible relay. We never silently fall back to a
	// direct route (that would void the privacy guarantee); the candidate is
	// skipped and, if every candidate is skipped for this reason, surfaced as
	// 503 no_relay_available after the loop.
	var relayUnavailable bool
	// toolFactorMissing is set when the client budgeted a zs image tool
	// but a candidate's capacity entry for the requested chat model doesn't
	// publish the matching synthetic-token factor — so the proxy can't size
	// the budget against this operator and skips it like the image-route
	// branches do. NOTE: pickCandidates now *re-ranks* factor-capable operators
	// ahead via the in-loop image-tool partition (SelectTargets step 7b), but
	// that's a preference, not a filter — so a candidate still reaching this
	// branch is one that sank to the secondary partition because every
	// model-serving operator lacks the factor. Used as a last-resort signal:
	// when no operator was merely busy or relay-gapped, an all-skip outcome
	// becomes a 400 unsupported_tool after the loop (the model can't serve the
	// tool).
	var toolFactorMissing bool
	// ephemeralMissing is set when a candidate has no valid, unexpired signed
	// ephemeral recipient (Reserve returned errNoEphemeral). Under mandatory
	// forward secrecy there is no durable-key fallback, so the candidate is
	// skipped and, if every candidate is skipped for this reason — none merely
	// busy, size-rejected, or relay-gapped — surfaced as 503
	// no_ephemeral_capacity after the loop, mirroring no_tee_capacity.
	var ephemeralMissing bool
	// priceRejected is set when a candidate returned a validly-signed ticket
	// whose price failed payer-side verification (C1–C5). Skipped like a size
	// rejection; when every candidate is rejected this way — none merely busy or
	// relay-gapped — it surfaces as a terminal 502 after the loop.
	var priceRejected bool
	// capRefused is set when the spend guard refused a candidate's signed
	// ceiling. Candidates come in routing order, not price order, so a cheaper
	// one later in the list may still fit.
	var capRefused bool
	// freeBudgetSpent is set when a Solana node's free tier for the day was
	// spent (429 free_budget_exhausted). When nothing better answered, the
	// request ends with that code rather than operators_busy, since waiting
	// seconds won't help. Only when the last sweep found no node merely
	// unreachable (lastSweepTransient): one that is may have budget.
	var freeBudgetSpent, lastSweepTransient bool
	// Build the relay-candidate pool once for the whole reserve loop — it's
	// target-independent, so rebuilding it per candidate (the old relayHopFor)
	// was O(n)·candidates of wasted whole-fleet projection. nil when privacy is
	// off (relayHopForPool short-circuits before touching it).
	var relaySel []selection.Operator
	if usePrivacy {
		relaySel = s.relayPool(ctx)
	}
	// transientExhausted records that we gave up while every candidate was
	// failing with an infrastructure error rather than refusing the request.
	// It picks the terminal error below: "the pool is unreachable right now" is
	// both true and actionable, where the old operators_busy told the caller the
	// network was congested and invited an immediate retry storm.
	var transientExhausted bool
	// anyRefusal is sticky across sweeps: set the moment ANY candidate gives a
	// considered refusal that leaves no other durable record (a coded/default
	// non-retryable error, or a 429 whose Retry-After didn't raise busyHint). The
	// terminal operators_unreachable message asserts "none refused the request",
	// so it must NOT fire once one has — even if an EARLIER sweep was pure weather
	// and set transientExhausted. The size/price/ephemeral/relay/tool refusals
	// already have their own sticky accumulators + earlier terminal branches, so
	// they don't need to feed this; it exists for the two paths that didn't.
	var anyRefusal bool
	// Longest Retry-After any transient failure hinted this request. A gateway
	// that tells us when it will be back is better information than our fixed
	// table, so it paces the sweeps. Deliberately NOT busyHint: a busy operator
	// is a considered refusal that ends the sweeps outright, so busyHint is
	// always zero by the time a sweep runs and reading it here would be dead.
	var transientHint time.Duration
	// Whole-request retry budget, shared by the per-candidate rotation and the
	// sweeps below (transient.Wait stops both once it's spent).
	retryDeadline := time.Now().Add(s.transientRetryBudget())
	// Separate, much smaller budget for the busy re-sweep (see busyRetryBudget).
	// Deliberately NOT retryDeadline: waiting out a fleet restart is worth a
	// minute, waiting for a queue slot is worth seconds.
	busyDeadline := time.Now().Add(busyRetryBudget)
	busyRetriesLeft := busyRetries
	// Why the PREVIOUS pass asked for another one; picks this pass's wait + log.
	resweep := resweepNone
	// Outer sweep: re-walk the whole candidate list on a slow schedule when
	// EVERY candidate failed transiently. That is the fleet-restart signature —
	// a node update rolls through the network, every ingress answers 5xx for a
	// few seconds, and without this the caller eats a hard failure for a
	// condition that clears on its own. Bounded hard by retryDeadline, and
	// entered only from the guard at the bottom of the loop, which requires that
	// nothing gave a considered refusal (a size rejection, a price violation, a
	// busy signal) — those are answers, not weather, and re-asking won't change
	// them.
	for sweep := 0; sweep < transient.Sweeps; sweep++ {
		if sweep > 0 {
			// The wait comes from whichever condition earned this pass — the slow
			// transient table paced by a gateway's hint, or the short busy schedule
			// paced by the node's Retry-After against its own budget.
			var d time.Duration
			var ok bool
			if resweep == resweepBusy {
				d, ok = s.busyRetryWait(sweep, busyHint, time.Until(busyDeadline))
			} else {
				d, ok = transient.Wait(s.sweepDelay(sweep), transientHint, time.Until(retryDeadline))
			}
			if !ok || !sleepCtx(ctx, d) {
				break
			}
			// Re-resolve candidates: a node that finished restarting is eligible
			// again, and pickCandidates re-applies the freshest reachability. An
			// error here just ends the sweeps with whatever we already know.
			repick, err := s.pickCandidates(ctx, endpoint, model, body, sizing, requireTEE, toolBudgets, routingPrefs)
			if err != nil || len(repick.Operators) == 0 {
				break
			}
			candidates = repick.Operators
			wireIDs = repick.wireIDs
			em.note(routeCandidates(model, candidates))
			// Re-project the relay pool too. relayPool is this path's only reader
			// of RelayDownranked (the discovery buildSelAll is the other one, on
			// its own cadence), so without this a relay that this very request
			// just proved dead — by rotation differential, or by answering a
			// code-less 5xx without a hop marker — keeps its snapshotted
			// preferred-tier standing and is re-drawn at full weight for the
			// remaining sweeps, up to another 46s of dialing a corpse. That was
			// tolerable while the dispatch path recorded nothing; now that it
			// does, the pool has to see it. Mirrors the candidate re-resolve
			// above, and costs one whole-fleet projection against a 4-30s wait.
			if usePrivacy {
				relaySel = s.relayPool(ctx)
			}
			if resweep == resweepBusy {
				s.log.Info("every operator was at capacity; re-sweeping after the hinted wait",
					slog.String("endpoint", endpoint),
					slog.String("model", model),
					slog.Int("sweep", sweep+1),
					slog.Int("candidates", len(candidates)),
					slog.Duration("waited", d))
			} else {
				s.log.Info("every operator failed transiently; re-sweeping the candidate list",
					slog.String("endpoint", endpoint),
					slog.String("model", model),
					slog.Int("sweep", sweep+1),
					slog.Int("candidates", len(candidates)))
			}
		}
		// Per-sweep outcome tally. A sweep may repeat when it was pure weather
		// (sweepTransient with no refusal at all), or when it was pure capacity
		// (sweepBusy with no OTHER refusal) — the two are tracked apart because
		// they earn different budgets. sweepRefused keeps its original meaning,
		// "some candidate gave a considered refusal", and so still covers busy:
		// the terminal operators_unreachable message asserts none refused, and a
		// 429 is a refusal. sweepHardRefusal is the narrower "refused for a reason
		// waiting cannot fix", which is what disqualifies a busy re-sweep.
		sweepTransient, sweepRefused := false, false
		sweepBusy, sweepHardRefusal := false, false
		// No skip below checks the affinity policy. Under strict, pickCandidates
		// has already cut a pinned turn down to its one operator, so moving on
		// ends the loop; an unpinned turn has no pin to keep and routes like any
		// other.
		for _, op := range candidates {
			if ctx.Err() != nil {
				break
			}
			// Before the relay pick, so a node the grant can't pay is never
			// reported as a gap in the relay fleet.
			if grants.passOver(s.deployment.Rail, op, modelFor(wireIDs, op, model)) {
				s.log.Debug("the spending grant can't pay this operator; skipping",
					opAttr(op),
					slog.String("endpoint", endpoint))
				continue
			}
			// Transport-privacy: pick the relay hop for this target. nil hop =
			// privacy off (direct send); ErrNoRelay = privacy on but no eligible
			// relay → skip this candidate, never route direct.
			hop, relayErr := s.relayHopForPool(relaySel, op, usePrivacy)
			if relayErr != nil {
				relayUnavailable = true
				s.log.Info("privacy mode: no eligible relay; skipping operator",
					opAttr(op),
					slog.String("endpoint", endpoint))
				continue
			}
			// The model under this node's own spelling, and the body naming it:
			// the node refuses a body whose model isn't its ticket's.
			opModel, opBody := modelFor(wireIDs, op, model), body
			if opModel != model {
				var err error
				if opBody, err = inject.SetModel(body, opModel); err != nil {
					s.log.Warn("could not name another spelling's model in the body; skipping operator",
						opAttr(op), slog.String("model", opModel), slog.Any("err", err))
					continue
				}
			}
			// Per-operator max_output: the flat estimate when the caller specified one
			// (or a per-model default applied), else the derivation from THIS
			// operator's declared capacity — the identical value the sizing filter
			// admitted this operator on (Fits ↔ selection.effectiveMaxOutput).
			opSizing := sizing
			opSizing.Model = opModel
			opMaxOutput := EffectiveMaxOutput(op, opSizing)
			inputCount, boundVersion := reserveInputCount(op, opModel, opBody, opMaxOutput)
			reserveReq := ticket.ReserveRequest{
				Model:          opModel,
				InputCount:     inputCount,
				MaxOutputCount: opMaxOutput,
				Stream:         wantsStream,
				PayerAddr:      s.wallet.PayerAddr(),
				GrantID:        grants.id,
				// Tell the node which bound sized InputCount so it re-measures the
				// decrypted body with the same function. A pre-9.2 target is sent
				// v1, which it reads as its default.
				InputBoundVersion: boundVersion,
			}
			if isImage {
				// Per-operator dedicated-route sizing. The NODE sizes the reserve
				// as imageprice.CostMicroUSDC(rate, n, size, quality) from the request
				// params we forward here. The synthetic-token factor basis is retired
				// — the microUSDC rate is the only basis. Exact; refund variance is
				// near zero by design.
				cap := op.ModelCapacities[opModel]
				if !cap.ServesImageGen() {
					// Defensive fallback: pickCandidates already drops operators
					// that don't serve the gen endpoint. Debug, not Warn — the
					// symmetric "edit-only model" advertisement is legitimate.
					s.log.Debug("operator does not serve image generation at reserve time; skipping",
						opAttr(op),
						relayAttr(hop),
						slog.String("model", model))
					continue
				}
				reserveReq.InputCount = 0
				reserveReq.MaxOutputCount = 0
				reserveReq.ImageN = uint64(imageN)
				reserveReq.ImageSize = imageSize
				reserveReq.ImageQuality = imageQuality
			}
			if isImageEdit {
				// Same shape as isImage but the edit route (image_edit_rate). We
				// skip any operator that doesn't serve edits for this model.
				cap := op.ModelCapacities[opModel]
				if !cap.ServesImageEdit() {
					s.log.Debug("operator does not serve image edits at reserve time; skipping",
						opAttr(op),
						relayAttr(hop),
						slog.String("model", model))
					continue
				}
				reserveReq.InputCount = 0
				reserveReq.MaxOutputCount = 0
				reserveReq.ImageN = uint64(imageN)
				reserveReq.ImageSize = imageSize
				reserveReq.ImageQuality = imageQuality
				reserveReq.ImageEdit = true
			}
			if !isImage && !isImageEdit && (toolBudgets.GenerationMaxN > 0 || toolBudgets.EditMaxN > 0) {
				// Carry the client's image-tool budget on the chat reserve.
				// The per-tool microUSDC cap lives on the OUTER chat model's
				// ImageToolRateMicroUSDC / ImageEditToolRateMicroUSDC (NOT the
				// dedicated ImageRateMicroUSDC, which is the "serves /v1/images/*"
				// signal and is zero on a chat model). A candidate whose capacity
				// for this model doesn't publish a tool rate can't size it
				// (RequestedTools only re-ranks, it doesn't filter, so a candidate
				// here may not offer the tool at all); skip it and remember why, so
				// an all-skip outcome — when no operator was merely busy or
				// relay-gapped — becomes a 400 unsupported_tool rather than a
				// misleading 503. Nothing is folded into MaxOutputTokens: the node
				// adds max_n × cap to MaxPrice additively from the budget counts.
				mc := op.ModelCapacities[opModel]
				if toolBudgets.GenerationMaxN > 0 && mc.ImageToolRateMicroUSDC == 0 {
					toolFactorMissing = true
					s.log.Debug("operator missing image-tool pricing for chat-model image tool; skipping",
						opAttr(op), relayAttr(hop), slog.String("model", model))
					continue
				}
				if toolBudgets.EditMaxN > 0 && mc.ImageEditToolRateMicroUSDC == 0 {
					toolFactorMissing = true
					s.log.Debug("operator missing image-edit-tool pricing for chat-model image tool; skipping",
						opAttr(op), relayAttr(hop), slog.String("model", model))
					continue
				}
				reserveReq.ImageToolBudget = toolBudgets.GenerationMaxN
				reserveReq.ImageEditToolBudget = toolBudgets.EditMaxN
			}
			// Reserve rides the same relay hop, immediately before the inference
			// forward through it, so the leg is asymmetric on purpose: it never
			// CREDITS a relay — a reserve success would clear (delete) the streak
			// the imminent inference forward is the authoritative signal for,
			// letting a relay that forwards reserves but drops inference reset
			// itself every request and never downrank — but it DOES record a
			// proven fault (a transport failure to the relay's own socket, an
			// unmarked front-door status from a >=9.1 relay, or a rotation
			// differential). See transient_retry.go's header for why withholding
			// those was worse than the credit ever was.
			// One candidate's reserve leg, including the bounded transient retry
			// (rotating the relay each attempt) and the stale-ephemeral self-heal.
			// Both `op` and `hop` can be REPLACED by that call — a re-probe refreshes
			// the operator's ephemeral recipient, a rotation picks a different relay —
			// and the inference forward below must use the replacements, or it would
			// seal to a stale key or ship through the relay we just abandoned.
			// Re-size on a re-probe: the bound version and max_output are
			// per-operator, and a re-probe is the one point where the target's
			// advertised version can change under us. Nil on the dedicated image
			// routes, which size max_price from imageprice rather than the token
			// bound and deliberately carry input_count = 0.
			var resize func(Operator, *ticket.ReserveRequest)
			if !isImage && !isImageEdit {
				resize = func(o Operator, r *ticket.ReserveRequest) {
					maxOut := EffectiveMaxOutput(o, opSizing)
					r.MaxOutputCount = maxOut
					r.InputCount, r.InputBoundVersion = reserveInputCount(o, opModel, opBody, maxOut)
				}
			}
			// A free Solana reserve carries a credit from an issuer the node
			// trusts, when this payer can get one; without one the node serves
			// it on its own budget. The credit goes back to the store unless
			// the turn reaches the node or the node refuses the credit itself.
			creditNode := freecredit.Node{Operator: op.ID, Node: op.NodeID}
			var issuers []string
			if s.freeCredits != nil && !isImage && !isImageEdit {
				issuers = creditIssuersFor(s.deployment.Rail, op, opModel)
			}
			credit := s.freeCredits.take(ctx, issuers, creditNode)
			if credit != nil {
				reserveReq.FreeCredit = credit.raw
			}
			em.note(RelayHopChanged{Relay: relayOf(hop), Target: RefOf(op), Reason: RelayHopChosen})
			attempt := s.reserveWithTransientRetry(ctx, op, reserveReq, hop, relaySel, usePrivacy, requireTEE, retryDeadline, resize)
			if credit != nil && creditRefused(attempt.Err) {
				// The node is asked once more: it serves a free turn without a
				// credit, so refusing the credit must not cost the payer the node.
				credit.drop()
				req := attempt.Req
				req.FreeCredit = nil
				credit = nil
				if reserveCodeIs(attempt.Err, freecredit.CodeFreeCreditSpent) {
					// The store held a credit the node already consumed, as
					// after a reload; another may be good.
					s.log.Info("free credit was already spent at this node; asking again",
						opAttr(attempt.Op), relayAttr(attempt.Hop), slog.String("endpoint", endpoint))
					if s.freeCredits != nil {
						issuers = creditIssuersFor(s.deployment.Rail, attempt.Op, opModel)
					}
					credit = s.freeCredits.take(ctx, issuers, creditNode)
				} else {
					s.freeCredits.refuse(creditNode)
					s.log.Info("node refused a free credit; asking again without one",
						opAttr(attempt.Op), relayAttr(attempt.Hop), slog.String("endpoint", endpoint))
				}
				if credit != nil {
					req.FreeCredit = credit.raw
				}
				attempt = s.reserveWithTransientRetry(ctx, attempt.Op, req, attempt.Hop, relaySel, usePrivacy, requireTEE, retryDeadline, resize)
			}
			op, hop = attempt.Op, attempt.Hop
			rt, err := attempt.Ticket, attempt.Err
			if err != nil {
				if credit != nil && creditRefused(err) {
					credit.drop()
					s.freeCredits.refuse(creditNode)
				}
				credit.giveBack(ctx)
			}
			if err == nil {
				// This node served us — clear any dispatch-failure window so it
				// returns to the preferred tier immediately rather than serving out
				// a backoff it has just disproved.
				if s.targetBackoff != nil {
					s.targetBackoff.RecordTargetOutcome(RefOf(op), true)
				}
				// The reserve is a small, pre-inference round-trip — a clean network-RTT
				// sample for the path it rode. Feed it to the latency store (separate
				// from the reputation streak this leg deliberately leaves unattributed,
				// per the comment above — latency is a distinct signal). Success-only,
				// and timed for the SUCCEEDING attempt alone: a retry's wall clock
				// includes the backoff sleep and the round-trips to whichever relays
				// failed first, none of which describe the path we actually took.
				if s.relayLatency != nil {
					d := attempt.Elapsed
					if hop != nil {
						s.relayLatency.RecordRelayedRTT(hop.RelayRef(), hop.TargetRef(), d)
					} else {
						s.relayLatency.RecordDirectRTT(RefOf(op), d)
					}
				}
				// Payer-side price gate: refuse a mis-priced or internally-inconsistent
				// ticket before opening escrow against it. A violation isn't retryable
				// against this operator, but another may be honest — skip it like a size
				// rejection. Fails open when a reference is unavailable (see
				// verifyReservePrice).
				// Against the request this ticket answers: a re-probe re-sizes it.
				if v := s.verifyReservePrice(op, attempt.Req, rt.Ticket); v != nil {
					priceRejected = true
					s.log.Warn("reserve refused: ticket price failed verification; trying next operator",
						opAttr(op),
						relayAttr(hop),
						slog.String("check", v.Check),
						slog.String("field", v.Field),
						slog.Uint64("allowed", v.Want),
						slog.Uint64("signed", v.Got))
					rt.Wipe()
					credit.giveBack(ctx)
					continue
				}
				if s.log.Enabled(ctx, slog.LevelDebug) {
					t := rt.Ticket
					attrs := []slog.Attr{
						opAttr(op),
						relayAttr(hop),
						slog.String("ticket_id", t.TicketID),
						slog.String("model", t.Model),
						slog.Uint64("input_tokens", t.InputCount),
						slog.Uint64("max_output_tokens", t.MaxOutputCount),
						slog.Uint64("input_rate_microusdc_per_1m", t.InputRate),
						slog.Uint64("output_rate_microusdc_per_1m", t.OutputRate),
						slog.Uint64("cache_read_rate_microusdc_per_1m", t.CacheReadRate),
						slog.Uint64("max_price_microusdc", t.MaxPrice),
						slog.Bool("stream", t.Stream),
						slog.Time("expires_at", time.Unix(t.ExpiresAt, 0)),
					}
					// MaxPrice is microUSDC, so its USD value is independent of
					// the ALGO/USD oracle. The oracle reading still gets
					// surfaced because it's needed for ALGO network-fee USD
					// conversion further along the pipeline.
					attrs = append(attrs,
						slog.String("max_price_usd", fmt.Sprintf("$%.6f", float64(t.MaxPrice)/1_000_000)),
					)
					if rt.AlgoUSDPrice > 0 {
						attrs = append(attrs, slog.Float64("algo_usd", rt.AlgoUSDPrice))
					}
					if rt.SOLUSDPrice > 0 {
						attrs = append(attrs, slog.Float64("sol_usd", rt.SOLUSDPrice))
					}
					s.log.LogAttrs(ctx, slog.LevelDebug, "reserve response", attrs...)
				}
				// Spend guard: bound the aggregate USDC drain before committing
				// money, atomically against both caps. The reservation holds the
				// cap under concurrency; runSealed releases it if the open
				// fails. Admit has already refused a request no candidate could
				// fit, so a trip here is this operator's signed ceiling; the next
				// candidate may be cheaper, and this ticket just expires unopened.
				if s.spend != nil {
					if err := s.spend.Reserve(rt.Ticket.TicketID, rt.Ticket.MaxPrice); err != nil {
						// A duplicate id is the OPERATOR reusing a ticket id it
						// already handed out, which no local config change can fix,
						// so it is not reported as a cap breach.
						if errors.Is(err, ErrDuplicateTicket) {
							s.log.Warn("operator reused a ticket id; refusing request",
								slog.String("endpoint", endpoint),
								opAttr(op),
								relayAttr(hop),
								slog.String("ticket_id", rt.Ticket.TicketID),
								slog.Any("err", err))
							rt.Wipe()
							credit.giveBack(ctx)
							em.fail(newError("operator_ticket_reuse",
								"the operator issued a ticket id that is already in flight for this payer; no payment was made"))
							return
						}
						capRefused = true
						sweepRefused = true
						sweepHardRefusal = true
						s.log.Info("spend cap: this operator's ticket is over the limit; trying next operator",
							slog.String("endpoint", endpoint),
							opAttr(op),
							relayAttr(hop),
							slog.Uint64("max_price_microusdc", rt.Ticket.MaxPrice),
							slog.Any("err", err))
						rt.Wipe()
						credit.giveBack(ctx)
						continue
					}
				}
				// The node consumes a credit only with a free ticket; one that
				// priced the turn after all left it unused.
				if opensOnChain(s.deployment.Rail, rt.Ticket) {
					credit.giveBack(ctx)
				} else {
					credit.spend()
				}
				s.runSealed(ctx, em, endpoint, opModel, opBody, op, rt, wantsStream, hop)
				return
			}
			// The decision is classifyReserveFailure's (candidate_verdict.go, mirrored
			// in the TS SDK); what follows is its side effects.
			f := classifyReserveFailure(err, reserveRouteFor(ctx, err, hop), usePrivacy)
			if f.Strike && s.targetBackoff != nil {
				s.targetBackoff.RecordTargetOutcome(RefOf(op), false)
			}
			sweepRefused = sweepRefused || f.Refused
			sweepHardRefusal = sweepHardRefusal || f.HardRefused
			sweepBusy = sweepBusy || f.BusyResweepable
			sweepTransient = sweepTransient || f.Transient
			anyBusy = anyBusy || f.Busy
			ephemeralMissing = ephemeralMissing || f.EphemeralMissing
			freeBudgetSpent = freeBudgetSpent || f.FreeBudgetSpent
			switch f.Outcome {
			case outcomeBusy:
				// Tracked apart from busyHint, since a 429 without a Retry-After
				// is still an answer, not weather.
				if f.Hint > busyHint {
					busyHint = f.Hint
				}
				var be *BusyError
				_ = errors.As(err, &be)
				s.log.Info("operator busy; trying next",
					opAttr(op),
					relayAttr(hop),
					slog.String("endpoint", endpoint),
					slog.String("code", be.Code),
					slog.Bool("resweepable", f.BusyResweepable),
					slog.Duration("retry_after", be.RetryAfter))
			case outcomeSize:
				// Logged at Info because it's a client request shape problem, not
				// operator misbehaviour.
				var se *SizeError
				_ = errors.As(err, &se)
				reserveSizeRejections = append(reserveSizeRejections, reserveSizeRejection{
					OperatorID: op.ID,
					Code:       se.Code,
					Message:    se.Message,
				})
				s.log.Info("operator refused for sizing; trying next",
					opAttr(op),
					relayAttr(hop),
					slog.String("endpoint", endpoint),
					slog.String("code", se.Code))
			case outcomeFreeBudget:
				// A refusal for the terminal ladder, though not for the
				// re-sweep vote (see classifyReserveFailure).
				anyRefusal = true
				s.log.Info("operator's free tier is spent for the day; trying next",
					opAttr(op),
					relayAttr(hop),
					slog.String("endpoint", endpoint))
			case outcomeGrant:
				anyRefusal = true // as outcomeFreeBudget
				refusal, _ := AsGrantRefusal(err)
				s.log.Info("operator refused the spending grant",
					opAttr(op),
					relayAttr(hop),
					slog.String("endpoint", endpoint),
					slog.String("code", string(refusal.Reason)))
				if !refusal.Reason.EveryNode() {
					s.grant.forget()
				} else if r := s.grant.recheck(ctx); r != grant.Allowed {
					em.fail(grantError(grants.id, model, r))
					return
				}
				grants.refuse(refusal.Reason)
			case outcomePayerRefusal:
				// Iterating would not just waste reserves, it would misreport the
				// condition as congestion. Surface the node's own code and message:
				// they name the real limit and when it resets.
				payerRefusal, _ := AsPayerRefusal(err)
				s.log.Info("payer-scoped refusal; not trying other operators",
					opAttr(op),
					relayAttr(hop),
					slog.String("endpoint", endpoint),
					slog.String("code", payerRefusal.Code))
				// Kind is set here, not looked up: a code added to
				// payerRefusalCodes without an errorShapes entry still renders
				// as a payer refusal.
				e := &Error{Kind: KindFunds, Code: payerRefusal.Code, Message: payerRefusal.Message, RetryAfter: payerRefusal.RetryAfter}
				em.fail(e)
				// After the failure is handed over: RecheckDeposit waits out
				// any funding pass in flight, which a caller reading the
				// turn's events shouldn't.
				if r, ok := s.wallet.(DepositRechecker); ok && payerRefusal.Code == "payer_not_opted_in" {
					r.RecheckDeposit()
				}
				return
			case outcomeNoEphemeral:
				// An all-skip outcome becomes 503 no_ephemeral_capacity. Debug, not
				// Warn: a node whose ephemeral briefly lapsed (rotation gap) or hasn't
				// been re-probed trips this routinely, and it's a posture outcome, not
				// operator misbehaviour. No key bytes logged.
				s.log.Debug("operator has no valid ephemeral recipient; skipping",
					opAttr(op),
					relayAttr(hop),
					slog.String("endpoint", endpoint))
			case outcomeTransient:
				// The per-candidate rotation inside reserveWithTransientRetry is
				// spent, but this is still weather, so the outer sweep stays eligible.
				if f.Hint > transientHint {
					transientHint = f.Hint
				}
				s.log.Warn("operator unreachable through infrastructure; trying next operator",
					opAttr(op),
					relayAttr(hop),
					slog.String("endpoint", endpoint),
					slog.String("attribution", string(f.Attribution)),
					slog.Any("err", err))
			default:
				s.log.Warn("reserve failed; trying next operator",
					opAttr(op),
					relayAttr(hop),
					slog.String("endpoint", endpoint),
					slog.Any("err", err))
			}
		}

		// Any considered refusal this sweep is sticky evidence for the terminal
		// selection below — a busy/coded refusal in sweep 1 must override a
		// transientExhausted set in sweep 0, or we'd report operators_unreachable
		// ("none refused the request") when one just did.
		if sweepRefused {
			anyRefusal = true
		}
		lastSweepTransient = sweepTransient
		// The decision is nextResweep's (candidate_verdict.go, mirrored in the TS
		// SDK). The existing accumulators double as the record, so every path votes
		// without extra bookkeeping.
		//
		// The busy veto is narrower than the weather one because it matches the
		// terminal ladder below: only the branches that outrank busy there may veto
		// a busy re-sweep. That mattered in practice: ephemeralMissing's own comment
		// notes a node trips it routinely on a rotation gap, so one such candidate
		// in a heterogeneous fleet would have disabled the re-sweep for the whole
		// request. (Those ladder gates read anyBusy, not busyHint > 0, precisely so
		// this correspondence holds for a 429 that carried no Retry-After.)
		resweep = nextResweep(sweepOutcome{
			Transient:         sweepTransient,
			Refused:           sweepRefused,
			Busy:              sweepBusy,
			HardRefused:       sweepHardRefusal,
			SizeRejected:      len(reserveSizeRejections) > 0,
			AnyBusy:           anyBusy,
			RelayUnavailable:  relayUnavailable,
			ToolFactorMissing: toolFactorMissing,
			EphemeralMissing:  ephemeralMissing,
			PriceRejected:     priceRejected,
			BusyBudgetLeft:    busyRetriesLeft > 0 && time.Now().Before(busyDeadline),
		})
		switch resweep {
		case resweepWeather:
			// Pure weather: ride out the fleet restart on the slow schedule.
			transientExhausted = true
		case resweepBusy:
			// Pure capacity: come back after the hinted wait, since a slot frees the
			// moment an in-flight ticket settles. Deliberately does NOT set
			// transientExhausted: the pool is reachable, it is full, and the terminal
			// error must stay operators_busy (with its Retry-After) rather than
			// claiming the pool is unreachable.
			busyRetriesLeft--
		}
		if resweep == resweepNone {
			break
		}
	}

	// The caller hung up mid-sweep. What the candidates said so far is half an
	// answer, and the ladder below would report it as the fleet's: most often
	// operators_busy, telling the caller to retry a request it abandoned.
	if err := ctx.Err(); err != nil {
		e := newError("canceled", "the request ended before any operator was paid")
		e.Err = err
		em.fail(e)
		return
	}
	// Everybody said no. Prefer the actionable 400 over the generic
	// 503: a sizing rejection is a hard client-side problem (the
	// request as shaped will not succeed against any of these operators
	// no matter how long the client waits), so when at least one
	// operator refused for sizing — at reserve time OR pre-filter — we
	// surface that. Folding pre-filter SizingMisses in here is what
	// keeps the diagnostic visible when a *separate* candidate (e.g. a
	// reachable wildcard operator that doesn't actually serve the
	// model) survives pickCandidates and then fails at reserve for an
	// unrelated reason like a timeout. Pure-busy outcomes (or strict
	// affinity with a busy operator) keep returning 503 + Retry-After
	// unchanged.
	if len(reserveSizeRejections) > 0 || len(pick.SizingMisses) > 0 {
		em.fail(newError("context_length_exceeded",
			formatReserveSizeFailureMessage(model, sizing, reserveSizeRejections, pick.SizingMisses)))
		return
	}
	// The client budgeted a zs image tool but no candidate could
	// size it — every operator's capacity for the requested chat model lacks
	// the synthetic-token factor — AND no operator was merely busy or relay-
	// gapped. That makes it a hard client-side problem (a retry won't help):
	// a 400 distinct from context_length_exceeded so the client can tell
	// "model can't do this" from "prompt too big". The anyBusy /
	// relayUnavailable guard is load-bearing: an operator only reaches the
	// reserve (and so only reports busy) AFTER passing the factor gate, so a
	// busy operator proves the tool IS serviceable — surfacing this terminal
	// 400 ahead of the retryable 503 would wrongly tell the client to give
	// up. Those retryable outcomes win below, and so does a spend-cap refusal:
	// its candidate also passed the gate, and the cap is what the payer can
	// change. A node the grant kept from serving may have the tool too.
	grantErr := grants.failure(model)
	if toolFactorMissing && !anyBusy && !relayUnavailable && !capRefused && grantErr == nil {
		em.fail(newError("unsupported_tool",
			fmt.Sprintf("no operator serves a built-in image tool for model %s — the model does not advertise an image-tool factor", model)))
		return
	}
	// Transport-privacy mode with no eligible relay for any candidate. A
	// distinct 503 (not operators_busy) so the client/operator can tell a
	// privacy-fleet gap (too few operators, or all share the target's owner)
	// from genuine capacity exhaustion. We never route direct to recover.
	if relayUnavailable {
		em.fail(newError("no_relay_available",
			"transport-privacy mode is enabled but no eligible relay operator is available for the selected target(s)"))
		return
	}
	// Some candidate's ticket was over a spend cap. A busy candidate wins, since
	// it may fit once a slot frees; without one, waiting lowers no ceiling.
	if capRefused && !anyBusy {
		em.fail(newError("spend_cap_exceeded",
			"spend cap reached: this request would exceed the configured USDC limit — to fix it, "+s.remedies().RaiseSpendCap+"."))
		return
	}
	// Fail-closed forward secrecy: every candidate
	// was skipped because none has a valid, unexpired ephemeral recipient — and
	// no operator was merely busy or relay-gapped (size rejections already
	// returned a 400 above). A distinct 503 (not operators_busy) so the client
	// can tell a forward-secrecy posture gap from genuine capacity exhaustion;
	// mirrors no_tee_capacity. There is no durable-key fallback.
	if ephemeralMissing && !anyBusy && !relayUnavailable {
		em.fail(newError("no_ephemeral_capacity",
			"no operator with a valid forward-secrecy ephemeral recipient can serve this request"))
		return
	}
	// Every eligible operator returned a ticket whose price failed verification —
	// and none was merely busy or relay-gapped, so a retry won't help. Operator-
	// side misbehaviour (a mis-priced or internally-inconsistent ticket), so a 502
	// distinct from operators_busy. Ranks below the retryable busy/relay outcomes.
	if priceRejected && !anyBusy && !relayUnavailable {
		em.fail(newError("ticket_price_rejected",
			"every eligible operator returned a ticket whose price failed verification (mis-priced or internally inconsistent)"))
		return
	}
	// The spending grant kept an operator from serving this, no operator was
	// merely busy, and none was left unreachable on the last sweep, so none is
	// known that the grant would pay. Only its owner can change that, which
	// operators_busy would not say.
	if grantErr != nil && !anyBusy && !lastSweepTransient {
		s.grant.forget()
		em.fail(grantErr)
		return
	}
	// A free tier refused, no operator was merely busy, and none was left
	// unreachable on the last sweep, so none is known to have budget: what
	// the caller can do is wait for the day to turn or pay, not retry in
	// seconds. operators_busy would say the opposite. The reset is computed
	// here: every node's day is UTC's, and a node's Retry-After is only its
	// claim.
	if freeBudgetSpent && !anyBusy && !lastSweepTransient && !relayUnavailable {
		e := newError("free_budget_exhausted", fmt.Sprintf(
			"the free tier for %s is spent for the day on the operators that serve it; it resets at 00:00 UTC — switch to a paid model to continue", model))
		e.RetryAfter = untilUTCMidnight(time.Now())
		em.fail(e)
		return
	}
	// Every candidate was unreachable through infrastructure — a gateway 5xx
	// with no protocol error code, or a transport failure — and the whole
	// rotation + sweep budget is spent without any operator ever refusing the
	// request. This is the fleet-restart signature, and calling it operators_busy
	// was actively misleading: the pool is not at capacity, it is unreachable,
	// and "retry after the hint" invited a retry storm at exactly the wrong
	// moment. A distinct code lets a client back off on the right cadence.
	if transientExhausted && !anyRefusal && !anyBusy && !relayUnavailable {
		e := newError("operators_unreachable",
			fmt.Sprintf("every operator serving %s is currently unreachable through its gateway, "+
				"and none refused the request; this usually clears within a minute — retry after the hint", model))
		e.RetryAfter = transientRetryAfterHint
		em.fail(e)
		return
	}
	e := newError("operators_busy", "all eligible operators are at capacity; retry after the hint")
	e.RetryAfter = busyHint
	em.fail(e)
}

// untilUTCMidnight is the wait from now to the next 00:00 UTC, when a Solana
// node's free tier resets.
func untilUTCMidnight(now time.Time) time.Duration {
	y, m, d := now.UTC().Date()
	return time.Date(y, m, d+1, 0, 0, 0, 0, time.UTC).Sub(now)
}

// transientRetryAfterHint is the Retry-After we give a client when the whole
// pool was unreachable through infrastructure. Deliberately longer than the
// retry budget we just spent: we already rotated relays and re-swept the list
// for a minute, so an immediate retry would re-run that same doomed minute. It
// is sized to land on the far side of a typical node restart instead.
const transientRetryAfterHint = 30 * time.Second

// Busy re-sweep pacing. A 429 from every candidate is the one considered
// refusal worth re-asking, because capacity is the only one that is
// TIME-VARYING and self-announcing: the node hands us a Retry-After, and an
// in-flight ticket completing frees a slot, so the same question genuinely gets
// a different answer seconds later. Every other refusal in the sweep guard —
// a size rejection, a price violation, a missing ephemeral, a relay gap — is a
// property of the request or the fleet that waiting cannot change.
//
// Kept proxy-local rather than in proto/go/transient on purpose: that package is
// golden-vectored and mirrored in proto/ts, so a schedule living there is a
// cross-repo publish + pin bump. Move it there if client/ adopts the same
// behavior and the two need to be provably identical.
const (
	// busyRetries is how many extra passes over the candidate list a pure-busy
	// sweep earns, beyond the first. Bounded independently of transient.Sweeps
	// (which the loop still caps against) because the two budgets answer
	// different questions.
	busyRetries = 2

	// busyRetryBudget bounds when a busy re-sweep may still be STARTED, measured
	// from dispatch entry — not the extra time it adds. Two consequences worth
	// knowing: a pass that begins just inside the deadline runs to completion
	// beyond it (so worst-case added wall clock is the sleeps plus up to
	// busyRetries full candidate passes), and on a pool slow enough that sweep 0
	// alone spends the budget the re-sweep never engages at all.
	//
	// Sized for an interactive caller: an IDE that fans out a dozen concurrent
	// requests at a three-node pool needs a few seconds of queueing, NOT the
	// 60s transient.OverallDeadline spent riding out a fleet restart. A caller
	// that waited that long would have timed out on its own.
	busyRetryBudget = 8 * time.Second

	// busyRetryDelay is the fallback wait when a 429 carried no Retry-After.
	busyRetryDelay = 1 * time.Second

	// busyRetryMaxDelay clamps the hinted wait so one operator's hostile or
	// mis-set Retry-After can't spend the whole budget by itself.
	busyRetryMaxDelay = 3 * time.Second
)

// resweepReason records WHY the previous pass asked for another one, so the top
// of the loop can pick the matching wait and log line. The two reasons have
// different budgets and different meanings and must not share a schedule.
type resweepReason int

const (
	resweepNone resweepReason = iota
	resweepWeather
	resweepBusy
)

// busyRetryWait resolves the wait before a busy re-sweep. The operator's own
// hint wins when longer (clamped), and remaining is the busy budget rather than
// the transient one. A configured SweepDelay replaces it outright, the hint
// included: transient.Wait would otherwise let a server-supplied Retry-After
// beat the configured value.
func (s *Client) busyRetryWait(sweep int, hint, remaining time.Duration) (time.Duration, bool) {
	if s.sweepDelayFn != nil {
		if remaining <= 0 {
			return 0, false
		}
		return min(s.sweepDelayFn(sweep), remaining), true
	}
	if hint > busyRetryMaxDelay {
		hint = busyRetryMaxDelay
	}
	return transient.Wait(busyRetryDelay, hint, remaining)
}

// reserveSizeRejection captures a single operator's node-side sizing
// refusal during the reserve loop. Code mirrors the OpenAI-shaped
// `error.code` from the node (today only "context_length_exceeded");
// Message mirrors `error.message` so the proxy can surface the
// underlying reason verbatim instead of paraphrasing it.
type reserveSizeRejection struct {
	OperatorID uint64
	Code       string
	Message    string
}

// formatReserveSizeFailureMessage builds the body for the 400 returned
// when at least one operator refused for size — either at reserve time
// (rejections, populated by the dispatch loop on a node-side
// context_length_exceeded) or at the proxy's pre-filter (preFilter,
// populated by pickCandidates). Mirrors formatNoFitMessage's shape so
// clients that key off the header line ("no operator serves <model>
// with input_tokens=...") see the same wording whether the rejection
// happened at the proxy pre-filter or at the node's reserve handler.
// The per-operator lines use the node's own message (for reserve-time
// rejections) or the pre-filter capacity envelope (for pre-filter
// rejections) so the client sees the exact ceiling that blew out, not
// a paraphrase.
func formatReserveSizeFailureMessage(model string, sizing SizingRequest, rejections []reserveSizeRejection, preFilter []sizingMiss) string {
	head := fmt.Sprintf("no operator serves %s with input_tokens=%d max_output_tokens=%s",
		model, sizing.InputTokens, noFitMaxOutputLabel(sizing))
	if len(rejections) == 0 && len(preFilter) == 0 {
		return head
	}
	var b strings.Builder
	b.WriteString(head)
	if len(rejections) > 0 {
		b.WriteString("\n  operators rejected the request at reserve time:")
		for _, r := range rejections {
			b.WriteString("\n  - ")
			b.WriteString(describeReserveSizeRejection(r))
		}
	}
	if len(preFilter) > 0 {
		b.WriteString("\n  operators advertising this model:")
		for _, m := range preFilter {
			b.WriteString("\n  - ")
			b.WriteString(describeMiss(m))
		}
	}
	return b.String()
}

// describeReserveSizeRejection formats a single operator's reserve-time
// sizing rejection. Falls back to the bare code if the node didn't
// include a message (older nodes / unusual paths) — never returns an
// empty string so the per-operator breakdown stays useful.
func describeReserveSizeRejection(r reserveSizeRejection) string {
	if r.Message != "" {
		return fmt.Sprintf("op %d: %s (%s)", r.OperatorID, r.Message, r.Code)
	}
	if r.Code != "" {
		return fmt.Sprintf("op %d: %s", r.OperatorID, r.Code)
	}
	return fmt.Sprintf("op %d: refused for size (no detail)", r.OperatorID)
}

// pickResult is what dispatch needs to choose the right error code
// when the candidate list is empty:
//
//   - RegistryCount == 0         → nobody advertises this model (404 no_operator)
//   - AffinityBlocked            → strict affinity pinned us to an operator
//     that cannot serve this request; other operators may be able, but
//     we won't silently relocate a tool-calling conversation or a
//     previous_response_id continuation (400 with a distinct message).
//     When AffinityBlockReason is set, dispatch uses it verbatim
//     as the client-facing message — used by previous_response_id pins
//     where the failure mode is not a context-window mismatch.
//   - otherwise (empty Operators) → the sizing filter dropped every operator
//     (400 context_length_exceeded, pool-wide). SizingMisses carries each
//     dropped operator's declared envelope so the error body can spell out
//     why every candidate was filtered — turning a generic
//     "no operator serves" into actionable diagnostics.
type pickResult struct {
	Operators []Operator
	// wireIDs is the wire id of each candidate that serves the requested model
	// under another spelling, keyed by node; a candidate absent from it serves
	// the requested id itself. See modelFor.
	wireIDs             map[NodeRef]string
	RegistryCount       int
	AffinityBlocked     bool
	AffinityBlockReason string
	SizingMisses        []sizingMiss

	// TEEBlocked is set when the request required a TEE level
	// (X-Zs-Require-TEE header or a Config model list) and every
	// otherwise-fitting operator fell below it. dispatch
	// translates this into 503 no_tee_capacity rather than the
	// generic no_operator / context_length_exceeded paths — silent
	// fallback to a non-attested operator would defeat the entire
	// confidential-mode contract.
	TEEBlocked bool

	// StagingBlocked is set when operators advertise the model but every
	// otherwise-fitting node is flagged on-chain as `staging` and the request
	// did not opt in (zs.allow_staging / --allow-staging /
	// PROXY_ZS_ALLOW_STAGING). Surfaced as 400 no_production_operator with a
	// hint to enable staging — distinct from RegistryCount==0 so "the model is
	// served, just only on staging nodes" is actionable rather than looking like
	// nobody serves it.
	StagingBlocked bool

	// SignerUnderfundedBlocked is set when every otherwise-eligible node has a
	// signing account known to be below its rail's floor
	// (selection.SignerReadingsUnderfunded), or when an affinity pin
	// (strict tool-call, or previous_response_id) lands on such a node. Surfaced
	// as 503 no_funded_operator.
	SignerUnderfundedBlocked bool
	// SignerUnderfundedReason, when set, replaces the model-wide 503 message:
	// a pin to one drained node says nothing about the model's other nodes,
	// and "pick another model" would abandon the session for no reason.
	SignerUnderfundedReason string
	// TEEBlockedReason, when set, replaces the pool-wide no_tee_capacity
	// message: a strict tool-call pin to one node whose attestation lapsed
	// says nothing about the model's attested nodes.
	TEEBlockedReason string

	// VersionBlocked is set when the registry has otherwise-fitting
	// operators for this model but none of them advertise a
	// wire-protocol major matching wire.ProtoVersion. Surfaced as 400
	// no_compatible_operator. Distinct from RegistryCount==0
	// (nobody serves this model) and TEEBlocked (attestation gap):
	// here, capacity exists but every candidate speaks a wire
	// generation this proxy build cannot interop with, so a retry on
	// the same fleet will keep failing until the fleet upgrades or
	// the proxy/client downgrades — clients should treat the failure
	// as load-bearing diagnostic ("upgrade required"), not a
	// transient pool problem.
	VersionBlocked bool

	// ImageEndpointUnsupported is set when the requested endpoint is
	// /v1/images/generations or /v1/images/edits, the registry has
	// operators advertising the model id, but none of them serve the
	// matching per-endpoint route (ServesImageGen for generation,
	// ServesImageEdit for edits). That signal is the only one the proxy
	// has for sizing the reserve, so a missing one means the operator does
	// not serve this endpoint for this model — symmetric "gen-only" or
	// "edit-only" advertisements are legitimate, not misconfigured.
	// Distinct from RegistryCount==0 so the client can tell "no one
	// serves this model at all" from "no one serves this model on
	// this endpoint"; surfaced as 404 no_operator with an endpoint-
	// specific message.
	ImageEndpointUnsupported bool

	// ProviderPinBlocked is set when a caller routing preference (the
	// `provider` object) matched no operator that could serve the request:
	// an `only` allowlist that excluded every model-serving operator, or an
	// `order` with allow_fallbacks=false whose refs matched no eligible
	// candidate. Surfaced as 400 no_pinned_operator. The pin is well-formed (a
	// malformed ref is skipped at parse time and never reaches here), but
	// nothing matches it now, and waiting for the pinned node to return is the
	// caller's call, not an automatic retry's.
	ProviderPinBlocked bool

	// PinConflict is set when a previous_response_id continuation resolves to a
	// specific operator that the caller's hard preferences (only / ignore /
	// no-fallback order) exclude — two mutually exclusive demands. Unlike
	// ProviderPinBlocked this is a genuine client contradiction (retrying the
	// same body never helps), surfaced as 400 pin_conflicts_with_continuation.
	// PinConflictReason is the verbatim client-facing message.
	PinConflict       bool
	PinConflictReason string

	// PriceBlocked is set when a caller `max_price` ceiling excluded every
	// otherwise-eligible operator (operators with an undeclared rate are
	// treated as too expensive). Surfaced as 400 price_ceiling_exceeded.
	PriceBlocked bool

	// ToolUnsupported is set when the caller required built-in tools
	// (`provider.require_tools`) and no operator serving/fitting the model
	// advertises every requested zs_* tool. Surfaced as 503
	// no_tool_capacity, paralleling no_tee_capacity (a required-capability
	// gap, not a malformed request).
	ToolUnsupported bool
}

// sizingMiss is the per-operator capacity envelope captured when Fits
// rejects a candidate. ContextWindow and MaxOutputTokens are the operator's
// declared ModelCapacity; a zero value means "the operator did not declare
// that limit" (Fits treats 0 as unbounded), so describeMiss shouldn't blame
// a 0 limit for the rejection. The rest is the filter's own reading.
type sizingMiss struct {
	OperatorID      uint64
	ContextWindow   uint64
	MaxOutputTokens uint64
	// EffectiveMaxOutput is the max_output the sizing filter actually charged
	// this operator (selection.SizingMiss.EffectiveMaxOutput): the flat request
	// value, or — when the caller omitted max_output (derive mode) — the
	// per-operator value from selection.DeriveMaxOutput. describeMiss reports the
	// gap from THIS, not sizing.MaxOutputTokens (which in derive mode holds the
	// flat display ceiling the caller never sent).
	EffectiveMaxOutput uint64
	// InputTokens and ContextWindowExceeded are the filter's own reading
	// (selection.SizingMiss): the input count it charged this operator, and
	// whether the window check is what failed.
	InputTokens           uint64
	ContextWindowExceeded bool
}

// formatNoFitMessage builds the error body for the "registry has
// candidates but none fit" branch. The leading line preserves the
// original wording (clients may match on it); when at least one miss
// was captured, a per-operator breakdown follows so the user can see
// which limit is being blown out and by how much. Splitting the gap
// on context_window vs max_output_tokens mirrors Fits's own check
// order, so the reason we report matches the reason we rejected.
// noFitMaxOutputLabel renders the max_output portion of a no-fit header. When
// the caller specified max_output (or a per-model default applied) it's the
// concrete flat value every operator was fit-checked against. In derive mode
// there is no single request-level value — each operator is charged its own
// derived ceiling (shown per-operator in the breakdown lines), so the header
// says so rather than printing the flat display ceiling the caller never sent.
// The documented client-match prefix ends at input_tokens, so this suffix is
// free to be non-numeric.
func noFitMaxOutputLabel(sizing SizingRequest) string {
	if sizing.DeriveMaxOutput {
		return "derived-per-operator"
	}
	return strconv.FormatUint(sizing.MaxOutputTokens, 10)
}

func formatNoFitMessage(model string, sizing SizingRequest, misses []sizingMiss) string {
	head := fmt.Sprintf("no operator serves %s with input_tokens=%d max_output_tokens=%s",
		model, sizing.InputTokens, noFitMaxOutputLabel(sizing))
	if len(misses) == 0 {
		return head
	}
	var b strings.Builder
	b.WriteString(head)
	b.WriteString("\n  operators advertising this model:")
	for _, m := range misses {
		b.WriteString("\n  - ")
		b.WriteString(describeMiss(m))
	}
	return b.String()
}

// describeMiss returns a one-line explanation of why a single operator
// failed Fits. Order matches Fits: context-window first (the combined
// input+max_output ceiling), then the standalone max_output cap. A 0
// limit means "undeclared/unbounded" — Fits would not have rejected on
// that axis, so describeMiss shouldn't blame it. The fallthrough
// message is defensive: if Fits ever grows a new check, we still emit
// a line per operator instead of going silent.
//
// Every number is the one the filter charged this operator, never the
// request's: the input count differs by bound version (a 9.2 node is charged
// v2, which reads an image's real size), and the max_output in derive mode
// (the caller omitted it, so SizingRequest.MaxOutputTokens holds a flat
// display ceiling the caller never sent). Which limit failed is the filter's
// verdict too, since a node that defers fit to its upstream passes some
// requests whose input plus max_output exceeds its window.
func describeMiss(m sizingMiss) string {
	if m.ContextWindowExceeded {
		return fmt.Sprintf("op %d: context_window=%d (request needs %d = input %d + max_output %d)",
			m.OperatorID, m.ContextWindow, m.InputTokens+m.EffectiveMaxOutput, m.InputTokens, m.EffectiveMaxOutput)
	}
	if m.MaxOutputTokens > 0 && m.EffectiveMaxOutput > m.MaxOutputTokens {
		return fmt.Sprintf("op %d: max_output_tokens=%d (over by %d)",
			m.OperatorID, m.MaxOutputTokens, m.EffectiveMaxOutput-m.MaxOutputTokens)
	}
	return fmt.Sprintf("op %d: declared capacity does not fit (context_window=%d, max_output_tokens=%d)",
		m.OperatorID, m.ContextWindow, m.MaxOutputTokens)
}

// resolveResponseIDPin looks up the operator pinned for previousResponseID
// and validates it can serve this request. Returns (operator, true) when
// the pin is honorable; otherwise returns (reason, _, false) where reason
// is a client-facing explanation of why the pin couldn't be honored.
//
// Failure modes are all surfaced to the client as 400 invalid_request,
// not 503 — the client supplied a continuation reference we can't honor,
// and the only sensible recovery is for them to retry without it.
func (s *Client) resolveResponseIDPin(ctx context.Context, previousResponseID, model string, sizing SizingRequest, pool spellingPool) (string, Operator, bool) {
	opID, nodeID, ok := s.responseAffinity.Lookup(previousResponseID)
	if !ok {
		return fmt.Sprintf("previous_response_id %q not found in routing cache; "+
			"the conversation may have expired or been served by a different "+
			"proxy replica — retry without previous_response_id",
			previousResponseID), Operator{}, false
	}
	// An excluded node is barred as a target for the process, a continuation
	// included. The exclusion fires in the settle of a turn whose response id
	// is already recorded, so without this the next continuation goes straight
	// back to the node that handed us a fraudulent settle group.
	if s.nodeExcluder != nil && s.nodeExcluder.NodeExcluded(NodeRef{Op: opID, Node: nodeID}) {
		return fmt.Sprintf("previous_response_id %q is pinned to operator %d node %d, which this payer excluded "+
			"for handing it a fraudulent settle group; start a new conversation",
			previousResponseID, opID, nodeID), Operator{}, false
	}
	// The session lives in the serving node's upstream account, so the pin
	// resolves the EXACT (operator, node) — a sibling node of the same operator
	// would 404 the continuation just as a different operator would.
	op, err := s.registryProvider.Resolve(ctx, opID, nodeID)
	if err != nil {
		s.log.Debug("response_id pin: node not in registry",
			slog.String("previous_response_id", previousResponseID),
			slog.Uint64("operator_id", opID),
			slog.Uint64("node_id", nodeID),
			slog.Any("err", err))
		return fmt.Sprintf("previous_response_id %q is pinned to operator %d node %d which is no longer registered; "+
			"retry without previous_response_id",
			previousResponseID, opID, nodeID), Operator{}, false
	}
	// A session begun on a node serving the model under another id continues
	// there: the caller only ever saw its own id.
	fit := op
	if !op.ServesModel(model) {
		a, ok := pool.alias(op)
		if !ok {
			return fmt.Sprintf("previous_response_id %q is pinned to operator %d which no longer serves model %q",
				previousResponseID, opID, model), Operator{}, false
		}
		fit = a
	}
	if !Fits(fit, sizing) {
		// Report the max_output this operator was actually fit-checked against
		// (per-operator derived in derive mode), not the flat display ceiling.
		return fmt.Sprintf("previous_response_id %q is pinned to operator %d which cannot fit input_tokens=%d max_output_tokens=%d; "+
			"reduce prompt size or start a new conversation",
			previousResponseID, opID, sizing.InputTokens, EffectiveMaxOutput(fit, sizing)), Operator{}, false
	}
	return "", op, true
}

// poolMaxOutput returns the largest max_output_tokens advertised for model
// across the operators this request could actually be routed to, or 0 when they
// declare no ceiling worth clamping a caller to (see MaxDeclaredOutput for
// the "any operator undeclared ⇒ unbounded ⇒ don't clamp" rule).
//
// Filtering to the ROUTABLE set is what makes the answer usable, because
// MaxDeclaredOutput's undeclared-disables-everything rule turns a single
// unreachable operator into a pool-wide opt-out. registryProvider.Operators
// filters on ServesModel alone, so the raw list still holds staging nodes,
// nodes banned for a fraudulent settle group, and operators the caller's own
// `provider` preferences exclude — and a staging node that answered the setup
// wizard's max_output_tokens prompt with 0 ("no separate cap") would silently
// switch the clamp off for every payer on that model, resurfacing the exact
// context_length_exceeded this exists to prevent.
//
// This reads the registry a second time (pickCandidates reads it again with the
// sizing this call is what produces — the estimate can't run until the body is
// clamped, so the order can't be collapsed). Both hit the same cached snapshot:
// a scan and one slice, no probe.
//
// A registry error yields 0 — the clamp stays out of the way and pickCandidates
// surfaces the real failure with its own diagnostics.
func (s *Client) poolMaxOutput(ctx context.Context, model string, requireTEE teeRequirement, prefs selection.RoutingPreferences) uint64 {
	registry, err := s.registryProvider.Operators(ctx, model)
	if err != nil {
		return 0
	}
	// The nodes serving model under another id are routable to under their own
	// ceilings, so they count as pickCandidates counts them.
	registry = append(slices.Clip(registry), s.spellingPool(ctx, model).aliases...)
	routable := make([]Operator, 0, len(registry))
	for _, op := range registry {
		if s.routableIgnoringSize(op, requireTEE, prefs) {
			routable = append(routable, op)
		}
	}
	return MaxDeclaredOutput(routable, model)
}

// routableIgnoringSize reports whether op could serve this request if token
// counts were no object — every hard exclusion the selection path applies that
// does NOT depend on the numbers the clamp is trying to produce.
//
// Deliberately the hard excludes only. max_price is left out because it needs
// the pricing pass inside SelectTargets, and ranking signals (latency,
// diversity, affinity) are left out because they reorder rather than exclude.
// That asymmetry is safe in one direction and only one: keeping an operator
// that selection would later drop can only make the ceiling LARGER, which
// clamps less and leaves the request behaving exactly as it did before the
// clamp existed. Dropping one selection would have KEPT is the direction that
// does damage — it would clamp a caller below what an operator was ready to
// serve — so every predicate here must be one selection applies
// unconditionally. Each mirrors a check the response-id pin path above already
// makes against a single operator.
func (s *Client) routableIgnoringSize(op Operator, requireTEE teeRequirement, prefs selection.RoutingPreferences) bool {
	// Permanent, process-lifetime ban for a proven-fraudulent settle group —
	// pickCandidates drops these before it counts the registry at all.
	if s.nodeExcluder != nil && s.nodeExcluder.NodeExcluded(RefOf(op)) {
		return false
	}
	// On-chain NodeRecord.staging, held out unless the payer opted in
	// (zs.allow_staging / --allow-staging). Mirrors SelectTargets' staging step.
	if op.Staging && !s.cfg.AllowStaging {
		return false
	}
	if !wire.ProtoVersionCompatible(op.ProtoVersion) {
		return false
	}
	if !requireTEE.admits(op) {
		return false
	}
	// Signer below the routing floor. Mirrors SelectTargets' unconditional
	// funding step, via the same shared predicate.
	if op.SignerUnderfunded() {
		return false
	}
	// only / ignore / a no-fallback order — the shared primitive, so this agrees
	// with SelectTargets by construction rather than by re-derivation.
	return prefs.AllowsOperator(op.Selection())
}

// pickCandidates returns the ordered list of operators to try for this
// request. Order of operations: registry (model-filter) → sizing filter
// → TEE filter (if required) → affinity reorder.
//
// Sizing rules are in Fits: operators with no declared capacity
// for the request's model are treated as unbounded, so this filter is a
// no-op until an operator's registry entry carries ModelCapacities.
//
// Affinity interaction: sizing runs *before* affinity. Under
// AffinityStrict, if the affinity target was filtered out by sizing,
// the returned list is empty and AffinityBlocked is set — we don't
// silently relocate a tool-calling conversation to a different
// operator. Under AffinityPrefer, the target is simply re-ranked to the
// top of the surviving list; if it got filtered out, the next best
// operator wins.
//
// requireTEE: operators it does not admit are dropped after sizing and
// before affinity. The order matters — a TEE-required request must not
// get affinity-pinned to an operator below its level. If no operator
// survives the TEE filter, pickResult.TEEBlocked is set and Operators is
// empty; dispatch then returns 503 no_tee_capacity.
func (s *Client) pickCandidates(ctx context.Context, endpoint, model string, body []byte, sizing SizingRequest, requireTEE teeRequirement, toolBudgets selection.ImageToolBudgets, prefs selection.RoutingPreferences) (pickResult, error) {
	registry, err := s.registryProvider.Operators(ctx, model)
	if err != nil {
		return pickResult{}, err
	}
	// Hard-drop nodes proven to have handed a fraudulent atomic settle group.
	// Unlike the reachability/backoff signals this exclusion is permanent for the
	// process lifetime (see malicious_nodes.go) — filter before RegistryCount so
	// the empty-candidate 503 diagnostics reflect it. New slice: never mutate the
	// registry provider's returned slice.
	if s.nodeExcluder != nil {
		filtered := make([]Operator, 0, len(registry))
		for _, op := range registry {
			if s.nodeExcluder.NodeExcluded(RefOf(op)) {
				continue
			}
			filtered = append(filtered, op)
		}
		registry = filtered
	}
	// The nodes serving model under another id join as aliases serving model,
	// so the one selection below ranks them by the same rules (spellingPool).
	// An image-edit body is multipart, whose model the payer can't rename.
	var pool spellingPool
	if endpoint != endpointImageEdits {
		pool = s.spellingPool(ctx, model)
		registry = append(slices.Clip(registry), pool.aliases...)
	}
	res := pickResult{RegistryCount: len(registry), wireIDs: pool.wireIDs}

	// Responses-API session pin: if the client supplied
	// previous_response_id, the only correct route is the operator that
	// emitted the matching response_id — OpenAI's session state lives in
	// that operator's account, so any other operator's account would 404.
	// This pin is honored regardless of the configured affinity_policy
	// (correctness, not preference) and on cache miss we block rather
	// than fall through. The client should retry without
	// previous_response_id (the TUI's history accumulation is the
	// natural fallback).
	if endpoint == endpointResponses && s.responseAffinity != nil {
		if rid := ExtractPreviousResponseID(body); rid != "" {
			if reason, op, ok := s.resolveResponseIDPin(ctx, rid, model, sizing, pool); !ok {
				res.AffinityBlocked = true
				res.AffinityBlockReason = reason
				return res, nil
			} else if !wire.ProtoVersionCompatible(op.ProtoVersion) {
				// Wire-protocol incompatibility overrides response-id
				// pinning, same shape as the TEE branch below: the
				// alternative would be sealing a request with this
				// build's envelope crypto and shipping it to a peer
				// that speaks a different wire generation — the
				// failure surfaces mid-flight as an opaque crypto
				// error instead of the clean 503 the rest of the path
				// produces. Surfacing VersionBlocked here lets the
				// client drop the pin and retry on a fresh session.
				res.VersionBlocked = true
				return res, nil
			} else if !requireTEE.admits(op) {
				// TEE requirement overrides response-id pinning:
				// the alternative would be silently routing a
				// confidential-mode-required request to a
				// non-attested operator that happens to hold the
				// continuation. Better to surface the conflict so
				// the client can drop the pin and retry.
				res.TEEBlocked = true
				return res, nil
			} else if !prefs.AllowsOperator(op.Selection()) {
				// Caller routing-preference vs continuation conflict: the
				// session lives in this exact operator's upstream account, but
				// the caller's hard preferences (only / ignore / a no-fallback
				// order) exclude it. We can serve EITHER the continuation OR the
				// pin, not both — so surface the conflict rather than silently
				// violate one. This is a client contradiction, distinct from a
				// pin that matches nothing available (ProviderPinBlocked):
				// the client drops the conflicting pin or starts a new
				// conversation; retrying the same body never resolves it.
				res.PinConflict = true
				res.PinConflictReason = fmt.Sprintf(
					"previous_response_id %q is pinned to operator %d node %d, which your provider "+
						"preferences (only/ignore/order) exclude; the continuation can only be served by "+
						"that operator — remove the conflicting preference or start a new conversation",
					rid, op.ID, op.NodeID)
				return res, nil
			} else if op.SignerUnderfunded() {
				// The continuation's node can't pay the fees of the open it would
				// sign. After the conflict checks so a permanent contradiction is
				// reported ahead of this transient one; the session survives, so
				// the client can retry the same pin once the operator tops up.
				res.SignerUnderfundedBlocked = true
				res.SignerUnderfundedReason = fmt.Sprintf(
					"previous_response_id %q is pinned to operator %d node %d, whose signing account has less than %s "+
						"spendable to pay network fees; retry once the operator tops up, or start a new conversation",
					rid, op.ID, op.NodeID, signerFloorText(s.deployment.Rail))
				return res, nil
			} else {
				res.Operators = []Operator{op}
				return res, nil
			}
		}
	}

	// The eligibility / sizing / version / TEE / built-in-tool / affinity
	// policy is the shared proto primitive (selection.SelectTargets), so the
	// proxy and the client/ app pick identically (golden-vectored in
	// proto/testdata/selection_vectors.json). The proxy keeps only the
	// runtime glue around it: the response-id strict pin (above, which needs
	// the live responseAffinity cache + registry resolve), the tool-affinity
	// cache lookup (below), and the diagnostics→HTTP-status mapping in
	// dispatch.

	// Resolve the tool-affinity preferred operator. The cache lookup + the
	// registry resolve are runtime state and stay here; SelectTargets applies
	// the serves/fits/strict/prefer rules. preferred stays nil when affinity
	// is off, there's no cache hit, or the hit doesn't resolve in the
	// registry (all of which mean "no affinity preference").
	var preferred *selection.Operator
	var preferredOp *Operator
	if s.cfg.Affinity.Policy != AffinityNone && s.toolAffinity != nil {
		// Newest id first: a client resends its whole history, so the oldest
		// live id names the node that served the conversation's start, which a
		// pin that yielded since has left. The latest turn's node holds the KV
		// cache and, on Responses, the account that encrypted the reasoning the
		// request replays.
		ids := ExtractInputToolCallIDs(body)
		for i := len(ids) - 1; i >= 0; i-- {
			id := ids[i]
			if opID, nodeID, ok := s.toolAffinity.Lookup(id); ok {
				// Resolve the EXACT (operator, node) that served the prior turn
				// — KV-cache reuse is per-node, so the preferred descriptor must
				// carry the node. SelectTargets ranks it first (prefer) or pins
				// it (strict); siblings stay eligible fallbacks (prefer).
				//
				// An excluded node is no preference, as one gone from the
				// registry is: SelectTargets would otherwise put it back ahead of
				// the exclusion filter above. Unlike the response-id pin this one
				// is a cache location, so the request falls through to normal
				// selection rather than blocking, even under strict.
				if s.nodeExcluder != nil && s.nodeExcluder.NodeExcluded(NodeRef{Op: opID, Node: nodeID}) {
					s.log.Debug("affinity-preferred node is excluded",
						slog.Uint64("operator_id", opID),
						slog.Uint64("node_id", nodeID))
				} else if op, err := s.registryProvider.Resolve(ctx, opID, nodeID); err == nil {
					// A pin on a node serving the model under another id is
					// that node's alias, so selection reads it as serving model
					// and strict keeps it.
					if a, ok := pool.alias(op); ok {
						op = a
					}
					sel := requireTEE.project(op)
					preferred = &sel
					preferredOp = &op
				} else {
					s.log.Debug("affinity-preferred node not in registry",
						slog.Uint64("operator_id", opID),
						slog.Uint64("node_id", nodeID),
						slog.Any("err", err))
				}
				break
			}
		}
	}

	selOps := make([]selection.Operator, len(registry))
	for i, op := range registry {
		selOps[i] = requireTEE.project(op)
	}
	// Image-tool budgets gate the in-loop image-tool partition in SelectTargets
	// (prefer operators whose chosen model publishes the matching factor). This
	// mirrors the reserve-loop's per-tool skip below — but as a *ranking* so the
	// first candidate is already tool-capable in the common case, leaving the
	// skip as the rare backstop. These are the same budgets dispatch parsed
	// and clamped once for the reserve loop, threaded in here so both read one
	// source of truth (only >0 matters to the partition, so the clamp is
	// immaterial to it — but a single parse keeps the two in lockstep).
	cons := selection.Constraints{
		Model:           model,
		InputTokens:     sizing.InputTokens,
		InputTokensV2:   sizing.InputTokensV2,
		MaxOutputTokens: sizing.MaxOutputTokens,
		// Derive the fit-check max_output per-operator when the caller omitted it
		// (mirrors sizing + Fits + the reserve loop), so the shared policy
		// admits small-window operators the flat ceiling would have dropped.
		MaxOutputUnspecified: sizing.DeriveMaxOutput,
		MaxOutputCeiling:     sizing.MaxOutputCeiling,
		Endpoint:             endpoint,
		RequireTEE:           requireTEE.required(),
		AllowStaging:         s.cfg.AllowStaging,
		RequestedTools:       ExtractRequestedBuiltinTools(body),
		ImageToolGenBudget:   toolBudgets.GenerationMaxN,
		ImageToolEditBudget:  toolBudgets.EditMaxN,
		AffinityPolicy:       string(s.cfg.Affinity.Policy),
		// Caller routing preferences (the `provider` object). The shared policy
		// applies only/ignore/order/max_price/require_tools; the app-side sort
		// and relay overrides (prefs.Sort / prefs.Relay) are consumed elsewhere.
		Only:              prefs.Only,
		Ignore:            prefs.Ignore,
		Order:             prefs.Order,
		AllowFallbacks:    prefs.AllowFallbacks,
		MaxInputUSDPer1M:  prefs.MaxInputUSDPer1M,
		MaxOutputUSDPer1M: prefs.MaxOutputUSDPer1M,
		RequireTools:      prefs.RequireTools,
	}
	tr := selection.SelectTargets(selOps, cons, preferred)

	// Map selection diagnostics back onto pickResult so dispatch emits
	// the same 503/400 bodies. RegistryCount is already set above and equals
	// tr.Diagnostics.RegistryCount.
	res.VersionBlocked = tr.Diagnostics.VersionBlocked
	res.TEEBlocked = tr.Diagnostics.TEEBlocked
	if res.TEEBlocked && preferredOp != nil && !requireTEE.admits(*preferredOp) &&
		s.cfg.Affinity.Policy == AffinityStrict {
		if requireTEE == teeEnclave && preferredOp.IsTEEAttested() {
			res.TEEBlockedReason = fmt.Sprintf(
				"this tool-call continuation is pinned (strict affinity) to operator %d node %d, which is attested but "+
					"forwards plaintext outside an enclave; set the affinity policy to prefer so an enclave-only node can continue it",
				preferredOp.ID, preferredOp.NodeID)
		} else {
			res.TEEBlockedReason = fmt.Sprintf(
				"this tool-call continuation is pinned (strict affinity) to operator %d node %d, which no longer has "+
					"current TEE attestation; retry once it refreshes its evidence, or set the affinity policy to prefer so an attested node can continue it",
				preferredOp.ID, preferredOp.NodeID)
		}
	}
	res.StagingBlocked = tr.Diagnostics.StagingBlocked
	res.SignerUnderfundedBlocked = tr.Diagnostics.SignerUnderfundedBlocked
	if res.SignerUnderfundedBlocked && preferredOp != nil && preferredOp.SignerUnderfunded() &&
		s.cfg.Affinity.Policy == AffinityStrict {
		res.SignerUnderfundedReason = fmt.Sprintf(
			"this tool-call continuation is pinned (strict affinity) to operator %d node %d, whose signing account "+
				"has less than %s spendable to pay network fees; retry later, or set the affinity policy to prefer so another node can continue it",
			preferredOp.ID, preferredOp.NodeID, signerFloorText(s.deployment.Rail))
	}
	res.ImageEndpointUnsupported = tr.Diagnostics.ImageEndpointUnsupported
	res.AffinityBlocked = tr.Diagnostics.AffinityBlocked
	res.ProviderPinBlocked = tr.Diagnostics.ProviderPinBlocked
	res.PriceBlocked = tr.Diagnostics.PriceBlocked
	res.ToolUnsupported = tr.Diagnostics.ToolUnsupported
	for _, m := range tr.Diagnostics.SizingMisses {
		res.SizingMisses = append(res.SizingMisses, sizingMiss{
			OperatorID:            m.OperatorID,
			ContextWindow:         m.ContextWindow,
			MaxOutputTokens:       m.MaxOutputTokens,
			EffectiveMaxOutput:    m.EffectiveMaxOutput,
			InputTokens:           m.InputTokens,
			ContextWindowExceeded: m.ContextWindowExceeded,
		})
	}

	// Map the ordered selection.Operator descriptors back to the proxy's
	// enriched records by id. The affinity-preferred operator is resolved
	// from the full registry and may not be in the model-filtered list, so
	// include it in the lookup. Leave res.Operators nil when empty (matches
	// the early-return paths above and dispatch's len() check).
	// Key by (operator id, node id) via the shared NodeRef: the
	// registry holds one Operator per node and SelectTargets orders distinct
	// nodes, so keying by operator id alone would collapse an operator's
	// nodes to whichever landed last — stranding the rest. With the node id
	// in the key every node stays independently dispatchable (same key type
	// the registry uses, and the mirror of the client's catalogRowsByNode).
	byNode := make(map[NodeRef]Operator, len(registry)+1)
	for _, op := range registry {
		byNode[RefOf(op)] = op
	}
	if preferredOp != nil {
		byNode[RefOf(*preferredOp)] = *preferredOp
	}
	for _, so := range tr.Operators {
		res.Operators = append(res.Operators, byNode[NodeRef{Op: so.ID, Node: so.NodeID}])
	}
	if len(res.Operators) > 0 {
		// The tool-affinity pin leads the banding and is exempt from the backoff
		// demotion: it is where this tool loop's KV cache lives.
		var ranking []rankDetail
		var weightsDemoted []NodeRef
		res.Operators, ranking, weightsDemoted = orderCandidates(
			res.Operators, preferredOp, preferredOp, s.relayLatency, prefs.Sort, registry, model, s.targetBackoff)
		s.warnWeightsContradiction(model, weightsDemoted)
		s.logRanking(ctx, model, prefs.Sort, res.Operators, ranking)
		// Dispatch reserves each node under its own id from its own record.
		for i, op := range res.Operators {
			res.Operators[i] = pool.original(op)
		}
	}
	return res, nil
}

// logRanking emits the final candidate order and the banding inputs behind it.
// Without it "why did it pick that operator?" is unanswerable after the fact: the
// price sort, the responsiveness terms, the confidence discount and the backoff
// demotion are all silent, and the only surviving evidence is the winner's ticket
// rates once its reserve has already succeeded.
//
// ranking is nil whenever no banding ran (SortPrice, <2 candidates, or no node
// with a signal) — the order is then purely the price sort, which the rates in
// each line already show.
//
// ops is the FINAL order, after demoteBackedOffTargets; ranking is the order
// bandByResponsivenessDetailed produced, so a candidate whose position differs
// between the two was moved by the backoff demotion. Matching by NodeRef rather
// than index is what keeps that legible.
//
// Rates, latency, ids and model names are all loggable; no request content is
// involved.
func (s *Client) logRanking(ctx context.Context, model, sort string, ops []Operator, ranking []rankDetail) {
	if !s.log.Enabled(ctx, slog.LevelDebug) || len(ops) == 0 {
		return
	}
	byRef := make(map[NodeRef]rankDetail, len(ranking))
	for _, d := range ranking {
		byRef[d.ref] = d
	}
	lines := make([]any, 0, len(ops))
	for i, op := range ops {
		ref := RefOf(op)
		mc := op.ModelCapacities[model]
		attrs := []any{
			slog.Int("rank", i),
			slog.Uint64("operator_id", ref.Op),
			slog.Uint64("node_id", ref.Node),
			slog.Float64("input_usd_per_1m", mc.InputUSDPer1M),
			slog.Float64("output_usd_per_1m", mc.OutputUSDPer1M),
		}
		if d, ok := byRef[ref]; ok {
			attrs = append(attrs,
				slog.Int("catalog_models", d.catalog),
				slog.Float64("metrics_confidence", d.confidence),
				slog.Group("rtt", "raw", d.rtt.value, "confidence", d.rtt.confidence, "effective", d.rttEff),
				slog.Group("ttft", "raw", d.ttft.value, "confidence", d.ttft.confidence, "effective", d.ttftEff),
				slog.Group("decode", "raw", d.decode.value, "confidence", d.decode.confidence, "effective", d.decodeEff),
				slog.Float64("score_ms", d.score),
				slog.Float64("band", d.band),
				slog.Bool("signal", d.signal),
				slog.Bool("pinned", d.pinned),
			)
		}
		lines = append(lines, slog.Group(strconv.Itoa(i), attrs...))
	}
	s.log.Debug("target ranking",
		slog.String("model", model),
		slog.String("sort", cmp.Or(sort, "balanced")),
		slog.Bool("banded", ranking != nil),
		slog.Group("candidates", lines...))
}

// orderCandidates applies the post-passes a price-ordered candidate list goes
// through, in this order, and returns the banding detail and the refs the
// weights pass demoted. The TS SDK's orderCandidates (sdk/src/routing/order.ts)
// mirrors it, pinned by the post_pass cases in testdata/banding_vectors.json.
//
//  1. Responsiveness: order by the caller's provider.sort band (default:
//     combined network RTT + on-chain TTFT + decode; latency: first-token only;
//     throughput: decode only; price: no reband), price within band, with
//     bandPin kept first. No-op when no node has a responsiveness signal.
//  2. Weights: demote a candidate whose advertised weights digest contradicts
//     what a decisive plurality of distinct owners (at least two) advertise for
//     this model. After the
//     responsiveness order because it is a trust signal rather than a speed
//     one, so being contradicted costs placement no matter how fast the node
//     looks. Voted over evidence (the whole registry), not the eligible slice;
//     see weights_trust.go for what this does and does not catch.
//  3. Backoff: demote nodes in a dispatch-failure window, LAST so it outranks
//     the responsiveness order: a node that keeps failing us is worth avoiding
//     even when it looks fast (its RTT sample is stale by definition, since we
//     haven't completed a request against it). Demote, never drop: a model
//     only one node serves must stay reachable as a last resort, and the
//     window only lapses because live traffic re-probes it. backoffPin is
//     exempt.
//
// The weights pass gets NO pin exemption, deliberately: demoteContradictedWeights
// reserves that parameter for a genuine session continuation, and neither of
// the proxy's pins is one at this point. The real continuation pin
// (previous_response_id → responseAffinity) has already returned a
// single-operator list in pickCandidates and never reaches here. What does is
// the TOOL-CALL affinity pin, and under `strict` SelectTargets has already
// collapsed the list to that one operator, so an exemption could only fire
// under `prefer`, where the pin is a KV-cache preference and nothing more.
// Exempting it would make the demerit inert for the payer already bound to the
// contradicted operator across a whole tool loop (affinity TTL, 10m default),
// who is precisely the one paying for a substituted model. client/ doesn't
// exempt its pin either.
//
// The two pins are separate because the callers differ: the proxy passes its
// tool-affinity pin as both, while client/ passes its picker selection as
// bandPin only. That selection is a stickiness seed rather than a cache
// location, so a node that just failed it yields to its peers.
func orderCandidates(
	ops []Operator,
	bandPin, backoffPin *Operator,
	lat RelayLatency,
	mode string,
	evidence []Operator,
	model string,
	bo TargetBackoff,
) ([]Operator, []rankDetail, []NodeRef) {
	ops, ranking := bandByResponsiveness(ops, bandPin, lat, mode)
	ops, weightsDemoted := demoteContradictedWeights(ops, nil, evidence, model)
	return demoteBackedOffTargets(ops, backoffPin, bo), ranking, weightsDemoted
}

// demoteBackedOffTargets moves nodes inside an active dispatch-failure window to
// the tail, preserving relative order within each group (stable partition).
//
// The affinity/continuation pin is exempt: when it is present it is the only
// correct route (the upstream session or KV cache lives on that exact node), so
// reordering it would trade a working continuation for a routing preference. It
// is already first and stays first.
//
// Nil store (tests) or nothing backed off returns ops untouched.
func demoteBackedOffTargets(ops []Operator, preferred *Operator, bo TargetBackoff) []Operator {
	if bo == nil || len(ops) < 2 {
		return ops
	}
	var pinned NodeRef
	if preferred != nil {
		pinned = RefOf(*preferred)
	}
	ok := make([]Operator, 0, len(ops))
	demoted := make([]Operator, 0)
	for _, op := range ops {
		ref := RefOf(op)
		if preferred != nil && ref == pinned {
			ok = append(ok, op)
			continue
		}
		if bo.TargetBackedOff(ref) {
			demoted = append(demoted, op)
			continue
		}
		ok = append(ok, op)
	}
	if len(demoted) == 0 {
		return ops
	}
	return append(ok, demoted...)
}

// targetResponsivenessBandMS is the responsiveness band width (ms). Targets are
// bucketed by their responsiveness score; a target only outranks a cheaper peer
// when it's ~one band faster, so small differences never reorder (price decides
// within a band) while a slow CPU node lands a band or more back from a fast GPU
// one. Mirror of the TS SDK's TARGET_RESPONSIVENESS_BAND_MS. Tunable.
const targetResponsivenessBandMS = 500.0

// maxBandsFromMedian bounds how far responsiveness may move a candidate from the
// pack. Every term in the score is ultimately a speed PROXY rather than a
// measurement of this request on this model (see catalogConfidence), so an
// unbounded band spread lets a large apparent speed edge override an arbitrarily
// large price advantage. Clamping to one band either side leaves three buckets —
// ahead of / with / behind the pack — and hands every finer distinction back to
// price. Mirror of the TS SDK's MAX_BANDS_FROM_MEDIAN. Tunable.
const maxBandsFromMedian = 1.0

// decodeNormTokens is the fixed "typical response length" that turns a node's
// on-chain tokens/sec into a comparable ms term (decodeNormTokens/tps·1000). It
// sets how much decode speed weighs, and is sized so the term lands in TTFT's
// magnitude — a balanced blend, not a dominant one, because the tok/s aggregate
// is the noisiest signal we have (per-node, and decode rate is model-size-
// dominated).
//
// It was 128, which did not do that: the term ran 1600ms at 80 tok/s to 6400ms
// at 20 tok/s — three to thirteen bands — while TTFT spans roughly one, so decode
// quietly decided the entire ordering and price never got a say. At 32 it runs
// 400–1600ms, which is the magnitude this constant was always documented to
// produce.
//
// NOT the request's max_output_tokens (an inflated upper bound that would swamp
// the score). Mirror of the TS SDK's DECODE_NORM_TOKENS. Tunable.
const decodeNormTokens = 32.0

// catalogConfidence weighs a node's on-chain speed aggregates by how much of its
// traffic could have been a model other than the one we're routing.
//
// The chain holds exactly ONE latency_ewma_ms and one tokens_per_sec_ewma per
// node (NodeRecord), folded on every settled request regardless of model —
// settle() carries no model argument, deliberately, since putting model identity
// on chain per settlement would open a fresh linkage channel against payer
// unlinkability. So each number is a traffic-weighted mean over whatever mix the
// node happens to serve. A node serving one model reports that model's real
// figure; a node serving thirty small fast models plus this one reports something
// dominated by the small ones. Comparing the two as equals is what let a
// broad-catalog node outrank a cheaper specialist on a number that was never
// about this model.
//
// Every candidate serves the requested model by construction, so catalog breadth
// measures exactly one thing here: how much OTHER traffic dilutes the aggregate.
//
// This is deliberately pessimistic and is NOT a dilution estimate. The aggregate
// is traffic-weighted and we cannot observe traffic — a node with thirty models
// that serves 95% of its requests on this one has a perfectly good aggregate and
// still gets discounted. Breadth is an upper bound on possible dilution, so this
// discounts whenever dilution can't be ruled out. That direction is the right one
// (a fabricated speed edge costs the payer money; a missed real one costs some
// latency), and what restores the ability to reward genuine speed is a
// locally-observed per-(node, model) sample, not a cleverer guess here.
//
// Only TOKEN-OUTPUT models are counted. The contract folds both aggregates
// exclusively on token-output settles (`outputUsageType === USAGE_TOKENS` in
// ZeroSignalEscrow.algo.ts' settle metrics block — TTFT and tokens/sec describe a
// token stream, so an image settle leaves them untouched), so an image-only model
// contributes no sample and cannot dilute anything. Counting it anyway discounts
// on a route that never wrote to the number: a node serving one text model beside
// 99 image models would score 0.10 and lose a speed signal that is, in fact,
// entirely about its one text model.
//
// A model with UNDECLARED output modalities counts, like an undeclared catalog
// scores 0 — unknown means "assume it dilutes", keeping the discount pessimistic
// where evidence is missing rather than only where it's damning.
//
// 1/sqrt(n): 1 model → 1.00, 4 → 0.50, 16 → 0.25. A starting curve, not a derived
// constant. An undeclared catalog scores 0 — unknown breadth means unbounded
// possible dilution. A node whose catalog is declared but entirely image-only
// lands there too, which is right for a different reason: the chain holds no
// token-stream evidence about it at all, so "no information, mid-pack" is exactly
// the verdict. Mirror of the TS SDK's catalogConfidence.
func catalogConfidence(op Operator) float64 {
	n := 0
	for _, mc := range op.ModelCapacities {
		if producesTokens(mc.OutputModalities) {
			n++
		}
	}
	if n < 1 {
		return 0
	}
	return 1 / math.Sqrt(float64(n))
}

// producesTokens reports whether a model can settle as token output — the only
// settles that move latencyEwmaMs / tokensPerSecEwma. Undeclared modalities read
// as yes (see catalogConfidence). Mirror of the TS SDK's `producesTokens`.
func producesTokens(outputModalities []string) bool {
	if len(outputModalities) == 0 {
		return true
	}
	for _, m := range outputModalities {
		if strings.EqualFold(m, "text") {
			return true
		}
	}
	return false
}

// responsivenessTerm is one input to a target's responsiveness score: a raw value
// in ms, plus the confidence that the value describes THIS request's model on
// THIS node. bandByResponsiveness shrinks each term toward the candidate-set
// median by its confidence, so 1 uses the value as measured and 0 yields the
// median — "no information, mid-pack".
//
// wanted is deliberately separate from a zero confidence: the caller's sort mode
// drops whole terms from the score, and a dropped term must not count toward
// `signal` the way an unfilled-but-wanted one does.
type responsivenessTerm struct {
	value      float64
	confidence float64
	wanted     bool
}

// responsivenessTerms breaks a target's expected response time (lower = faster,
// in ms) into the delays a user waits through, each with the confidence that it
// describes the model being routed:
//
//   - RTT — client-observed network round trip. Confidence 1 with enough fresh
//     samples, else 0. Network time is model-independent, so this is the one term
//     whose comparison across candidates is sound as measured.
//   - TTFT — the node's on-chain co-signed first-token EWMA
//     (Metrics.LatencyEwmaMs), discounted by catalogConfidence.
//   - decode — the rest of the response, from the on-chain tokens/sec EWMA
//     (Metrics.TokensPerSecEwma) normalized to decodeNormTokens, discounted the
//     same way.
//
// Additive, every term lower-is-faster, so banding stays uniform.
//
// mode is the caller's `provider.sort` and selects which terms are wanted:
//   - ""                       (default) → all three: combined expected response time.
//   - selection.SortLatency    → RTT + TTFT (time to first token).
//   - selection.SortThroughput → the decode term only (lower decode-time ⇔ higher
//     tokens/sec, so banding orders by sustained throughput).
//
// (SortPrice never reaches here — bandByResponsiveness skips the reband for it.)
//
// Terms come back SEPARATELY, never pre-summed, because a term we can't fill
// cannot be scored in isolation: dropping it contributes ZERO to an additive
// lower-is-faster score — it reads as "infinitely fast". That is why every term
// carries a confidence rather than a present/absent bool, and why the caller
// substitutes the median rather than 0. It was a live exploit on the decode term:
// decode_ms is self-reported on the operator's receipt, so at decodeNormTokens=128
// an honest node at 40 tok/s paid 3200ms while a node that never emitted a
// parseable usage chunk paid 0 and outranked it by six bands — withholding the
// metric beat reporting it.
//
// Rejected alternative: requiring every wanted term for `signal`. That sends a
// node to the median band overall, but it also discards real RTT/TTFT
// discrimination — and tokens/sec only exists after a settled token receipt, so
// most of the fleet lacks it and banding would have gone dark.
//
// Residual worth knowing: a discounted or absent term still beats being honestly
// SLOW, since the median is by construction better than the worst candidate. This
// bounds the incentive rather than closing it; only stake or attestation could.
// Mirrored in sdk/src/routing/banding.ts; testdata/banding_vectors.json pins both.
func responsivenessTerms(op Operator, lat RelayLatency, mode string) (rtt, ttft, decode responsivenessTerm) {
	wantFirstToken := mode != selection.SortThroughput // RTT + TTFT
	wantDecode := mode != selection.SortLatency        // tok/s term
	chain := catalogConfidence(op)

	rtt.wanted = wantFirstToken
	if wantFirstToken && lat != nil {
		if ms, n, ok := lat.TargetLatency(RefOf(op)); ok && n >= LatencyMinSamples {
			rtt.value, rtt.confidence = ms, 1
		}
	}
	ttft.wanted = wantFirstToken
	if wantFirstToken {
		if ms := op.Metrics.LatencyEwmaMs; ms > 0 {
			ttft.value, ttft.confidence = float64(ms), chain
		}
	}
	decode.wanted = wantDecode
	if wantDecode {
		if tps := op.Metrics.TokensPerSecEwma; tps > 0 {
			decode.value, decode.confidence = decodeNormTokens/float64(tps)*1000, chain
		}
	}
	return rtt, ttft, decode
}

// shrinkToMedian returns each term's effective contribution to the score:
// median + confidence·(value − median), over the confident values in terms. An
// unwanted term contributes 0.
//
// Toward the MEDIAN, never toward zero. On an additive lower-is-faster score,
// scaling an untrusted term down (confidence·value) makes the node look FASTER —
// the same infinitely-fast trap that omitting a term causes.
//
// The shrink is affine, so candidates sharing a confidence keep their exact
// relative order and only their spread compresses. Banding then rounds that
// compressed spread, so the visible effect is that price wins more ties.
// Discrimination is lost only where confidences differ — which is precisely where
// the comparison was invalid to begin with.
//
// The median is confidence-WEIGHTED, and that is load-bearing rather than a
// refinement. A candidate sitting exactly at the median is unmoved by the shrink
// at any confidence (value = med ⇒ eff = med), so with a plain one-vote-each
// median a MAJORITY of diluted candidates defines the reference point and then
// keeps its flattering numbers in full, while the lone trustworthy specialist
// keeps its honest — worse — number and is buried. That is the reported bug
// returning intact whenever broad-catalog nodes outnumber specialists, which on a
// fleet of aggregators is the normal case, not the corner one. Weighting each
// value by its own confidence is what stops untrusted numbers from defining
// "the pack" they are then measured against.
func shrinkToMedian(terms []responsivenessTerm) []float64 {
	var values, weights []float64
	for _, t := range terms {
		if t.wanted && t.confidence > 0 {
			values = append(values, t.value)
			weights = append(weights, t.confidence)
		}
	}
	med := confidenceWeightedMedian(values, weights)
	out := make([]float64, len(terms))
	for i, t := range terms {
		if !t.wanted {
			continue
		}
		out[i] = med + t.confidence*(t.value-med)
	}
	return out
}

// confidenceWeightedMedian is the median of values where each counts for its
// weight rather than for one vote. Empty (or all-zero weight) is 0, mirroring
// medianOf, so a term nobody can fill still shrinks to a defined reference.
//
// It is the weighted quantile at p=0.5, interpolated between the two values
// bracketing the half-weight point. The interpolation is what makes it a strict
// generalization of medianOf: at EQUAL weights it reproduces the plain median
// exactly, including the average-the-two-middles rule on an even count, so
// swapping it in changes nothing for the common candidate set where every
// confidence matches. Only a set with differing confidences moves — which is
// exactly the set the plain median got wrong.
//
// Interpolated rather than "first value past the half-weight point" on purpose:
// the latter needs an exact float equality on an accumulated sum to recover the
// even-count average, and that equality is not reliable once the weights are
// 1/sqrt(n) irrationals. Mirror of the TS SDK's confidenceWeightedMedian.
func confidenceWeightedMedian(values, weights []float64) float64 {
	if len(values) == 0 {
		return 0
	}
	order := make([]int, len(values))
	for i := range order {
		order[i] = i
	}
	sort.SliceStable(order, func(a, b int) bool { return values[order[a]] < values[order[b]] })
	var total float64
	for _, w := range weights {
		total += w
	}
	if total <= 0 {
		return 0
	}
	// pos[k] is the midpoint of element k's weight along the cumulative axis, so
	// a value "occupies" its own weight rather than sitting at the end of it —
	// the standard construction that makes equal weights land on the plain median.
	half := total / 2
	pos := make([]float64, len(order))
	var cum float64
	for k, i := range order {
		pos[k] = cum + weights[i]/2
		cum += weights[i]
	}
	for k, i := range order {
		if pos[k] < half {
			continue
		}
		if k == 0 {
			return values[i] // half-weight point falls at or before the first value
		}
		prev := order[k-1]
		span := pos[k] - pos[k-1]
		if span <= 0 {
			return values[i]
		}
		return values[prev] + (half-pos[k-1])/span*(values[i]-values[prev])
	}
	return values[order[len(order)-1]]
}

// rankDetail is one candidate's banding inputs and verdict, in final order.
// bandByResponsiveness hands these back so the dispatch path can log the decision
// it actually made rather than recomputing it — a recomputed log line is how a log
// drifts from its subject.
type rankDetail struct {
	ref        NodeRef
	catalog    int
	confidence float64
	rtt        responsivenessTerm
	ttft       responsivenessTerm
	decode     responsivenessTerm
	rttEff     float64
	ttftEff    float64
	decodeEff  float64
	score      float64
	band       float64
	pinned     bool
	signal     bool
}

// bandByResponsiveness is a stable responsiveness banding over an already
// price-ordered candidate list: score each target from the terms mode selects,
// bucket the scores into bands, order fastest band first, and keep PRICE order
// within each band — the "responsiveness bands" policy. A much-faster node (a GPU
// peer a band ahead) outranks a marginally-cheaper slow (CPU) one, while small
// differences never reorder.
//
// Two rules keep a speed proxy from overriding a real price advantage:
//
//   - Every term is shrunk toward the candidate-set median by its confidence
//     (shrinkToMedian), so a term we can't fill — or one diluted by a broad
//     catalog (catalogConfidence) — lands mid-pack rather than scoring as
//     infinitely fast. A node with NO confident term at all lands in the median
//     band, neither promoted nor buried.
//   - Bands are then clamped to one either side of the median
//     (maxBandsFromMedian), bounding the total displacement responsiveness may
//     cause.
//
// The affinity-preferred node (a continuity/correctness pin) is pinned first
// regardless of band. When NO node has any signal the list is returned untouched
// (price order). <2 candidates is a no-op; a nil RTT store still bands by the
// on-chain metrics.
//
// mode is the caller's `provider.sort` (selection.Sort*):
//   - selection.SortPrice → skip the reband entirely and return the price-ordered
//     list as-is (the caller asked for pure price; the affinity pin is already
//     first from SelectTargets, so no special-casing is needed).
//   - SortLatency / SortThroughput / "" → band by the terms responsivenessTerms
//     marks wanted for that mode.
//
// The second return is the per-candidate scoring detail, in the same final order;
// it is nil whenever no banding ran (SortPrice, a list too short to reorder, or a
// candidate set where nobody has any signal).
func bandByResponsiveness(ops []Operator, preferred *Operator, lat RelayLatency, mode string) ([]Operator, []rankDetail) {
	if mode == selection.SortPrice {
		return ops, nil
	}
	if len(ops) < 2 {
		return ops, nil
	}
	rtts := make([]responsivenessTerm, len(ops))
	ttfts := make([]responsivenessTerm, len(ops))
	decodes := make([]responsivenessTerm, len(ops))
	details := make([]rankDetail, len(ops))
	for i, op := range ops {
		rtts[i], ttfts[i], decodes[i] = responsivenessTerms(op, lat, mode)
		details[i] = rankDetail{
			ref:        RefOf(op),
			catalog:    len(op.ModelCapacities),
			confidence: catalogConfidence(op),
			rtt:        rtts[i],
			ttft:       ttfts[i],
			decode:     decodes[i],
			signal: rtts[i].wanted && rtts[i].confidence > 0 ||
				ttfts[i].wanted && ttfts[i].confidence > 0 ||
				decodes[i].wanted && decodes[i].confidence > 0,
		}
	}
	// Each term is shrunk toward the candidate-set median of that term by its own
	// confidence, so an unfilled or diluted term lands mid-pack instead of scoring
	// as infinitely fast. See shrinkToMedian for why the median and not zero.
	rttEff := shrinkToMedian(rtts)
	ttftEff := shrinkToMedian(ttfts)
	decodeEff := shrinkToMedian(decodes)

	var known []float64
	for i := range ops {
		details[i].rttEff, details[i].ttftEff, details[i].decodeEff = rttEff[i], ttftEff[i], decodeEff[i]
		details[i].score = rttEff[i] + ttftEff[i] + decodeEff[i]
		if details[i].signal {
			known = append(known, details[i].score)
		}
	}
	if len(known) == 0 {
		return ops, nil
	}
	medianBand := math.Round(medianOf(known) / targetResponsivenessBandMS)

	var prefRef NodeRef
	if preferred != nil {
		prefRef = RefOf(*preferred)
	}
	order := make([]int, len(ops))
	for i, op := range ops {
		band := medianBand
		if details[i].signal {
			band = math.Round(details[i].score / targetResponsivenessBandMS)
			// Bound how far responsiveness may move a candidate from the pack —
			// see maxBandsFromMedian.
			band = min(medianBand+maxBandsFromMedian, max(medianBand-maxBandsFromMedian, band))
		}
		details[i].band = band
		details[i].pinned = preferred != nil && RefOf(op) == prefRef
		order[i] = i
	}
	// Stable: equal bands keep input (price) order. The continuity pin is its own
	// sort key rather than a sentinel band, because the clamp above can produce a
	// band at or below the sentinel's old value.
	sort.SliceStable(order, func(a, b int) bool {
		x, y := details[order[a]], details[order[b]]
		if x.pinned != y.pinned {
			return x.pinned
		}
		return x.band < y.band
	})
	out := make([]Operator, len(ops))
	ordered := make([]rankDetail, len(ops))
	for i, idx := range order {
		out[i], ordered[i] = ops[idx], details[idx]
	}
	return out, ordered
}

// recheckDepositOnRefusedOpen wraps the responder for a request whose open the
// node submits. A prepaid-pool shortfall used to surface as the payer's own
// submit failing, and Open topped the pool up and retried. Now the revert
// happens at the node, which answers only payment_verification_failed and
// burns the ticket, so the wallet rechecks its deposit before the next open
// rather than trusting a cached "ready" every later open would fail on too.
// Rechecking after some other refusal costs one read. The recheck runs after
// the refusal is passed on: RecheckDeposit waits on a funding pass in flight,
// which must not delay the caller's error.
//
// A refusal that names the prepaid pool ends the turn as mbr_pool_exhausted,
// with its Retry-After, rather than as the node's payment_verification_failed:
// the payer's own submit of the same open would have answered that. It stays
// paid, as Error.Paid says of any node's word that the open did not land, so
// the reservation is held and the watchdog still drives the ticket.
//
// A payer on a spending grant has no pool. Its open fails for a limit another
// ticket reached since the node checked the grant, which the refusal names by
// its grant.Reason, and the turn ends with that.
func (s *Client) recheckDepositOnRefusedOpen(ticketID, model string, next nonStreamResponder) nonStreamResponder {
	return func(em emitter, resp *http.Response, body []byte) error {
		if resp.StatusCode != http.StatusPaymentRequired || resp.Header.Get(wire.ResponseKeyHeader) != "" ||
			openAIErrorCode(body) != "payment_verification_failed" {
			return next(em, resp, body)
		}
		var err error
		category := openRefusalCategory(body)
		limit, ofGrant := grant.ParseReason(category)
		switch {
		case s.grant != nil && ofGrant:
			s.log.Warn("node refused the open: the spending grant won't pay for it",
				slog.String("ticket_id", ticketID), slog.String("category", category))
			em.fail(grantError(s.grant.id(), model, limit))
		case s.grant == nil && poolRefusal(category):
			s.log.Warn("node refused the open: the prepaid pool has no free slot",
				slog.String("ticket_id", ticketID), slog.String("category", category))
			em.fail(s.poolExhaustedError())
		default:
			err = next(em, resp, body)
		}
		s.grant.forget()
		if r, ok := s.wallet.(DepositRechecker); ok {
			r.RecheckDeposit()
		}
		return err
	}
}

// openRefusalCategory is the category of a node's refusal of an open it was
// handed: the error's reason, or, from a node that sends none, the
// parenthesized category ending its message. Empty when there is neither.
func openRefusalCategory(body []byte) string {
	// Maps rather than a struct: encoding/json matches a struct's keys without
	// regard to case, where the TS twin reads `error.reason` exactly, and the two
	// must agree on every body.
	var top, errObj map[string]json.RawMessage
	if json.Unmarshal(body, &top) != nil {
		return ""
	}
	if raw, ok := top["error"]; !ok || json.Unmarshal(raw, &errObj) != nil {
		return ""
	}
	reason, okReason := jsonStringField(errObj, "reason")
	m, okMessage := jsonStringField(errObj, "message")
	if !okReason || !okMessage {
		return ""
	}
	if reason != "" {
		return reason
	}
	for _, prefix := range legacyOpenRefusalPrefixes {
		if rest, ok := strings.CutPrefix(m, prefix); ok && strings.HasSuffix(rest, ")") {
			return strings.TrimSuffix(rest, ")")
		}
	}
	return ""
}

// jsonStringField reads a string field, absent and null reading as "". ok is
// false only for a value that is present and not a string.
func jsonStringField(obj map[string]json.RawMessage, key string) (s string, ok bool) {
	raw, present := obj[key]
	if !present {
		return "", true
	}
	return s, json.Unmarshal(raw, &s) == nil
}

// legacyOpenRefusalPrefixes are the messages a node's open refusal began with
// before it named the category in error.reason, each followed by the
// category and a closing parenthesis.
var legacyOpenRefusalPrefixes = []string{
	"payment verification failed: open group rejected by algod (",
	"payment verification failed: open rejected by the cluster (",
}

// poolRefusal is whether a refusal category is the escrow's prepaid pool
// refusing the open: Algorand's MBR pool asserts, or the Solana rent pool.
func poolRefusal(category string) bool {
	return category == "mbr_pool" || category == "rent_pool"
}

// settleAckPoster returns the OpenHandle's deliverAck for a node that takes
// the payer's settle half (wire.TakesSettleAck), or nil to keep broadcasting
// it. The ack is sealed to the recipient the request was sealed to, and goes
// the way the request went: through a relay when the request was relayed, or
// the ack would tie the payer's IP to the node the relay hid it from.
//
// Only relays that forward the path can carry it. With none, the poster
// reports errNoSettleAckRoute and the ack is broadcast as before 9.12, or on
// Solana the payer sends its own ack transaction. Any
// other failure is final: the node's settlement driver claims the ticket on
// its own, and broadcasting after a send that may have arrived would only race
// it.
func (s *Client) settleAckPoster(op Operator, recipient age.Recipient, relayed bool) func(context.Context, wire.SettleAck) error {
	if !wire.TakesSettleAck(op.ProtoVersion) || recipient == nil {
		return nil
	}
	return func(ctx context.Context, ack wire.SettleAck) error {
		ack.NeutralNames = wire.UsesRailNeutralNames(op.ProtoVersion)
		body, err := wire.SealSettleAck(ack, recipient)
		if err != nil {
			return err
		}
		baseURL, endpoint := op.BaseURL, wire.SettleAckPath
		var headers http.Header
		if relayed {
			var capable []selection.Operator
			for _, r := range s.relayPool(ctx) {
				if wire.TakesSettleAck(r.ProtoVersion) {
					capable = append(capable, r)
				}
			}
			hop, err := s.relayHopForPool(capable, op, true)
			if err != nil || hop == nil {
				return errNoSettleAckRoute
			}
			rr := protorelay.BuildRequest(hop.BaseURL, hop.TargetID, hop.TargetNodeID, wire.SettleAckPath, http.MethodPost)
			baseURL, endpoint = rr.URL, ""
			headers = http.Header{}
			headers.Set(wire.RelayTargetHeader, rr.Target)
			headers.Set(wire.RelayTargetNodeHeader, rr.TargetNode)
			headers.Set(wire.RelayPathHeader, rr.Path)
			headers.Set(wire.RelayMethodHeader, rr.Method)
		}
		req, err := s.buildOperatorRequest(ctx, baseURL, http.MethodPost, endpoint, body, wire.SealedSettleAckContentType, headers)
		if err != nil {
			return err
		}
		resp, err := s.httpClient.Do(req)
		if err != nil {
			return fmt.Errorf("zs: settle ack: %w", err)
		}
		defer resp.Body.Close()
		reply, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<10))
		if resp.StatusCode != http.StatusAccepted {
			return fmt.Errorf("zs: settle ack: node answered %d %s", resp.StatusCode, openAIErrorCode(reply))
		}
		return nil
	}
}

// runSealed seals the request under the recipient pinned at reserve time
// (rt.SealRecipient — the operator's signed ephemeral recipient; mandatory
// forward secrecy, no anchor), dispatches it to op.BaseURL with the reserved
// ticket_id bound into the envelope, and hands the response to the decrypt
// pipeline.
func (s *Client) runSealed(
	ctx context.Context,
	em emitter,
	endpoint, model string,
	body []byte,
	op Operator,
	rt *ReservedTicket,
	wantsStream bool,
	hop *RelayHop,
) {
	// Every response path below reads the response synchronously, so nothing
	// needs K_response or the reply-to identity once this returns.
	defer rt.Wipe()
	ticket := rt.Ticket
	usdRate := nativeUSD(s.deployment.FeeUnit(), rt)
	em.reserved(rt, op)

	// The caller has already reserved the ticket's ceiling with the spend guard.

	// Complete the Payment + escrow.open atomic group via the wallet, and
	// submit it unless the node will (wire.SubmitsOpen). The app-call txid
	// (group member 1) is threaded into the envelope's algorand_tx_id either
	// way: the node finds a payer-submitted open by it, and checks that a
	// handed-off group carries it. The group id is retained on the handle for
	// audit/dispute logging but is NOT the lookup key.
	//
	// A free Solana turn opens nothing (opensOnChain): it binds an empty txid,
	// and its settlement handle stays a nil interface, so the receipt check
	// records the zero charge and sends no ack, protest or journal row.
	var (
		sh        settlementHandle
		txID      string
		openGroup string
		openFees  uint64
	)
	if opensOnChain(s.deployment.Rail, ticket) {
		var openHandle *OpenHandle
		var err error
		if no, ok := s.wallet.(NodeOpener); ok && wire.SubmitsOpen(op.ProtoVersion) {
			openHandle, err = no.OpenForNode(ctx, ticket, op, rt.PresignedOpen)
		} else {
			openHandle, err = s.wallet.Open(ctx, ticket, op, rt.PresignedOpen)
		}
		if err != nil {
			// The open didn't commit — back the reservation out so a failed attempt
			// doesn't permanently consume the cap.
			if s.spend != nil {
				recordSpend(s.log, "release", ticket.TicketID, func() { s.spend.Release(ticket.TicketID) })
			}
			s.log.Error("wallet open failed",
				slog.String("endpoint", endpoint),
				opAttr(op),
				relayAttr(hop),
				slog.String("ticket_id", ticket.TicketID),
				slog.Any("err", err))
			em.fail(s.openFailure(err))
			return
		}
		// Open committed: the reservation stays on the tally (settlement reconciles
		// the actual charge lower on-chain; the cap intentionally counts the ceiling).
		// Arm the refund watchdog now that USDC is locked on-chain — or, for a
		// handed-off group, may be locked whenever the node submits it: if no
		// settlement resolves this ticket (the node burns it on a
		// payment-verification failure, the response never arrives, the operator
		// dies before settling), refundInactive recovers the escrow after
		// expires_at + grace. Resolved on a finalized atomic settle / protest in
		// runReceiptChecks; a box the operator settled standalone is a cheap
		// existence-probe no-op at fire time.
		s.refunds.Track(openHandle, ticket.ExpiresAt)
		s.journalOpen(openHandle, ticket)
		openHandle.deliverAck = s.settleAckPoster(op, rt.SealRecipient, hop != nil)
		sh, txID, openGroup, openFees = openHandle, openHandle.AppCallTxID, openHandle.OpenGroup, openHandle.OpenFeesMicroalgos
		em.committed(ticket.TicketID, txID, openFees)
		s.log.Debug("wallet open submitted",
			slog.String("endpoint", endpoint),
			opAttr(op),
			relayAttr(hop),
			slog.String("ticket_id", ticket.TicketID),
			slog.String("app_call_txid", openHandle.AppCallTxID),
			slog.String("group_id", openHandle.GroupID))
	} else {
		// Nothing is locked, so the reservation holds no exposure; releasing
		// it now resolves it whatever becomes of the turn, which no watchdog
		// or reconciler will see. The receipt check may resolve it again,
		// which the SpendGuard contract allows.
		if s.spend != nil {
			recordSpend(s.log, "release", ticket.TicketID, func() { s.spend.Release(ticket.TicketID) })
		}
		s.log.Debug("free Solana turn: nothing to open",
			slog.String("endpoint", endpoint),
			opAttr(op),
			relayAttr(hop),
			slog.String("ticket_id", ticket.TicketID))
	}
	// Compute the admission tag against K_response (unwrapped at reserve
	// time). This is the proof-of-possession the node verifies before
	// Consume — without it, a mempool-race attacker who scraped the
	// ticket_id off-chain could burn the slot. See proto/admission.go and
	// proto/docs/admission-tag.md.
	admissionTag := wire.ComputeAdmissionTag(rt.ResponseKey, ticket.TicketID, txID, body)

	timer := cryptotimer.From(ctx)
	t0 := time.Now()
	// Reuse the age identity generated at reserve time as the envelope's
	// reply-to — so the same private half unwraps both the reserve's
	// wrapped_response_key and the response's X-Zs-Response-Key.
	ephemeral := rt.AgeIdentity
	// -debug-bodies escape hatch: dump the exact plaintext we're about to
	// seal (== what the node decrypts and forwards upstream). No-op unless
	// the flag is on. See debug.go.
	s.debugDumpRequestBody(endpoint, op.ID, ticket.TicketID, body)
	// Seal to the recipient PINNED at reserve time (rt.SealRecipient) — the
	// operator's signed ephemeral recipient (mandatory forward secrecy; there is
	// no anchor). The node committed K_response against the key it could open at
	// reserve; a mid-flight registry refresh could rotate the operator's
	// ephemeral between reserve and inference, so reusing the pinned recipient
	// keeps both legs on the exact key the node can decrypt. Always non-nil on a
	// successful Reserve; a nil pin would surface as a clean WrapRequestWithIdentity
	// error below rather than sealing to nothing.
	sealRecipient := rt.SealRecipient
	envelopeJSON, err := wire.WrapRequestBound(body, wire.RequestBinding{
		TxID:         txID,
		TicketID:     ticket.TicketID,
		AdmissionTag: admissionTag,
		OpenGroup:    openGroup,
		NeutralNames: wire.UsesRailNeutralNames(op.ProtoVersion),
	}, ephemeral, sealRecipient)
	timer.RecordEncrypt(time.Since(t0))
	if err != nil {
		s.log.Error("wrap request failed",
			slog.String("endpoint", endpoint),
			opAttr(op),
			relayAttr(hop),
			slog.Any("err", err))
		em.fail(newError("wrap_request", "request could not be wrapped"))
		return
	}
	if sh == nil {
		// A free turn is committed once it is sealed for its node, so hosts
		// get the same "the node has the turn" line as for a paid one, with
		// no open to name. It leaves the turn unpaid: a resend costs nothing.
		em.committed(ticket.TicketID, "", 0)
	}

	nonStreamRespond := s.buildNonStreamResponder(ctx, ephemeral, txID, ticket, op, sh, timer, endpoint, model, usdRate, openFees, hop)
	if openGroup != "" {
		nonStreamRespond = s.recheckDepositOnRefusedOpen(ticket.TicketID, model, nonStreamRespond)
	}

	// Transport-privacy routing. With no hop, send directly to the target
	// (fwdBaseURL = op.BaseURL, fwdEndpoint = endpoint, no extra headers) —
	// byte-identical to pre-relay behavior. With a hop, send the sealed
	// envelope to the relay's RelayPath and carry the inner request via the
	// X-Zs-Relay-* headers (reusing the forwarders' extraHeaders slot). The
	// envelope stays sealed to the target's age key — the relay forwards
	// ciphertext, never decrypts.
	fwdBaseURL, fwdEndpoint := op.BaseURL, endpoint
	var fwdHeaders http.Header
	if hop != nil {
		rr := protorelay.BuildRequest(hop.BaseURL, hop.TargetID, hop.TargetNodeID, endpoint, http.MethodPost)
		fwdBaseURL, fwdEndpoint = rr.URL, ""
		fwdHeaders = http.Header{}
		fwdHeaders.Set(wire.RelayTargetHeader, rr.Target)
		fwdHeaders.Set(wire.RelayTargetNodeHeader, rr.TargetNode)
		fwdHeaders.Set(wire.RelayPathHeader, rr.Path)
		fwdHeaders.Set(wire.RelayMethodHeader, rr.Method)
	}

	sent := sentTo(op, s.deploymentID, endpoint, wire.EncryptedContentType, envelopeJSON)
	if wantsStream {
		// genComplete flips true when the frame factory decrypts a
		// generation-terminal frame (chat finish_reason stop/length, or a
		// /v1/responses terminal event). forwardRawStream consults it on a
		// client disconnect to decide whether to drain the receipt/settle tail
		// (node already done → pay the operator for delivered content) or
		// cancel the upstream (still generating → abandoned request).
		var genComplete atomic.Bool
		idle := newIdleWatchdog(s.cfg.StreamIdle)
		factory := s.buildFrameFactory(ctx, ephemeral, txID, ticket, op, sh, timer, endpoint, model, usdRate, openFees, hop, &genComplete, idle)
		s.forwardRawStream(ctx, em, fwdBaseURL, fwdEndpoint, envelopeJSON, wire.EncryptedContentType, fwdHeaders, hop, sent, factory, nonStreamRespond, &genComplete, idle)
		return
	}
	s.forwardRawNonStream(ctx, em, fwdBaseURL, fwdEndpoint, envelopeJSON, wire.EncryptedContentType, fwdHeaders, hop, sent, nonStreamRespond)
}

// resolveUsePrivacy applies a per-request relay preference on top of the proxy
// config. relayPref is the normalized caller preference (selection.RelayAuto /
// RelayOff / RelayRequired, or "" for none):
//
//   - RelayRequired → always true (force a relay; can only strengthen privacy,
//     so it's never gated by allowOverride).
//   - RelayOff      → false only when allowOverride is set; otherwise the
//     config default stands (the caller's weakening request is refused).
//   - RelayAuto / "" → the config default (configPrivacy).
//
// Pure for testability; the caller logs the refused-override case.
func resolveUsePrivacy(configPrivacy, allowOverride bool, relayPref string) bool {
	switch relayPref {
	case selection.RelayRequired:
		return true
	case selection.RelayOff:
		if allowOverride {
			return false
		}
	}
	return configPrivacy
}

// relayHopFor selects the transport-privacy relay hop for target. usePrivacy is
// the per-request decision resolved in dispatch (config default, possibly
// overridden by provider.relay / X-Zs-Relay) — NOT Config.Privacy
// directly, so a caller's relay:off / relay:required is honored. It returns
// (nil, nil) when privacy is off — the caller then sends directly to the
// target, byte-identical to pre-relay behavior. When privacy is on it returns
// the chosen relay hop, or (nil, selection.ErrNoRelay) when no operator
// qualifies; the caller MUST NOT fall back to a direct route in that case.
func (s *Client) relayHopFor(ctx context.Context, target Operator, usePrivacy bool) (*RelayHop, error) {
	if !usePrivacy {
		return nil, nil
	}
	return s.relayHopForPool(s.relayPool(ctx), target, usePrivacy)
}

// relayPool projects the current registry into the relay-candidate set consumed
// by SelectRelayHopWeighted: one selection.Operator per node, with a soft
// downrank applied to any relay carrying a forward-failure streak (it drops to
// SelectRelay's fallback tier, never hard-excluded, so the cold-start fallback
// holds). This projection is target-INDEPENDENT, so dispatch builds it once
// per request and threads it into every per-candidate relayHopForPool — the
// reserve loop no longer rebuilds the whole-fleet projection on each candidate it
// tries (was O(n)·candidates, now O(n) once).
//
// Consequence of building it once: the RelayDownranked bit is captured at
// projection time, so a relay that crosses the downrank threshold *mid-sweep*
// (from an earlier candidate's failed forward) is not demoted for later
// candidates in that same sweep. That's an accepted tradeoff — the downrank is
// a soft preference, not an exclusion, and it takes 3 strikes on one relay
// within a single short loop (unlikely given per-candidate random rotation) to
// trigger at all. It is bounded to ONE sweep, though: dispatch re-projects
// between sweeps, so a relay proven dead early doesn't ride the full 60s window
// at full weight. The latency weighting is NOT frozen even within a sweep —
// relayHopForPool's latencyOf reads the live store per candidate.
//
// A held-out staging node is dropped: production traffic stays off a node its
// operator is still testing, forwarded or served. Discovery doesn't probe one
// either, so kept here it would sit in the fallback tier.
func (s *Client) relayPool(ctx context.Context) []selection.Operator {
	all := s.registryProvider.AllOperators(ctx)
	sel := make([]selection.Operator, 0, len(all))
	for _, op := range all {
		if HeldOutStaging(op, s.cfg.AllowStaging) {
			continue
		}
		// Proven-malicious node: a true DROP, not RelayDownranked's soft demote to
		// the fallback tier. A node that tried to take the payer's account or
		// overcharge is not trusted to forward traffic either (see
		// malicious_nodes.go).
		if s.nodeExcluder != nil && s.nodeExcluder.NodeExcluded(RefOf(op)) {
			continue
		}
		m := op.Selection()
		if s.relayRep != nil && s.relayRep.RelayDownranked(RefOf(op)) {
			m.Reachable = false
		}
		sel = append(sel, m)
	}
	return sel
}

// relayHopForPool picks a relay hop for target from a pre-built pool (see
// relayPool). Only the latency weighting and the target-exclusion inside
// SelectRelayHopWeighted are target-dependent, so a caller iterating many
// candidates reuses one pool across all of them.
func (s *Client) relayHopForPool(sel []selection.Operator, target Operator, usePrivacy bool) (*RelayHop, error) {
	if !usePrivacy {
		return nil, nil
	}
	// Weight the rotation toward relays that are fast FOR THIS target (the full
	// browser→relay→target path when measured, else the relay endpoint), while
	// still spreading (anti-profiling). Cold/unknown relays keep being sampled,
	// and an all-cold pool degrades to the plain seed rotation — identical to
	// before until latency data warms. No-op latencyOf when relayLatency is nil.
	targetRef := RefOf(target)
	latencyOf := func(relay NodeRef) (float64, bool) {
		if s.relayLatency == nil {
			return 0, false
		}
		return s.relayLatency.RelayLatencyForTarget(relay, targetRef)
	}
	return SelectRelayHopWeighted(sel, target.Selection(), RandomRelaySeed(), latencyOf)
}

// recordRelayOutcome reports the outcome of a forward through hop to the
// per-relay reputation store. A nil hop (direct route) or nil store is a
// no-op. ok=false on a relay-hop failure (transport error reaching the relay,
// or a relay-generated hop error) deprioritizes the relay; ok=true clears its
// failure streak.
func (s *Client) recordRelayOutcome(hop *RelayHop, ok bool) {
	if hop == nil || s.relayRep == nil {
		return
	}
	s.relayRep.RecordRelayOutcome(hop.RelayRef(), ok)
}

// relayEvidence assembles the caller-held facts transient.NarrowRelayed needs
// about a relayed forward — facts the body could not carry: that we relayed at
// all, that the relay stamped wire.RelayHopHeader, that it advertises a
// generation where the header's ABSENCE means something, and whether the
// failure was our own doing.
//
// A nil header (no response arrived) reads as "no marker", which is correct and
// harmless: NarrowRelayed's transport-failure rule fires first and never
// consults it. The version gate reads the hop's ADVERTISED version, which
// buildSelAll deliberately seeds as wire.BootstrapProtoVersion() for an
// unprobed peer so a node we have never heard from can never owe us a header.
//
// ctx is the context the request actually rode, and it answers CallerAborted.
// It has to be asked, because a payer hanging up mid-generation surfaces as the
// same transient.TransportFailureStatus as a dial failure to a dead relay —
// NarrowRelayed's rule 3 would then charge the relay for a socket we tore down
// ourselves. The non-streaming forward is where that bites: it rides the
// payer's own r.Context() and blocks for the whole generation.
//
// Deliberately NARROWER than transient_retry.go's callerAborted, which also
// treats any net.Error timeout as ours. That leg's client carries a 5s
// DefaultReserveTimeout, so a timeout there really is our deadline; the forward
// client sets Client.Timeout 0 (server.go), so its timeouts are dial, TLS
// handshake, or the httpx.ForwardHeaderBackstop — the first two the relay's own
// fault. Known residue: the 5-minute header backstop firing while a relay sits
// byte-silent waiting on a slow target (image/video generation) still charges
// the relay, the client-side twin of the 504/524 case NarrowRelayed abstains
// on. Separating it from a dial timeout needs an httptrace GotConn hook on the
// forward hot path; not worth it until the strikes are observed.
//
// ctx.Err() != nil is also exactly the TS predicate (sdk/src/sealed.ts passes
// signal?.aborted on its inference leg). Keep the two in step — charging
// different hops for the same outcome is the drift this evidence struct exists
// to prevent.
func relayEvidence(ctx context.Context, hop *RelayHop, header http.Header) transient.RelayEvidence {
	if hop == nil {
		return transient.RelayEvidence{}
	}
	return transient.RelayEvidence{
		Relayed:        true,
		HopMarker:      header.Get(wire.RelayHopHeader) != "",
		RelayMarksHops: wire.SetsRelayHopHeader(hop.RelayProtoVersion),
		CallerAborted:  ctx != nil && ctx.Err() != nil,
	}
}

// attributeRelayHop is the single entry point for charging a forward through
// hop, via the shared transient verdict (Classify, then NarrowRelayed over the
// route evidence) so the proxy and the client/ app charge the same hop for the
// same outcome. Both seams go through it — a response that arrived, and a
// transport failure that produced none (statusCode
// transient.TransportFailureStatus, nil header and no code). The two used to
// diverge: the transport seams hand-rolled "transport error ⇒ relay fault"
// against the reputation store directly, which reached neither Classify nor
// NarrowRelayed and so could not see a caller abort:
//   - transient.AttrRelay means the relay itself failed and it's deprioritized.
//     Three ways to land here: a relay-generated hop error (relay_busy /
//     relay_unknown_target / relay_bad_*), a transport failure (the socket we
//     opened was the relay's), or — since 9.1 — a code-less transient status
//     from a relay that advertises the hop marker and did not stamp it, which
//     proves its own front door answered and its handler never ran.
//     It is a reputation charge, not leave to resend after escrow.open: a
//     transport failure lands here even when the relay had already forwarded.
//     transient.RetryableAfterPayment decides that, from the code.
//   - transient.AttrTarget is the relay's *claim* about the target: either
//     relay_upstream_unreachable, or a marked code-less transient status ("I
//     forwarded, and this is what I got"). Believing either at face value would
//     let a non-compliant fork black-hole every forward and never accrue a
//     streak, so both go through RecordRelayUpstreamUnreachable, which
//     penalizes the relay only when our own probes contradict the claim.
//   - transient.AttrUnknown is what survives when the route evidence still
//     can't decide — in practice a code-less status from a pre-9.1 relay, or an
//     UNMARKED gateway timeout, which NarrowRelayed abstains on at every
//     version. Note the qualifier: a MARKED timeout is rule 5's business and
//     lands on AttrTarget above, which is correct — the marker proves the relay
//     ran its handler, so the timeout is its target's. It attributes NOTHING:
//     both a credit and a penalty would be a guess.
//     Crediting was the old behavior and the more damaging one, since it let a
//     relay behind a broken CDN keep a spotless streak while dropping every
//     forward. For the code-less residue the reserve loop's rotation
//     differential (reserveWithTransientRetry) is what establishes blame; for
//     the timeout slice — which the reserve leg cannot see, because a reserve
//     round-trip is far too short to trip a front door's idle timer — the
//     separate, higher-threshold RecordRelayForwardTimeout streak is.
//   - Anything else (a recognized node code, or a sealed/forwarded target
//     response) means the relay did its job — credit it.
//
// No-op for a direct route (nil hop) or when reputation is disabled. The
// decision is relayHopAction's; this applies it. code is the one to judge the
// response by, which for an error is sentRequest.judge's and not the body's: an
// error the node did not sign may be the relay's own, and must not credit it.
func (s *Client) attributeRelayHop(ctx context.Context, hop *RelayHop, statusCode int, header http.Header, code string) {
	if hop == nil || s.relayRep == nil {
		return
	}
	switch relayHopAction(statusCode, code, relayEvidence(ctx, hop, header)) {
	case relayActionStrike:
		s.relayRep.RecordRelayOutcome(hop.RelayRef(), false)
	case relayActionUpstreamUnreachable:
		s.relayRep.RecordRelayUpstreamUnreachable(hop.RelayRef(), hop.TargetRef())
	case relayActionForwardedTargetFault:
		s.relayRep.RecordRelayForwardedTargetFault(hop.RelayRef(), hop.TargetRef())
	case relayActionForwardTimeout:
		s.relayRep.RecordRelayForwardTimeout(hop.RelayRef(), hop.TargetRef())
	case relayActionCredit:
		s.relayRep.RecordRelayOutcome(hop.RelayRef(), true)
	}
}

// relayAction is what one forward through a relay says about that relay, as
// the reputation store records it.
type relayAction string

const (
	relayActionNone                 relayAction = "none"
	relayActionCredit               relayAction = "credit"
	relayActionStrike               relayAction = "strike"
	relayActionUpstreamUnreachable  relayAction = "upstream_unreachable"
	relayActionForwardedTargetFault relayAction = "forwarded_target_fault"
	relayActionForwardTimeout       relayAction = "forward_timeout"
)

// relayHopAction decides what a relayed forward's outcome records against the
// relay: statusCode is the response's (transient.TransportFailureStatus when
// none arrived), code its error.code, ev the route evidence. The TS SDK mirrors
// it as relayHopAction in sdk/src/routing/attribution.ts, pinned by
// testdata/relay_attribution_vectors.json. See attributeRelayHop for why each
// attribution records what it does.
func relayHopAction(statusCode int, code string, ev transient.RelayEvidence) relayAction {
	if statusCode == transient.TransportFailureStatus || statusCode >= 400 {
		raw := transient.Classify(statusCode, code)
		v := transient.NarrowRelayed(raw, statusCode, ev)
		switch v.Attribution {
		case transient.AttrRelay:
			return relayActionStrike
		case transient.AttrTarget:
			// Two very different strengths of evidence land here, and they get
			// different differentials. An explicit relay_upstream_unreachable
			// (raw already AttrTarget) is a CLAIM the relay chose to make, so
			// it is validated both ways — right or wrong. A merely MARKED
			// code-less status (only AttrTarget after narrowing) asserts
			// nothing beyond "my handler ran", so it is penalty-only: crediting
			// on it would let every target restart wipe a half-broken relay's
			// streak and hold it under the threshold forever.
			if raw.Attribution == transient.AttrTarget {
				return relayActionUpstreamUnreachable
			}
			return relayActionForwardedTargetFault
		case transient.AttrUnknown:
			// Still records nothing about *fault* — the verdict genuinely can't
			// decide, and both a credit and a penalty would be a guess.
			//
			// One narrow slice of it does get remembered, though, because leaving
			// it entirely unremembered is what made a CDN-fronted relay a
			// permanent trap: an unattributed TIMEOUT costs the relay nothing, so
			// routing keeps picking the relay that kills every forward it can't
			// answer in time. Reaching here with a timeout status means the
			// request was relayed, we did not abort it ourselves (rule 2), it was
			// not a transport failure (rule 3 would have said AttrRelay), and the
			// response carried no hop marker — so the only remaining readings are
			// "this relay's front door gave up" and "the target was slow".
			// RecordRelayForwardTimeout keeps the two apart the only way a single
			// request cannot: differentially, over repetition, at its own higher
			// threshold. It is not an attribution, which is why it does not touch
			// the failure streak and never credits.
			//
			// Two limits worth knowing rather than rediscovering. The marker gate
			// means a 9.1+ relay lands here ONLY for its own front door (a
			// forwarded target timeout is marked, so it took AttrTarget above),
			// while a pre-9.1 or never-probed relay lands here for both — so the
			// honest-accrual risk is concentrated on un-upgraded relays, not
			// spread evenly. And this is not buffered-only: sse.go reaches here on
			// the non-SSE fallback, so a STREAMING request whose relay gave up
			// before the target's headers arrived feeds it too. The node's
			// keepalive only starts once those headers exist.
			if steering.IsForwardTimeoutStatus(statusCode) && !ev.CallerAborted {
				return relayActionForwardTimeout
			}
			return relayActionNone
		}
		// AttrNone reaches here only from a Classify that recognized an error
		// code, i.e. a real response the relay carried for us — so falling
		// through to the credit is right for a response, and never right for a
		// transport failure where nothing arrived to credit. The seams pass a nil
		// body, so Classify answers AttrUnknown and this is unreachable today;
		// the guard is structural because the alternative is a credit branch
		// standing one plausible edit away from crediting a relay we never
		// reached.
		if statusCode == transient.TransportFailureStatus {
			return relayActionNone
		}
	}
	return relayActionCredit
}

// opAttr returns the (operator_id, node_id) pair identifying the target node a
// request is dispatched to. Routing keys on the *pair* (operator/node split —
// see the repo AGENTS.md), so both ids belong on every log line that names a
// target; emitting them through one helper keeps them from drifting apart the
// way 23 hand-written `operator_id`-only sites once did. The two keys are
// emitted flat (slog inlines an empty-key group), so a line reads
// `operator_id=1 node_id=3`, pairing with relayAttr on the same line.
func opAttr(op Operator) slog.Attr {
	return slog.Group("",
		slog.Uint64("operator_id", op.ID),
		slog.Uint64("node_id", op.NodeID))
}

// relayAttr returns the (operator_id, node_id) pair naming the relay an outbound
// request was tunneled through in transport-privacy mode, for pairing with the
// target's opAttr on the same line (read as "target operator/node, via this
// relay operator/node"). A relay is itself a single node, so it gets the same
// pair as any routing target. The ids are emitted flat as relay_operator_id +
// relay_node_id (slog inlines an empty-key group). A nil hop — privacy off, i.e.
// a direct route — yields the zero Attr, which slog's handlers drop, so
// direct-routed requests log no relay_* keys at all. Safe to drop into any
// LogAttrs slice or variadic log call unconditionally.
func relayAttr(hop *RelayHop) slog.Attr {
	if hop == nil {
		return slog.Attr{}
	}
	return slog.Group("",
		slog.Uint64("relay_operator_id", hop.RelayID),
		slog.Uint64("relay_node_id", hop.RelayNodeID))
}

// buildNonStreamResponder decrypts the node's non-streaming response,
// verifies commit_k, and — on success — records any tool_call ids in the
// affinity cache so the next turn of a tool-calling conversation routes
// back to the same operator.
func (s *Client) buildNonStreamResponder(
	ctx context.Context,
	ephemeral *age.X25519Identity,
	txID string,
	ticket *ticket.Ticket,
	op Operator,
	handle settlementHandle,
	timer *cryptotimer.Timer,
	endpoint, model string,
	usdRate float64,
	openFees uint64,
	hop *RelayHop,
) nonStreamResponder {
	return func(em emitter, upstreamResp *http.Response, respBody []byte) error {
		wrappedKey := upstreamResp.Header.Get(wire.ResponseKeyHeader)
		ct := upstreamResp.Header.Get("Content-Type")
		if wrappedKey == "" {
			// The node only omits the response key for transport-level
			// errors written before sealing is set up (writeOpenAIError
			// — bad envelope, ticket failures; SPEC §10). A 2xx response
			// without a sealed key is a protocol violation: the operator
			// would be serving plaintext data through an admitted ticket.
			// Refuse so a misbehaving operator can't silently ship
			// unencrypted output.
			if upstreamResp.StatusCode < 400 {
				s.log.Warn("operator returned non-error response without sealed key — protocol violation",
					opAttr(op),
					relayAttr(hop),
					slog.Int("upstream_status", upstreamResp.StatusCode))
				return &unopenedReply{
					direct: newError("operator_unsealed_response", "operator returned a response without sealing it"),
					err:    errors.New("no response key on a success"),
				}
			}
			// Transport-level error from the node (status >= 400,
			// plaintext OpenAI-shaped JSON). Pass through so the client
			// can see the cause (ticket_required, ticket_invalid, etc.).
			// Also surface it in our own log (default-on WARN) — pre-envelope
			// errors are plaintext control-plane, never completion content.
			msg, openAIShaped := responseErrorMessage(respBody)
			if !openAIShaped {
				// Not an OpenAI-shaped error, so it did not come from a node at
				// all — in practice an operator's CDN / ingress / LB error page
				// (a bunny.net HTML 504 when it can't reach its origin). Passing
				// that through hands an OpenAI client an unparseable body: a
				// strict SSE client reports only "expected 200, got 504" and a
				// JSON-decoding one fails on "<". Replace it with a structured
				// error and keep the status, which is the real signal.
				//
				// The synthesized body carries NO error.code on purpose. A
				// code-less 5xx is precisely how transient.Classify recognizes
				// out-of-tree infrastructure as retryable; inventing a code here
				// would flip a retryable gateway blip into a terminal refusal for
				// any caller that classifies our response.
				// Content-Type is operator-controlled and unbounded (net/http allows
				// ~10MB of response headers), and it lands in both the payer's log
				// and the client-visible message — truncate like every other
				// untrusted-upstream string.
				ctSafe := truncateForLog(ct, 64)
				s.log.Warn("operator returned a non-OpenAI error body; replacing it with a structured error",
					opAttr(op), relayAttr(hop),
					slog.Int("upstream_status", upstreamResp.StatusCode),
					slog.String("content_type", ctSafe),
					slog.Int("body_bytes", len(respBody)))
				// The operator's headers still go through, Retry-After among them.
				// An edge rate limiter (Cloudflare, nginx limit_req) answers 429/503
				// with an HTML page, which lands here — dropping its hint would make
				// the client retry blind.
				//
				// Deliberately NOT claiming which layer answered. The proxy cannot
				// tell an operator's CDN from the node's own mux — Go's ServeMux
				// answers an unregistered route with a text/plain "404 page not
				// found", so asserting "the front door answered, not its node" would
				// be a positive falsehood on exactly that case.
				//
				// No error.code, on purpose: a code-less 5xx is how
				// transient.Classify recognizes out-of-tree infrastructure as
				// retryable, and inventing one would flip a recoverable gateway blip
				// into a terminal refusal for any caller that classifies our response.
				msg := fmt.Sprintf("operator returned HTTP %d with a body this proxy could not parse as an OpenAI error (content-type %q)",
					upstreamResp.StatusCode, ctSafe)
				em.fail(&Error{Kind: KindInterrupted, Message: msg, RetryAfter: NodeRetryAfter(upstreamResp.Header), Err: &NodeReply{
					Status:      upstreamResp.StatusCode,
					Header:      nodeHeader(upstreamResp.Header),
					Body:        openAIErrorBody("server_error", "", msg),
					ContentType: "application/json",
				}})
				return nil
			}
			s.log.Warn("operator returned pre-envelope error",
				opAttr(op), relayAttr(hop),
				slog.Int("upstream_status", upstreamResp.StatusCode),
				slog.String("error", msg))
			// Paid, and the node refused admission: its own code and body go
			// back to the caller (ticket_required, ticket_invalid, ...). Even
			// here no node-set X-Zs-* header reaches the client, since a hostile
			// node could stuff arbitrary values into them.
			em.fail(&Error{Kind: KindInterrupted, Code: openAIErrorCode(respBody), Message: msg, RetryAfter: NodeRetryAfter(upstreamResp.Header), Err: &NodeReply{
				Status: upstreamResp.StatusCode,
				Header: nodeHeader(upstreamResp.Header),
				Body:   respBody,
			}})
			return nil
		}

		// Response key was set — body must be sealed.
		if !strings.HasPrefix(ct, wire.EncryptedContentType) {
			s.log.Warn("operator set response key but returned non-envelope content-type — protocol violation",
				opAttr(op),
				relayAttr(hop),
				slog.String("content_type", ct))
			return &unopenedReply{
				direct: newError("operator_inconsistent_response", "operator returned a response key but did not seal the body"),
				err:    errors.New("a response key on a body that is not sealed"),
			}
		}
		unopened := func(err error) error {
			return &unopenedReply{direct: newError("response_handler", "operator response could not be processed"), err: err}
		}

		t0 := time.Now()
		responseKey, err := wire.UnwrapResponseKey(wrappedKey, ephemeral)
		timer.RecordDecrypt(time.Since(t0))
		if err != nil {
			return unopened(fmt.Errorf("unwrap response key: %w", err))
		}
		// The opener keeps its own copy in the AEAD.
		defer clear(responseKey[:])

		if err := verifyCommitK(ticket, responseKey); err != nil {
			return err
		}

		// One opener for the whole response: it names the (txID, ticketID)
		// binding once, so the body and the two sealed headers below cannot
		// disagree about what they were sealed under.
		opener, err := wire.NewResponseOpener(responseKey, txID, ticket.TicketID)
		if err != nil {
			return fmt.Errorf("build response opener: %w", err)
		}

		t1 := time.Now()
		plaintext, err := opener.OpenBody(respBody)
		timer.RecordDecrypt(time.Since(t1))
		if err != nil {
			return unopened(fmt.Errorf("decrypt body: %w", err))
		}

		// Surface an operator/upstream error body (default-on WARN). Sealed
		// post-admit errors (provider rejections, etc.) arrive here decrypted;
		// logging the error envelope keeps a failed request diagnosable on the
		// payer's own process without -debug-bodies. Not completion content.
		if msg, ok := responseErrorMessage(plaintext); ok {
			s.log.Warn("operator returned error",
				opAttr(op), relayAttr(hop),
				slog.String("ticket_id", ticket.TicketID),
				slog.String("error", msg))
		}

		// Receipt verification. The node attaches a signed UsageReceipt
		// on every admitted response; absence of the header (e.g. node
		// on an older version) is logged but not fatal. Presence +
		// verification failure is evidence of operator misbehaviour
		// and (step 8) drives escrow.protest.
		receiptHdr := openSealedResponseMeta(s, upstreamResp.Header.Get(wire.ReceiptHeader), opener, ticket, wire.SealedHeaderReceipt, op, hop)
		settleGroupHdr := openSealedResponseMeta(s, upstreamResp.Header.Get(wire.SettleGroupHeader), opener, ticket, wire.SealedHeaderSettleGroup, op, hop)
		receipt, submitSettle, violation := s.verifyNonStreamReceipt(ctx, receiptHdr, settleGroupHdr, endpoint, model, ticket, op, handle, plaintext, hop)
		// The escrow submit is launched asynchronously so the handler never
		// blocks the client's response on an algod round-trip. The price is the
		// fee headers below: they cannot include the payer's settle fee, which is
		// known only once the submit returns. On the atomic path that fee is 0 by
		// construction (the settle-group verifier refuses a non-zero payer fee);
		// only the standalone-ack fallback pays one, and the submit logs it.
		defer s.submitAfterResponse(ticket.TicketID, submitSettle)
		const settleFees = 0

		// Record tool-call ids for affinity. Harmless if the response has
		// none (most don't).
		if s.toolAffinity != nil {
			if ids := ExtractResponseToolCallIDs(plaintext); len(ids) > 0 {
				s.toolAffinity.Record(op.ID, op.NodeID, ids)
			}
		}
		// Record response_id for /v1/responses session pinning. The
		// next turn carrying previous_response_id will route back to
		// this same node (strict, regardless of affinity_policy — see
		// resolveResponseIDPin for why).
		if s.responseAffinity != nil && endpoint == endpointResponses {
			if id := ExtractResponseID(plaintext); id != "" {
				s.responseAffinity.Record(op.ID, op.NodeID, []string{id})
			}
		}

		// -debug-bodies escape hatch: dump the decrypted response we're about
		// to return (symmetric with the request dump in runSealed). No-op
		// unless the flag is on. See debug.go.
		s.debugDumpResponseBody(endpoint, op.ID, ticket.TicketID, plaintext)

		// SPEC §5.2 step 4: the emitter passes none of the node's X-Zs-*
		// headers on — not just the response key and receipt, but
		// X-Zs-Settle-Group and anything a future node adds. Usage is the
		// proxy's own report of the receipt: the verified charge, or the
		// check it failed.
		var usage *usageReport
		if receipt != nil {
			// Payer-facing fee breakdown from the proxy payer's cached
			// protocolFeeBps (background-refreshed via a direct global read —
			// never blocks this path). ok==false degrades to no breakdown.
			feeBps, haveFee := s.feeRateNow()
			usage = &usageReport{receipt: receipt, ticket: ticket, op: op, openFees: openFees, settleFees: settleFees,
				usdRate: usdRate, unit: s.deployment.FeeUnit(), feeBps: feeBps, haveFee: haveFee, check: receiptCheck{violation: violation}}
		}
		em.reply(upstreamResp.StatusCode, upstreamResp.Header, plaintext, usage)
		return nil
	}
}

// feeRateCapable is the optional wallet capability for reading the live
// protocol-fee rate. *Wallet implements it; test fakes that don't simply
// make the breakdown unavailable (haveFee == false), preserving the prior
// behavior.
type feeRateCapable interface {
	ProtocolFeeBps(ctx context.Context) (feeBps uint64, err error)
}

// The production wallet must satisfy feeRateCapable. feeRateNow reaches it via a
// runtime type assertion (so test fakes can opt out), so without this static
// check a rename on either side would silently drop the payer-facing fee
// breakdown from every response instead of failing the build.
var _ feeRateCapable = (*Wallet)(nil)

const (
	// feeRateCacheTTL is how long a fetched fee rate is served before a
	// background refresh is kicked. The rate is the proxy payer's own and only
	// moves on a HAY-balance / oracle / fee change, so a coarse TTL is fine.
	feeRateCacheTTL = 60 * time.Second
	// feeRateRefreshTimeout bounds the background read so a wedged algod
	// can't leak a stuck refresh goroutine.
	feeRateRefreshTimeout = 5 * time.Second
)

// feeRateCache holds the proxy payer's live protocol-fee rate (feeBps) for the
// payer-facing breakdown, read straight from the contract's protocolFeeBps
// global. The HAY fee discount is retired, so there is no discount term to
// cache; the proxy pays from one address, so one value serves every request.
// Reads NEVER block on a chain call: a stale/cold cache returns what it has
// (haveFee == false until the first refresh lands) and kicks an async refresh,
// so the response path is never gated on the global read.
type feeRateCache struct {
	mu         sync.Mutex
	feeBps     uint64
	ok         bool
	fetchedAt  time.Time
	refreshing bool
}

// get returns the cached rate and triggers a single background refresh when the
// value is cold or older than feeRateCacheTTL.
func (c *feeRateCache) get(fetch func(context.Context) (uint64, error)) (feeBps uint64, ok bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	stale := !c.ok || time.Since(c.fetchedAt) > feeRateCacheTTL
	if stale && !c.refreshing {
		c.refreshing = true
		go c.refresh(fetch)
	}
	return c.feeBps, c.ok
}

func (c *feeRateCache) refresh(fetch func(context.Context) (uint64, error)) {
	// Runs in a background goroutine for a cosmetic breakdown — a panic here
	// (or in fetch) must neither crash the proxy nor wedge refreshing. The
	// deferred reset always clears the flag so a future read can retry.
	defer func() {
		_ = recover()
		c.mu.Lock()
		c.refreshing = false
		c.mu.Unlock()
	}()
	ctx, cancel := context.WithTimeout(context.Background(), feeRateRefreshTimeout)
	defer cancel()
	feeBps, err := fetch(ctx)
	if err != nil {
		return
	}
	c.mu.Lock()
	c.feeBps, c.ok, c.fetchedAt = feeBps, true, time.Now()
	c.mu.Unlock()
}

// feeRateNow returns the proxy payer's cached effective fee rate for the
// payer-facing breakdown, kicking an async refresh when stale. ok == false (no
// breakdown) when the wallet can't read the rate or the cache hasn't warmed yet.
func (s *Client) feeRateNow() (feeBps uint64, ok bool) {
	w, capable := s.wallet.(feeRateCapable)
	if !capable {
		return 0, false
	}
	return s.feeRate.get(w.ProtocolFeeBps)
}

// warmFeeRate starts the first protocol-fee read from New, so the catalog is
// priced before anyone asks for it.
//
// A cold read returns ok == false AND starts the refresh, so whoever triggers
// the warm is the one request that misses it — and under modelEntryFor a fee
// that isn't known publishes NO price at all. The client that pays for that is
// structurally the worst one: an OpenAI-compatible client fetches /v1/models
// once, at connect time, and caches what it gets for its own TTL. So the very
// first client to connect after a restart caches a price-less catalog and shows
// no cost for minutes, on a proxy whose pricing was correct the entire time.
// Hermes Agent does exactly this.
//
// It does NOT block, and the window is narrowed rather than closed: a client
// connecting inside the refresh RTT still reads a cold cache. The narrowing is
// that the read is issued when the payer starts rather than when a tool first
// connects, and an operator starts the proxy seconds to minutes before pointing
// anything at it. It could start as soon as the wallet is built, before the
// boot discovery, but the read lands in well under that discovery's time, so
// starting it from the finished Client costs nothing.
//
// Blocking here instead would put a chain read on the startup path, which
// feeRateCache exists to avoid. A failed warm degrades to exactly the old
// behavior, since a later get() retries.
//
// Two consequences of reusing the request path's cache, both deliberate:
//
//   - The refresh goroutine runs on context.Background() with its own 5s cap,
//     so it is NOT bound to New's context and Close does not join it. Bounded
//     and detached by design; the alternative is a cancellation seam on a
//     cache every request also uses.
//   - A failed warm is SILENT (refresh drops the error and recovers panics).
//     The symptom an operator sees is a permanently price-less /v1/models
//     rather than a log line, so treat "no pricing in the catalog" as a chain
//     reachability symptom, not a pricing bug.
func (s *Client) warmFeeRate() {
	_, _ = s.feeRateNow()
}

// verifyReservePrice runs the payer-side price checks (C1–C5, shared golden-
// vectored pricing.VerifyTicketPrice) against a just-reserved ticket before the
// proxy opens escrow against it. Returns the first violation, or nil to accept.
//
// It reads the advertised rates the node published for this model (per-model
// input/output/cache-read on op.ModelCapacities, operator-level min-charge on op)
// and the on-chain protocol fee. A missing reference loosens only the checks
// that need it (SPEC § 3a "Fail-open"), so an honest send is never blocked by
// cold catalog/fee state and a node can't switch the whole gate off:
//   - the fee cache hasn't warmed yet: max_price is recomputed at
//     pricing.ProtocolFeeBpsMax and checked as at most that;
//   - the reserve carries an image-tool budget, an additive per-image microUSDC
//     amount folded into max_price that the ticket doesn't carry: it is bounded
//     from the advertised per-image caps (pricing.ImageToolHeadroom) and
//     max_price is checked as at most the result;
//   - the headroom overflows: max_price is skipped;
//   - the operator published no capacity entry for this model (catalog miss):
//     only cache_read_discount runs. Without advertised rates a zero
//     ModelCapacity would read as "free" and false-reject any priced ticket,
//     and without the model's tool rates max_price can't be reproduced;
//   - the model prices per-call tools (SPEC.md "Per-call tool pricing"): the
//     node folds a per-call tool-fee headroom into max_price. Unlike the image
//     budget this IS reproduced (not skipped) — pricing.ToolFeeReserveMicroUSDC
//     recomputes the identical headroom from the advertised rates and passes it
//     as the additive term to VerifyTicketPrice, so the exact max_price recompute
//     still reconciles AND the advertised-rate / min-charge / cache-read bounds
//     still run. Skipping instead would leave a hole where a signed token rate
//     above the advertised one goes unchecked, triggerable by advertising a
//     single free tool rate.
//
// Dedicated image / character / seconds tickets are skipped inside
// VerifyTicketPrice itself (priced by imageprice/videoprice, not per token).
func (s *Client) verifyReservePrice(op Operator, req ticket.ReserveRequest, t *ticket.Ticket) *pricing.Violation {
	return reservePriceViolation(op, req, t, s.feeRateNow)
}

// reservePriceViolation is verifyReservePrice with the fee read injected, so
// testdata/reserve_price_vectors.json can pin it for the TypeScript SDK. The
// fee is read only when max_price can otherwise be bounded.
func reservePriceViolation(op Operator, req ticket.ReserveRequest, t *ticket.Ticket, fee func() (uint64, bool)) *pricing.Violation {
	mc, mcOK := op.ModelCapacities[req.Model]
	if !mcOK {
		return pricing.VerifyUnadvertised(*t)
	}
	pol := pricing.DefaultPolicy()
	// Reproduce the per-call tool-fee headroom the node folds into max_price so the
	// max_price recompute reconciles and the advertised-rate / min-charge /
	// cache-read bounds keep running. 0 for a model that prices no tools (or only
	// free 0-rate ones), leaving verification byte-identical to before. The zs_
	// term uses the operator-advertised max_tool_iterations and the input term uses
	// the TICKET's input rate — the same inputs the node reserved with.
	maxIters := op.MaxToolIters
	if maxIters < 0 {
		maxIters = 0
	}
	toolReserve, terr := pricing.ToolFeeReserveMicroUSDC(
		uint64(maxIters),
		mc.MaxZsToolRateMicroUSDC(),
		mc.VendorToolCallCap,
		mc.MaxVendorToolRateMicroUSDC(),
		mc.VendorToolTokensPerCall,
		t.InputRate,
	)
	// The image-tool budget's headroom isn't on the ticket, so it is bounded
	// from the advertised per-image caps and max_price is checked as at most
	// the result.
	genHeadroom, gerr := pricing.ImageToolHeadroom(req.ImageToolBudget, mc.ImageToolRateMicroUSDC, pol)
	editHeadroom, eerr := pricing.ImageToolHeadroom(req.ImageEditToolBudget, mc.ImageEditToolRateMicroUSDC, pol)
	extra, sumOK := addU64(toolReserve, genHeadroom, editHeadroom)
	var feeBps uint64
	switch {
	case terr != nil || gerr != nil || eerr != nil || !sumOK:
		// Headroom overflow (absurd operator config): the ceiling can't be
		// bounded, but the advertised rates still bound the signed ones.
		pol.SkipMaxPrice = true
	default:
		if req.ImageToolBudget > 0 || req.ImageEditToolBudget > 0 {
			pol.MaxPriceAtMost = true
		}
		if f, ok := fee(); ok {
			feeBps = f
		} else {
			// The fee isn't read yet: the contract's cap bounds every fee
			// the ticket could have been priced at.
			feeBps = pricing.ProtocolFeeBpsMax
			pol.MaxPriceAtMost = true
		}
	}
	adv := pricing.Advertised{
		InputUsdPer1M:         mc.InputUSDPer1M,
		OutputUsdPer1M:        mc.OutputUSDPer1M,
		CacheReadRateUsdPer1M: mc.CacheReadUSDPer1M,
		MinChargeOutputTokens: op.MinChargeOutputTokens,
		MinChargeMicroUSDC:    op.MinChargeMicroUSDC,
		// long_context (surcharge) tier. VerifyTicketPrice resolves the tier from
		// the ticket's OWN signed input_count (pricing.IsLongContext) and bounds the
		// signed rates against the tier-appropriate advertised rate. Feeding it
		// through also closes a real false-reject: without the tier, any future >2x
		// surcharge trips rate_bound (xAI's exact-2x passes the <= bound only by
		// coincidence). The per-operator values on mc are the authority — the
		// cross-operator aggregate is display-only and never reaches here.
		LongContextThresholdTokens:       mc.LongContextThresholdTokens,
		LongContextInputUsdPer1M:         mc.LongContextInputUSDPer1M,
		LongContextOutputUsdPer1M:        mc.LongContextOutputUSDPer1M,
		LongContextCacheReadRateUsdPer1M: mc.LongContextCacheReadUSDPer1M,
	}
	return pricing.VerifyTicketPrice(*t, adv, feeBps, req.InputCount, extra, pol)
}

// openFailure is the error a failed Wallet.Open ends the request with, most
// specific first.
func (s *Client) openFailure(err error) *Error {
	// Prepaid MBR pool can't be funded: the payer holds USDC but is short on
	// ALGO to grow the ticket-MBR pool (and has no free slot to serve on).
	// This is specifically an ALGO shortfall, NOT a USDC/"unfunded wallet"
	// problem — surface the sentinel's precise µALGO breakdown and say
	// "ALGO", so the owner doesn't go looking at USDC. Distinct code from
	// wallet_unfunded (which reads as the USDC/onboarding case) and from the
	// transient 429 mbr_pool_exhausted. Checked before isUnderfundedOpenError
	// so the actionable detail isn't swallowed by the generic branch.
	// ErrDepositBelowTarget lands here too: a partial deposit (some slots,
	// or the quota term alone) that left the pool short of the working set
	// AND with no free slot to serve on is the same actionable condition —
	// the wallet needs more ALGO — and its message names the remaining
	// shortfall the same way.
	//
	// Checked before exhaustion: Wallet.Open wraps the pool revert with the
	// top-up that failed, and that revert alone reads as exhaustion.
	if errors.Is(err, ErrDepositUnaffordable) || errors.Is(err, ErrDepositBelowTarget) {
		// A Solana rent pool's shortfall wraps these sentinels, and its coin
		// and pool are SOL and ticket rent.
		coin, pool := "ALGO", "prepaid ticket-MBR pool"
		if s.deployment.Rail == ticket.RailSolana {
			coin, pool = "SOL", "prepaid ticket rent pool"
		}
		return newError("mbr_pool_underfunded",
			fmt.Sprintf("zerosignal wallet %s needs more %s (not USDC) to fund the %s on %s — %v. "+
				"To fix it, %s.", s.wallet.PayerAddr(), coin, pool, s.networkName(), err, s.remedies().Fund))
	}
	// Pool exhaustion (vs a balance shortfall): the wallet HOLDS the ALGO,
	// but every prepaid-pool slot is reserved by an in-flight ticket, so
	// open() reverted 'insufficient MBR deposit'. That's a transient
	// concurrency cap, not an unfunded wallet — surface a 429 that points
	// at the knob rather than a misleading "fund me" 402 or an opaque 502.
	// Self-heals as in-flight tickets settle, so a retry-after nudge is
	// honest.
	if isPoolExhaustedOpenError(err) {
		return s.poolExhaustedError()
	}
	// "Always up, tells you what it needs": an open that fails because the
	// payer can't cover ALGO fees / locked USDC (or isn't USDC-opted-in)
	// surfaces an actionable 402 with the deposit address, not a generic 502.
	// The daemon binds unfunded (the escrow-config read simulates from the
	// fee sink), so this is the path an unfunded wallet hits per request.
	if isUnderfundedOpenError(err) {
		return newError("wallet_unfunded",
			fmt.Sprintf("zerosignal wallet %s can't pay for this request on %s. To fix it, %s.",
				s.wallet.PayerAddr(), s.networkName(), s.remedies().Fund))
	}
	return newError("wallet_open", "payment group could not be submitted")
}

// poolExhaustedError is the payer's open refused for want of a free
// prepaid-pool slot, whichever side submitted it.
func (s *Client) poolExhaustedError() *Error {
	e := newError("mbr_pool_exhausted",
		fmt.Sprintf("zerosignal wallet %s has all concurrent ticket slots in use by in-flight requests on %s — "+
			"retry once in-flight requests settle, or to allow more at once, %s.",
			s.wallet.PayerAddr(), s.networkName(), s.remedies().RaiseSlots))
	e.RetryAfter = 2 * time.Second
	return e
}

// prepareDeposit opts the payer into the prepaid pool before the first
// reserve, so a node that requires the opt-in doesn't refuse a new payer. It
// reports false when the request has ended. Only a funds failure ends it, and
// it then outranks whatever the reserve loop would have answered (busy, no
// relay, a size refusal): the open would fail the same way, after a node had
// held a slot for the ticket. Any other failure, such as a chain read, is
// logged and the request goes on, since Open checks the pool again and a node
// that doesn't require the opt-in may still serve.
func (s *Client) prepareDeposit(ctx context.Context, em emitter, endpoint string) bool {
	p, ok := s.wallet.(DepositPreparer)
	if !ok {
		return true
	}
	err := p.PrepareDeposit(ctx)
	// A cancelled request ends in the reserve loop, which reads ctx. Checked
	// first: a read cut off by the cancellation can surface as a shortfall.
	if err == nil || ctx.Err() != nil {
		return true
	}
	if errors.Is(err, ErrDepositUnaffordable) || errors.Is(err, ErrDepositBelowTarget) || isUnderfundedOpenError(err) {
		s.log.Error("prepaid pool could not be funded before reserve",
			slog.String("endpoint", endpoint),
			slog.Any("err", err))
		em.fail(s.openFailure(err))
		return false
	}
	s.log.Warn("prepaid pool check failed before reserve; continuing",
		slog.String("endpoint", endpoint),
		slog.Any("err", err))
	return true
}

// addU64 sums vs, reporting false when the sum overflows a uint64.
func addU64(vs ...uint64) (uint64, bool) {
	var total uint64
	for _, v := range vs {
		if v > math.MaxUint64-total {
			return 0, false
		}
		total += v
	}
	return total, true
}

// verifyNonStreamReceipt decodes + verifies the X-Zs-Receipt
// header attached by the node. Absence of the header is logged at
// debug and tolerated; a present-but-invalid receipt is logged at
// warn and drives escrow.protest.
//
// Returns the parsed receipt plus the escrow submit (AckSettle or
// Protest) its verdict calls for, which the caller runs only after the
// client has its response. Receipt is nil when the header was absent or
// malformed — receipt-shape problems are recorded evidence, not a reason
// to withhold the already-decrypted response. submit is nil when there is
// nothing to put on chain.
func (s *Client) verifyNonStreamReceipt(ctx context.Context, headerVal, settleGroupHeaderVal, endpoint, model string, tkt *ticket.Ticket, op Operator, handle settlementHandle, plaintext []byte, hop *RelayHop) (*ticket.UsageReceipt, settleSubmit, string) {
	if headerVal == "" {
		s.log.Debug("no receipt header on zs response; tolerating",
			opAttr(op),
			relayAttr(hop),
			slog.String("ticket_id", tkt.TicketID))
		return nil, nil, ""
	}
	receipt, err := ticket.DecodeReceiptHeader(headerVal)
	if err != nil {
		s.log.Warn("receipt header malformed",
			opAttr(op),
			relayAttr(hop),
			slog.String("ticket_id", tkt.TicketID),
			slog.Any("err", err))
		return nil, nil, ""
	}
	settleGroup := checkSettleGroupHeader(s, settleGroupHeaderVal, op, tkt, hop)
	// Only the violation is known before the reply: the submit runs after it.
	submit, check := s.checkReceipt(ctx, endpoint, model, tkt, op, handle, &receipt, wire.BodyHashOfBody(plaintext), settleGroup, hop)
	return &receipt, submit, check.violation
}

// submitAfterResponse runs an escrow submit in the background, so the
// handler can return and the client receives its complete response
// without waiting on algod. WaitSettles lets shutdown drain these.
//
// The goroutine recovers its own panics: it is outside the HTTP
// middleware's recover, and a crash here would take down the payer's
// whole proxy, including the in-memory refund watchdog.
func (s *Client) submitAfterResponse(ticketID string, submit settleSubmit) {
	if submit == nil {
		return
	}
	s.settlesInFlight.Store(ticketID, struct{}{})
	s.settles.Go(func() {
		defer s.settlesInFlight.Delete(ticketID)
		defer func() {
			if r := recover(); r != nil {
				s.log.Error("escrow settle submit panicked",
					slog.String("ticket_id", ticketID),
					slog.Any("panic", r))
			}
		}()
		submit()
	})
}

// SettleOutcome is where a submitted settle transaction stands.
type SettleOutcome int

const (
	SettlePending SettleOutcome = iota
	SettleLanded
	SettleDropped
)

// settleOutcomeOf reads algod's pending-pool answer for a transaction. The
// ticket's box being absent is not an answer: an open submitted without
// waiting for confirmation has no box yet either.
func settleOutcomeOf(info models.PendingTransactionInfoResponse) SettleOutcome {
	switch {
	case info.ConfirmedRound > 0:
		return SettleLanded
	case info.PoolError != "":
		return SettleDropped
	default:
		return SettlePending
	}
}

// settleWatcher is a settlementHandle that can look up a submitted settle.
type settleWatcher interface {
	settleOutcome(ctx context.Context, txid string) (SettleOutcome, error)
	// settleWatch is how long confirmSettled watches the settle, and whether
	// it looks the settle up by its ticket, needing no txid.
	settleWatch() (timeout time.Duration, byTicket bool)
}

// The real handle must stay a watcher: confirmSettled finds it by type
// assertion, so a drifted signature would turn the watch off silently.
var _ settleWatcher = (*OpenHandle)(nil)

func (h *OpenHandle) settleOutcome(ctx context.Context, txid string) (SettleOutcome, error) {
	if h.solana != nil {
		return h.solanaSettleOutcome(ctx)
	}
	if h.wallet == nil || h.wallet.chain == nil {
		return SettlePending, errors.New("zs: handle has no escrow chain")
	}
	return h.wallet.chain.SettleOutcome(ctx, txid)
}

func (h *OpenHandle) settleWatch() (time.Duration, bool) {
	if h.solana != nil {
		// Without the slot-aware read no absence can be trusted, so there is
		// nothing to watch for: the row stays with the reconciler.
		return solanaSettleConfirmTimeout, h.solana.slotReads()
	}
	return settleConfirmTimeout, false
}

// How long confirmSettled watches a settle, and how often it looks. Algorand
// confirms in a few seconds. A Solana node's settle can take a blockhash's
// life to land, so its watch has the watchdog's budget. Vars so a test can
// shorten them.
var (
	settleConfirmTimeout       = 20 * time.Second
	solanaSettleConfirmTimeout = solanaEndingTimeout
	settleConfirmPoll          = time.Second
)

// confirmingSuffix marks a settlesInFlight key as a confirmation, not a
// submit, for WaitSettles' report.
const confirmingSuffix = " (confirming)"

// confirmSettled watches, in the background WaitSettles drains, for the
// atomic settle txid just submitted for ticketID to be confirmed, then
// deletes the ticket's journal row. On Solana the node builds and sends its
// settle, so there is no txid and the watch reads the ticket instead. A
// settle dropped from the pool, one not confirmed by the deadline, or one
// whose lookups keep failing keeps its row for the reconciler, which
// re-settles or refunds it. Close ends the watch.
func (s *Client) confirmSettled(ticketID, txid string, handle settlementHandle) {
	sw, ok := handle.(settleWatcher)
	if !ok || s.journal == nil {
		return
	}
	timeout, byTicket := sw.settleWatch()
	if txid == "" && !byTicket {
		return
	}
	life := s.life
	if life == nil {
		life = context.Background()
	}
	key := ticketID + confirmingSuffix
	s.settlesInFlight.Store(key, struct{}{})
	s.settles.Go(func() {
		defer s.settlesInFlight.Delete(key)
		defer func() {
			if r := recover(); r != nil {
				s.log.Error("escrow settle confirmation panicked",
					slog.String("ticket_id", ticketID), slog.Any("panic", r))
			}
		}()
		ctx, cancel := context.WithTimeout(life, timeout)
		defer cancel()
		var lastErr error
		for {
			out, err := sw.settleOutcome(ctx, txid)
			switch {
			case err != nil:
				lastErr = err
			case out == SettleLanded:
				dctx, dcancel := context.WithTimeout(context.Background(), journalTimeout)
				defer dcancel()
				if err := s.journal.Delete(dctx, ticketID); err != nil {
					s.log.Warn("ticket journal delete failed", slog.String("ticket_id", ticketID), slog.Any("err", err))
				}
				s.log.Debug("ack-settle confirmed", slog.String("ticket_id", ticketID), slog.String("txid", txid))
				return
			case out == SettleDropped:
				s.log.Info("ack-settle dropped from the pool; the ticket reconciler finishes it",
					slog.String("ticket_id", ticketID), slog.String("txid", txid))
				return
			}
			select {
			case <-ctx.Done():
				s.log.Info("ack-settle not confirmed in time; the ticket reconciler finishes it",
					slog.String("ticket_id", ticketID), slog.String("txid", txid), slog.Any("last_err", lastErr))
				return
			case <-time.After(settleConfirmPoll):
			}
		}
	})
}

// drain counts background escrow work so WaitSettles can wait for it. Not a
// sync.WaitGroup: a stream submits its settle on its own goroutine, so work
// can start from none while WaitSettles is already waiting, which a
// WaitGroup forbids.
type drain struct {
	mu   sync.Mutex
	n    int
	idle chan struct{} // closed when n falls back to 0
}

func (d *drain) Go(f func()) {
	d.mu.Lock()
	if d.n == 0 {
		d.idle = make(chan struct{})
	}
	d.n++
	d.mu.Unlock()
	go func() {
		defer func() {
			d.mu.Lock()
			if d.n--; d.n == 0 {
				close(d.idle)
			}
			d.mu.Unlock()
		}()
		f()
	}()
}

// done is closed once no work is running.
func (d *drain) done() <-chan struct{} {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.n == 0 {
		c := make(chan struct{})
		close(c)
		return c
	}
	return d.idle
}

// WaitSettles blocks until no background escrow work is running, or ctx is
// done: the submits made after a whole reply, and the watches on atomic
// settles until each is seen to land, is dropped, or times out. Work that
// starts once it has seen none running is not waited for. Call it after the
// HTTP server has stopped accepting requests and before Close. On timeout
// the error names the tickets still being submitted, since a submit that
// dies with the process is not recovered in-process (the refund watchdog is
// in-memory too), apart from settles submitted but not yet seen to land,
// whose journal rows stay for the reconciler.
func (s *Client) WaitSettles(ctx context.Context) error {
	select {
	case <-s.settles.done():
		return nil
	case <-ctx.Done():
		var submitting, confirming []string
		s.settlesInFlight.Range(func(k, _ any) bool {
			if id, ok := strings.CutSuffix(k.(string), confirmingSuffix); ok {
				confirming = append(confirming, id)
			} else {
				submitting = append(submitting, k.(string))
			}
			return true
		})
		slices.Sort(submitting)
		slices.Sort(confirming)
		var detail string
		if len(submitting) > 0 {
			detail += "; tickets still settling: " + strings.Join(submitting, ", ")
		}
		if len(confirming) > 0 {
			detail += "; settles submitted but not yet seen to land, left journaled: " + strings.Join(confirming, ", ")
		}
		return fmt.Errorf("%w%s", ctx.Err(), detail)
	}
}

// openSealedResponseMeta unseals one piece of post-response metadata — the
// X-Zs-Receipt / X-Zs-Settle-Group header value, or the `zs-settle-group` SSE
// frame — under K_response. Both are sealed because both are payer-linkable
// (the settle group names the payer address; the receipt carries ticket_id,
// which resolves to TicketRecord.payer on chain), and a relay forwards this
// response verbatim. Returns "" for an absent value, and logs + returns "" on
// a failed open so the caller degrades exactly as it does for an absent one.
//
// It goes through ResponseOpener.OpenHeader, which by construction does NOT
// advance the frame counter — the streaming caller passes the same opener it
// reads content frames with, so the `zs-settle-group` frame consuming no frame
// index is a property of the method rather than a rule the read loop has to
// remember.
func openSealedResponseMeta(s *Client, sealedVal string, opener *wire.ResponseOpener, tkt *ticket.Ticket, name string, op Operator, hop *RelayHop) string {
	if sealedVal == "" {
		return ""
	}
	plaintext, err := opener.OpenHeader(sealedVal, name)
	if err != nil {
		s.log.Warn("sealed response metadata failed to open",
			opAttr(op),
			relayAttr(hop),
			slog.String("metadata", name),
			slog.String("ticket_id", tkt.TicketID),
			slog.Any("err", err))
		return ""
	}
	return string(plaintext)
}

// checkSettleGroupHeader passes on the optional X-Zs-Settle-Group header
// when it decodes, and "" when it is absent or doesn't. Absence is normal
// (older nodes; soft-failure on the node side); presence-but-malformed is
// logged at warn so an operator emitting bad bytes is observable, but the
// proxy still falls back to the standalone-ack path. The wallet decodes it
// again to use it; checking here keeps a malformed group from being counted
// as an atomic settle.
func checkSettleGroupHeader(s *Client, headerVal string, op Operator, tkt *ticket.Ticket, hop *RelayHop) string {
	if headerVal == "" {
		return ""
	}
	if err := checkSettleSlot(s.deployment.Rail, headerVal); err != nil {
		s.log.Warn("settle-group header malformed; falling back to standalone ack",
			opAttr(op),
			relayAttr(hop),
			slog.String("ticket_id", tkt.TicketID),
			slog.Any("err", err))
		return ""
	}
	return headerVal
}

// runReceiptChecks dispatches to the shared verifier and drives the
// on-chain follow-up via the open handle:
//
//   - Happy path → OpenHandle.AckSettle(receipt). If an operator-side
//     settle claim has already posted and matches, this finalizes and
//     disburses. If the operator hasn't posted yet, this records the
//     payer's pending claim and the operator's subsequent call
//     finalizes. A claim that takes more than the receipt is acked
//     anyway, which freezes the ticket, and its node is barred; one that
//     contradicts the receipt but takes no more is not acked.
//   - ReceiptViolationBodyHash → OpenHandle.Protest(receipt). The
//     protest carries the node's signed receipt and no reply content:
//     the chain is public, and no excerpt could prove the mismatch
//     anyway, since only the whole reply hashes to body_hash. A refused
//     protest over an operator claim that takes more than the receipt
//     falls back to the receipt's settle, which freezes the ticket too.
//   - ReceiptViolationSig / ReceiptViolationAmount → log only; the
//     contract refuses these on-chain, so re-submitting would just
//     waste fees. A receipt naming another ticket is a Sig violation:
//     where Algorand's protest would take it, it freezes this ticket on
//     evidence about another. Its signature verified, though, so unlike
//     the rest of the class it bars the node. Dispute evidence is still
//     retained via logs.
//
// The handle is received via the settlementHandle interface (satisfied
// by *OpenHandle in production and by test fakes); this keeps
// runReceiptChecks testable without spinning up real algod or
// escrow clients.
func (s *Client) runReceiptChecks(
	ctx context.Context,
	endpoint, model string,
	ticket *ticket.Ticket,
	op Operator,
	handle settlementHandle,
	receipt *ticket.UsageReceipt,
	computed [32]byte,
	settleGroup string,
	hop *RelayHop,
) receiptCheck {
	submit, check := s.checkReceipt(ctx, endpoint, model, ticket, op, handle, receipt, computed, settleGroup, hop)
	if submit != nil {
		_, _ = submit()
	}
	return *check
}

// settleSubmit is the on-chain half of receipt handling (AckSettle or
// Protest). Its Settlement's fee is what the payer paid, 0 when none was.
type settleSubmit func() (Settlement, error)

// receiptCheck is how a receipt fared and, once its submit has run, what the
// submit did.
type receiptCheck struct {
	// violation names the failed check; empty when the receipt verified.
	violation string
	settled   Settlement
	// excluded is set when the node was barred on its own signed word, and
	// exclusion names how.
	excluded  bool
	exclusion string
}

// The NodeExcluded reasons a receipt check reports.
const (
	// exclusionSettleGroup: the node's settle group failed verification.
	exclusionSettleGroup = "settle_group_rejected"
	// exclusionOverclaim: the node's settle claim on chain takes more than
	// the receipt it signed.
	exclusionOverclaim = "settle_claim_exceeds_receipt"
	// exclusionReceiptForAnotherTicket: the node signed the receipt it handed
	// over for another ticket.
	exclusionReceiptForAnotherTicket = "receipt_names_other_ticket"
)

// receiptExclusion is the NodeExcluded reason VerifyReceipt's refusal alone
// bars the node for, or "" when it bars none. Apart from checkReceipt so the
// receipt vectors pin the same classification TS's receiptExclusion makes.
func receiptExclusion(err error) string {
	if errors.Is(err, errReceiptNamesOtherTicket) {
		return exclusionReceiptForAnotherTicket
	}
	return ""
}

// overclaimFreezer is the protest's fallback, which *OpenHandle has and a
// test's handle may not.
type overclaimFreezer interface {
	freezeOverclaim(ctx context.Context, receipt *ticket.UsageReceipt) (txid string, feeMicroalgos uint64, claim ClaimVerdict, err error)
}

// checkReceipt is runReceiptChecks without the submit: it verifies the
// receipt, records the spend outcome, and returns the escrow submit the
// verdict calls for, or nil when there is nothing to submit. The split
// exists for the non-streaming responder, which must not hold the
// client's response for an algod round-trip (up to settleSubmitTimeout),
// so it writes the response first and runs the submit after. The check is
// filled in by the submit when it runs.
func (s *Client) checkReceipt(
	ctx context.Context,
	endpoint, model string,
	ticket *ticket.Ticket,
	op Operator,
	handle settlementHandle,
	receipt *ticket.UsageReceipt,
	computed [32]byte,
	settleGroup string,
	hop *RelayHop,
) (settleSubmit, *receiptCheck) {
	check := &receiptCheck{}
	// Escrow finalization (AckSettle / Protest) must outlive the client
	// request. The receipt frame is processed on the upstream (node→proxy)
	// connection, which stays alive even after the client has disconnected —
	// a JetBrains-style client that cancels or closes the moment it has its
	// content cancels r.Context(), and submitting the settle on that context
	// fails with "algod: SendRawTransaction: context canceled", leaving the
	// on-chain open dangling until the node's settlement watchdog
	// force-finalizes it via settleLapsed (extra on-chain work + delayed
	// payout). Detach from the request lifecycle so the cheap in-band atomic
	// settle still lands; keep a bound (settleSubmitTimeout) so a wedged
	// algod can't leak a goroutine. The bound starts when the submit runs,
	// not when the receipt was checked, so a deferred submit gets its full
	// budget.
	detached := withoutNote(context.WithoutCancel(ctx))
	// The turn's Stream.Wait learns the outcome from slot, including a submit
	// that panics, which would otherwise leave it waiting on its ctx.
	slot := settleSlotFrom(ctx)
	withSettleCtx := func(fn func(settleCtx context.Context) (Settlement, error)) settleSubmit {
		if slot != nil {
			slot.expected = true
		}
		return func() (r Settlement, err error) {
			if slot != nil {
				defer func() {
					if p := recover(); p != nil {
						slot.finish(Settlement{TicketID: ticket.TicketID}, fmt.Errorf("zs: settle submit panicked: %v", p))
						panic(p)
					}
					slot.finish(r, err)
				}()
			}
			settleCtx, cancelSettle := context.WithTimeout(detached, settleSubmitTimeout)
			defer cancelSettle()
			r, err = fn(settleCtx)
			r.TicketID = ticket.TicketID
			check.settled = r
			return r, err
		}
	}

	err := VerifyReceipt(ReceiptCheck{
		Ticket:       ticket,
		Operator:     op,
		Receipt:      receipt,
		ComputedHash: computed,
	})
	if err == nil {
		// Info-level: one line per paying request with the
		// node-authoritative usage + microUSDC charge. This is the
		// primary observability hook the operator reads to watch
		// spend in real time.
		paidAttrs := []slog.Attr{
			slog.String("endpoint", endpoint),
			slog.String("model", model),
			opAttr(op),
			relayAttr(hop),
			slog.String("ticket_id", ticket.TicketID),
			slog.Uint64("actual_input_count", receipt.ActualInputCount),
			slog.Uint64("cached_input_count", receipt.CachedInputCount),
			slog.Uint64("actual_output_count", receipt.ActualOutputCount),
			slog.Uint64("amount_microusdc", receipt.AmountCharged),
		}
		// Inference is denominated in USDC, which is dollar-pegged.
		if usd := float64(receipt.AmountCharged) / 1_000_000; usd > 0 {
			paidAttrs = append(paidAttrs, slog.String("amount_usd", fmt.Sprintf("$%.6f", usd)))
		}
		s.log.LogAttrs(ctx, slog.LevelInfo, "zs request paid", paidAttrs...)
		// Record the actual settled charge (<= MaxPrice) against the daily
		// spend guard and drop the ticket's reserved ceiling — this is what
		// `zs status` reports as spent today. Independent of the on-chain
		// AckSettle below. A free Solana turn has no handle and released its
		// reservation at dispatch, so this records nothing more for it.
		// It stays ahead of journalReceipt: the reconciler reads a journaled
		// receipt as a charge already counted.
		if s.spend != nil {
			recordSpend(s.log, "settle", ticket.TicketID, func() { s.spend.Settle(ticket.TicketID, receipt.AmountCharged) })
		}
		// The signed amount is the only figure the watchdog can hold a later
		// operator claim against, should the ack below not land.
		s.refunds.recordReceipt(ticket.TicketID, RefOf(op), receipt.AmountCharged)
		if handle == nil {
			return nil, check
		}
		s.journalReceipt(handle, receipt)
		return withSettleCtx(func(settleCtx context.Context) (Settlement, error) {
			// A failing ack does not fail the turn: the refund watchdog keeps
			// tracking the ticket, so the escrow is still recovered on chain.
			// Only Wait reports it.
			atomic := settleGroup != ""
			ack, err := handle.AckSettle(settleCtx, receipt, settleGroup)
			txid, fee, groupRejected := ack.TxID, ack.FeeMicroalgos, ack.GroupRejected
			if groupRejected && s.nodeExcluder != nil {
				// The node handed a fraudulent atomic settle group (rekey /
				// ClearState / value mismatch vs its own receipt). Proven
				// misbehaviour — hard-exclude this (operatorId,nodeId) from all
				// further selection this process's lifetime (target AND relay).
				// The payment is unaffected: AckSettle already fell back to the
				// standalone receipt-sourced ack (pendingBy=PAYER, refundInactive-
				// eligible).
				ref := RefOf(op)
				s.nodeExcluder.ExcludeNode(ref)
				check.excluded, check.exclusion = true, exclusionSettleGroup
				s.log.Warn("node excluded: handed a fraudulent settle group",
					slog.String("ticket_id", ticket.TicketID),
					slog.Uint64("operator_id", op.ID),
					slog.Uint64("node_id", op.NodeID))
			}
			switch {
			case ack.Claim == ClaimOverclaims:
				// The node signed the receipt and posted the claim under one
				// registered key, so this is the same self-contradiction the
				// settle-group check bars a node for, whether or not the freeze
				// went out.
				s.excludeOverclaim(check, op)
				attrs := []any{slog.String("ticket_id", ticket.TicketID), opAttr(op), slog.Uint64("receipt_microusdc", receipt.AmountCharged)}
				switch {
				case ack.Frozen:
					s.log.Warn("node excluded: its on-chain settle claim exceeds the receipt it signed; acked with the receipt to freeze the ticket", attrs...)
				case err != nil && ack.PayerSettle:
					s.log.Warn("node excluded: its on-chain settle claim exceeds the receipt it signed; the settle to freeze the ticket failed", append(attrs, slog.Any("err", err))...)
				case err != nil:
					// The node's group failed to submit and no settle followed it.
					s.log.Warn("node excluded: its on-chain settle claim exceeds the receipt it signed; its settle group failed to submit, and no freeze was sent, since the deployed escrow has no resolveFrozen", append(attrs, slog.Any("err", err))...)
				default:
					// Nothing went out, so the turn reports no submit.
					s.log.Warn("node excluded: its on-chain settle claim exceeds the receipt it signed; not freezing it, since the deployed escrow has no resolveFrozen and would lock the escrow for good — the claim lapses at the operator's figure", attrs...)
					return Settlement{}, nil
				}
			case ack.Claim == ClaimContradicts && err == nil:
				s.log.Warn("operator's settle claim contradicts its own receipt but takes no more; not acking, since that would only freeze the payer's escrow — the claim lapses at the operator's figure",
					slog.String("ticket_id", ticket.TicketID),
					opAttr(op),
					slog.Uint64("receipt_microusdc", receipt.AmountCharged))
				return Settlement{}, nil
			}
			// The 2-tx atomic group actually FINALIZED (deleted the ticket box)
			// only when it wasn't rejected. When groupRejected is true, AckSettle
			// refused the group and fell back to the standalone payer-ack — which
			// posts a pendingBy=PAYER claim the refund watchdog must KEEP tracking
			// (refundInactive at the deadline), exactly like the no-settle-group
			// case. So the ticket header being present is not enough; gate the
			// watchdog Resolve on the group having truly finalized. A freeze or
			// the payer's half on an open box is the payer's own settle, sent in
			// the group's place when it failed to submit.
			settledAtomically := atomic && !groupRejected && !ack.PayerSettle
			kind := SettlePayerAck
			if settledAtomically {
				kind = SettleAtomic
			}
			switch {
			case err != nil:
				s.log.Warn("ack-settle failed",
					slog.String("ticket_id", ticket.TicketID),
					slog.Bool("atomic", atomic),
					slog.Bool("group_rejected", groupRejected),
					slog.String("txid", txid),
					slog.Uint64("network_fee", fee),
					slog.Any("err", err))
				// A settle sent and failed names its transaction, and on Solana
				// may have paid its fee.
				return s.settlement(kind, txid, fee), err
			default:
				// Info when the payer paid a fee: the non-streaming usage
				// headers were written before this submit and cannot report it.
				level := slog.LevelDebug
				if fee > 0 {
					level = slog.LevelInfo
				}
				s.log.Log(settleCtx, level, "ack-settle submitted",
					slog.String("ticket_id", ticket.TicketID),
					slog.String("txid", txid),
					slog.Bool("atomic", settledAtomically),
					slog.Uint64("network_fee", fee))
				if settledAtomically {
					// The 2-tx group finalized and deleted the ticket box —
					// nothing left for the refund watchdog to recover. A
					// standalone ack (no group, OR a rejected-then-fallback group)
					// stays tracked on purpose: it records a pending payer claim
					// the operator must still match, and refundInactive is exactly
					// the deadline path when the operator never acks it.
					s.refunds.Resolve(ticket.TicketID)
					s.confirmSettled(ticket.TicketID, txid, handle)
				}
				settled := s.settlement(kind, txid, fee)
				settled.Frozen = ack.Frozen
				return settled, nil
			}
		}), check
	}
	re, ok := AsReceiptError(err)
	if !ok {
		// VerifyReceipt always returns *ReceiptError or nil today, but
		// keep a guard so a future caller passing some other non-nil
		// error doesn't panic on the nil-deref of re.Violation below.
		re = &ReceiptError{Violation: ReceiptOK, Err: err}
	}
	check.violation = re.Violation.String()
	if re.Violation == ReceiptOK {
		check.violation = "unknown"
	}
	s.log.Warn("receipt verification failed",
		slog.String("endpoint", endpoint),
		slog.String("model", model),
		opAttr(op),
		relayAttr(hop),
		slog.String("ticket_id", ticket.TicketID),
		slog.String("violation", re.Violation.String()),
		slog.Any("err", err))
	// The receipt didn't verify, so the reservation didn't legitimately cost
	// anything (settlement is disputed via Protest below, or the escrow
	// refunds/lapses on-chain). Drop the ticket's reserved ceiling without
	// recording any spend.
	if s.spend != nil {
		recordSpend(s.log, "release", ticket.TicketID, func() { s.spend.Release(ticket.TicketID) })
	}
	// The receipt arrived sealed under this turn's response key, which no
	// relay holds, and its signature verified under the node's key, so the
	// node itself handed over a receipt for another ticket: proof of its
	// misbehaviour, as an over-claim is. In every other way it stays a sig
	// violation: neither pinned, journaled nor protested.
	if reason := receiptExclusion(err); reason != "" && s.nodeExcluder != nil {
		s.nodeExcluder.ExcludeNode(RefOf(op))
		check.excluded, check.exclusion = true, reason
		s.log.Warn("node excluded: it signed a receipt for another ticket",
			slog.String("ticket_id", ticket.TicketID),
			opAttr(op),
			slog.String("receipt_ticket_id", receipt.TicketID))
	}
	switch re.Violation {
	case ReceiptViolationAmount, ReceiptViolationBodyHash:
		// Both are found only after the signature verified, so the amount is
		// still one the node signed for this ticket. Named rather than "all
		// but Sig": the ReceiptOK stand-in above has an unknown signature, and
		// a pinned figure set too high would wave every later over-claim
		// through. The
		// journal keeps it for the reconciler, which would otherwise lapse an
		// over-claim the watchdog refused to.
		s.refunds.recordReceipt(ticket.TicketID, RefOf(op), receipt.AmountCharged)
		if handle != nil {
			s.journalSigned(handle, receipt)
		}
	}
	if handle == nil || re.Violation != ReceiptViolationBodyHash {
		return nil, check
	}
	return withSettleCtx(func(settleCtx context.Context) (Settlement, error) {
		txid, fee, perr := handle.Protest(settleCtx, receipt, protestReasonForViolation(re.Violation))
		if perr != nil {
			// txid and fee name a Solana protest that landed and failed, which
			// paid its fee; each return below reports it, as the ack path
			// reports a failed settle's.
			//
			// A turn that outlived expires_at + grace (a long stream, mostly)
			// can no longer freeze the ticket, and no retry changes that. The
			// same deadline bars settle, so no freeze fallback either: the
			// ticket goes to settleLapsed if the operator has a pending claim
			// and to refundInactive if not; the refund watchdog stays armed and
			// drives whichever applies. Logged apart from a submit fault so it
			// doesn't read as one.
			if errors.Is(perr, escrow.ErrProtestAfterDeadline) {
				s.log.Warn("protest window closed; the ticket lapses on chain",
					slog.String("ticket_id", ticket.TicketID),
					slog.String("reason", re.Violation.String()),
					slog.Any("verification_err", err))
				return s.settlement(SettleProtest, txid, fee), perr
			}
			// A box read that failed, which leaves the protest's own failure
			// to report.
			var claimErr error
			if f, ok := handle.(overclaimFreezer); ok {
				ftx, ffee, claim, ferr := f.freezeOverclaim(settleCtx, receipt)
				if claim == ClaimOverclaims {
					// Same self-contradiction as on the ack path.
					s.excludeOverclaim(check, op)
					if errors.Is(ferr, errNoResolveFrozen) {
						// The protest's own failure stands.
						s.log.Warn("protest refused; the operator's claim exceeds the receipt it signed, but the deployed escrow has no resolveFrozen, so no freeze was sent",
							slog.String("ticket_id", ticket.TicketID),
							opAttr(op),
							slog.Any("protest_err", perr))
						return s.settlement(SettleProtest, txid, fee), perr
					}
					if ferr != nil {
						s.log.Warn("protest refused, and the settle to freeze an operator claim above the receipt failed",
							slog.String("ticket_id", ticket.TicketID),
							opAttr(op),
							slog.Any("protest_err", perr),
							slog.Any("submit_err", ferr))
						if ftx == "" {
							ftx = txid
						}
						return s.settlement(SettleProtest, ftx, fee+ffee), ferr
					}
					s.log.Warn("protest refused; the operator's claim exceeds the receipt it signed, so submitted the payer's settle at the receipt to freeze the ticket instead",
						slog.String("ticket_id", ticket.TicketID),
						opAttr(op),
						slog.String("txid", ftx),
						slog.Uint64("receipt_microusdc", receipt.AmountCharged),
						slog.Any("protest_err", perr))
					s.refunds.Resolve(ticket.TicketID)
					settled := s.settlement(SettleProtest, ftx, fee+ffee)
					settled.Frozen = true
					return settled, nil
				}
				claimErr = ferr
			}
			attrs := []any{
				slog.String("ticket_id", ticket.TicketID),
				slog.String("reason", re.Violation.String()),
				slog.Any("verification_err", err),
				slog.Any("submit_err", perr),
			}
			if claimErr != nil {
				attrs = append(attrs, slog.Any("claim_err", claimErr))
			}
			s.log.Warn("protest failed", attrs...)
			return s.settlement(SettleProtest, txid, fee), perr
		}
		s.log.Warn("protest submitted",
			slog.String("ticket_id", ticket.TicketID),
			slog.String("txid", txid),
			slog.String("reason", re.Violation.String()),
			slog.Any("verification_err", err))
		// Frozen ticket: refundInactive reverts on FROZEN, so the refund
		// watchdog has nothing to do — only the admin's resolveFrozen closes it.
		s.refunds.Resolve(ticket.TicketID)
		settled := s.settlement(SettleProtest, txid, fee)
		settled.Frozen = true
		return settled, nil
	}), check
}

// excludeOverclaim bars the node whose claim on chain takes more than the
// receipt it signed, and names the exclusion on check unless an earlier one
// this turn already did.
func (s *Client) excludeOverclaim(check *receiptCheck, op Operator) {
	if s.nodeExcluder == nil {
		return
	}
	s.nodeExcluder.ExcludeNode(RefOf(op))
	if !check.excluded {
		check.excluded, check.exclusion = true, exclusionOverclaim
	}
}

// protestReasonForViolation maps a verification violation to the
// payer-asserted reason code carried on the on-chain protest call.
// Today only ReceiptViolationBodyHash routes to a Protest submission
// (sig/amount violations are log-only because the contract would
// reject them); the full mapping exists so future protest triggers
// slot in without a wire-format break.
func protestReasonForViolation(v ReceiptViolation) escrow.ProtestReasonCode {
	switch v {
	case ReceiptViolationBodyHash:
		return escrow.ProtestReasonBodyHash
	case ReceiptViolationSig:
		return escrow.ProtestReasonReceiptSig
	case ReceiptViolationAmount:
		return escrow.ProtestReasonAmount
	default:
		return escrow.ProtestReasonUnspecified
	}
}

// settleSubmitTimeout bounds the detached escrow-finalization submit
// (AckSettle / Protest) that checkReceipt builds, whether it runs inline
// (streaming) or in the background (non-streaming). These calls are deliberately
// run on a context decoupled from the client request (so a client that
// disconnects the instant it has its content can't abort the on-chain
// settle), but a context with no cancellation and no deadline would leak
// the goroutine if algod wedged. The submit is a single
// SendRawTransactionGroup round-trip (no wait-for-confirmation — see
// escrow.SubmitPresignedSettleGroup), so a short bound is ample.
const settleSubmitTimeout = 15 * time.Second

// truncateForLog bounds an untrusted upstream string before it reaches a log
// line or a client-visible message. Operator-controlled headers are unbounded in
// practice (net/http allows ~10MB of response headers by default), so echoing one
// verbatim lets a hostile operator write megabytes into the payer's log file.
//
// ToValidUTF8 because the cut can land mid-rune and the result is JSON-encoded.
func truncateForLog(s string, n int) string {
	if len(s) > n {
		s = s[:n] + "…"
	}
	return strings.ToValidUTF8(s, "\uFFFD")
}

// buildFrameFactory handles the streaming path. It does the same
// commit_k verification as the non-stream responder (once, when the
// wrapped key arrives), decrypts content frames in order, accumulates
// their plaintext for body_hash, and on the terminal zs-receipt
// event runs the same three verification checks as the non-stream
// responder. The signed receipt itself is not forwarded; what the
// payer is told it cost goes to the emitter as a usageReport in its
// place.
func (s *Client) buildFrameFactory(
	ctx context.Context,
	ephemeral *age.X25519Identity,
	txID string,
	tkt *ticket.Ticket,
	op Operator,
	handle settlementHandle,
	timer *cryptotimer.Timer,
	endpoint, model string,
	usdRate float64,
	openFees uint64,
	hop *RelayHop,
	genComplete *atomic.Bool,
	idle *idleWatchdog,
) frameTransformFactory {
	unopened := func(err error) error {
		return &unopenedReply{direct: newError("stream_setup", "stream could not be initialized"), err: err}
	}
	return func(upstreamResp *http.Response) (frameTransform, error) {
		wrappedKey := upstreamResp.Header.Get(wire.ResponseKeyHeader)
		if wrappedKey == "" {
			// An operator that opens an SSE stream without a sealed
			// response key would be streaming plaintext through an
			// admitted ticket. Refuse — there is no plaintext path.
			s.log.Warn("operator opened SSE stream without sealed key — protocol violation",
				opAttr(op),
				relayAttr(hop))
			return nil, unopened(errors.New("operator did not seal the SSE stream"))
		}

		t0 := time.Now()
		responseKey, err := wire.UnwrapResponseKey(wrappedKey, ephemeral)
		timer.RecordDecrypt(time.Since(t0))
		if err != nil {
			return nil, unopened(fmt.Errorf("unwrap response key: %w", err))
		}
		// The opener keeps its own copy in the AEAD.
		defer clear(responseKey[:])

		// Same commit_k check as the non-stream responder: the operator must
		// seal with the K it committed at reserve (ticket.commit_k =
		// sha256(K_response)), or §3b case (a) key-substitution fraud would be
		// undetectable on streams — the frames below decrypt fine under
		// whatever key the header delivered. Failing here aborts before any
		// frame is pumped (502 stream_setup).
		if err := verifyCommitK(tkt, responseKey); err != nil {
			return nil, err
		}

		// One opener owns the SPEC § 5.3 frame counter for this stream:
		// OpenNextFrame advances it, OpenHeader does not. The read loop below
		// therefore never touches an index, which is what it used to do at
		// three separate branches — including one that advanced after a FAILED
		// receipt open, disagreeing with the reference client.
		opener, err := wire.NewResponseOpener(responseKey, txID, tkt.TicketID)
		if err != nil {
			return nil, fmt.Errorf("build response opener: %w", err)
		}

		// Pre-signed atomic settle group is delivered as an SSE frame
		// (`zs-settle-group`) for streams — the analogue of the
		// X-Zs-Settle-Group header on non-streaming. The node
		// emits it BEFORE the `zs-receipt` frame so this slot is
		// populated by the time runReceiptChecks runs.
		var settleGroup string

		var (
			contentFrames      [][]byte
			recordedResponseID bool
			recordResponseID   = s.responseAffinity != nil && endpoint == endpointResponses
			// receiptSeen makes settlement fire at most once per stream. A node
			// controls how many zs-receipt frames it emits, and runReceiptChecks
			// drives real, irreversible actions: AckSettle / Protest on chain, and
			// the payer's spend accounting. Two frames let a misbehaving operator
			// pick both branches — a bad-signature receipt to make the payer's
			// guard Release the reservation, then a valid one whose Settle finds
			// nothing open and so records NO spend, while AckSettle still pays out.
			// That makes every charge invisible to spend.daily_cap_usdc, which is
			// the payer's only defense against exactly that operator.
			receiptSeen bool
			// tailOpened is set once a settle group or receipt has opened under
			// K_response. Content after that point is outside the receipt's
			// body_hash, so it is dropped unopened rather than passed on
			// unverified. Not refused: an honest node writes upstream frames
			// that follow [DONE] (a trailing usage chunk, a late provider
			// error) after its receipt, and failing a settled turn for them
			// would invite a paid retry.
			tailOpened bool
			// A relay can write any number of frames to drop.
			dropLogged bool
		)
		return func(f Frame) (outFrame, error) {
			switch f.Event {
			case wire.StreamEventMarker:
				if tailOpened {
					s.log.Debug("frame after the settlement tail dropped",
						opAttr(op), relayAttr(hop),
						slog.String("ticket_id", tkt.TicketID))
					return outFrame{}, nil
				}
				// Sealed zs frame. Shape of the plaintext is opaque
				// to the proxy — it could be an OpenAI content delta, a
				// function-call fragment, or a zs-specific event the
				// node emits (e.g. response.zs_tool_call.in_progress
				// status frames during server-side tool rounds). The
				// proxy decrypts, includes the plaintext in the body-
				// hash accumulator for receipt verification, and
				// forwards the bytes to the client unchanged.
				tf := time.Now()
				frameIndex := opener.FrameIndex()
				plaintext, err := opener.OpenNextFrame(f.Data)
				timer.RecordDecrypt(time.Since(tf))
				if err != nil {
					return outFrame{}, fmt.Errorf("decrypt sse frame: %w", err)
				}
				// -debug-bodies escape hatch: dump each decrypted frame as we
				// forward it, so a cancelled stream still shows what (if
				// anything) the node sent. No-op unless the flag is on.
				s.debugDumpResponseFrame(endpoint, op.ID, tkt.TicketID, frameIndex, plaintext)
				// Terminal-frame classification is the shared, golden-vectored
				// wire.ClassifyStreamFrame (SPEC § 5.3 "Consuming the settlement
				// tail") — the reference client answers it with the same code,
				// because a side that gets it wrong drops the settlement tail.
				verdict := wire.ClassifyStreamFrame(plaintext, streamAPIFor(endpoint))
				// Surface an operator/upstream error frame (default-on WARN).
				// Control-plane error, not completion content — see
				// wire.StreamErrorMessage. This is the line that turns a silent
				// "0 tokens, client disconnected" into a stated cause.
				if verdict.Error {
					s.log.Warn("operator returned stream error",
						opAttr(op), relayAttr(hop),
						slog.String("ticket_id", tkt.TicketID),
						slog.String("error", verdict.Message))
				}
				// genComplete is the signal forwardRawStream needs BEFORE the
				// receipt frame: a client that closes the instant it has what it
				// came for (JetBrains closes on finish_reason:"stop"; SDKs close
				// on an error event within milliseconds) disconnects between
				// this frame and the receipt, and the proxy uses this flag to
				// drain the tail instead of cancelling.
				//
				// Both terminal kinds need the drain, for opposite parties. On a
				// completed generation it pays the operator for content already
				// delivered. On an error frame it protects the PAYER: the node
				// writes the error, then the zero-cost receipt + settle group,
				// then [DONE]. Cancelling there meant no AckSettle ran and the
				// ticket sat PENDING(operator) until settleLapsed finalized the
				// operator's claim — a claim the payer never received the
				// receipt to verify or protest, since settleLapsed reads payer
				// silence as acceptance.
				if genComplete != nil && verdict.Terminal && !genComplete.Load() {
					genComplete.Store(true)
				}
				// An image tool's round is silent while it runs.
				idle.frame(plaintext)
				// So the next turn of a tool-calling conversation routes back
				// here, as a buffered reply's tool calls do. Each id rides its
				// call's first chunk only, so ids are recorded as they arrive.
				if s.toolAffinity != nil {
					if ids := selection.ExtractStreamToolCallIDs(plaintext); len(ids) > 0 {
						s.toolAffinity.Record(op.ID, op.NodeID, ids)
					}
				}
				// Record response_id once per stream. ExtractResponseIDFromFrame
				// matches both response.created (first frame per the Responses
				// API spec) and response.completed (last frame, kept as a
				// fallback if a server quirk delays response.created). Until
				// one of those frames lands we re-attempt parsing on every
				// frame — sub-µs per call and bounded by stream length, so
				// the cost is negligible. Once recorded, recordedResponseID
				// short-circuits the rest of the stream.
				if recordResponseID && !recordedResponseID {
					if id := ExtractResponseIDFromFrame(plaintext); id != "" {
						s.responseAffinity.Record(op.ID, op.NodeID, []string{id})
						recordedResponseID = true
					}
				}
				// Copy before keeping — the SSE pump reuses buffers. The
				// accumulator MUST hold the node's original chat bytes: the
				// receipt's body_hash is computed over them (BodyHashFromFrames),
				// so an emitter's reshape of the frame (legacy completions) must
				// never reach contentFrames.
				stored := make([]byte, len(plaintext))
				copy(stored, plaintext)
				contentFrames = append(contentFrames, stored)
				return outFrame{frame: Frame{Data: plaintext, Sealed: true}, opened: true}, nil

			case wire.StreamEventSettleGroup:
				// Sealed SSE frame carrying the operator's pre-signed atomic
				// settle group. Cache the checked value so the upcoming
				// `zs-receipt` frame's runReceiptChecks → AckSettle can use it
				// for an atomic submit (payer pays 0 ALGO). Sealed under the
				// header AAD, not the frame AAD, so it does not consume a
				// frame index — the receipt frame after it must land on the
				// index the content frames left off at. OpenHeader is the
				// method that cannot advance, so that is now structural rather
				// than a rule this branch has to remember.
				sg := openSealedResponseMeta(s, string(f.Data), opener, tkt, wire.SealedHeaderSettleGroup, op, hop)
				if sg != "" {
					tailOpened = true
				}
				settleGroup = checkSettleGroupHeader(s, sg, op, tkt, hop)
				return outFrame{opened: sg != ""}, nil // swallowed; client doesn't see it

			case wire.StreamEventReceipt:
				tf := time.Now()
				plaintext, err := opener.OpenNextFrame(f.Data)
				timer.RecordDecrypt(time.Since(tf))
				if err != nil {
					s.log.Warn("decrypt receipt frame failed",
						opAttr(op),
						relayAttr(hop),
						slog.String("ticket_id", tkt.TicketID),
						slog.Any("err", err))
					// The index does NOT advance on a failed open — see
					// OpenNextFrame. This branch used to advance it, which the
					// reference client never did; no observer distinguished the
					// two only because the receipt is the last sealed frame.
					return outFrame{}, nil // swallow; client doesn't see the receipt
				}
				tailOpened = true
				var receipt ticket.UsageReceipt
				if err := json.Unmarshal(plaintext, &receipt); err != nil {
					s.log.Warn("parse receipt frame failed",
						opAttr(op),
						relayAttr(hop),
						slog.String("ticket_id", tkt.TicketID),
						slog.Any("err", err))
					return outFrame{opened: true}, nil
				}
				if receiptSeen {
					// Second (or later) receipt for this stream: settlement already
					// ran and is not re-runnable. Swallow it and say so — a compliant
					// node emits exactly one.
					s.log.Warn("operator emitted more than one zs-receipt frame; ignoring the extra",
						opAttr(op),
						relayAttr(hop),
						slog.String("ticket_id", tkt.TicketID))
					return outFrame{opened: true}, nil
				}
				receiptSeen = true
				check := s.runReceiptChecks(
					ctx,
					endpoint,
					model,
					tkt,
					op,
					handle,
					&receipt,
					wire.BodyHashFromFrames(contentFrames),
					settleGroup,
					hop,
				)
				// Payer-facing fee breakdown from the proxy payer's cached
				// protocolFeeBps (background-refreshed; non-blocking).
				feeBps, haveFee := s.feeRateNow()
				return outFrame{opened: true, usage: &usageReport{
					receipt:    &receipt,
					ticket:     tkt,
					op:         op,
					openFees:   openFees,
					settleFees: check.settled.NetworkFees,
					usdRate:    usdRate,
					unit:       s.deployment.FeeUnit(),
					feeBps:     feeBps,
					haveFee:    haveFee,
					check:      check,
				}}, nil

			default:
				clean := clearFrame(f)
				if clean.isEmpty() && !dropLogged {
					dropLogged = true
					s.log.Warn("dropped a stream frame the node did not seal",
						opAttr(op), relayAttr(hop),
						slog.String("ticket_id", tkt.TicketID))
				}
				return outFrame{frame: clean}, nil
			}
		}, nil
	}
}

// keepaliveComment stands in for the text of every comment in a sealed stream.
const keepaliveComment = "zs-keepalive"

// clearFrame is what may pass of a frame the node did not seal: the [DONE]
// sentinel and a comment, which is all a node sends in the clear (SPEC § 5.3)
// and neither of which a caller reads content from. A relay can write any other
// frame, and an OpenAI client would take it as the model's words or a tool call.
//
// A comment passes to keep the caller's connection alive, and not its text,
// which could hold a frame: the pump ends a line only at LF, while an SSE client
// ends one at a lone CR too.
func clearFrame(f Frame) Frame {
	var clean Frame
	if f.Comment != "" {
		clean.Comment = keepaliveComment
	}
	if f.Event == "" && string(f.Data) == "[DONE]" {
		clean.Data = f.Data
	}
	return clean
}

// streamAPIFor maps a proxy route to the event vocabulary its frames use, for
// wire.ClassifyStreamFrame. /v1/completions is emulated on top of chat
// (completions.go), so it classifies as chat — the node never learns it began
// as a completions call, and the reshape happens after this point.
func streamAPIFor(endpoint string) wire.StreamAPI {
	if endpoint == endpointResponses {
		return wire.StreamAPIResponses
	}
	return wire.StreamAPIChat
}

// responseErrorMessage is the proxy's thin alias for the shared, golden-vectored
// wire.StreamErrorMessage, which recognizes both error shapes (chat
// {"error":{...}} and the /v1/responses {"type":"error"} event). It stays a
// named function here only because the two non-stream call sites read better
// with it and because the reason it is called at all is proxy-specific
// (the streaming path reads the same answer off wire.ClassifyStreamFrame):
//
// The proxy logs this (WARN, default-on) so a request that fails
// post-admission — e.g. the upstream rejecting the body — is diagnosable on
// the payer's own process without enabling -debug-bodies. This is a
// DELIBERATE, narrow exception to the proxy's no-content rule: an error
// envelope is control-plane, NOT prompt or completion content, and the proxy
// is a single-user process the payer runs for themselves. Prompt and
// completion content stay unlogged. See AGENTS.md "Privacy and logging".
//
// Do NOT reimplement the shape matching here. It is also the terminal-frame
// predicate behind the receipt-tail drain (SPEC § 5.3 "Consuming the
// settlement tail"), so a shape this misses doesn't just go unlogged — its
// ticket loses the in-band settle and the payer's chance to check the receipt
// against the operator's claim. That is exactly how the Responses shape stayed
// invisible on both counts until it was moved into proto.
func responseErrorMessage(plaintext []byte) (string, bool) {
	return wire.StreamErrorMessage(plaintext)
}

// verifyCommitK checks that the operator sealed the response with the K
// it committed to at reserve time. Mismatch is cryptographic proof of
// misbehavior — fail closed and let the caller surface a proxy_error.
func verifyCommitK(tkt *ticket.Ticket, key [wire.ResponseKeySize]byte) error {
	got := ticket.CommitResponseKey(key)
	gotB64 := base64.StdEncoding.EncodeToString(got[:])
	if gotB64 != tkt.CommitK {
		return errors.New("commit_k mismatch: operator sealed with a different key than it promised at reserve time")
	}
	return nil
}

// estimateTokens produces a safe upper bound on input_tokens plus a
// concrete max_output_tokens for the reserve call. The estimator is
// model-agnostic — it overcounts on purpose, and the escrow + operator's
// signed usage receipt reconcile the bound to actual usage.
//
// The only remaining hard failure is "no max_output anywhere": the
// node still needs a concrete ceiling to compute max_price, and silently
// guessing one would mask configuration drift.

// defaultToolHeadroomPerIteration mirrors the node's zs.reserve default, used
// when the operator doesn't advertise one on /v1/zs/details (a pre-field node).
//
// reserveMinInputCount is not a node default any more: a node never raises
// input_count. A node built before that floored it at min_input_count
// (default 256), and VerifyTicketPrice refuses a signed count past ours + 10%,
// so flooring at 256 here keeps a short request reservable on those nodes.
// Drop it once they are gone.
const (
	defaultToolHeadroomPerIteration uint64 = 4000
	reserveMinInputCount            uint64 = 256
)

// boundVersionFor picks the tokenize bound version to size a reserve against
// this operator with. v2 only when the target advertises >= 9.2 — sizing v2
// against an older node fails closed with input_budget_exceeded, because the
// node would measure the same body with the wider v1 bound and see the smaller
// reserve as an under-declaration.
func boundVersionFor(op Operator) uint8 {
	if wire.UsesTightInputBound(op.ProtoVersion) {
		return tokenize.BoundVersion2
	}
	return tokenize.BoundVersion1
}

// reserveInputCount sizes the input_count to escrow for a reserve against op:
// the tight body bound plus a tool-loop headroom term when the request
// carries tools, floored and capped at contextWindow − maxOutputTokens (SPEC
// §3a). It returns the bound version used, which the caller MUST put on the
// reserve request so the node re-measures with the same function.
//
// A previous_response_id chain hides its accumulated history from the node,
// so it reserves worst-case (the whole window) when a window is declared. The
// node reconciles actual usage against this value, so sizing below the window
// is safe — over-reservation only widens the payer's escrow lock.
//
// The body bound is computed here rather than taken from the pre-flight
// tokenize.Estimate because the version is PER-OPERATOR: a 9.2 node and a 9.1
// node get different (correct) numbers for the same body in the same dispatch.
func reserveInputCount(op Operator, model string, body []byte, maxOutputTokens uint64) (count uint64, boundVersion uint8) {
	boundVersion = boundVersionFor(op)
	bodyBound := tokenize.InputTokenBoundVersion(body, boundVersion)

	var contextWindow uint64
	if mc, ok := op.ModelCapacities[model]; ok {
		contextWindow = mc.ContextWindow
	}
	// Server-side response chain: reserve the model's full worst case, since
	// the node can't see (and this bound can't measure) the hidden history.
	// Only possible with a declared window; without one it falls through to
	// the body-bound path and the operator accepts the subsidy risk.
	if tokenize.BodyHasPreviousResponseID(body) && contextWindow > maxOutputTokens {
		return contextWindow - maxOutputTokens, boundVersion
	}
	perIter := op.ToolHeadroomPerIteration
	if perIter == 0 {
		perIter = defaultToolHeadroomPerIteration
	}
	var iters uint64
	if op.MaxToolIters > 0 {
		iters = uint64(op.MaxToolIters)
	}
	// Headroom rides only on tools that grow the SERVING side's context — the
	// node's own zs_ loop, or a vendor-hosted tool the upstream re-prefills. A
	// body carrying only caller-executed function tools (the coding-agent /
	// client-side-MCP case) drives no growth here: the agent runs each tool and
	// re-issues, and that request is measured and paid for on its own.
	return tokenize.ReserveInputCount(
		bodyBound, inject.BodyDrivesServerSideToolGrowth(body), iters, perIter,
		maxOutputTokens, contextWindow, reserveMinInputCount), boundVersion
}

func (s *Client) estimateTokens(model, endpoint string, body []byte) (tokenize.Estimate, error) {
	if s.tokenizer == nil {
		return tokenize.Estimate{}, errors.New("tokenizer not configured")
	}
	return tokenize.EstimateWithRegistry(s.tokenizer, tokenize.Request{
		Model:    model,
		Body:     body,
		Endpoint: tokenize.Endpoint(endpoint),
	})
}

// writeTokenizeError maps tokenize errors to the OpenAI-shaped response
// surfaces the reserve endpoint itself would produce, so the client sees
// the same error code whether the proxy refused up front or the node did.
func (s *Client) writeTokenizeError(em emitter, endpoint, model string, err error) {
	switch {
	case errors.Is(err, tokenize.ErrMaxOutputRequired):
		em.fail(newError("max_output_required",
			"request omits max_tokens/max_completion_tokens/max_output_tokens and no default is configured for this model"))
	default:
		s.log.Warn("tokenize failed",
			slog.String("endpoint", endpoint),
			slog.String("model", model),
			slog.Any("err", err))
		em.fail(newError("tokenize", "input tokenization failed"))
	}
}

// medianOf returns the median of vs, or 0 for an empty slice. It sorts a copy —
// the caller's slice order is meaningful elsewhere.
func medianOf(vs []float64) float64 {
	if len(vs) == 0 {
		return 0
	}
	sorted := append([]float64(nil), vs...)
	sort.Float64s(sorted)
	mid := len(sorted) / 2
	if len(sorted)%2 == 0 {
		return (sorted[mid-1] + sorted[mid]) / 2
	}
	return sorted[mid]
}
