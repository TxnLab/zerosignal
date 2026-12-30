# Makefile for proto/ — the ZeroSignal protocol module.
#
# proto/ carries two parallel implementations that must stay byte-compatible:
#   go/  — github.com/TxnLab/zerosignal/go    (canonical impl; generates the golden vectors)
#   ts/  — @txnlab/zs-proto                   (browser impl; mirrors the vectored go/ packages)
#
# and the TypeScript payer SDK, sdk/ (@txnlab/zerosignal), the twin of go/zs. ts/
# and sdk/ are one pnpm workspace with one lockfile at this directory's root;
# sdk/ builds against ts/'s dist, as a consumer of the published package would.
#
# testdata/*.json are the cross-impl golden fixtures. Most are DERIVED: regenerated
# from the Go side (`make update-vectors`), each go/<pkg>/*vectors_test.go
# bytes.Equal-checks its fixture, and the matching ts/test/*-vectors.test.ts loads
# it. Two are CAPTURED sealing output, checked by opening rather than byte
# comparison: sealed_vectors.json (Go seals, TS opens) and ts_sealed_vectors.json
# (TS seals, Go opens) — see update-sealed-vectors below. So a green `make test`
# means go/, ts/, and the shared fixtures all agree.

GO   ?= go
PNPM ?= pnpm

.PHONY: test test-go test-ts test-sdk test-examples build-ts build-sdk check-lockstep verify-vectors update-vectors update-sealed-vectors \
	update-ts-sealed-vectors check-vector-generators check-no-hayai check-gofmt check-escrow-client vet typecheck \
	release-pr release-tag release-status release-announce check-release-script solana-e2e check-root-crl-pin record-collateral \
	update-approval-errors

# Default goal: run both implementations' suites. test-go includes every
# Test*Vectors, which fails if its fixture has drifted from current Go output, so
# vector-staleness is caught here too.
test: check-vector-generators check-no-hayai check-lockstep check-release-script check-escrow-client test-go test-ts test-sdk test-examples

test-go:
	cd go && $(GO) test ./... -count 1

test-ts: node_modules
	cd ts && $(PNPM) test

# The typecheck runs here too: sdk/'s vocabulary test checks its lists against
# their types at compile time, which vitest alone does not. test:dist checks the
# built package as a consumer resolves it, which only a build can show.
test-sdk: build-ts
	cd sdk && $(PNPM) typecheck && $(PNPM) test && $(PNPM) build && $(PNPM) test:dist

# ts/ and sdk/ release as a matching pair; see the script. The test runs first,
# for the same reason as check-no-hayai's.
check-lockstep:
	./scripts/check-lockstep.test.sh
	./scripts/check-lockstep.sh

# The lockstep release (README "Releasing"): `make release-pr VERSION=X.Y.Z`, merge
# the PR, `make release-tag`, approve both packages on npm, `make release-announce`.
# REMOTE overrides the git remote (default origin).
release-pr:
	@test -n "$(VERSION)" || { echo "usage: make release-pr VERSION=X.Y.Z" >&2; exit 2; }
	./scripts/release.sh prepare $(VERSION)

release-tag:
	./scripts/release.sh tag

release-status:
	./scripts/release.sh status $(VERSION)

release-announce:
	./scripts/release.sh announce $(VERSION)

# Both reach the network, so neither is in `test`. The first says whether
# attest.MinRootCACRLThisUpdate is still Intel's current root CA CRL (the
# root-crl-pin workflow runs it weekly). After moving the pin, the second
# re-records testdata/attest/ds_collateral.json, whose root CA CRL must be at or
# after it (PCCS=<url> overrides the mirror); then `make update-vectors` and
# `make test`. make exits 2 on any failure; the workflow runs the binary for the
# command's own exit code.
check-root-crl-pin:
	cd go && $(GO) run ./cmd/rootcrlpin

record-collateral: build-ts
	cd sdk && node scripts/record-collateral.mjs $(PCCS)

# A real release meets release.sh's guards once, with tags that can't be moved, so
# they are tested here against a scratch remote.
check-release-script:
	./scripts/release.test.sh

# sdk/ resolves @txnlab/zs-proto to ts/dist, so it needs a current build.
build-ts: node_modules
	cd ts && $(PNPM) build

# examples/ resolve @txnlab/zerosignal to sdk/dist, as an app would.
build-sdk: build-ts
	cd sdk && $(PNPM) build

# The examples never run here (they need a funded account and the network);
# compiling them against the current SDK is what keeps them from rotting. The
# browser one is bundled too, since a bundle is where a browser breaks.
test-examples: build-sdk
	$(PNPM) -r --filter './examples/*' typecheck
	$(PNPM) --filter ./examples/browser-openai-shim build

# The Solana rail end to end, Go's Client and then TS's, against a local
# validator holding zs_escrow (`make localnet` in zerosignal-contracts' solana/). Not part of
# test: CI has no validator. The suites run one after the other because each
# waits out deadlines on the validator's clock, which a busy machine slows.
solana-e2e: build-ts
	@[ -n "$$ZS_SOLANA_E2E_RPC" ] && [ -n "$$ZS_SOLANA_E2E_MINT_AUTHORITY$$ZS_SOLANA_E2E_FUNDER" ] || \
		{ echo "solana-e2e: set ZS_SOLANA_E2E_RPC and ZS_SOLANA_E2E_MINT_AUTHORITY or ZS_SOLANA_E2E_FUNDER (README \"Build & test\")"; exit 1; }
	cd go && $(GO) test -race ./internal/solanastub -count 1
	cd sdk && GO=$(GO) $(PNPM) exec vitest run test/solana-e2e.test.ts

# Read-only check that every testdata fixture matches what the current Go code
# emits, and that Go still opens the TS-sealed fixture. No -update — on drift it
# fails with the "run ... -update" hint. This is a subset of test-go, exposed on
# its own for CI / quick local checks.
verify-vectors:
	cd go && $(GO) test ./... -run 'Vectors$$|TestOpensTSSealedArtifacts' -count 1

# Fails when a Test*Vectors generator has no line below, which is how three of
# them came to be silently skipped by update-vectors.
check-vector-generators:
	./scripts/check-vector-generators.sh

# Fails when sdk/'s committed escrow client, or its ABI table, is not what the
# in-repo ARC-56 (and, for the table, approval_errors.json) generates, which is
# how the client's copy came to embed a stale contract.
check-escrow-client: node_modules
	@tmp="$$(mktemp -d)" || exit 1; trap 'rm -rf "$$tmp"' EXIT; \
	sdk/scripts/gen-escrow-client.sh "$$tmp/ZeroSignalEscrowClient.ts" || exit 1; \
	node sdk/scripts/gen-escrow-abi.mjs "$$tmp/abi.ts" || exit 1; \
	{ cmp -s "$$tmp/ZeroSignalEscrowClient.ts" sdk/src/escrow/generated/ZeroSignalEscrowClient.ts && \
	  cmp -s "$$tmp/abi.ts" sdk/src/escrow/generated/abi.ts; } || \
	{ echo "sdk escrow client is stale (run: pnpm -C sdk gen:client)"; exit 1; }

# Before a release that is to be out when an escrow app is updated: takes the next
# program's assert messages from its ARC-56, so that release names the reverts of
# both. ARC56 lists every program to carry besides the embedded one.
update-approval-errors:
	@test -n "$(ARC56)" || { echo "usage: make update-approval-errors ARC56=<ZeroSignalEscrow.arc56.json>" >&2; exit 2; }
	node sdk/scripts/gen-approval-errors.mjs $(ARC56)
	node sdk/scripts/gen-escrow-abi.mjs sdk/src/escrow/generated/abi.ts

# Fails when the old project name reappears in the published code. The test
# runs first: on the real tree the guard only ever passes, so the test is what
# shows it can still fail.
check-no-hayai:
	./scripts/check-no-hayai.test.sh
	./scripts/check-no-hayai.sh

# Regenerate every testdata/*.json fixture from the Go side after an intentional
# change (e.g. a new field in Ticket/UsageReceipt). Re-run `make test` afterwards
# so the TS side re-checks against the new fixtures.
#
# Each generator lives in the package it pins and registers its own -update flag,
# so these must be enumerated per package — `go test ./... -update` fails on every
# package that doesn't define the flag. Adding a new generator means adding a line
# here (check-vector-generators enforces it), and a generator with its own flag
# name — attest's -update-compose — must be invoked with that flag: -update is
# also defined in that package, so the wrong one regenerates nothing and exits 0.
update-vectors:
	cd go && $(GO) test ./ticket     -run TestVectors               -update
	cd go && $(GO) test ./imageprice -run TestVectors               -update
	cd go && $(GO) test ./pricing    -run TestVectors               -update
	cd go && $(GO) test ./httpx      -run TestPrivateTargetVectors  -update
	cd go && $(GO) test ./algod      -run TestAlgodRetryVectors     -update
	cd go && $(GO) test ./keystore   -run TestAccountVectors        -update
	cd go && $(GO) test ./tokenize   -run TestVectors               -update
	cd go && $(GO) test ./selection  -run TestSelectionVectors      -update
	cd go && $(GO) test ./transient  -run TestTransientVectors      -update
	cd go && $(GO) test ./steering   -run TestSteeringVectors       -update
	cd go && $(GO) test ./inject     -run TestToolGrowthVectors     -update
	cd go && $(GO) test ./inject     -run TestDialectVectors        -update
	cd go && $(GO) test ./inject     -run TestDetailsVectors        -update
	cd go && $(GO) test ./inject     -run TestPayerMutatorVectors   -update
	cd go && $(GO) test ./inject     -run TestTEEBundleVectors      -update
	cd go && $(GO) test ./tools      -run TestPayerToolsVectors     -update
	cd go && $(GO) test ./wire       -run TestStreamTerminalVectors -update
	cd go && $(GO) test ./attest     -run TestVectors               -update
	cd go && $(GO) test ./attest     -run TestCollateralVectors     -update
	cd go && $(GO) test ./attest     -run TestComposeVectors        -update-compose
	cd go && $(GO) test ./attest     -run TestTrustListTwinVectors  -update-trust-lists
	cd go && $(GO) test ./attest     -run TestReleaseRecordVectors  -update-release-record
	cd go && $(GO) test ./settle     -run TestSettleVectors         -update
	cd go && $(GO) test ./freecredit -run TestFreeCreditVectors     -update
	cd go && $(GO) test ./grant      -run TestGrantVectors          -update
	cd go && $(GO) test ./escrow     -run TestEscrowVectors         -update
	cd go && $(GO) test ./escrow     -run TestGroupVectors          -update
	cd go && $(GO) test ./solana     -run TestCodecVectors          -update
	cd go && $(GO) test ./solana/zsescrow -run TestZsEscrowVectors  -update
	cd go && $(GO) test ./solana/zsescrow -run TestOpenOfferVectors -update
	cd go && $(GO) test ./solana/zsescrow -run TestAckVectors       -update
	cd go && $(GO) test ./solana/zsescrow -run TestSignVectors      -update
	cd go && $(GO) test ./solana/zsescrow -run TestWireVectors      -update
	cd go && $(GO) test ./solana/rpc -run TestSolanaRPCVectors      -update
	cd go && $(GO) test ./zs         -run TestStreamEventVectors    -update
	cd go && $(GO) test ./zs         -run TestRetryVectors          -update
	cd go && $(GO) test ./zs         -run TestReconcileVectors      -update
	cd go && $(GO) test ./zs         -run TestOpenRefusalVectors    -update
	cd go && $(GO) test ./zs         -run TestVocabularyVectors     -update
	cd go && $(GO) test ./zs         -run TestGrantTokenVectors     -update
	cd go && $(GO) test ./zs         -run TestBandingVectors        -update
	cd go && $(GO) test ./zs         -run TestDispatchVerdictVectors -update
	cd go && $(GO) test ./zs         -run TestRelayAttributionVectors -update
	cd go && $(GO) test ./zs         -run TestReserveRetryVectors   -update
	cd go && $(GO) test ./zs         -run TestAckSettleVectors      -update
	cd go && $(GO) test ./zs         -run TestReservePriceVectors   -update
	cd go && $(GO) test ./zs         -run TestReceiptCheckVectors   -update
	cd go && $(GO) test ./zs         -run TestProbeSetVectors       -update
	cd go && $(GO) test ./zs         -run TestRegistryProbeVectors  -update
	cd go && $(GO) test ./zs         -run TestEphemeralVerdictVectors -update
	cd go && $(GO) test ./zs         -run TestDetailsDeploymentVectors -update
	cd go && $(GO) test ./zs         -run TestPersistedProtoVersionVectors -update
	cd go && $(GO) test ./zs         -run TestRegistryCycleVectors  -update
	cd go && $(GO) test ./zs         -run TestPersistedCatalogVectors -update
	cd go && $(GO) test ./zs         -run TestDepositPlanVectors    -update
	cd go && $(GO) test ./zs         -run TestRentDepositPlanVectors -update
	cd go && $(GO) test ./zs         -run TestOperatorVectors       -update
	cd go && $(GO) test ./zs         -run TestSolanaRegistryVectors -update
	cd go && $(GO) test ./zs         -run TestReserveSizingVectors  -update
	cd go && $(GO) test ./zs         -run TestCatalogAggregateVectors -update
	cd go && $(GO) test ./zs         -run TestGrantCatalogVectors   -update
	cd go && $(GO) test ./zs         -run TestEquivalentModelVectors -update
	cd go && $(GO) test ./zs         -run TestDoctorVectors         -update
	cd go && $(GO) test ./zs         -run TestDeploymentVectors     -update
	cd go && $(GO) test ./zs/tee     -run TestVerdictVectors        -update
	cd go && $(GO) test ./zs/handler -run TestRenderVectors         -update
	cd go && $(GO) test ./zs/handler -run TestOpenAIModelVectors    -update
	cd go && $(GO) test ./zs/handler -run TestCompletionsVectors    -update

# testdata/sealed_vectors.json (Go seals, TS opens) and ts_sealed_vectors.json
# (TS seals, Go opens) are CAPTURED, not derived: sealing draws a fresh nonce per
# call and age-wrapping is randomized, so regenerating either always produces a
# different file even with no code change. That churn is meaningless — regenerate
# one only when the framing its sealer emits actually changed, which is why
# neither is part of update-vectors.
update-sealed-vectors:
	cd go && $(GO) test ./wire       -run TestSealedVectors         -update

update-ts-sealed-vectors: node_modules
	cd ts && ZS_UPDATE_TS_SEALED_VECTORS=1 $(PNPM) vitest --run test/ts-sealed-vectors.test.ts
	cd go && $(GO) test ./wire       -run TestOpensTSSealedArtifacts -count 1

vet: check-gofmt
	cd go && $(GO) vet ./...

# gofmt -l exits 0 even when it lists files, so a non-empty listing is the
# failure; it exits non-zero only on a file it can't parse, which vet misses
# under testdata/ or a build tag. Lives under vet because CI runs vet; nothing
# else checked formatting.
check-gofmt:
	@out="$$(cd go && gofmt -l .)" || exit 1; \
	if [ -n "$$out" ]; then echo "gofmt needed (run: cd go && gofmt -w .):"; echo "$$out"; exit 1; fi

typecheck: build-sdk
	cd ts && $(PNPM) typecheck
	cd sdk && $(PNPM) typecheck
	$(PNPM) -r --filter './examples/*' typecheck

# Install (or refresh) the workspace's dependencies so `make test` works from a
# clean checkout and re-installs when the lockfile changes.
node_modules: package.json ts/package.json sdk/package.json $(wildcard examples/*/package.json) pnpm-lock.yaml
	$(PNPM) install --frozen-lockfile
	@touch node_modules
