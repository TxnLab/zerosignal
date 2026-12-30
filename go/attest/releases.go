/*
 * Copyright (c) 2026. TxnLab Inc.
 * SPDX-License-Identifier: Apache-2.0
 */

package attest

// TrustedComposeSkeletons and TrustedNodeImages are the published zs-node
// releases this build recognizes — the per-RELEASE half of the compose check,
// shipped so a payer verifies a released node out of the box rather than
// pasting values they have no way to derive by hand.
//
// THEY LIVE HERE so every payer gets them: zs-proxy seeds its config from them,
// and an SDK caller that sets no TEEVerifier gets tee.DefaultVerifier, which
// reads them. A copy in each consumer is how a payer ends up refusing a release
// the others accept.
//
// THEY ARE NOT THE ONLY WAY A RELEASE IS RECOGNIZED. From MinSignedNodeVersion
// on, a node carries a record our release workflow signed, which a payer checks
// when its image is not listed here (VerifyReleaseRecord). Entries still matter
// to a payer that accepts no records, and to nodes that carry none.
//
// THE SAME VALUES LIVE IN TWO REPOS, AND NOTHING EXECUTABLE SPANS THEM. The
// skeleton digest is COMPUTED in zs-node's deploy/dstack package
// (ReleaseComposeSkeletonDigest, bound to the embedded compose by
// TestSkeletonDigestIsTheReleaseValue); this list is a COPY of it. Nothing
// compares the two — the release workflow only ever appends, so a value that
// drifts stays drifted, and between a compose edit in zs-node and the next tag
// they are legitimately out of step. A compose edited with neither a release
// entry here nor a signed record refuses every node running it, silently: the
// deploy succeeds, the quote verifies, and payers route elsewhere with nothing
// logged on the operator's side.
//
// proto/ts/src/attest/trust-lists.ts is not a third copy: it is GENERATED from
// this file (TestTrustListTwinVectors), and that test fails while it is stale.
//
// ENTRIES ARE APPENDED BY zs-node's release-allowlist.yml on every version
// tag, above the marker at the end of each literal, and the same pull request
// regenerates the TypeScript twin. It opens a pull request rather than pushing
// to the base branch, so the values arrive through a merge; only the copy-paste
// step is removed. A merge reaches payers only through a release here and
// the zs-proxy and client pin bumps.
//
// THAT IS A REVIEWED PATH ONLY WITH A RULESET on this repository's default
// branch requiring a reviewed pull request, with NO bypass for the GitHub App
// the workflow authenticates as. The App holds `contents: write` here, so a
// compromise of zs-node's Actions secrets is write access to this list, and the
// review is the only thing bounding it. It has to be an App: a fine-grained PAT
// acts as the user who minted it and inherits that user's admin bypass,
// exempting from review precisely the credential the review exists to contain.
// Adding the App to the bypass list undoes this, and nothing here can detect
// it. MEASURED 2026-10-11: the `main` ruleset requires 1 approving review and
// the App is not on its bypass list, so the App cannot merge its own pull
// request. Lowering required_approving_review_count to 0 would leave the
// required checks as all that bound it.
//
// To add one by hand, compute a release's values with
// `go run ./cmd/release-allowlist print -image <ref>` in the zs-node repo (the
// image ref is an input there, not something it derives), or read them off
// `zs-proxy tee inspect --file <that release's compose>`, then regenerate the
// twin with `go test ./attest -run TestTrustListTwinVectors -update-trust-lists`.
//
// THE TWO LISTS ARE SEPARATE BECAUSE THEY MOVE APART. A release that changes
// only the binary yields a new image digest and the SAME skeleton, since the
// image reference is one of the two spans lifted before hashing. Merging them
// into one entry would force a skeleton churn on every binary release.
//
// Fresh slices per call, as TrustedDstackOSImages returns: they land in config
// structs callers mutate.
func TrustedComposeSkeletons() []string {
	return []string{
		// node/deploy/dstack/docker-compose.yaml.example as published at
		// v0.19.0-alpha.4. Inserted by zs-node's release-allowlist workflow.
		"ae96010a910e273e7884849eed31f347ef578f971ec2d8054becd02106242572",
		// Simplified operator guidance in the measured compose.
		"2e4b9acc49e6daef45fb071a3a396e0d9a528fac15b9ea1bdd21e62335f59278",
		// node/deploy/dstack/docker-compose.yaml.example as published at
		// v0.19.1. Inserted by zs-node's release-allowlist workflow.
		"ea8af51f03b9334a13f2ffd6db3aa09993776afc40c1b7bb2955a441157614d4",
		// node/deploy/dstack/docker-compose.yaml.example as published at
		// v0.20.0. Inserted by zs-node's release-allowlist workflow.
		"62ed4839c902ac52a11ae8a5d0cf3e1e7899f85f249215d41a9d97c600b3c68b",
		// No GPU skeleton from before v0.23.0 belongs here: those composes pin
		// Kronk 1.32.3, which does not verify the llama.cpp library it loads
		// from an unmeasured volume. Do not re-add them, including via a manual
		// release-allowlist run against an older tag.
		//
		// node/deploy/dstack/docker-compose.gpu.yaml.example (sealed_local:
		// node + digest-pinned engine) as published at v0.23.0.
		"965467d015d5c27cde5b2573f8cecf67f6637cec79c28bb0afe54804b2c1bb5f",
		// node/deploy/dstack/docker-compose.yaml.example with the image-backend
		// and cloud-secret env NAMES added (NODE_IMAGE_LLM_OPENAI_API_KEY,
		// ZS_MNEMONIC_URLS). Staged by hand ahead of the release tag; the
		// release-allowlist workflow no-ops on a value already present.
		"6ec023cf3ec32ccdc4a00242bf76458174ea46c54f56c11d1a3fc2625f74a1bb",
		// node/deploy/dstack/docker-compose.gpu.yaml.example (sealed_local) with
		// the same two env NAMES added and the adjacent comment reworded — the
		// comments are inside the hashed text, so both moved this digest.
		"42febe5c21352af69c14ffeed4620442d8856c72c5e5d3cb94ccd3d8b5115514",
		// node/deploy/dstack/docker-compose.gpu.yaml.example (sealed_local) with
		// its comments reworded to describe the engine's library check without
		// version history. Staged by hand ahead of the release tag; the
		// release-allowlist workflow no-ops on a value already present.
		"7bafa7df128c1c176c00f9bc20c2e079931596b782167087ca3888cddcde3b80",
		// node/deploy/dstack/docker-compose.yaml.example as published at
		// v0.37.0. Inserted by zs-node's release-allowlist workflow.
		"85a744453fe36a7715a1dafaef30078a3763841b62ea8508c6075aa70c77c094",
		// node/deploy/dstack/docker-compose.gpu.yaml.example (sealed_local:
		// node + digest-pinned engine) as published at v0.37.0.
		"0a828510c8b50488ee985903ec171dd67db0c9d29d9301cfbe9fcc963c76bc95",
		// zs-node-release-list: compose-skeletons
		//
		// ^ ANCHOR, not decoration. zs-node's release-allowlist.yml inserts
		// new entries immediately ABOVE this line on every version tag.
		// Deleting it, duplicating it, or moving it into the other list all
		// FAIL that job rather than silently doing nothing — a `sed`-style
		// no-match would exit 0 and push an empty branch that reads as
		// "already current".
		//
		// The cross-list case is why the marker names its list rather than the
		// tool anchoring on the closing brace: an image reference written in
		// here is never equal to any skeleton digest, so every node running
		// that release is refused with nothing logged anywhere.
	}
}

// TrustedNodeImages holds published references VERBATIM, repository included,
// rather than bare digests: the repository half is what says these bytes are
// the ones CI published, not merely the right bytes served from somewhere else.
func TrustedNodeImages() []string {
	return []string{
		// v0.19.0-alpha.1 — the first tag carrying NODE_CONFIG_YAML, so the
		// first image the measured compose can actually run. Multi-arch index
		// digest, which is what a compose `image:` pins.
		"ghcr.io/txnlab/zs-node@sha256:e9b6c927265197ce8bcd9234d852ab2d4ad8f2166434487835260cc7a519baaf",
		// v0.19.0-alpha.4 — multi-arch index digest, which is what a compose `image:`
		// pins. Inserted by zs-node's release-allowlist workflow.
		"ghcr.io/txnlab/zs-node@sha256:5d6062da1ba20913d06c187bb789eeb0d77759efee71fc68d27f6638e9aba757",
		// v0.19.0 — multi-arch index digest, which is what a compose `image:`
		// pins. Inserted by zs-node's release-allowlist workflow.
		"ghcr.io/txnlab/zs-node@sha256:3fc0c4f37fb2bfb0b7f50889f2a458047adab3a251352c5fb7f222f12de12b2c",
		// v0.19.1 — multi-arch index digest, which is what a compose `image:`
		// pins. Inserted by zs-node's release-allowlist workflow.
		"ghcr.io/txnlab/zs-node@sha256:878292a99694f1c5a882b732eaa19a71c76abefeccb4f1f159ae324489dfff62",
		// v0.20.0 — multi-arch index digest, which is what a compose `image:`
		// pins. Inserted by zs-node's release-allowlist workflow.
		"ghcr.io/txnlab/zs-node@sha256:19f2fc41c5407a92b8fe7d28084b74160b18755219a5404e57ad232f853def01",
		// v0.21.0 — multi-arch index digest, which is what a compose `image:`
		// pins. Inserted by zs-node's release-allowlist workflow.
		"ghcr.io/txnlab/zs-node@sha256:048fa6936e638286821dec7485b6faa39c965d71e9b8df550c20f71e2ab950a9",
		// v0.21.1 — multi-arch index digest, which is what a compose `image:`
		// pins. Inserted by zs-node's release-allowlist workflow.
		"ghcr.io/txnlab/zs-node@sha256:87ab8093d7a516a8a39dd29c31c8c05c03a4863d1ddbf4059598f2937012ceeb",
		// v0.22.0 — multi-arch index digest, which is what a compose `image:`
		// pins. Inserted by zs-node's release-allowlist workflow.
		"ghcr.io/txnlab/zs-node@sha256:41fefcfefd0d235226d22bd75d11a743b0d13d706191b48a71fef889343a50c9",
		// v0.22.1 — multi-arch index digest, which is what a compose `image:`
		// pins. Inserted by zs-node's release-allowlist workflow.
		"ghcr.io/txnlab/zs-node@sha256:6127236d703cc36dc541d8e8bbe0ec86cabf01204d9af78af334c2370f17bfd3",
		// v0.23.0 — multi-arch index digest, which is what a compose `image:`
		// pins. Inserted by zs-node's release-allowlist workflow.
		"ghcr.io/txnlab/zs-node@sha256:d3512188c73fae0bc68764e6be580cfd970701318098a83ae1dac521f6669243",
		// v0.24.0 — multi-arch index digest, which is what a compose `image:`
		// pins. Inserted by zs-node's release-allowlist workflow.
		"ghcr.io/txnlab/zs-node@sha256:3069cc0ee3cdfdf249172147eea274de456f033e7d7d74f88cefb58b466d0f8e",
		// v0.25.0 — multi-arch index digest, which is what a compose `image:`
		// pins. Inserted by zs-node's release-allowlist workflow.
		"ghcr.io/txnlab/zs-node@sha256:aa7cb1b7bb8514e0c15dfacfdef4ec409f7ff7f7356b28beb2fbbfa2a91d6a99",
		// v0.26.0 — multi-arch index digest, which is what a compose `image:`
		// pins. Inserted by zs-node's release-allowlist workflow.
		"ghcr.io/txnlab/zs-node@sha256:c121377681c75c6b75fc896c9614896294f2e0498a7d06a8317320ca0c9f2815",
		// v0.27.0 — multi-arch index digest, which is what a compose `image:`
		// pins. Inserted by zs-node's release-allowlist workflow.
		"ghcr.io/txnlab/zs-node@sha256:431196b2d5310556a696eeb344ee4f8f617124c82a30f3a01942a20d1ae306ae",
		// v0.28.0 — multi-arch index digest, which is what a compose `image:`
		// pins. Inserted by zs-node's release-allowlist workflow.
		"ghcr.io/txnlab/zs-node@sha256:ccac4239e39f9a9dbfe3c4a82a17210f63128ebfd748bde92bd73dac32708811",
		// v0.29.0 — multi-arch index digest, which is what a compose `image:`
		// pins. Inserted by zs-node's release-allowlist workflow.
		"ghcr.io/txnlab/zs-node@sha256:c8b5247c6f17517c6629496dade91beb31362a36c9495734a1da18cd45be3a50",
		// v0.30.0 — multi-arch index digest, which is what a compose `image:`
		// pins. Inserted by zs-node's release-allowlist workflow.
		"ghcr.io/txnlab/zs-node@sha256:1d25580d6f13455a3b5886b09ae73491d3b5a3511302aad4cf57ff61422ec855",
		// v0.31.0 — multi-arch index digest, which is what a compose `image:`
		// pins. Inserted by zs-node's release-allowlist workflow.
		"ghcr.io/txnlab/zs-node@sha256:df3b41b48a1c97ae3571018dc2dd3947d3b3195bcfccab9ddc1cbd759ea5f56b",
		// v0.32.0 — multi-arch index digest, which is what a compose `image:`
		// pins. Inserted by zs-node's release-allowlist workflow.
		"ghcr.io/txnlab/zs-node@sha256:bc259d65a42b18bcd07ee5abf0b4db71b95d9fe0c79957012221e0a4bc7da90b",
		// v0.33.0 — multi-arch index digest, which is what a compose `image:`
		// pins. Inserted by zs-node's release-allowlist workflow.
		"ghcr.io/txnlab/zs-node@sha256:98407a0991f1761854bbdbf0b156b69f7429b724502d3c3b68c108c101085e68",
		// v0.34.0 — multi-arch index digest, which is what a compose `image:`
		// pins. Inserted by zs-node's release-allowlist workflow.
		"ghcr.io/txnlab/zs-node@sha256:825908c7c8ace5d5f5c4fb59e37f7aeb2f46b0f163b9001a1905e475d3587db0",
		// v0.35.0 — multi-arch index digest, which is what a compose `image:`
		// pins. Inserted by zs-node's release-allowlist workflow.
		"ghcr.io/txnlab/zs-node@sha256:21ab716c6da1ed54c1900801953403f701bb18279ebac1ed444d8f31cc72b465",
		// v0.36.0 — multi-arch index digest, which is what a compose `image:`
		// pins. Inserted by zs-node's release-allowlist workflow.
		"ghcr.io/txnlab/zs-node@sha256:f5de8598d10f3470aed7b4154956730322eae8b73e2ac311561c6843d1960cb0",
		// v0.37.0 — multi-arch index digest, which is what a compose `image:`
		// pins. Inserted by zs-node's release-allowlist workflow.
		"ghcr.io/txnlab/zs-node@sha256:cad1953aa05a711309e8609de78ae1dcabdff7102e2c89940f9086b5f1369a3c",
		// v0.38.0 — multi-arch index digest, which is what a compose `image:`
		// pins. Inserted by zs-node's release-allowlist workflow.
		"ghcr.io/txnlab/zs-node@sha256:6a923b79998b94d64b5c3ae7e4c3578c5c7b9590383c234cc7a6525c547019f1",
		// v0.39.0 — multi-arch index digest, which is what a compose `image:`
		// pins. Inserted by zs-node's release-allowlist workflow.
		"ghcr.io/txnlab/zs-node@sha256:9d388f61c5781ccd23fe51db8b8fcf695e15e65e33ac0cbc157f4b09bb879352",
		// v0.40.0 — multi-arch index digest, which is what a compose `image:`
		// pins. Inserted by zs-node's release-allowlist workflow.
		"ghcr.io/txnlab/zs-node@sha256:33b83f803be1823d251cae8f12d594da11db3d1d4c7372b884ae0f39fb5a8198",
		// v0.40.1 — multi-arch index digest, which is what a compose `image:`
		// pins. Inserted by zs-node's release-allowlist workflow.
		"ghcr.io/txnlab/zs-node@sha256:99a14d52b427475dea1cced1146dd590804866bf936c64327fd2b923431ff0ea",
		// v0.41.0 — multi-arch index digest, which is what a compose `image:`
		// pins. Inserted by zs-node's release-allowlist workflow.
		"ghcr.io/txnlab/zs-node@sha256:dafa3ff763d491fd91c6b5e06b5d7654c1a6245aa8a6f34846ddf202773dc265",
		// v0.42.0 — multi-arch index digest, which is what a compose `image:`
		// pins. Inserted by zs-node's release-allowlist workflow.
		"ghcr.io/txnlab/zs-node@sha256:361b764ca7b7b241f6dbcffa018d1c79b64ec306fe8619dda77b47cfe86868b9",
		// v0.43.1 — multi-arch index digest, which is what a compose `image:`
		// pins. Inserted by zs-node's release-allowlist workflow.
		"ghcr.io/txnlab/zs-node@sha256:cb14c37e10d1879bfca3a3487466d6e6179601f9bc819f830889bb55a2963fd1",
		// v0.44.0 — multi-arch index digest, which is what a compose `image:`
		// pins. Inserted by zs-node's release-allowlist workflow.
		"ghcr.io/txnlab/zs-node@sha256:ce4b292230e2d6808e60d9426cd5050cfe7318b4421696999bce7f14f22bd13d",
		// v0.45.0 — multi-arch index digest, which is what a compose `image:`
		// pins. Inserted by zs-node's release-allowlist workflow.
		"ghcr.io/txnlab/zs-node@sha256:6207f731b53ad392df3a189ae9176df35cca5a54a6d194cf5fa8ace2ca8ca773",
		// v0.46.0 — multi-arch index digest, which is what a compose `image:`
		// pins. Inserted by zs-node's release-allowlist workflow.
		"ghcr.io/txnlab/zs-node@sha256:4e80012f9fe46e7303b70f35f9597a5b801936f1a82ef21ec353fcac55152e47",
		// zs-node-release-list: node-images
		//
		// ^ ANCHOR — see the note on the skeleton list's marker above. This is
		// the list that moves on EVERY release, since a binary-only change
		// yields a new image digest and the same skeleton.
	}
}
