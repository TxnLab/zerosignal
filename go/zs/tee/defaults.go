/*
 * Copyright (c) 2026. TxnLab Inc.
 * SPDX-License-Identifier: Apache-2.0
 */

package tee

import (
	"log/slog"

	"github.com/TxnLab/zerosignal/go/attest"
)

// DefaultComposePolicy is the compose policy a payer runs out of the box: the
// shared rules, with the published zs-node releases as the only workloads
// that verify.
//
// The release match is ENFORCED, which is what lets DefaultVerifier carry
// no compose hashes: a node is identified by the release it runs, not by a
// per-deployment digest a payer would have to collect by hand.
func DefaultComposePolicy() attest.ComposePolicy {
	p := attest.ZeroSignalComposePolicy()
	p.TrustedComposeSkeletons = attest.TrustedComposeSkeletons()
	p.TrustedNodeImages = attest.TrustedNodeImages()
	p.EnforceComposeSkeleton = true
	return p
}

// DefaultVerifier verifies dstack evidence against the production guest
// images and the published zs-node releases this build knows, the same trust
// zs-proxy ships with. zs.New uses it when Config.TEEVerifier is nil.
//
// A release newer than this build verifies on the record its node carries,
// signed by zs-node's release workflow. The lists are never served: whoever
// served one would decide which workloads count as attested. What this build
// can't learn that way is a new guest image, boot script or KMS, so a node on
// one of those is refused until the build is updated.
func DefaultVerifier(log *slog.Logger) *BundleVerifier {
	releases := attest.NodeReleasePolicy()
	return &BundleVerifier{
		TrustedOSImages: attest.TrustedDstackOSImages(),
		ComposePolicy:   DefaultComposePolicy(),
		Releases:        &releases,
		Log:             log,
	}
}
