/*
 * Copyright (c) 2026. TxnLab Inc.
 * SPDX-License-Identifier: Apache-2.0
 */

package attest

import (
	"encoding/hex"
	"errors"
	"fmt"
)

// BootChain is what a dstack guest image's boot measures, for one image.
//
// WHY RTMR3 IS NOT ENOUGH. Guest software extends RTMR3, so compose-hash and
// os-image-hash are true only if the kernel doing the extending is dstack's.
// A TDX guest running a kernel its operator controls can write dstack-shaped
// events carrying any compose and any trusted os-image-hash, and every RTMR3
// check passes. MRTD (the firmware), RTMR1 (the kernel) and RTMR2 (the kernel
// command line and initramfs) are extended before any guest code runs, so they
// say whose kernel that was. RTMR2 covers the command line, and with it
// dstack.rootfs_hash=, which the initramfs opens the rootfs against with
// dm-verity, so pinning RTMR2 pins the rootfs too.
//
// RTMR0 IS A SET. It measures the TD HOB and the ACPI tables, which the host's
// VMM writes from the instance shape: measured 2026-10-23, it differs between
// Phala's tdx.small and tdx.large and is identical across images for the same
// shape. So each image carries the RTMR0 values measured for it, one per
// shape. A shape nobody measured is refused, and a new shape is a measurement
// to take, the same way a new image is.
type BootChain struct {
	// OSImage is the os-image-hash the RTMR3 replay reports for this image,
	// the key every verifier looks the row up by.
	OSImage string
	// Name is the image's release name, for messages only.
	Name string
	// MRTD, RTMR1 and RTMR2 are fixed per image. Empty on a row whose image is
	// trusted but not yet measured, which VerifyBootChain refuses.
	MRTD, RTMR1, RTMR2 string
	// RTMR0 holds one value per measured instance shape.
	RTMR0 []string
}

func (b BootChain) measured() bool {
	return b.MRTD != "" && b.RTMR1 != "" && b.RTMR2 != "" && len(b.RTMR0) > 0
}

// TrustedDstackBootChains are the boot measurements of every image in
// TrustedDstackOSImages, in the same order: that list is derived from this one,
// so an image cannot be trusted without a row here.
//
// THE VALUES COME FROM BOOTING THE IMAGE, not from a calculation. Each was read
// from Intel-signed quotes of CVMs we deployed with node/internal/tee/
// dstackprobe.sh `matrix`, whose boot logs replay to these registers (the
// rows measured 2026-11-20 took the quote and log from Phala's attestation
// API, with each quote checked against Intel's chain and each log's
// os-image-hash and app-id replayed against it), and the
// MRTD/RTMR1/RTMR2 of an image agreed across every shape and host it ran on.
// Adding an image or a shape means running that grid for it first: an image
// whose row is not measured is refused, and so is a shape whose RTMR0 is not
// listed. Phala changing its VMM can move RTMR0 for the whole fleet at once,
// which reads exactly like a fleet of forged quotes; a refusal on RTMR0 alone,
// with MRTD/RTMR1/RTMR2 matching, is the first thing to check.
//
// Returns fresh slices per call, as TrustedDstackOSImages does.
func TrustedDstackBootChains() []BootChain {
	const (
		// One value per Phala instance shape, identical on every image
		// measured so far.
		rtmr0Small = "68102e7b524af310f7b7d426ce75481e36c40f5d513a9009c046e9d37e31551f0134d954b496a3357fd61d03f07ffe96" // tdx.small, 1 vCPU / 2 GiB
		rtmr0Large = "fb14dc139f33d6fcf474bc8332cac001259fb31cfbcb6b34d4ceeb552a2c4466884a0cbde45ad98a05c5c060c23ad65a" // tdx.large, 4 vCPU / 8 GiB
	)
	// dstack-0.5.9, 0.5.12 and 0.6.1 are not listed: the nodes measured on
	// them took their keys from Phala's earlier KMS, whose root leaked
	// (PhalaKMSKeyProviderIDs), and our fleet has moved to 0.6.5. A node on
	// any of them is refused at the boot chain whatever its KMS.
	return []BootChain{
		{
			// dstack-nvidia-0.5.12, the GPU line (meta-dstack v0.5.12,
			// confirmed 2026-10-19). It replaced dstack-nvidia-0.5.9, which was
			// removed here: a GPU node still on that image is refused.
			//
			// NOT YET MEASURED, so every GPU node is refused until the GPU
			// grid row is run and its values are filled in here.
			OSImage: "91fd5d69ccee3e5ea4f2aeb8c9b632c4358c4ecfc29ba1aa6fb1e402af209829",
			Name:    "dstack-nvidia-0.5.12",
		},
		{
			// dstack-0.6.4 (Dstack-TEE/dstack mkosi-os-v0.6.4, confirmed
			// 2026-11-20). CPU only. Measured 2026-11-20: tdx.small and
			// tdx.large on Phala's prod5 host, read from `phala cvms
			// attestation` as 0.6.5's were. MRTD and RTMR0 are the ones
			// dstack-0.6.1 measured.
			OSImage: "feff3645893ad910d4f0e06d8f553cf80a7c9fede2ce0698fa63116283260366",
			Name:    "dstack-0.6.4",
			MRTD:    "2a674327c50218dba880066b349b8d559d749ed68dce33fd651c184a877d084b07a9e583767a7ad5da13ed91deec2b70",
			RTMR1:   "0d390cdff163d981adbe90bb1d3666463be9de93a83de9b09ad0fe233974fdddc475731ba40d0bdc523efe8887cf82b8",
			RTMR2:   "df939336955fec7a8d316b4ee4fe7b7e0810194c6911aa61c559882ad17984bfb4a7fc7c3112d25a4968f23bd6b907be",
			RTMR0:   []string{rtmr0Small, rtmr0Large},
		},
		{
			// dstack-0.6.5 (Dstack-TEE/dstack mkosi-os-v0.6.5, confirmed
			// 2026-11-20; the release ships no image-hashes.txt). CPU only.
			// Measured 2026-11-20: tdx.small twice and tdx.large, all on
			// Phala's prod5 host, read from `phala cvms attestation` because
			// the container log was not served. MRTD and RTMR0 are the ones
			// dstack-0.6.1 measured; RTMR1 and RTMR2 are its own, and match a
			// production node's quote.
			OSImage: "4771a29e03e93f0e2d5e37174cd8bb1112942c9689deb36b16c5df9e183d8623",
			Name:    "dstack-0.6.5",
			MRTD:    "2a674327c50218dba880066b349b8d559d749ed68dce33fd651c184a877d084b07a9e583767a7ad5da13ed91deec2b70",
			RTMR1:   "2f72a4db2f7de90adeabe55607b0c1cf209fc243bc773f5862d1b00d3bb198e835e99d502e90a24005f0d1368dd24f29",
			RTMR2:   "3d9910a33a26a769c5146dea31bea0d2924a7746ad09e121dabe709eddd5c647716f4d89279e0e24d8dbb93f9cdb605b",
			RTMR0:   []string{rtmr0Small, rtmr0Large},
		},
	}
}

var (
	// ErrBootChainUnknown means no row names the replayed os-image-hash, or
	// the row's image has not been measured yet.
	ErrBootChainUnknown = errors.New("attest: no measured boot chain for this OS image")
	// ErrBootChainMismatch means a boot register differs from the image's row.
	ErrBootChainMismatch = errors.New("attest: the quote's boot chain is not the image's")
)

// VerifyBootChain checks the quote's MRTD and RTMR0-2 against the row for
// osImage, the os-image-hash the RTMR3 replay recovered.
//
// The row is chosen by the REPLAYED os-image-hash and then the hardware
// registers must agree with it. That is the cross-check that matters: a guest
// on another image, or on a kernel of its operator's, claiming a trusted
// os-image-hash in RTMR3 is refused here because its boot registers are the
// other image's.
//
// Values compare by ASCII lowercase rather than strings.EqualFold, whose
// Unicode folding the TypeScript twin's toLowerCase does not reproduce.
func VerifyBootChain(quote []byte, osImage string, chains []BootChain) error {
	var row *BootChain
	for i := range chains {
		if osImage != "" && sameHex(chains[i].OSImage, osImage) {
			row = &chains[i]
			break
		}
	}
	if row == nil {
		return fmt.Errorf("%w (os-image-hash %q)", ErrBootChainUnknown, osImage)
	}
	if !row.measured() {
		return fmt.Errorf("%w (%s is trusted but not yet measured)", ErrBootChainUnknown, row.Name)
	}
	reg := func(name string, got []byte, ok bool) (string, error) {
		if !ok {
			return "", fmt.Errorf("%w to hold %s: got %d bytes", ErrShortQuote, name, len(quote))
		}
		return hex.EncodeToString(got), nil
	}
	mrtd, ok := QuoteMRTD(quote)
	got, err := reg("MRTD", mrtd, ok)
	if err != nil {
		return err
	}
	if !sameHex(got, row.MRTD) {
		return fmt.Errorf("%w: MRTD %s is not %s's", ErrBootChainMismatch, got, row.Name)
	}
	for _, n := range []int{1, 2} {
		r, ok := QuoteRTMR(quote, n)
		if got, err = reg(fmt.Sprintf("RTMR%d", n), r, ok); err != nil {
			return err
		}
		want := row.RTMR1
		if n == 2 {
			want = row.RTMR2
		}
		if !sameHex(got, want) {
			return fmt.Errorf("%w: RTMR%d %s is not %s's", ErrBootChainMismatch, n, got, row.Name)
		}
	}
	r0, ok := QuoteRTMR(quote, 0)
	if got, err = reg("RTMR0", r0, ok); err != nil {
		return err
	}
	for _, v := range row.RTMR0 {
		if sameHex(got, v) {
			return nil
		}
	}
	return fmt.Errorf("%w: RTMR0 %s matches no measured instance shape of %s "+
		"(MRTD, RTMR1 and RTMR2 match, so this is a host configuration nobody measured)",
		ErrBootChainMismatch, got, row.Name)
}

func sameHex(a, b string) bool { return asciiLower(a) == asciiLower(b) }

// Bytewise, so invalid UTF-8 is compared as it is rather than folded to
// U+FFFD the way strings.Map would.
func asciiLower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if 'A' <= c && c <= 'Z' {
			b[i] = c + ('a' - 'A')
		}
	}
	return string(b)
}
