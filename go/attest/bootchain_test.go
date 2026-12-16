/*
 * Copyright (c) 2026. TxnLab Inc.
 * SPDX-License-Identifier: Apache-2.0
 */

package attest

import (
	"bytes"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"slices"
	"strings"
	"testing"
	"unicode/utf16"
)

const (
	bootTestImage059    = "bd369a8c2f9edb2b52dad48ac8e0b32dde5f1337c423a506b48d07403a7d8033"
	bootTestImage065    = "4771a29e03e93f0e2d5e37174cd8bb1112942c9689deb36b16c5df9e183d8623"
	bootTestImageNvidia = "91fd5d69ccee3e5ea4f2aeb8c9b632c4358c4ecfc29ba1aa6fb1e402af209829"
)

// load065 is the quote and event log of the 0.6.5 capture, a production
// node's evidence bundle as served on 2026-12-01.
func load065(t *testing.T) (rawLog string, quote []byte) {
	t.Helper()
	raw, err := os.ReadFile("../../testdata/attest/dstack065_bundle.json")
	if err != nil {
		t.Fatalf("read the 0.6.5 capture: %v", err)
	}
	var b struct {
		CPUReport string `json:"cpu_report"`
		EventLog  string `json:"event_log"`
	}
	if err := json.Unmarshal(raw, &b); err != nil {
		t.Fatalf("parse the 0.6.5 capture: %v", err)
	}
	quote, err = base64.StdEncoding.DecodeString(b.CPUReport)
	if err != nil {
		t.Fatalf("decode the 0.6.5 quote: %v", err)
	}
	return b.EventLog, quote
}

// rowOf is the built-in row keyed by osImage.
func rowOf(t *testing.T, chains []BootChain, osImage string) BootChain {
	t.Helper()
	i := slices.IndexFunc(chains, func(c BootChain) bool { return c.OSImage == osImage })
	if i < 0 {
		t.Fatalf("no built-in boot chain for %s", osImage)
	}
	return chains[i]
}

// The verdict vectors pin the verifier's use of this; these pin which
// error class each refusal is, which only Go's callers branch on.
func TestVerifyBootChain(t *testing.T) {
	_, quote := load065(t)
	chains := TrustedDstackBootChains()
	if err := VerifyBootChain(quote, bootTestImage065, chains); err != nil {
		t.Fatalf("the capture refused: %v", err)
	}
	if err := VerifyBootChain(quote, strings.ToUpper(bootTestImage065), chains); err != nil {
		t.Errorf("an uppercase os-image-hash refused: %v", err)
	}
	// dstack-0.5.9 is no longer trusted: its nodes took their keys from the
	// KMS whose root leaked.
	_, quote059 := loadVectors(t)
	if err := VerifyBootChain(quote059, bootTestImage059, chains); !errors.Is(err, ErrBootChainUnknown) {
		t.Errorf("the 0.5.9 capture: err = %v, want ErrBootChainUnknown", err)
	}

	unknown := []struct{ name, osImage string }{
		{"untrusted image", strings.Repeat("ab", 32)},
		{"unmeasured row", bootTestImageNvidia},
		{"empty image", ""},
	}
	for _, c := range unknown {
		if err := VerifyBootChain(quote, c.osImage, chains); !errors.Is(err, ErrBootChainUnknown) {
			t.Errorf("%s: err = %v, want ErrBootChainUnknown", c.name, err)
		}
	}
	// ASCII folding only: the Kelvin sign U+212A folds to k under Unicode
	// rules, which the TypeScript twin's toLowerCase would apply. The TS
	// test carries the same input.
	own := rowOf(t, chains, bootTestImage065)
	kRow := own
	kRow.OSImage = "k"
	if err := VerifyBootChain(quote, "K", []BootChain{kRow}); !errors.Is(err, ErrBootChainUnknown) {
		t.Errorf("Kelvin sign against a row keyed k: err = %v, want ErrBootChainUnknown", err)
	}
	// An empty replayed image must not select a row whose key is empty too.
	blank := own
	blank.OSImage = ""
	if err := VerifyBootChain(quote, "", []BootChain{blank}); !errors.Is(err, ErrBootChainUnknown) {
		t.Errorf("empty image against an empty-keyed row: err = %v, want ErrBootChainUnknown", err)
	}
	// Each of the four fields that makes a row measured, emptied alone.
	for i, empty := range []func(*BootChain){
		func(b *BootChain) { b.MRTD = "" },
		func(b *BootChain) { b.RTMR1 = "" },
		func(b *BootChain) { b.RTMR2 = "" },
		func(b *BootChain) { b.RTMR0 = nil },
	} {
		row := own
		row.RTMR0 = slices.Clone(own.RTMR0)
		empty(&row)
		if err := VerifyBootChain(quote, bootTestImage065, []BootChain{row}); !errors.Is(err, ErrBootChainUnknown) {
			t.Errorf("field %d empty: err = %v, want ErrBootChainUnknown", i, err)
		}
	}

	regs := []struct {
		name string
		get  func([]byte) ([]byte, bool)
	}{
		{"MRTD", QuoteMRTD},
		{"RTMR0", func(q []byte) ([]byte, bool) { return QuoteRTMR(q, 0) }},
		{"RTMR1", func(q []byte) ([]byte, bool) { return QuoteRTMR(q, 1) }},
		{"RTMR2", func(q []byte) ([]byte, bool) { return QuoteRTMR(q, 2) }},
	}
	for _, r := range regs {
		q := bytes.Clone(quote)
		reg, _ := r.get(q)
		reg[len(reg)-1] ^= 1
		if err := VerifyBootChain(q, bootTestImage065, chains); !errors.Is(err, ErrBootChainMismatch) {
			t.Errorf("%s flipped: err = %v, want ErrBootChainMismatch", r.name, err)
		}
	}
	// RTMR3 is the replay's register, not the boot chain's.
	q := bytes.Clone(quote)
	r3, _ := QuoteRTMR(q, 3)
	r3[0] ^= 1
	if err := VerifyBootChain(q, bootTestImage065, chains); err != nil {
		t.Errorf("RTMR3 flipped: refused: %v", err)
	}

	// RTMR2 ends last of the four, so it is the one a short quote misses.
	end := quoteHeaderLen + bodyRTMR0 + 3*48
	if err := VerifyBootChain(quote[:end-1], bootTestImage065, chains); !errors.Is(err, ErrShortQuote) {
		t.Errorf("one byte short: err = %v, want ErrShortQuote", err)
	}
	if err := VerifyBootChain(quote[:end], bootTestImage065, chains); err != nil {
		t.Errorf("exactly long enough: refused: %v", err)
	}
}

func TestTrustedDstackBootChains(t *testing.T) {
	chains := TrustedDstackBootChains()
	var keys []string
	for _, c := range chains {
		keys = append(keys, c.OSImage)
	}
	if !slices.Equal(keys, TrustedDstackOSImages()) {
		t.Errorf("TrustedDstackOSImages = %v, want the boot-chain keys %v", TrustedDstackOSImages(), keys)
	}
	// An image cleared for the root-backdoor carve-out rests on the boot
	// chain pinning its command line, so it must have a measured row.
	for _, img := range OSImagesWithoutSSHDaemon() {
		i := slices.IndexFunc(chains, func(c BootChain) bool { return c.OSImage == img })
		if i < 0 || !chains[i].measured() {
			t.Errorf("%s is in OSImagesWithoutSSHDaemon without a measured boot chain", img)
		}
	}
	i := slices.IndexFunc(chains, func(c BootChain) bool { return c.OSImage == bootTestImage065 })
	chains[i].RTMR0[0] = "mutated"
	if TrustedDstackBootChains()[i].RTMR0[0] == "mutated" {
		t.Error("TrustedDstackBootChains shares its RTMR0 backing array across calls")
	}
}

// cmdline065 is metadata.json's cmdline in dstack-0.6.5.tar.gz
// (mkosi-os-v0.6.5), the image whose SSH scan is recorded in
// OSImagesWithoutSSHDaemon's godoc.
const cmdline065 = "console=ttyS0 init=/init panic=1 net.ifnames=0 biosdevname=0 mce=off " +
	"oops=panic pci=noearly random.trust_cpu=y random.trust_bootloader=n tsc=reliable " +
	"no-kvmclock systemd.gpt_auto=0 systemd.import_credentials=no " +
	"dstack.rootfs_hash=c9092cf746155a85fa6e90737b55641684f3af7fc9d96026790ce3fab627f070 " +
	"dstack.rootfs_size=605732864"

// TestBootChain065_PinsTheScannedCmdline backs the 0.6.5 scan's cmdline
// premise with the measurement rather than the release's word. The scan
// leaves one authorized_keys writer live unless systemd.import_credentials=no
// is on the command line, and the boot-chain row's RTMR2 was read from a
// production quote, not computed from the release. So: the row's RTMR2 must be
// the replay of this cmdline (as OVMF measures it, UTF-16LE with
// " initrd=initrd" and a terminating NUL) followed by the capture's initrd
// event, and that cmdline must carry the switch.
func TestBootChain065_PinsTheScannedCmdline(t *testing.T) {
	rawLog, _ := load065(t)
	var events []struct {
		IMR    int    `json:"imr"`
		Digest string `json:"digest"`
	}
	if err := json.Unmarshal([]byte(rawLog), &events); err != nil {
		t.Fatalf("parse the 0.6.5 event log: %v", err)
	}
	var rtmr2 []string
	for _, e := range events {
		if e.IMR == 2 {
			rtmr2 = append(rtmr2, e.Digest)
		}
	}
	if len(rtmr2) != 2 {
		t.Fatalf("RTMR2 events = %d, want the cmdline and the initrd", len(rtmr2))
	}
	measure := func(cmdline string) []byte {
		u := utf16.Encode([]rune(cmdline + " initrd=initrd\x00"))
		b := make([]byte, 0, 2*len(u))
		for _, c := range u {
			b = append(b, byte(c), byte(c>>8))
		}
		d := sha512.Sum384(b)
		return d[:]
	}
	replay := func(digests ...[]byte) string {
		acc := make([]byte, sha512.Size384)
		for _, d := range digests {
			s := sha512.Sum384(append(acc, d...))
			acc = s[:]
		}
		return hex.EncodeToString(acc)
	}
	initrd, err := hex.DecodeString(rtmr2[1])
	if err != nil {
		t.Fatalf("decode the initrd digest: %v", err)
	}
	row := rowOf(t, TrustedDstackBootChains(), bootTestImage065)
	if got := replay(measure(cmdline065), initrd); got != row.RTMR2 {
		t.Fatalf("RTMR2 from the published cmdline = %s, want the row's %s", got, row.RTMR2)
	}
	// The replay above pins the whole literal, so this only has to hold the
	// literal to the premise the scan relies on.
	if !slices.Contains(strings.Fields(cmdline065), "systemd.import_credentials=no") {
		t.Error("the pinned cmdline does not carry systemd.import_credentials=no")
	}
}
