/*
 * Copyright (c) 2026. TxnLab Inc.
 * SPDX-License-Identifier: Apache-2.0
 */

package attest

// TrustedDstackOSImages are the PRODUCTION dstack guest images this build
// recognizes.
//
// IT LIVES HERE BECAUSE EVERY CONSUMER NEEDS THE SAME LIST AND NONE OF THEM
// CAN DERIVE IT. The proxy and the browser client appraise NODES with it; a
// node appraises its own ACI/1 UPSTREAM with it. Those are different questions
// about the same fleet of guest images, and two Go copies reaching different
// verdicts on identical evidence is the failure the shared attest module
// exists to prevent. `zs-proxy`'s defaultTrustedOSImages delegates here, and
// proto/ts/src/attest/trust-lists.ts, which the TS SDK and the browser client
// read, is generated from it (TestTrustListTwinVectors fails while that file
// is stale).
//
// A DEV IMAGE MUST NEVER BE ADDED. This list is the only thing that catches a
// quote taken on `dstack-dev-*`, where every other check in the chain passes
// identically while the platform's hardening guarantees do not hold — and
// `phala deploy` picked a dev image on its own when `--image` was omitted
// (measured 2026-08-25), so it is a mistake that ships rather than a
// hypothetical.
//
// THIS VALUE IS ON NO AUTOMATION. It moves when Phala ships a guest image, and
// nothing anywhere notices a stale entry: the deploy succeeds, the quote
// verifies, and payers route elsewhere with nothing logged. Re-read it from
// `phala os-images`, measure the image's boot chain on every shape the fleet
// uses (dstackprobe.sh `matrix`), regenerate the TypeScript twin
// (`go test ./attest -run TestTrustListTwinVectors -update-trust-lists`) and
// the compose vectors, and update the two hand copies in the same change: the
// live test's assets table (which fails while it is missing an entry) and
// node/internal/tee/dstackprobe.sh's ds_os_image_hash, which nothing pins.
// Images before 0.6.0 are `Dstack-TEE/meta-dstack` releases; from 0.6.0 they
// are `mkosi-os-v*` releases of `Dstack-TEE/dstack`, built by a different
// backend, whose digest.txt the live test reads; 0.6.1 also lists it in an
// image-hashes.txt, which 0.6.5 does not ship.
//
// Removing an entry de-routes every node still on that image, and refuses any
// ACI upstream on it too, since node's upstream attestation reads this list.
//
// DERIVED FROM TrustedDstackBootChains, where each entry and its provenance is
// written, so an image cannot be trusted without a boot-chain row. A row the
// grid has not measured yet keeps the image here and refuses it at the boot
// chain, which says why in a way an absent entry would not.
//
// What pins the digests in the DEFAULT suite is weaker than it looks:
// testdata/compose_vectors.json and the TypeScript twin are both generated
// from this list, so a changed digit goes red in TestComposeVectors and
// TestTrustListTwinVectors only as a DISAGREEMENT with a stale copy.
// Regenerating satisfies them, and a digit wrong here is wrong in every copy
// and invisible to both. TestLive_TrustedOSImages_MatchTheVendorRelease
// (`-tags osimageslive`) is the only check that the value is right. Run it
// when adding or changing an entry.
//
// Every entry was confirmed against the vendor release: digest.txt is this
// exact string AND equals sha256(sha256sum.txt). The second equality is what
// makes the value mean something, because sha256sum.txt commits to ovmf.fd,
// bzImage, initramfs.cpio.gz and metadata.json, and metadata.json carries the
// dm-verity rootfs hash. So the one number dstack measures transitively fixes
// firmware, kernel, initramfs and rootfs — and the boot chain is what makes the
// guest's claim of that number trustworthy.
//
// Returns a fresh slice per call: it lands in config structs callers mutate,
// and a shared backing array would let one embedder's append be observed by
// the next.
func TrustedDstackOSImages() []string {
	chains := TrustedDstackBootChains()
	out := make([]string, len(chains))
	for i, c := range chains {
		out[i] = c.OSImage
	}
	return out
}

// OSImagesWithoutSSHDaemon are the guest images whose filesystems were
// enumerated and found to contain NO way to consume an authorized_keys file.
// It is the set ComposePolicy.RootBackdoorSafeOSImages is built from.
//
// SEPARATE FROM TrustedDstackOSImages AND DELIBERATELY SHORTER. Trusting an
// image says its measurement maps to a published production artifact; naming it
// here says someone opened it and looked. The second does not follow from the
// first, and conflating them is what let a root-backdoor concession apply to an
// image nobody had checked — see ComposePolicy.RootBackdoorSafeOSImages for what
// that cost. A new dstack release joins the list above as soon as its digest is
// confirmed against the vendor; it joins THIS list only after the scan.
//
// THE PROCEDURE, run identically on both entries on 2026-10-19:
//
//  1. Bind the rootfs to the digest. digest.txt == sha256(sha256sum.txt), every
//     listed artifact re-hashes to its entry, and `veritysetup verify` of
//     rootfs.img.verity against the dstack.rootfs_hash= and dstack.rootfs_size=
//     values in metadata.json's cmdline passes — the same parameters the
//     initramfs /init hands to
//     `veritysetup open` at boot. A one-digit-wrong root hash was confirmed to
//     fail, so the pass means something. Without this step the scan describes a
//     file with the right name, not the bytes that boot.
//  2. List the squashfs DIRECTORY TABLE (`unsquashfs -lls`) and the initramfs
//     (`cpio -it`), and ASSERT THE CONTROL NAMES PRESENT (systemd, busybox,
//     bash, docker, containerd, dstack-guest-agent, init, mount, modprobe, sh;
//     all ten in the rootfs). A raw byte scan is not the procedure: squashfs
//     keeps names in zlib-compressed metadata blocks, so grepping the image
//     reports a confident false clean, which is what the first attempt did.
//  3. No SSH server and nothing that reads authorized_keys: absent from both
//     are sshd, ssh, openssh, dropbear, tinyssh, ssh-keygen, ssh-agent,
//     sshd_config, authorized_keys and host keys. The only "ssh" names are
//     libssh.so.4 (and its target libssh.so.4.9.6), cryptsetup-ssh and
//     libcryptsetup-token-ssh.so, which are systemd-cryptenroll's SSH-token
//     plugin, a client library.
//  4. No console login is STARTED, which is narrower than "none is present".
//     The initramfs carries busybox getty, shadow login, su and sulogin, and
//     the rootfs carries su, sulogin and systemd-sulogin-shell.
//     - getty/login: the initramfs /init only opens verity and switch_roots
//     (under set -e, so a failure panics rather than dropping to a shell).
//     The rootfs has no agetty, no getty@ / serial-getty@ unit and no
//     systemd-getty-generator; multi-user.target's wants/getty.target is a
//     dangling symlink. So console=ttyS0 produces no serial getty.
//     - sulogin: its only starters are emergency.service and rescue.service.
//     Every OnFailure=emergency.target is on a boot-time unit (initrd-*,
//     local-fs.target, systemd-fsck-root), all of which settle before
//     dstack-prepare.service — ordered after network-online — mounts the
//     writable overlay on /etc. Until then root is locked (`*` in both
//     images' /etc/shadow). That ordering is what makes DSTACK_ROOT_PASSWORD
//     inert too, not the lock alone: the pre-launch script can set a
//     password for the rest of that boot, but nothing reaches sulogin
//     afterwards. The overlay's upper dir is tmpfs (/var/volatile), so a
//     reboot restores the lock. kernel.sysrq = 16 (sync only), and
//     ctrl-alt-del.target is reboot.target.
//     The 2026-09-25 write-up of 0.5.9
//     (plans/future/tee/phala-revalidation-2026-09-25.md § 9.2) said getty and
//     login were absent; they were not, and that sentence is wrong.
//
// TWO PREMISES THE SCAN CANNOT CHECK. First, the kernel command line is the
// published one (metadata.json's cmdline). The rootfs ships
// systemd-run-generator and systemd-debug-generator, so `systemd.run=` or
// `systemd.unit=emergency.target` plus `SYSTEMD_SULOGIN_FORCE` on a host-chosen
// cmdline would give root with every name above unchanged. The cmdline is
// measured into RTMR2, which VerifyBootChain pins per image, so this premise
// holds for every verifier that runs it. Second, the scan covers the
// IMAGE, not the upstream's own containers; see ComposePolicy
// .RootBackdoorSafeOSImages for that half.
//
// DSTACK-0.6.5, scanned 2026-12-16 by the same four steps (the steps above
// describe 0.5.x where the two differ). From Dstack-TEE/dstack release
// mkosi-os-v0.6.5, asset dstack-0.6.5.tar.gz (metadata.json is_dev false).
//  1. digest.txt == sha256(sha256sum.txt) == the os-image-hash below, and all
//     nine listed artifacts re-hash. The rootfs is now a GPT disk whose one
//     partition, dstack-rootfs, holds the squashfs with its verity tree after
//     it, so the partition was cut out (sectors 2048..+1193984) and verified
//     as /init opens it: `veritysetup verify part part c9092cf7…f070
//     --hash-offset=605732864` passes, and a one-digit-wrong hash fails.
//     Those are the dstack.rootfs_hash and dstack.rootfs_size of the cmdline
//     TestBootChain065_PinsTheScannedCmdline replays to the row's RTMR2, so
//     the scanned rootfs is the one the measured boot mounts.
//  2. The squashfs is zstd-compressed; `unsquashfs -lls` lists 15,243
//     entries, one per inode, and all ten control names are present.
//  3. No sshd, ssh, scp, sftp-server, ssh-keygen, ssh-agent, dropbear,
//     tinyssh, host keys, ssh.service or systemd-ssh-generator. What "ssh"
//     names remain have nothing to run them: an sshd_config.d fragment and
//     an ssh.service.d drop-in (for the development image) whose binaries
//     and unit are absent, systemd's client proxy helpers with no client,
//     ssh-access.target, an empty /root/.ssh, and libssh2. One writer of
//     /root/.ssh/authorized_keys exists, tmpfiles' provision.conf fed by the
//     ssh.authorized_keys.root credential; the measured cmdline's
//     systemd.import_credentials=no disables it, and no server would read
//     the file. Nothing in dstack-util, dstack-guest-agent or dstack-volume
//     reads authorized_keys, ssh_authorized_keys or a root password from
//     /dstack/user_config; dstack-util reads only its launch token there.
//  4. The initramfs holds no getty, login, su or sulogin links, only the
//     static busybox (which has those applets, invoked by nothing) and
//     veritysetup, and /init still panics on failure. The rootfs has no
//     agetty or login; getty@, serial-getty@ and debug-shell are masked, and
//     getty.target is again a dangling want. The kernel is built without
//     MAGIC_SYSRQ and without VT. systemd-firstboot is enabled but skipped
//     (/etc is read-only squashfs at sysinit, and credential import is off).
//     sulogin's starters and the OnFailure ordering are as above, root is
//     `*`, and nothing references DSTACK_ROOT_PASSWORD.
//
// So on 0.6.5 the cmdline premise carries a second rule as well:
// systemd.import_credentials=no. TestBootChain065_PinsTheScannedCmdline
// shows the boot-chain row's RTMR2, read from a production quote, is the
// replay of exactly the published cmdline, switch included.
//
// What stays off the list: dstack-0.5.9 and 0.5.12 were scanned but are no
// longer trusted (TrustedDstackBootChains), and this list must stay a subset
// of that one. dstack-nvidia-0.5.12 and dstack-0.6.4 are trusted and not
// scanned: the nvidia rootfs is a different, larger image, and no 0.6
// release inherits another's scan. An upstream on either gets the STRICT
// root-backdoor rule. Add an image once its scan is run, not before.
func OSImagesWithoutSSHDaemon() []string {
	return []string{
		"4771a29e03e93f0e2d5e37174cd8bb1112942c9689deb36b16c5df9e183d8623", // dstack-0.6.5
	}
}
