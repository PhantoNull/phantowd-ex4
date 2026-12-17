<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors -->

# EX4 release verification and recovery rehearsal

The signed example is [research release v0.1.0-research.1](https://github.com/PhantoNull/phantowd-ex4/releases/tag/v0.1.0-research.1).
Its signed model is `phantowd-ex4-research` and its revision is
`qemu-armv5-only`. The [hardware matrix](HARDWARE-QUALIFICATION.md) lists
the current physical support status. Keep the EX4 in service and its disks
outside this rehearsal. [G8](../../../ROADMAP.md#g8-qualifying-m10-while-preserving-the-only-ex4)
reserves physical NAND, boot and recovery work for a second dedicated unit.

## Verify the release on a Linux host

Run the following in Bash from the source checkout. Use the Go SDK pinned in
`versions.env` and ensure `jq` is available. Set `BUNDLE_DIR` to a local
directory containing all assets from the exact tag. Set `TRUSTED_RESEARCH_KEY`
to the raw Ed25519 public key obtained through a separate trusted channel.
Set `EXPECTED_RESEARCH_KEY_ID` to the fingerprint confirmed through a trusted
channel independent of the release assets. Its format is `sha256:` followed
by the lowercase hexadecimal SHA-256 of the raw 32-byte public key. Set
`EXPECTED_RESEARCH_SOURCE_COMMIT` to the full checkout commit recorded in
the independent build evidence for this tag. The published research example
used `1cbe30932f900dc0731f2dca03e8b4d62b355db8`.
Set `EVIDENCE_DIR` to a new private directory for the binary and small JSON reports.
The example builds the current host tool for its staging rehearsal.

```bash
set -euo pipefail
bundle=$(realpath -- "$BUNDLE_DIR")
key=$(realpath -- "$TRUSTED_RESEARCH_KEY")
(umask 077; mkdir -- "$EVIDENCE_DIR")
evidence=$(realpath -- "$EVIDENCE_DIR")
lab="$evidence/phantowd-lab"
git rev-parse --verify HEAD > "$evidence/tool-source-commit.txt"
GOTOOLCHAIN=local GOPROXY=off go -C tools/phantowd-lab build -o "$lab" ./cmd/phantowd-lab

release=v0.1.0-research.1
args=(
  --manifest "$bundle/manifest.json"
  --signature "$bundle/manifest.sig"
  --public-key "$key"
  --expected-key-id "$EXPECTED_RESEARCH_KEY_ID"
  --expected-source-commit "$EXPECTED_RESEARCH_SOURCE_COMMIT"
  --artifacts "$bundle"
  --model phantowd-ex4-research
  --revision qemu-armv5-only
  --channel nightly
  --installer-version "$release"
)
"$lab" inspect-release "${args[@]}" > "$evidence/release.json"
jq -e --arg release "$release" --arg key_id "$EXPECTED_RESEARCH_KEY_ID" \
       --arg commit "$EXPECTED_RESEARCH_SOURCE_COMMIT" '
       .release_version == $release and .signing_key_id == $key_id
       and .source_commit == $commit and .source_commit_status == "matched"
       and .valid and .signature_valid and .artifacts_valid
       and .target_matched and .channel_matched
       and .hardware_qualified == false
       and .installation_authorized == false' "$evidence/release.json"
```

The command exits 0 when the signed research target and all payload hashes
match. The report records the manifest digest, signing key fingerprint and
the signed source commit. A source mismatch returns exit 2 before payload
access. Keep the independent build evidence with the report.
The research release declares a minimum verifier version of
`v0.1.0-research.1`. The example supplies that exact version for this
compatibility check.

## Rehearse staging and an upgrade refusal

Continue in the same Bash session. The first command verifies a private
temporary copy, syncs it, reads it back and removes it. It returns exit 3,
`staging_verified: true`, an empty write list and unassigned destinations.
The second command simulates offering the same release version again. It
returns exit 2 before any payload check.

```bash
status=0
"$lab" plan-install "${args[@]}" --verify-staging > "$evidence/staging.json" || status=$?
test "$status" -eq 3
jq -e '.status == "refused" and .staging_verified and .verification.valid
       and .installation_authorized == false and .write_operations == []
       and (.logical_payloads | length > 0 and all(.destination == "unassigned"))' "$evidence/staging.json"

status=0
"$lab" inspect-release "${args[@]}" --current-version "$release" --require-upgrade \
  > "$evidence/same-version.json" || status=$?
test "$status" -eq 2
jq -e '.signature_valid and .target_matched and .channel_matched
       and .upgrade_prerequisite.evaluated
       and .upgrade_prerequisite.strictly_newer == false
       and .artifacts_checked == false' "$evidence/same-version.json"
```

Keep the three JSON reports with the exact checkout commit and release
identifier. The refusal reports distinguish signature, targeting, version
and staging failures during qualification.
To interrupt a running host rehearsal, use Ctrl-C or send SIGTERM. The tool
stops verification, removes its temporary staging files and returns a
cancellation error.

## Verify the published release directly on GitHub

Continue in the same Bash session with the independently confirmed key,
fingerprint and source commit. The verification checks the exact tag and
authenticates its signed manifest before downloading the payloads. Compare
the result with the offline report from the same release.

```bash
"$lab" inspect-github-release --tag "$release" --public-key "$key" \
  --expected-key-id "$EXPECTED_RESEARCH_KEY_ID" \
  --expected-source-commit "$EXPECTED_RESEARCH_SOURCE_COMMIT" \
  --model phantowd-ex4-research --revision qemu-armv5-only --channel nightly \
  --installer-version "$release" > "$evidence/github-release.json"
jq -e --arg release "$release" --slurpfile offline "$evidence/release.json" '
    .tag == $release and .verification == $offline[0]' "$evidence/github-release.json"
```

Retain the GitHub release ID with both reports. The command checks each
payload as it streams and needs no temporary payload directory.
The host replay verified all 13 signed assets of this tag with an unusable
temporary path and matched the retained offline verification report.
The documented verification, staging and same-version refusal commands also
passed with the host tool built from `6ccfa97b`. The replay matched all 15
downloads to the retained asset inventory for immutable release `437755559`.
The host verifier also rejected this signed research bundle for the physical
model identifier `wd-my-cloud-ex4` before reading any payloads.
[Research release](https://github.com/PhantoNull/phantowd-ex4/releases/tag/v0.1.0-research.1)

## Rehearse a candidate and its signed fallback together

Use the candidate's verification arguments in the same `args` array.
Set `EXPECTED_CANDIDATE_MANIFEST_SHA256` from the independent approval
record for the selected candidate.
Set `CURRENT_RELEASE` to the exact version recorded for the approved
fallback, `FALLBACK_BUNDLE` to its local bundle directory, and
`EXPECTED_FALLBACK_MANIFEST_SHA256` to the manifest SHA-256 from its retained
verification report. Both bundles must use their approved signing key and
the same model, revision and channel. The candidate must be newer. Provide
enough host scratch space for both payload sets at once. The rehearsal reads
the fallback back again after staging the candidate and removes both sets
before returning.

For a bounded host rehearsal, add `--staging-limit-bytes "$STAGING_LIMIT_BYTES"`
to the command. The tool checks both signatures and compares the total payload
length from the manifests to that limit before copying either bundle. Set the
limit from the scratch budget after reserving filesystem and operating space.
On Linux, macOS and Windows the rehearsal also checks the scratch filesystem
before opening either payload set. Linux and macOS account for each file's
blocks separately and check the reported file entries for both bundles and
their directories. Windows checks the available bytes for the caller. A
shortfall returns exit 2 with `staging_space_unavailable` and leaves both
payload sets unchecked.

```bash
status=0
"$lab" plan-install "${args[@]}" --current-version "$CURRENT_RELEASE" --verify-staging \
  --expected-manifest-sha256 "$EXPECTED_CANDIDATE_MANIFEST_SHA256" \
  --fallback-bundle "$FALLBACK_BUNDLE" --expected-fallback-manifest "$EXPECTED_FALLBACK_MANIFEST_SHA256" \
  > "$evidence/upgrade-pair.json" || status=$?
test "$status" -eq 3
jq -e --arg fallback "$EXPECTED_FALLBACK_MANIFEST_SHA256" '
    .status == "refused" and .staging_verified
    and .verification.valid and .verification.upgrade_prerequisite.strictly_newer
    and .verification.manifest_sha256_status == "matched"
    and .fallback.verification.valid and .fallback.verification.manifest_sha256 == $fallback
    and .installation_authorized == false and .write_operations == []' "$evidence/upgrade-pair.json"
```

Retain the two manifest digests with the preview. The synthetic fixture
exercises the two-bundle path, including refusal of a wrong fallback digest,
an untrusted signature and corrupted payloads.

For two archived RC0 research builds, add `--rc0-comparison-receipt` with
the candidate receipt and `--fallback-rc0-comparison-receipt` with the
independently verified fallback receipt. Keep the exact fallback manifest
pin. To bind the rehearsal to the exact approved receipts, also supply
`--rc0-comparison-receipt-sha256` and
`--fallback-rc0-comparison-receipt-sha256` with the independently recorded
digests. A different receipt is refused before either manifest is opened.
Each receipt supplies the expected source commit and the full roster of
payload names and hashes for that bundle. The verifier checks both bundles'
signed metadata before staging either set. Compare
`verification.expected_rc0_comparison_sha256` and
`fallback.verification.expected_rc0_comparison_sha256` with the SHA-256 of
the two retained receipts. A receipt for an unrelated build gives exit 2
with both payload sets unchecked.
[Match signed metadata to the retained build](../../../support/REPRODUCIBILITY.md#match-signed-metadata-to-the-retained-build)

After both RC0 payload sets pass staging and readback, the schema 2 preview
includes `rc0_trial_images.candidate_sha256` and
`rc0_trial_images.fallback_sha256`. Each identifies the QEMU boot set by
hashing the three canonical checksum rows for the kernel, DTB and root
filesystem, in that order. The preview refuses a pair with the same root
filesystem before staging. Keep the two values with the approved receipts for
[journal review](../../../src/phantowd-api/internal/updatetrial/README.md#inspect-evidence-before-recovery).
The archive runner recomputes both values from the receipts before starting QEMU.
When the signed candidate includes the native XZ root, schema 3 also provides
`rc0_native_trial_images`. Its candidate digest identifies the kernel,
DTB and `rootfs.squashfs`. Its fallback digest identifies the previous
kernel, DTB and `rootfs.ext2`. The `rc0_trial_images` field still identifies
the ext2 trial pair.

The host rehearsal paired the older archived build with the newer one. Each
had ten payloads and a separately generated test signing key. Both signatures,
source commits, checksum rosters and staged copies verified. Supplying the
candidate receipt for the fallback or changing a fallback checksum refused
before payload verification. With private scratch capped at 24 MiB, fallback
staging failed before any candidate payload was checked. With 155 MiB,
fallback staging and readback passed, then candidate staging failed. Both
failures refused installation and removed the temporary copies. These sizes
are Linux host test conditions.
[Older comparison](https://github.com/PhantoNull/phantowd-ex4/actions/runs/46648892766) ·
[Newer comparison](https://github.com/PhantoNull/phantowd-ex4/actions/runs/46661510267)

The 112 MiB RC0 candidate at `82fb07c` also staged and verified alongside
the 128 MiB fallback at `d386c2c`. The two manifests used separate test
keys and full comparison receipts. On a private Linux tmpfs with 4,096-byte
pages, the signed payload copies used 122,638,336 bytes for the candidate
and 139,415,552 bytes for the fallback, after rounding each file to a full
page. Both verified at the combined 262,053,888-byte limit. Reducing the
combined limit by one page stopped the last candidate copy after the fallback
had verified. Reducing the fallback limit by one page stopped its last copy
before the candidate payloads opened. A swapped receipt or wrong fallback key
stopped both sets before payload access. Each run left the tmpfs empty and the
installation preview refused writes. These are host staging measurements.
[112 MiB candidate](https://github.com/PhantoNull/phantowd-ex4/actions/runs/46675423255) ·
[128 MiB fallback](https://github.com/PhantoNull/phantowd-ex4/actions/runs/46661510267)

For a planned key rotation, pass both `--fallback-public-key "$APPROVED_FALLBACK_KEY"`
and `--expected-fallback-key-id "$APPROVED_FALLBACK_FINGERPRINT"` to the same
command. Obtain these from the independent approval record for the exact
fallback, along with its manifest digest. Keep the candidate's approved key
and fingerprint in `args`. Retain each bundle's `signing_key_id` alongside its
manifest digest in the preview. If a key has been revoked, use an approved
fallback signed by a trusted key.

```bash
GOTOOLCHAIN=local GOPROXY=off go -C tools/phantowd-lab test -v \
  -run '^TestPlanInstallFallback' ./cmd/phantowd-lab
```

## Rehearse replacing the trusted signing key

Run the offline rehearsal from the checkout with the pinned Go SDK. It
generates two throwaway Ed25519 keys in memory, signs a synthetic bundle
with each key, verifies both bundles under their matching fingerprints and
checks that the replacement can be staged. When given the replacement key
and fingerprint, the verifier rejects the old signature before inspecting
any payload. The second test verifies that a mismatched fingerprint exits 1
before opening the local manifest or contacting GitHub.

```bash
GOTOOLCHAIN=local GOPROXY=off go -C tools/phantowd-lab test -v \
  -run 'TestRelease(TrustReplacementOffline|FingerprintCheckedBeforeManifestOrNetwork)$' \
  ./cmd/phantowd-lab
```

Both key replacement tests passed on `6ccfa97b` with Go 1.26.12.

For an authorized replacement, obtain the replacement key and its confirmed
fingerprint through the project’s trusted channel and set both inputs in the
verification commands. Use the exact replacement version and retain its
manifest digest, signing fingerprint, source commit and staging report.
With the replacement inputs, inspect a previously signed bundle offline and
require exit 2 with `signature_valid` and `artifacts_checked` both false.
After a suspected compromise, stop using the affected key and verify the
approved recovery bundle under the replacement fingerprint before relying on
it. The dedicated-unit trial must separately qualify recovery and device trust
provisioning. [Installation design](INSTALLATION-DESIGN.md#boot-and-trust-contract-to-qualify)

## Rehearse a data restore

On a Linux host with GNU tar, GNU coreutils, e2fsprogs and `blkid`, run the
synthetic restore test on temporary storage that supports POSIX ACLs and
sparse files. It creates and removes its own scratch files. The share check
detects missing metadata. The raw LUN check verifies a restored ext4 filesystem
and detects truncated, changed and sparse copies. Expect one success line for
the share and one for the LUN.

```bash
python3 -B support/tests/test-migration-restore.py
```

The host replay on `6ccfa97b` exercised a distinct group and the native RC0
allocation verifier. The combined restore preserved remapped owners, access
and default ACLs, and the ext4 LUN's data and allocated extents. It refused a
sparse copy and a replacement LUN inode even when the file bytes matched.

Use the [same manifest collector on quiesced source and restored shares](../../../STORAGE-COMPATIBILITY.md#backup-and-restore-qualification)
to capture file and metadata evidence for a particular rehearsal.
The host test also restores the share and a raw LUN to one destination
mount. Use the [combined post-restore check](../../../STORAGE-COMPATIBILITY.md#verify-a-restored-share-and-luns-on-the-same-volume)
when both payloads share a volume and the share retains its numeric owners.

Keep independent backups of data, share configuration and each iSCSI LUN
before an approved hardware trial. Follow the [storage restore requirements](../../../STORAGE-COMPATIBILITY.md#backup-and-restore-qualification)
for verified media, ownership, metadata and protocol-level access checks.

## Record a rollback rehearsal with verified images

When management is reachable after a boot, open **System** and record the
management executable SHA-256 if the candidate exposes it. Compare it with the
hash of `usr/bin/phantowd-api` from the verified root filesystem for the image
expected to boot. A mismatch requires review before accepting the management
result. The executable hash covers one payload and supplements the boot and
image checks recorded below. The ARMv5 QEMU maintenance-stop fixture compares
the authenticated observation with a host hash of the executable extracted
from the unmodified input ext2 image.

Keep one verified receipt and an extracted image archive for each role.
The receipt can be the full image comparison or the combined research release
receipt with source evidence. Check out the exact Git revision named in its
image comparison. Pass the outer archives that contain `source.txt` and `rc0-armv5/`.
[Verify retained images](../../../support/REPRODUCIBILITY.md#recheck-a-retained-rc0-build)

For a verified native XZ export, point `CANDIDATE_ARCHIVE` at its
`archive/` and `CANDIDATE_RECEIPT` at `rc0-native-release.txt`. Use the
same receipt with `payloads/` when building the manifest for signing.
[Export the verified native release](../../../support/REPRODUCIBILITY.md#recheck-a-retained-rc0-build)

```sh
TMPDIR="$FIXTURE_SCRATCH" sh support/qemu-rc0-archive-rollback.sh \
  nfs-interruption "$HOST_GO" "$NEW_EVIDENCE_DIRECTORY" \
  "$CANDIDATE_CHECKOUT" "$CANDIDATE_ARCHIVE" "$CANDIDATE_RECEIPT" \
  "$FALLBACK_CHECKOUT" "$FALLBACK_ARCHIVE" "$FALLBACK_RECEIPT"
```

Use the corresponding `-rollback` or `-interruption` mode for NFS, SMB or
iSCSI. For iSCSI, supply `PHANTOWD_RC0_ISCSI_CLIENT` as described below.
Use `trial-interruption` to rehearse the update journal on the same pair.

For the archived SMB modes, the runner takes the expected Samba version
from the license inventory covered by each approved image receipt. The
guests check the version of their installed `smbd` before opening the
share. The evidence check verifies both retained inventories and matches
the observed version to the active image in the seed, interruption and
fallback phases. The candidate and fallback can use the same Samba
version while retaining separate image and source identities.

An ARMv5 rehearsal used the ext2 build at `0d9091ce` as candidate and
the ext2 build at `6ccfa97b` as fallback. Both used Samba 4.25.3. The
test-signed pair verified both detached signatures and the boot sets
for all three phases. The fallback authenticated and read both original
checkpoints after the candidate was interrupted.

A second rehearsal used the native SquashFS/XZ images from those same
builds. Both guests in each phase mounted the intended read-only roots. The
fallback recovered the journals of the original ext4 state and data
volumes and reread both SMB checkpoints. Independent verification matched
both signed XZ comparisons, the ordered boot sets and the Samba version
from each retained license inventory. [Candidate build](https://github.com/PhantoNull/phantowd-ex4/actions/runs/48933186220)
· [Fallback build](https://github.com/PhantoNull/phantowd-ex4/actions/runs/48903619785)

The updated harness also reopened both signed native research releases from
their retained two-lane source and SBOM records. It reran all eight interruption
scenarios in ARMv5 QEMU using candidate `6ccfa97b` and fallback `5c6ffa42`.
The SMB replay verified Samba 4.25.3 on the candidate and 4.25.1 on the
fallback against their respective license inventories. The fallback recovered
both ext4 journals and reread the saved data. The campaign receipt covers the
approved boot inputs, both release signatures, and all eight new evidence
inventories. Its SHA-256 is
`2618a1009d242f22e42dbb0d02162daff5caf7fc2b36863dfb6d9698c0a9f9c7`.
[Candidate source and SBOMs](https://github.com/PhantoNull/phantowd-ex4/actions/runs/48903619785)
· [Fallback source and SBOMs](https://github.com/PhantoNull/phantowd-ex4/actions/runs/48889969147)

Use an executable tmpfs for `FIXTURE_SCRATCH`. Pass the pinned Buildroot
output's `host/bin/go` as `HOST_GO`. With archived images and a standalone Go
SDK, pass its `go` as `HOST_GO` and set `PHANTOWD_RC0_TRIAL_E2FS_DIR` to the
absolute directory containing trusted `debugfs`, `resize2fs` and `mke2fs`.
The runner checks the versions against the candidate checkout and its
verified host package manifest, and records the standalone versions in the
evidence.

If the host distribution supplies a different e2fsprogs version, build the
three tools from the candidate's verified source export. On Linux, use Bash,
a native C compiler, `make`, GNU tar and XZ. Set `CANDIDATE_PAYLOADS` to the
absolute path to the verified export's `payloads/` directory. The source
archive and its license inventory must pass the source receipt check before
the build. [Verify the source export](../../../support/REPRODUCIBILITY.md#check-the-retained-source-bundle-with-the-build-receipt)

```bash
export PHANTOWD_RC0_TRIAL_E2FS_DIR
PHANTOWD_RC0_TRIAL_E2FS_DIR=$(mktemp -d)
(
  set -eu
  test -n "$PHANTOWD_RC0_TRIAL_E2FS_DIR"
  work=$(mktemp -d)
  trap 'find "$work" -xdev -depth -delete' EXIT
  version=$(awk -F '"' '$2=="e2fsprogs" {print $4}' "$CANDIDATE_PAYLOADS/host-license-manifest.csv")
  [[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]
  archive="e2fsprogs-$version.tar.xz"
  member="host-sources/e2fsprogs-$version/$archive"
  pin=$(awk -v path="$member" '$2==path {print $1}' "$CANDIDATE_PAYLOADS/legal-files.sha256")
  [[ "$pin" =~ ^[a-f0-9]{64}$ ]]
  tar -xOf "$CANDIDATE_PAYLOADS/rc0-source.tar.gz" "legal-info/$member" > "$work/$archive"
  printf '%s  %s\n' "$pin" "$work/$archive" | sha256sum --strict -c
  mkdir "$work/source" "$work/build"
  tar -xf "$work/$archive" --strip-components=1 -C "$work/source"
  cd "$work/build"
  "$work/source/configure" --disable-nls --disable-uuidd --disable-fuse2fs --disable-elf-shlibs
  make -j 4
  install -m 0755 debugfs/debugfs resize/resize2fs misc/mke2fs "$PHANTOWD_RC0_TRIAL_E2FS_DIR/"
)
```

After the build succeeds, run the archived trial using the exported tools
directory. Remove that temporary directory when the rehearsal is finished.

Before staging the retained trial, the fixture runs the packaged fallback
reader against a temporary schema 4 record on tmpfs. The reader must recognize
the preparation boot and the matched image pair and leave the probe intact.
An incompatible reader stops the rehearsal
before it creates either retained trial or reaches the reset point. Use the
harness recorded with an older archived pair when rechecking its original proof.
The update trial records the candidate
boot, interrupts that guest, and starts the verified fallback with the same
ext4 journal. The runner uses the management binary extracted from the
verified fallback to inspect that journal. A further fallback boot checks the
stored confirmation on a read-only journal disk. The evidence includes the
fallback management binary's digest and the observed boot-set digests.
The fallback must understand the journal's `fallback-confirmed` phase and
request review when its recorded boot differs from the current kernel boot.
A fallback which reads the phase but misses that review fails the final audit.
Current trial runs also rehearse the separate journal whose candidate missed
its first boot observation. The fallback observes the expired deadline in
the read-only report, records the interruption, confirms itself independently
and rechecks the confirmation after another boot with the journal read-only.
The host verifies both full receipts before starting QEMU. It copies only
the kernel, DTB and root filesystem to private scratch and checks those
copies against the receipts before and after the rehearsal. QEMU boots a
separate copy of each root filesystem with the test fixture injected. Use a new
evidence directory for each run. Keep `rehearsal.txt`, `evidence.sha256`
and the files listed in it. The record covers the source and comparison
records, boot digests and raw logs. Run `sha256sum -c evidence.sha256`
inside the retained evidence directory to recheck the files. A failed
rehearsal can leave diagnostic logs without a success record. The
rehearsal record carries no release signature and covers QEMU only.

To bind this record to the [paired host release rehearsal](#rehearse-a-candidate-and-its-signed-fallback-together),
produce `upgrade-pair.json` yourself with the trusted host tool using
`--rc0-comparison-receipt` and `--fallback-rc0-comparison-receipt`.
Use those same two receipts when running the QEMU command. For a signed
bundle that includes sources, supply the combined receipt for that role.
The runner checks its embedded image comparison and uses that comparison to
verify the boot files. It keeps the entire combined receipt in the evidence.
Append `--release-preview "$evidence/upgrade-pair.json"`. To bind the run to
the exact authorized manifest bytes, first verify both detached signatures
with the independently approved keys. Then also append
`--approved-manifests "$SIGNED_CANDIDATE_MANIFEST" "$SIGNED_FALLBACK_MANIFEST"`.
The archive runner checks the paired preview and any supplied manifests
before opening the images. It checks successful staging, the signed source
commits, the pinned fallback manifest and the digests of the two receipts.
For a run with both approved manifests, it retains their digests in
`approved-manifests.sha256`. The replay compares that file with the verified
preview and includes it in the pinned evidence inventory.
For a combined receipt, it checks the source archive and SPDX schema entries
in the signed roster and verifies the Buildroot and Linux versions when the
receipt specifies them. The QEMU guest still boots the three verified images. It also checks each report's payload names,
matching sizes and hash results against its checksum inventory. The candidate's
logical payloads must agree with those entries and remain unassigned.
It includes the report in the evidence checklist
and records `release_preview=matched` after the guest checks and boot-file
rechecks pass. A report from another image pair or a failed staging report
does not start QEMU.

Keep both manifests, detached signatures and approved public keys with the
release-side evidence so another operator can reproduce the signature and
staging verification. The JSON is a local tool report. Use the independently
trusted inputs to regenerate it when accepting evidence from another operator.

After checking both detached signatures against independently approved public
keys, use the exact signed manifest bytes to check the retained report.

```sh
python3 -B support/verify-rc0-release-preview.py "$evidence/upgrade-pair.json" \
  "$CANDIDATE_RECEIPT" "$FALLBACK_RECEIPT" \
  --approved-manifests "$SIGNED_CANDIDATE_MANIFEST" "$SIGNED_FALLBACK_MANIFEST"
```

This checks both manifest digests, signing-key IDs, declared targets, installer
minimums and payload names, roles, lengths and SHA-256 values. Supply the same
two files with `--approved-manifests` when replaying the interruption campaign
to record the match in its combined receipt.

In the paired rehearsal, two disposable Ed25519 keys authenticated ten
payloads per archive. QEMU used those exact archive receipts for the NFS,
SMB and iSCSI interruption tests. The fallback replayed the ext4 journals
in all three tests. NFS reopened the original policy and checkpoints and
verified a new write. SMB retained the account database, ownership and both
file checkpoints. iSCSI authenticated with the retained CHAP credentials,
read the last flushed blocks on both LUNs and flushed a new pattern on each.
A preview with the fallback receipt digest substituted by the candidate
digest was refused before guest startup.
[Candidate comparison](https://github.com/PhantoNull/phantowd-ex4/actions/runs/46703826034) ·
[Fallback comparison](https://github.com/PhantoNull/phantowd-ex4/actions/runs/46698480870)

The exact promoted `develop` commit `bd83f7a` and previous `e906d397`
passed all eight ext2 rehearsals with two disposable Ed25519 keys. Staging
verified ten payloads from each archived build. The trial retained preparation,
deadline expiry and fallback approval. The four management cases verified
administrator and TLS continuity across clean rollback, interrupted publication
and complete or incomplete staged writes. The SMB and NFS fallback verified
both saved file checkpoints and new writes. The iSCSI fallback authenticated
with the saved CHAP credentials, verified both LUNs and flushed new writes.
The separate verifier reproduced the receipts and checked both signatures,
the approved manifests and all eight guest log inventories. The combined
receipt has SHA-256
`86749494f2184a9a3918f32a398845ba6e34bac5a520e67553a354fa74870b14`.
These results use the generic ARMv5 QEMU profile.
[Candidate comparison](https://github.com/PhantoNull/phantowd-ex4/actions/runs/47225435396) ·
[Fallback comparison](https://github.com/PhantoNull/phantowd-ex4/actions/runs/47177066262)

Prospective merge `0280e1db` from PR #351 and fallback `9be648d9` from
PR #350 passed the ext2 update journal, HTTPS and NFS interruption rehearsals.
The paired preview verified ten payloads per side, the independently approved
candidate manifest digest and both test signatures. The journal replay checked
the preparation boot, first-boot deadline and independently recorded fallback
approval. The HTTPS replay verified that the replacement certificate survived
the return to the last image. NFS recovered both file checkpoints and verified
a fresh write, including restored access and default ACLs. The detached
signatures and each rehearsal inventory were checked again offline. These
checks cover disposable ARMv5 QEMU guests.
[Candidate comparison](https://github.com/PhantoNull/phantowd-ex4/actions/runs/47353124539) ·
[Fallback comparison](https://github.com/PhantoNull/phantowd-ex4/actions/runs/47339166718)

### Rehearse management access after a return to the previous image

Use the archive runner above with `management-rollback` and the paired
`--release-preview`. It boots the fallback, the candidate and the fallback
again on the same disposable ext4 state disk. The first boot provisions an
administrator and TLS certificate. The candidate requires the original
certificate and administrator over authenticated HTTPS before publishing a
replacement certificate. After a controlled shutdown, the fallback must
read the same account and policy and present the replacement certificate.
Each guest records a clean stop and state unmount.

The host records the verified kernel, DTB and root filesystem set for each
boot. To audit the evidence, run the checker below once with
`management-rollback` and its approved checksum inventory digest.
The verifier checks the image order and both certificate generations against
the retained guest logs.

For a candidate that manages the random seed on admitted state and a fallback
from before that change, set `PHANTOWD_RC0_SEED_FIXTURE=rollback` on the same
command. The first fallback boot must leave the seed absent. The candidate
must create a private seed on state. The final fallback boot must authenticate
over HTTPS and leave that seed byte for byte unchanged. The three
`PHANTOWD_RC0_SEED_ROLLBACK` markers record those checks without exposing the
seed or its digest.
Add `--require-seed-rollback` when reviewing this management mode or a campaign
that includes it. The offline checker requires one marker per boot, between
authenticated management readiness and the state unmount. It checks all three
against the same fallback, candidate and fallback inputs as the TLS rehearsal.
In the local rehearsal the verified `ad8c2db` archive was the fallback and a
disposable derivative rebuilt with the seed change was the candidate. The
fallback retained the exact seed and authenticated with the replacement
certificate on the shared state disk.

The December 2, 2026 rehearsal used candidate `0bb9e2f` and fallback
`62b7826`. The two manifests authenticated ten payloads each under separate
test keys. All three guests authenticated with the original administrator.
The fallback presented the replacement certificate installed by the
candidate. The independent evidence recheck matched the inventory digest
`af518c786a44c699b13a3a5f20c119cff5354617fe7f89a7f4bd56a6f7414e82`.
[Candidate comparison](https://github.com/PhantoNull/phantowd-ex4/actions/runs/46922798922) ·
[Fallback comparison](https://github.com/PhantoNull/phantowd-ex4/actions/runs/46906518520)

Run `management-interruption` with the same arguments to stop the candidate
VM after the replacement certificate is serving authenticated HTTPS. The
runner waits for a successful state filesystem sync and a live supervisor,
then verifies that QEMU exits from `SIGKILL`. The fallback must report ext4
journal recovery on the shared state disk and authenticate the original
administrator with the certificate published by the candidate.

The same archived pair passed this case. The checker verified the order of
the boot sets, the live interruption and the recovery before the replacement
certificate was observed again. Its approved evidence inventory SHA-256 is
`a3d52cb398188b64ca5c58bcaa2103399099371af7d1f245442d826191720605`.
Use `management-interruption` as the mode when auditing those logs. This
rehearsal covers interruption after the certificate was published and synced.

Run `management-staged-interruption` to rehearse recovery from a complete
certificate that has yet to be published. The fixture prepares the
pre-rename state on the disposable state disk, syncs it, and stops the
candidate VM. It keeps both expected certificate fingerprints on a separate
virtual disk. The fallback's packaged management binary must report review
required, refuse startup and refuse an incorrect fingerprint. It then
publishes the original staged file using the two confirmed fingerprints.
The fixture checks the inode across publication and retry, and authenticates
over HTTPS with the resumed certificate. The archived verifier requires
ext4 recovery before the review log and the matching certificate after it.
The same archived pair passed with evidence inventory SHA-256
`7cda512c01d8c00d0bd1e8d7b346e86c11fdf6e8ae1018bf02a9755915d3038c`.

Use `management-partial-interruption` for the incomplete case. The fixture
syncs a staged certificate without its private key and records its hash on
the separate confirmation disk. After the candidate stops, the fallback
reports an invalid bundle and refuses ordinary startup, publication and
retention with an incorrect fingerprint. With the original fingerprint
confirmed, it retains the partial file and verifies that a retry preserves
its inode, mode and bytes. The original certificate remains in place and
authenticates the original administrator over HTTPS.
The same archived pair passed with evidence inventory SHA-256
`3d241dd8ce9d205e37cd06a86d6bc5988b41e643325f80fe95ffa7545665472b`.

The source-inclusive interruption rehearsal paired candidate ea68402
with fallback e69be8a. A disposable key had signed each bundle's 12 files.
The host preview verified both signatures and reread 2,138,507,859 staged
bytes. A one-byte-short budget refused before reading payloads. QEMU stopped
the candidate while its replacement HTTPS certificate was active and its
state filesystem was synced. The fallback replayed the ext4 journal and
accepted the original administrator using the replacement certificate.
The retained review verified both complete receipts and the boot-set digests.
Substituting the fallback's image-only receipt refused the review.
[Candidate build and source export](https://github.com/PhantoNull/phantowd-ex4/actions/runs/46943566111) ·
[Fallback build and source export](https://github.com/PhantoNull/phantowd-ex4/actions/runs/46932714177)

The candidate at `f4a4e392692cd7eb30c41ca48abf3a451ad73ed0` and fallback at
`936067bf9b8d78a7367b9a1f176199852a6a677b` passed the three management
interruption cases using one verified host preview. Separate disposable
Ed25519 keys authenticated ten image and metadata files for each role. The
host reread all 245,219,740 staged bytes and left the destinations unassigned.
After ext4 recovery, the archived fallback authenticated the original
administrator with the certificate already published by the candidate, or
resumed the original complete staged file when publication was pending. For
an incomplete stage it retained the original partial file and served the
original certificate. An independent check matched each evidence inventory
and its ordered guest logs to both comparison receipts and that preview.
Changing the fallback manifest pin refused before QEMU started.
[Candidate comparison](https://github.com/PhantoNull/phantowd-ex4/actions/runs/46975697005) ·
[Fallback comparison](https://github.com/PhantoNull/phantowd-ex4/actions/runs/46961931595)

#### Rehearse a return from the native XZ image

Use the native Buildroot candidate's `rootfs.squashfs`, its matching
`rootfs.ext2`, `zImage` and `versatile-pb.dtb` in the same directory.
Verify the two clean builds and XZ comparison before using their artifacts.
Use the `rc0-armv5` directory from the independently verified previous
image as the fallback. The host needs `debugfs`, `unsquashfs`, QEMU and
the locked Go toolchain.

```sh
PHANTOWD_RC0_MANAGEMENT_ROLLBACK_FROM="$FALLBACK_IMAGES" \
  PHANTOWD_RC0_SEED_FIXTURE=rollback \
  sh support/qemu-rc0-management.sh "$CANDIDATE_IMAGES" "$HOST_GO" "$LOG_PREFIX" \
  native-xz-rollback

sh support/qemu-rc0-check-tls-persistence.sh --native-xz-seed-rollback \
  "$LOG_PREFIX.seed.log" "$LOG_PREFIX.verify.log" "$LOG_PREFIX.rotated.log"
```

Use the seed option with a fallback from before the managed-seed change.
For other compatible fallbacks, omit that option and use
`--native-xz-rollback` for the log check. Keep the runner output and the
three serial logs together. The runner validates the XZ filesystem against
its companion ext2, checks the source boot files before and after the
rehearsal, and records the boot-set digest for each phase. The middle boot
uses the native XZ root read-only. The first and last boots use the previous
image's read-only ext2 root with the same disposable state disk.

To exercise an interruption after the candidate has authenticated the
replacement certificate and synced state, choose a fresh log prefix and
use `native-xz-interruption` with the seed option omitted. The matching
`--native-xz-interruption` log check requires the recorded stop, ext4
journal recovery and a clean fallback boot with the replacement certificate.

For the archive rehearsal, first verify the signed image pair and create its
release preview as described above. Separately replay the native XZ comparison
and record its SHA-256. Use that approved digest with one lane's
`rootfs.squashfs`. The archive runner matches the XZ comparison to the
verified candidate source record, kernel, device tree and ext2 digest. It
matches the staged XZ file before and after the boots.

```sh
PHANTOWD_RC0_SEED_FIXTURE=rollback \
  sh support/qemu-rc0-archive-rollback.sh \
  --native-xz "$CANDIDATE_XZ_ROOT" "$XZ_COMPARISON" "$APPROVED_XZ_SHA256" \
  native-xz-rollback "$HOST_GO" "$EVIDENCE_DIR" \
  "$CANDIDATE_CHECKOUT" "$CANDIDATE_ARCHIVE" "$CANDIDATE_RECEIPT" \
  "$FALLBACK_CHECKOUT" "$FALLBACK_ARCHIVE" "$FALLBACK_RECEIPT" \
  --release-preview "$APPROVED_PREVIEW" \
  --approved-manifests "$SIGNED_CANDIDATE_MANIFEST" "$SIGNED_FALLBACK_MANIFEST"

python3 -B support/verify-rc0-recovery-evidence.py native-xz-rollback \
  "$EVIDENCE_DIR" "$CANDIDATE_RECEIPT" "$FALLBACK_RECEIPT" \
  "$APPROVED_PREVIEW_SHA256" --approved-xz-sha256 "$APPROVED_XZ_SHA256" \
  --require-seed-rollback \
  --approved-manifests "$SIGNED_CANDIDATE_MANIFEST" "$SIGNED_FALLBACK_MANIFEST"
```

Use the seed checks for the older fallback described above. To rehearse the
interruption, use `native-xz-interruption` in both commands and omit the seed
options.

Use the signed native receipt and both approved manifests for
`native-xz-staged-interruption` and `native-xz-partial-interruption`. Run
each mode in a fresh evidence directory with the seed options omitted. The
first mode interrupts the candidate after syncing the staged certificate and
approval. The fallback holds startup until the matching approval is accepted,
then presents the replacement certificate over HTTPS. The second mode
interrupts an incomplete publication. The fallback refuses to publish it,
preserves the staged bytes and serves HTTPS with the original certificate.
Both checks require an actual read-only SquashFS candidate boot, the same
writable ext4 state UUID in all three boots, journal recovery on the retained
state disk and a clean ext2 fallback boot.

To include the XZ image in the signed candidate, use the native release
receipt exported by CI, or construct it from the independently reproduced
research release and XZ comparisons.

```sh
python3 -B support/verify-rc0-release-preview.py --native-release \
  "$BASE_RELEASE_RECEIPT" "$XZ_COMPARISON" > "$CANDIDATE_NATIVE_RECEIPT"
```

In the manifest builder, pass this receipt as `--rc0-comparison-receipt`
and supply the existing payloads plus `rootfs.squashfs` and the comparison
named `rc0-xz-comparison.txt`. Verify and stage the resulting signed bundle
with the same receipt. Pass that receipt as `CANDIDATE_RECEIPT` above.
If the base comparison has no source export, pass `--buildroot-version`
and `--kernel-version` explicitly when building the manifest. Check both
values against `versions.env` on the exact checkout and the retained build
configuration. With a verified source export, the receipt supplies those
versions to the builder.

To rehearse the update journal with these signed images, use
`native-xz-trial-interruption` in both archive commands, omit the seed
options, and set `TMPDIR` to an executable tmpfs for the runner. Supply the
two approved manifests and the approved XZ comparison digest. The runner
requires the schema 3 preview and attaches a separate read-only disk with the
test fixtures for each image. The candidate runs the journal tests and records
the trial on read-only SquashFS. After a guest reset the previous ext2 image
reopens the retained journal, confirms fallback and audits that confirmation
on a second boot with the journal disk read-only. The evidence checker requires
both SquashFS mounts, both ext2 mounts and the preparation, reset and recovery
records in order. With `--require-fallback-approval`, it also requires the
interrupted publication, recovery from the retained approval on the same
fallback boot, and refusal to reuse that approval on the next boot.
The archive runner and offline reviewer require the XZ comparison to
match the exact receipt included in the signed payload roster. Ext2-only
fallback and candidate receipts keep their existing independent checks.

For the QEMU journal fixture with two native XZ releases, verify both
independently reproduced image sets and their XZ comparison receipts.
Put each `rootfs.squashfs` beside its companion ext2, kernel and DTB,
and include all four files in that directory's `SHA256SUMS`. Extract
`/usr/bin/phantowd-api` from the verified fallback SquashFS as a host file
and compare it with the companion ext2 copy. The fixture uses that packaged
reader to verify the retained fallback approval. Use an executable tmpfs
for `TMPDIR` and direct the serial output to a new log.

```sh
PHANTOWD_RC0_TRIAL_NATIVE_XZ=1 PHANTOWD_RC0_TRIAL_FALLBACK_XZ=1 \
  PHANTOWD_UPDATE_TRIAL_REVIEW_API="$FALLBACK_REVIEW_API" \
  bash support/tests/test-revisionstore-media-qemu.sh \
  "$CANDIDATE_IMAGES" "$HOST_TOOLS_OUTPUT" "$RC0_CHECKOUT" trial "$FALLBACK_IMAGES" \
  > "$TRIAL_LOG" 2>&1

awk -v mode=verify-native-trial-native-fallback-approval \
  -f support/tests/verify-rc0-update-trial-log.awk "$TRIAL_LOG"
```

Match the two boot-set digests in the log against the kernel, DTB and
SquashFS checksum rows from each approved XZ comparison. The checker
requires all four boots to mount read-only SquashFS, including the
fallback confirmation and the subsequent read-only audit. The journal
must reject reuse of the approval on the later boot.

For an independently signed pair, use `plan-install` as in the paired
staging rehearsal with `--native-fallback` and both comparison SHA-256
pins. Schema 4 identifies the two selected SquashFS boot sets. After the
QEMU trial, use the same release receipts and approved manifests to match
the serial log and both boot sets to the saved preview.

```sh
python3 -B support/verify-rc0-release-preview.py "$APPROVED_PREVIEW" \
  "$CANDIDATE_NATIVE_RECEIPT" "$FALLBACK_NATIVE_RECEIPT" \
  --approved-manifests "$SIGNED_CANDIDATE_MANIFEST" "$SIGNED_FALLBACK_MANIFEST" \
  --native-fallback-trial --trial-log "$TRIAL_LOG"
```

The verifier checks the image binding in all four kernel command lines
and requires the ordered fallback approval and audit markers.

Use the archive runner to collect and pin the full rehearsal directory
for an approved schema 4 pair. Provide the separately approved XZ
comparison for each image. The runner verifies both archives and the
preview before QEMU starts, compares the fallback readers from SquashFS
and ext2, and checks both original images again after shutdown.

```sh
sh support/qemu-rc0-archive-rollback.sh \
  --native-xz "$CANDIDATE_XZ_ROOT" "$CANDIDATE_XZ_COMPARISON" "$APPROVED_XZ_SHA256" \
  --native-fallback-xz "$FALLBACK_XZ_ROOT" "$FALLBACK_XZ_COMPARISON" "$APPROVED_FALLBACK_XZ_SHA256" \
  native-xz-fallback-trial-interruption "$HOST_GO" "$EVIDENCE_DIR" \
  "$CANDIDATE_CHECKOUT" "$CANDIDATE_ARCHIVE" "$CANDIDATE_NATIVE_RECEIPT" \
  "$FALLBACK_CHECKOUT" "$FALLBACK_ARCHIVE" "$FALLBACK_NATIVE_RECEIPT" \
  --release-preview "$APPROVED_PREVIEW" \
  --approved-manifests "$SIGNED_CANDIDATE_MANIFEST" "$SIGNED_FALLBACK_MANIFEST"

python3 -B support/verify-rc0-recovery-evidence.py native-xz-fallback-trial-interruption \
  "$EVIDENCE_DIR" "$CANDIDATE_NATIVE_RECEIPT" "$FALLBACK_NATIVE_RECEIPT" \
  "$APPROVED_PREVIEW_SHA256" --expected-evidence-sha256 "$APPROVED_INVENTORY_SHA256" \
  --approved-xz-sha256 "$APPROVED_XZ_SHA256" --approved-fallback-xz-sha256 "$APPROVED_FALLBACK_XZ_SHA256" \
  --approved-manifests "$SIGNED_CANDIDATE_MANIFEST" "$SIGNED_FALLBACK_MANIFEST" \
  --verify-signatures-with "$PHANTOWD_LAB" \
  --candidate-signature "$CANDIDATE_SIGNATURE" "$CANDIDATE_PUBLIC_KEY" "$CANDIDATE_KEY_ID" \
  --fallback-signature "$FALLBACK_SIGNATURE" "$FALLBACK_PUBLIC_KEY" "$FALLBACK_KEY_ID"
```

Use `native-xz-fallback-interruption` in both archive commands for
the management recovery test with the same signed pair. Use a fresh
evidence directory and record its own inventory pin. The runner first
boots the fallback and verifies management over HTTPS. The candidate then
authenticates with the replacement certificate and syncs its state before
the runner stops the guest. The fallback must replay the ext4 journal,
authenticate with the replacement certificate and shut down cleanly.
The verifier checks the same writable state UUID and read-only SquashFS
across the three boots and matches their order to the signed boot sets.

Use `native-xz-fallback-nfs-interruption` in both archive commands to
rehearse NFS recovery with that same native pair. Provide a fresh evidence
directory and its separately recorded inventory pin. The fixture
preserves the original state and data disks across an initial NFS write,
a synced candidate write followed by an abrupt stop, and a final write
through the fallback.
Use `--require-service-boot-sets --require-share-remap` when reviewing
the evidence. The verifier checks the restored share ownership and
permissions, read-only SquashFS on both guests, both writable ext4 UUIDs
across the server boots and journal recovery on both disks.

Use `native-xz-fallback-smb-interruption` in both archive commands for
SMB recovery with the same native pair. Give the run its own evidence
directory and review it with `--require-service-boot-sets` and the
independently recorded inventory pin. The fallback creates its Samba
account database and an original file before the candidate boots. After
the candidate syncs a write and the runner stops both guests, the
fallback must replay both ext4 journals, keep the same state and data
disks, authenticate the original account and complete another write.
The verifier checks both signatures when supplied, the ordered boot-set
digests and read-only SquashFS in all six guest logs.

Use `native-xz-fallback-iscsi-interruption` in both archive commands for
iSCSI recovery with the same native pair. Set
`PHANTOWD_RC0_ISCSI_CLIENT` to the pinned ARMv5 test initiator built by
`support/container/build-qemu-iscsi-client.sh`. Use a fresh evidence
directory and review it with `--require-service-boot-sets` and its own
inventory pin. The candidate must flush new LUN blocks before the
runner stops both guests. The fallback must replay both ext4 journals,
retain its original CHAP credentials and policy, verify the saved
blocks and flush another write. The two guests communicate through
a private QEMU socket.

Use `native-xz-fallback-password-interruption` in both archive commands to
rehearse administrator password recovery with this same native pair.
Give the run a fresh evidence directory and record its own inventory pin.
The candidate rotates the administrator password over verified HTTPS and
confirms revocation of a separate live session before the runner stops it.
The fallback replays the ext4 journal, accepts the replacement password,
rejects the previous one and presents the original TLS certificate.
Both images boot from read-only SquashFS and use the same ext4 state disk.

Use `native-xz-fallback-staged-interruption` and
`native-xz-fallback-partial-interruption` to check two ways a TLS publication
can be interrupted on the candidate. Give each run its own evidence directory
and independently record its inventory pin. The native fallback resumes the
complete stage with the separately approved certificate. It preserves an
incomplete stage and serves the original certificate. Both cases verify
authenticated HTTPS, journal recovery, the same state disk and read-only
SquashFS on all three boots.

To review the five base rehearsals together, use
`native-xz-fallback-campaign` in the offline verifier command. Give it a
directory containing one subdirectory named for each rehearsal mode.
Include the journal trial, TLS recovery, NFS, SMB and iSCSI. Replace the
single inventory pin with `--approved-inventories "$APPROVED_INVENTORIES"`.
That file contains one mode and its independently recorded inventory
SHA-256 per line. Supply both XZ comparison pins, both manifests and both
detached signatures as above. The reviewer binds each rehearsal to the
same signed pair, checks the journal's fallback approval and first-boot
deadline, and requires the NFS identity remap evidence.

To include administrator password recovery as a sixth rehearsal, add the
`native-xz-fallback-password-interruption` directory and its independently
recorded inventory pin, then pass `--require-password-interruption`.

To include the two TLS publication interruptions, add both directories and
their independent inventory pins, then pass
`--require-tls-publication-interruptions`. Both flags together require all
eight rehearsals.

The signed SquashFS/XZ pair `0280e1db` and `9be648d9` passed all eight
rehearsals. Their source trees match the promoted `develop` commits
`d2381510` and `85a959d9`, respectively. The schema 4 preview verified
12 payloads per side and staged 284,169,614 payload bytes. The host refused
the physical EX4 destination, a budget short by one byte and a different
candidate manifest digest before opening the payloads.

The ARMv5 QEMU fallback recovered the trial journal after the first-boot
deadline and verified saved data and fresh writes over SMB, NFS and iSCSI.
The HTTPS checks covered certificate replacement, administrator password
rotation and complete and incomplete certificate publication stages. The
offline verifier matched both detached test signatures and all eight
evidence inventories. It rejected the candidate signature when supplied
as the fallback signature. The campaign receipt SHA-256 is
`5be202f527bb00838f495e42ac0762bddbb2957434405f4e2310e6029ca83751`.
[Candidate comparison](https://github.com/PhantoNull/phantowd-ex4/actions/runs/47353124539) ·
[Fallback comparison](https://github.com/PhantoNull/phantowd-ex4/actions/runs/47339166718)

For a source-inclusive pair, append
`--approved-hosted-replays "$CANDIDATE_HOSTED_REPORT" "$CANDIDATE_HOSTED_SHA256" "$FALLBACK_HOSTED_REPORT" "$FALLBACK_HOSTED_SHA256"`.
Use the `verified-run.txt` reports from the two
[native release exports](../../../support/REPRODUCIBILITY.md#recheck-a-retained-rc0-build).
Each export must also recheck both packaged SBOMs with `--with-sbom`.
Record the report hashes independently of the rehearsal directories.
The campaign matches both reports to their signed commit, tree, run and
attempt, and to the exact image, XZ, corresponding-source and SPDX schema
digests used for the signed pair.

Keep the `archives.sha256` files from the same exports and pass
`--hosted-archive-inventories "$CANDIDATE_ARCHIVES" "$FALLBACK_ARCHIVES"`
to include them in the replay. The verifier matches each inventory to the
digest in its pinned report, then checks the attempt, archive counts and
matching guest evidence across both lanes. The resulting receipt records
both inventory digests. This check can run after hosted ZIPs expire.

The source-backed campaign used `5c6ffa42` as the candidate and `6eaa6b2c`
as the fallback. It verified all 14 payloads per image, both detached test
signatures and the records from all eight ARMv5 QEMU rehearsals. The campaign
receipt SHA-256 is
`8d6f5da7d99692461cd6265b06accd760003138c515c1829666d20fa436c545d`.
[Candidate source export](https://github.com/PhantoNull/phantowd-ex4/actions/runs/48889969147) ·
[Fallback source export](https://github.com/PhantoNull/phantowd-ex4/actions/runs/48436883102)

The next source-backed campaign used `6ccfa97b` as the candidate and
`5c6ffa42` as the fallback. All eight native ARMv5 QEMU rehearsals passed
with matching source, SBOM, hosted archive and boot-set records. After
cleanup, an independent replay reproduced the campaign receipt SHA-256
`3d84d3709c6e991430747d71f40c53b117a1540de71afc814437b50061427a08`.
OpenSSL verified both detached test signatures and refused each signature
when offered for the other manifest. During the SMB test, the candidate
ran Samba 4.25.3 and synced both checkpoints with an authenticated
session active. The Samba 4.25.1 fallback retained the account database,
ownership and both file checkpoints, and an authenticated client read
and wrote files after rollback.
[Candidate source export](https://github.com/PhantoNull/phantowd-ex4/actions/runs/48903619785) ·
[Fallback source export](https://github.com/PhantoNull/phantowd-ex4/actions/runs/48889969147)

For service recovery, use `native-xz-smb-interruption`,
`native-xz-nfs-interruption` or `native-xz-iscsi-interruption` in both
archive commands. Omit the seed options and supply the schema 3 preview,
both approved manifests and the approved XZ comparison digest. For iSCSI,
set `PHANTOWD_RC0_ISCSI_CLIENT` to the pinned ARMv5 test initiator.
Use a fresh evidence directory for each service.

Each rehearsal seeds state and data with the ext2 fallback, boots the
candidate SquashFS read-only with a separate fixture disk, and stops both
candidate guests after they confirm the service's synced checkpoint. The
ext2 fallback then checks the retained data and completes another write.
The reviewer checks the signed boot-set digests in order, the read-only
root filesystem in both guest logs for each phase, and the service markers.
Each guest pair communicates over a private QEMU socket.

The two independently built XZ images at `bd793fe` matched. The rehearsal
paired that native image and its verified source bundle with the previous
`ad8c2db` ext2 archive. Separate disposable keys signed the two manifests,
and staging verified the signed payloads. The four journal boots passed
against the exact approved comparison and manifest digests. A separate
QEMU rollback checked the original administrator, certificate replacement
and random seed across the same image pair. In the native interruption case
the fallback replayed the same ext4 state disk and served the replacement
certificate after stopping the candidate at its authenticated checkpoint.
With the same signed pair, each of the three service rehearsals recovered
the synced writes and completed a new write. The independently checked
rehearsal inventories have these SHA-256 digests.

| Service | Evidence inventory SHA-256 |
|---|---|
| SMB | `ac4680bfdf695ed96ddd7d3813a3c92f6d1459a2dd62a967fdc190b1dcb7719d` |
| NFS | `dd92b9f5ac2f7d4a8cad744ca284c22d3df0155455006fdcc65dd4727552bea8` |
| iSCSI | `3ca40e6bf81799870a6cf2cdfde86dda5e87573ec51e60bf6daef8274a5dcb69` |

[Candidate build](https://github.com/PhantoNull/phantowd-ex4/actions/runs/47037145621)

#### Rehearse administrator access after a native XZ rollback

Use the signed native XZ candidate and signed ext2 fallback above with
`native-xz-password-interruption` in both archive commands. Supply the two
independently verified manifests, the native boot-set preview and the approved
XZ comparison digest. Omit the seed options and use a new evidence directory.
The ext2 fallback first provisions the state disk. The native candidate
changes the administrator password over HTTPS and verifies revocation of a
second live session. The host stops QEMU at the confirmed rotation. The ext2
fallback replays the journal, rejects the previous password and accepts the
replacement with the original TLS certificate and confirmed NAS policy.

The offline verifier checks the three boot-set digests against the approved
preview and receipts, verifies the read-only root and shared state UUID in
each phase, and requires the recorded interruption before the fallback result.
Keep the approved `evidence.sha256` digest separately and use it with
`--expected-evidence-sha256` when reviewing the archive. This is a QEMU
rehearsal with disposable state.

The `bd793fe` native candidate and `ad8c2db` ext2 fallback passed with
independently verified research signatures. The retained evidence inventory
SHA-256 is `f1d645edbe4ea0c1ac4915c61db3791d245a9ecda5df8c9685ccae4d57721634`.
[Candidate clean build](https://github.com/PhantoNull/phantowd-ex4/actions/runs/47037145621) ·
[Fallback clean build](https://github.com/PhantoNull/phantowd-ex4/actions/runs/47014389161)

### Review the signed native XZ campaign

Retain the nine rehearsal directories under `NATIVE_PAIR_EVIDENCE`, with each
directory named for the mode passed to the archive runner.

- `native-xz-trial-interruption`
- `native-xz-rollback`
- `native-xz-interruption`
- `native-xz-smb-interruption`
- `native-xz-nfs-interruption`
- `native-xz-iscsi-interruption`
- `native-xz-password-interruption`
- `native-xz-staged-interruption`
- `native-xz-partial-interruption`

Keep the nine approved inventory digests in a separate file, using one mode,
a single space and its digest per line. Retain the exact manifests and
detached signatures, the schema 3 preview and its separately recorded digest,
and the independently approved XZ comparison digest. Supply the trusted
`phantowd-lab` binary, both raw public keys and their independently approved
`sha256:` fingerprints to recheck the signatures in the same offline replay.

```sh
python3 -B support/verify-rc0-recovery-evidence.py native-xz-campaign \
  "$NATIVE_PAIR_EVIDENCE" "$CANDIDATE_NATIVE_RECEIPT" "$FALLBACK_RECEIPT" \
  "$APPROVED_PREVIEW_SHA256" --approved-xz-sha256 "$APPROVED_XZ_SHA256" \
  --require-fallback-approval --require-password-interruption \
  --require-tls-publication-interruptions \
  --approved-inventories "$APPROVED_RECOVERY_DIGESTS" \
  --approved-manifests "$SIGNED_CANDIDATE_MANIFEST" "$SIGNED_FALLBACK_MANIFEST" \
  --verify-signatures-with "$PHANTOWD_LAB" \
  --candidate-signature "$CANDIDATE_SIGNATURE" "$CANDIDATE_PUBLIC_KEY" "$CANDIDATE_KEY_ID" \
  --fallback-signature "$FALLBACK_SIGNATURE" "$FALLBACK_PUBLIC_KEY" "$FALLBACK_KEY_ID"
```

The verifier checks both signatures and matches each authenticated manifest to
the exact comparison receipt used for the guest evidence. The generated
receipt includes the two verified key IDs and `detached_release_signatures=verified`.
The signature check uses the retained metadata files and works after the image
archives expire. The archived receipt bytes can also be reproduced with the
original replay options, which recorded the earlier separate signature checks.

Use the seven-mode archive without `--require-tls-publication-interruptions`.
For the earlier six-mode archive, also omit `--require-password-interruption`.
Use the corresponding pin file and directory for either archive. For journal
evidence that covers the first-boot deadline only, use
`--require-first-boot-deadline`. Earlier archives use the default journal
preparation check.
Add `--require-seed-rollback` if the management rollback used the older
fallback and seed check described above. The reviewer always checks the
journal preparation and the ordered service boot sets. It requires the
same signed native candidate, ext2 fallback and preview in every mode.
The password check also requires the recorded boot order, password change
and separate session revocation before interruption, and recovery of access
with the replacement password and original TLS certificate. The receipt
binds both manifest hashes to the approved XZ comparison, preview and every
evidence inventory. It records `admin_password_interruption=verified` when
the password mode passes, and `tls_publication_interruptions=verified`
when both certificate publication modes pass.

The verified `bd793fe` and `ad8c2db` campaign, including the seed check,
produced receipt SHA-256
`6b19346ffa4fa1b4972bfe9d6332756e087a592f5b01e22da7aa3f8a6d618bdb`.
Replaying the same signed pair with a new journal run and the five existing
management and service records produces the deadline-required receipt
SHA-256 `0c1b1ce03e097e84df46d967e20a91500d25b4c1811449d826b402fb9084b156`.
The new run used the current journal fixture on the archived boots. It
observed the expired deadline after the reset, confirmed the ext2 fallback
and checked the result on a read-only journal during a second fallback boot.
The strict replay checks the deadline between the reset and fallback
confirmation and requires the two SquashFS and two ext2 root mounts in order.
Re-running the journal on the same signed pair and rechecking the five
retained management and service records produced the approval-required campaign
receipt SHA-256 `0bcca4cc48dc4802fdc7a862b240c5043e29870482613996d154b9b729fc7f19`.
This journal run preserved the replaced confirmation on ext4 and resumed it
from an independently retained approval with fresh checks on that kernel boot.
The next kernel boot refused to reuse the approval.
The seven-mode replay used the approval-required journal and the previously
recorded password interruption for that same signed pair. It verified all
seven pinned directories and produced receipt SHA-256
`a9ca387938344899dbbb24ec5c0cdd215744bbdb11dceec9a658b0236ce41537`.
The nine-mode replay added both TLS publication interruptions from fresh ARMv5
boots of the same signed pair and produced receipt SHA-256
`0b1f07b9d1f23119615847c67c67ef081b4c7598dd2dbf4fae6f9e64e7ba7a21`.
It checked the original ext4 UUID across each rehearsal and the certificate
presented by the fallback. The staged-publication inventory is
`ab193fab1092747284271b6596f4172fe43ec3f80a7e627f7669fdda4ecd5903` and the
partial-publication inventory is
`58bf1f70f71353ac5290307b5bfe6f40801569d281d60361b8f1d08ce0aa152f`.
The same nine recorded rehearsals passed the offline recheck with both
detached signatures, yielding receipt SHA-256
`94b9e84b173e43f7f4668ad884db7d44e8730c897582d34f082b33c8ef4459d5`.

A separate nine-mode campaign passed for native candidate `a9b4071` and
ext2 fallback `98ce344`. The offline replay verified both test signatures,
the recorded approval for the fallback, the interrupted password change,
both TLS publication cases and all three services' boot order. The iSCSI
fallback kept the saved CHAP credentials, read the last confirmed blocks
on both LUNs and flushed another write on each. Its test-only static
initiator used the pinned libiscsi 1.20.0 source and the Debian ARM EABI
cross-toolchain with ARMv5TE and soft-float. The fallback already refreshes
the seed on admitted state, so this run used the regular management rollback
case. The verified campaign receipt SHA-256 is
`3a48cf492e234393f0b9fd01ec95590b05875a2e215d90d5677c1181b670facb`.
[Candidate build](https://github.com/PhantoNull/phantowd-ex4/actions/runs/47148479375) ·
[Fallback build](https://github.com/PhantoNull/phantowd-ex4/actions/runs/47123934288)

The nine-mode campaign also passed for the native candidate built at
`01091c423fcd9fac623dbc462ba94a482da209d0` and the ext2 fallback at
`a9b40719fa5bfdc088893a0c55eb96b472594aa2`. The promoted `develop` commit
`e906d3971b3e1681d31dbd3c7b13cc036d14fdf5` has the candidate's exact tree
`688c898830622f10f3270a3fac2803146b82a124`. The manifest identifies the
checkout that produced the archives. The staging rehearsal verified all
24 signed research payloads. The offline replay matched both test signatures,
the approved fallback and all nine guest inventories to the signed boot sets.
The campaign receipt SHA-256 is
`e5b5d6b45639f8474f640bde00c753cc461f930f5762ab3d49bd1f46e9a37be2`.
[Candidate build](https://github.com/PhantoNull/phantowd-ex4/actions/runs/47152435072) ·
[Fallback build](https://github.com/PhantoNull/phantowd-ex4/actions/runs/47148479375)

The subsequent build of the exact promoted commit `e906d397` passed both
independent RC0 lanes. The offline replay matched all 29 artifact archive
digests, both SBOM and license inventories, and 20 guest reports. All 11
payload files in each lane matched the historical test-signed manifest in
size and SHA-256. The XZ comparison receipt carries the new build and guest
evidence hashes. The historical signature remains bound to `01091c4`.
[Exact develop build](https://github.com/PhantoNull/phantowd-ex4/actions/runs/47177066262)

A fresh disposable Ed25519 key signed the native candidate from the exact
`e906d397` build and its independently verified comparison receipts. The
signed manifest declares `v0.1.1-e906d39.research`. The rehearsal verified
and staged 12 payloads per side with the previously signed `a9b4071`
fallback. The metadata verifier refused both attempts to pair a manifest
with the other candidate's comparison. Both candidate builds used the same
source tree.

The exact signed pair passed all nine QEMU recovery cases. The journal test
confirmed fallback with the retained approval and refused its reuse on the
next boot. The TLS and administrator cases restored authenticated access.
The SMB, NFS and iSCSI fallback checks retained the verified data and proved
fresh writes. The offline replay matched both signatures and all nine
evidence inventories. Its receipt SHA-256 is
`19c93fc6c16cbb99f6b238901f7fb72e37b4b0aae41dd794c80dcc5aadf5e8a8`.

The `229432a` native candidate used `e906d397` as its ext2 fallback. A
separate test key signed the exact candidate build and staging verified
12 payloads per side. The offline checks matched both approvals, signatures
and comparison receipts. The journal reboot sequence confirmed the fallback
with the retained approval and refused its reuse after reboot. The separate
management rehearsal recovered the same state disk and served authenticated
HTTPS with the replacement certificate after the candidate was interrupted.
[Candidate build](https://github.com/PhantoNull/phantowd-ex4/actions/runs/47193499394) ·
[Fallback build](https://github.com/PhantoNull/phantowd-ex4/actions/runs/47177066262)

| Rehearsal | Verified evidence inventory SHA-256 |
| --- | --- |
| Update journal interruption | `3294093f113d040f98418758fb0d1f8497e451e513c28d6f217afadeb7d9eba1` |
| Management interruption | `96b6a4a57f83b2344627c27c9fe60757da7be807632b0c705c6af799affc2a0f` |

The same signed pair passed the complete nine-mode campaign. The fallback
kept the saved SMB and NFS files and verified the restored NFS ACLs. The
iSCSI fallback retained CHAP and policy, read the previous blocks and
flushed a new write. The administrator and TLS publication cases recovered
HTTPS with the expected credential and certificate for each interruption.
The offline replay
matched both detached signatures and all nine inventories. The campaign
receipt SHA-256 is
`9b21242b01ba2af16f8630464a199a99c110f59120c6e8726233a9ff4dba2539`.

The exact promoted `develop` commit `bd83f7a` and the previous `e906d397`
passed all nine modes with independently verified research signatures.
Staging checked 14 candidate payloads, including the verified source
archive and the native SquashFS/XZ image, and 10 ext2 fallback payloads.
The fallback verified journal recovery, retained administrator and TLS
state, and the original SMB, NFS and iSCSI data. It wrote and flushed new
blocks on both iSCSI LUNs. An independent replay of the archived evidence
reproduced the combined receipt with SHA-256
`a571b0d3ff9deb6572a9b008242749c7a0b70b982d3cb4dcfe91d1503b2f8b1d`.
[Exact candidate and source export](https://github.com/PhantoNull/phantowd-ex4/actions/runs/47225569535) ·
[Fallback comparison](https://github.com/PhantoNull/phantowd-ex4/actions/runs/47177066262)

The verified `9be648d9` native candidate and `a7da3e3a` ext2 fallback
passed all nine modes. The candidate archives have the same source tree
as promoted `develop` commit `85a959d9`. Two disposable test keys signed
manifests bound to the exact comparison receipts and payloads. Staging
checked 12 candidate payloads and 10 fallback payloads for a combined
264,834,561 payload bytes. A budget short by one byte and a physical EX4
target were refused before payload access.

The fallback retained the management state and the last confirmed SMB, NFS
and iSCSI data. It read both iSCSI LUNs and flushed fresh writes. Offline
replay verified the two detached signatures and all nine ordered evidence
inventories. It refused a signature from a different bundle. The campaign
receipt SHA-256 is
`fb3d8904d93b464e58ae3d50865f14a8d23882639664100b32b293d3b4c150ad`.
[Candidate comparison](https://github.com/PhantoNull/phantowd-ex4/actions/runs/47339166718) ·
[Fallback comparison](https://github.com/PhantoNull/phantowd-ex4/actions/runs/47325443686)

An independent replay of the exact promoted fallback source `aec31d0f`
verified 34 hosted archives, 28 guest reports and both packaged SBOMs.
Its 10 image payload hashes match the `a7da3e3a` build used in the
test-signed fallback. The SHA-256 of their common checksum inventory is
`cfe1f92355ab20fc3ac12b8e47318b4b0d26f97c2852e646cb53ec820fa415db`.
The two pinned comparison receipts retain their original source identities.
The archived test signature remains bound to the `a7da3e3a` receipt.
[Exact develop fallback build](https://github.com/PhantoNull/phantowd-ex4/actions/runs/47339091249)

These receipts cover disposable ARMv5 QEMU guests. The physical recovery
and installation requirements are recorded in the board matrix.
[Hardware qualification](HARDWARE-QUALIFICATION.md#physical-capability-matrix)

### Check an unresolved Samba journal across image versions

Check whether the chosen fallback can expose authenticated management
while a Samba operation requires review. Preserve the journal and passdb as
part of the approved state. Compare their contents and verify data-volume
bindings before attempting recovery.

A disposable ARMv5 replay used the management executables from integrated
`0c1197fa` and the PR #365 checkout `0668df0b` in the same verified RC0
root. The previous supervisor refused startup on the interrupted Samba
disable. It retained the journal for review, preserved the passdb and left
the data volume unbound. The candidate then served authenticated HTTPS
from that state while still withholding data services. Its ordinary
maintenance console completed the reviewed recovery. One account remained
disabled, and the separately re-enabled account read its original file.

After the candidate drained services and withdrew the boot grant, the
previous executable started with a fresh grant from the same approved
inputs. Authenticated HTTPS reported the settled revisions and the exact
approved data volume was admitted. Over SMB, the superseded password and
the separately disabled account were refused. The recovered account read
its original file. The previous supervisor then drained, leaving both
journal files at their original inodes with identical bytes.
[Previous build](https://github.com/PhantoNull/phantowd-ex4/pull/364)
· [Candidate](https://github.com/PhantoNull/phantowd-ex4/pull/365)

Keep this software comparison with the evidence for the selected pair.
Use the signed campaign below to qualify the packaged candidate and
fallback images and the hardware matrix to qualify physical recovery.

### Review the interruption results for one image pair

Use the harness checkout recorded with the rehearsal. The required guest log
markers can change as new checks are added, including the NFS default ACL
check.

Run the four management modes, the journal interruption and the three
service interruptions with the same verified release preview and two
independent comparison receipts. Keep each result in its mode-named
directory under `PAIR_EVIDENCE`. After reviewing each original run, record
its `evidence_sha256` from the runner's completion output in
`APPROVED_RECOVERY_DIGESTS`. Use one mode, a single space and its digest
per line. Keep that approval outside the archived evidence.

```sh
python3 -B support/verify-rc0-recovery-evidence.py campaign "$PAIR_EVIDENCE" \
  "$CANDIDATE_RECEIPT" "$FALLBACK_RECEIPT" "$APPROVED_PREVIEW_SHA256" \
  --approved-inventories "$APPROVED_RECOVERY_DIGESTS" --require-preparation-boot \
  --require-service-boot-sets
```

The current campaign checks the fallback reader preflight and each preparation,
recovery and read-only review checkpoint with the same verifier as clean RC0 CI.
Use `--require-preparation-boot` with `trial-interruption` when checking one new
trial on its own. Before each NFS, SMB and iSCSI phase, the harness records the
SHA-256 of the selected archive's kernel, device-tree and root filesystem
checksum list. `--require-service-boot-sets` requires the recorded fallback,
candidate and fallback digests in that order, each followed by its guest
outcome. Use the same option when checking one new service interruption on
its own. For an older approved campaign use its recorded harness and arguments.

Current NFS interruption rehearsals record a single share-remap result before
the first boot checkpoint. The verifier checks the protocol and requires the
identity map, restored tree and archive checks to have passed whenever this
record is present. For a new individual NFS rehearsal, add
`--require-share-remap` to require the record. Older approved evidence can
still be checked using its recorded arguments.

Use the preview digest recorded at approval and the separately approved
comparison receipts. The checker verifies each pinned checksum inventory
before reading its guest logs, then checks the listed hashes, the image and
source records, and the ordered results. For a preview with a staging limit, it
also recomputes both bundle sizes from their verified payload records and
checks the recorded total and limit. It emits one receipt containing the
two comparison digests, the preview digest and all eight inventory digests
only after all modes pass. To check a historical subset, run each available
mode with its own directory and `--expected-evidence-sha256` pin.

The December 1, 2026 archive rehearsal checked all four results for candidate
`8f39fd1324e4fdae5192e913a203c951fc8dee43` and fallback
`597bb595c51340f9b8bcffb6c2d1895f686369d8`. The journal kept the original
review across a fallback and a subsequent read-only audit. NFS and SMB checked
both previously recorded file checkpoints, and iSCSI checked the prior blocks
on both LUNs. Each service also verified its fallback writes. The four results
used the same two independent receipts and the same signed release preview.
[Candidate comparison](https://github.com/PhantoNull/phantowd-ex4/actions/runs/46721332680) ·
[Fallback comparison](https://github.com/PhantoNull/phantowd-ex4/actions/runs/46703826034)

The table gives the recorded checksum inventory digests for that pair.

| Mode | SHA-256 of `evidence.sha256` |
| --- | --- |
| `trial-interruption` | `e762a10e7917e0bbe33a2086c2bbd6cc750cbaa54333cf6e89be6bf4d34680ed` |
| `nfs-interruption` | `783869bbe3e45f7108c8ea43cb7d9d4a9da8f98788a10703288c43712ec3b491` |
| `smb-interruption` | `8ce5dfde4d24ce1bf8876f643cc8805dd118268f002306b1f2e8cf4858e1d4f6` |
| `iscsi-interruption` | `bcdaf15ed596a529313b90854ed4b338560417f46e265311b5d099eff20f0c36` |

The December 2, 2026 rehearsal used candidate
`c7d22ed78e8309819a7d7dbe0e0ac27362963370` and fallback
`e7cd0629b987d8fc2e7f1463e4272b76af2fb941`. The two independent
comparison receipts matched the original image archives. The staging
preview verified ten payloads from each archive and the signatures from
two disposable Ed25519 keys. The combined 245,219,740-byte payload limit
passed, and a limit of 245,219,739 bytes refused both payload reads.
The preview left all write destinations unassigned.
[Candidate comparison](https://github.com/PhantoNull/phantowd-ex4/actions/runs/46891165866) ·
[Fallback comparison](https://github.com/PhantoNull/phantowd-ex4/actions/runs/46738265320)

On the same pair, QEMU 10.0.13 ARMv5 guests completed all four interruption
rehearsals. The journal rejected confirmation from the prior kernel boot
and retained the original review. After fallback confirmation, another
read-only boot kept that record and required review for the different boot.
The fallback reopened the SMB account database and retained ownership and
both file checkpoints. It also reopened the NFS policy, verified both
checkpoints and completed a new write. For iSCSI it reopened both LUNs
with the retained CHAP credentials, verified the previously flushed blocks
and flushed new blocks. The reviewer independently checked all four log
inventories against the same staging preview and comparison receipts.

A follow-up used the same archived images and staging preview in all four
management modes. The previous image served the replacement certificate
after a clean stop, after an interruption following publication, and after
the explicit resumption of a complete staged file. When the staged file
lacked its private key, the previous image retained it and served the
original certificate. The same administrator authenticated in every mode.
The eight-mode verifier produced combined receipt SHA-256
`82727e6426c89450f5811ab424e00bb85770b47a67b284270cf9e4b4b273ce26`.

| Mode | SHA-256 of `evidence.sha256` |
| --- | --- |
| `trial-interruption` | `02f4861f76bea168b972654aec8a07e219c6c51b5695e32e2be59f62f1efea79` |
| `management-rollback` | `276a1e8c88cc1f0c091a3c0d0be7be2adf5885493216adde82c05ba02dca26bb` |
| `management-interruption` | `527f347fd359df487d154ecae8c19d5571e31fd00dc0ccae8f73e9d3a79eb721` |
| `management-staged-interruption` | `399b214ab8e86a0e747d05cb1cd152cec9ee67fd91e7d7f37083f8306e4a3528` |
| `management-partial-interruption` | `ca714a9b364be0bad1db2ed1093e095ffdfa1a40d495a5432079904e34273b31` |
| `nfs-interruption` | `787c7cdea6b74628f97b2801861290cca1c7b53736a9a25fbf20058dffeca7a9` |
| `smb-interruption` | `7984f74a2b0d76052e1ba6251407166ba33d75f167d47c3931a0444291dff291` |
| `iscsi-interruption` | `9f2a7a5efe279a648ed270b307e2e0645e5ddfd896d8007045c740f90e9a7ccc` |

The next campaign paired candidate `e69be8a9ebe2e88b78cf03325a9a7662162b1861`
with fallback `0bb9e2fea2e1da12eea1b144eafb14be0db0acf5`. The host verified
both disposable Ed25519 signatures and read back 245,219,740 staged bytes
across the two ten-payload sets. The ARMv5 campaign passed all eight modes
and rechecked both original image archives. The combined receipt SHA-256
is `e073e8f82ba711e64ca67309653aa99fbb48643affe3c7387cc44b1b36a84076`.
The first iSCSI attempt timed out reading the authenticated runtime status
while the active session held the drain open. The retry on the same pair
reached the interruption boundary and verified the previously flushed blocks
and a new write on both LUNs. The timeout remains an open reliability case.
[Candidate comparison](https://github.com/PhantoNull/phantowd-ex4/actions/runs/46932714177) ·
[Fallback comparison](https://github.com/PhantoNull/phantowd-ex4/actions/runs/46922798922)

With the schema 2 host preview, candidate
`263381221a81f5005f8b55b811ccf0e1b8eab0dd` and fallback
`f4a4e392692cd7eb30c41ca48abf3a451ad73ed0` passed all eight modes in ARMv5
QEMU. Two test keys authenticated ten payloads per archive. The journal
replay used the boot digests in the preview and verified the packaged
fallback reader before preparing the trial. The four management cases kept
the original administrator access, and the fallback verified the saved SMB
and NFS checkpoints and the committed blocks on both iSCSI LUNs. The archives
passed their original checksum inventories after the campaign. The combined
receipt SHA-256 is `46597a5ca55bbd6bcc2595e56fa640fd5372a4c816b96ed21fe5d1b37485f05a`.
[Candidate comparison](https://github.com/PhantoNull/phantowd-ex4/actions/runs/46979878667) ·
[Fallback comparison](https://github.com/PhantoNull/phantowd-ex4/actions/runs/46975697005) ·
[Rehearsal source](https://github.com/PhantoNull/phantowd-ex4/commit/de827626da6f1c46c953713fc041ca1eed125b45)

The December 3, 2026 campaign passed all eight ARMv5 QEMU modes on
candidate `395a399b47b9249a5010ca938f8ad6d4e0604cb3` and fallback
`1522519017f32dcbc0c5fe054738e2b0159a99b5`. Both manifests used test
keys and matched the two independent comparison receipts. The fallback's
packaged reader recognized the journal before preparation and retained the
confirmation on a subsequent read-only boot. Management recovered the
original administrator's HTTPS access across the four certificate cases.
The fallback checked the SMB and NFS checkpoints and the committed blocks
on both iSCSI LUNs before verifying fresh writes. The iSCSI client used the
pinned libiscsi 1.20.0 source and the Debian ARMv5 soft-float cross compiler.
Both original archive inventories passed after the tests. The combined
receipt SHA-256 is `6ba513d11b16e70d68d6708e922a8dd21f37868d6dc3be34fb7a5cbbec1f868f`.
[Candidate comparison](https://github.com/PhantoNull/phantowd-ex4/actions/runs/47003848802) ·
[Fallback comparison](https://github.com/PhantoNull/phantowd-ex4/actions/runs/46992297002) ·
[Campaign verifier and trial source](https://github.com/PhantoNull/phantowd-ex4/commit/aa14f6b831b7cf888bc564703b7200b2f12f4ad4)

## Rehearse NFS across a return to the previous image

Verify the two different image archives against their independent full
comparison receipts. Use each verified archive's `rc0-armv5` subdirectory.
Run the rehearsal on a Linux host with the locked Go SDK, QEMU and e2fsprogs.
Use a private scratch directory for the image copies and two disposable
state and data disks.
[Verify retained images](../../../support/REPRODUCIBILITY.md#recheck-a-retained-rc0-build)

```sh
TMPDIR="$FIXTURE_SCRATCH" PHANTOWD_RC0_NFS_ROLLBACK_FROM="$FALLBACK_DIR" \
  sh support/qemu-rc0-management.sh "$CANDIDATE_DIR" "$HOST_GO" "$LOG_PREFIX" nfs-rollback
```

The fixture boots the previous image, the candidate and then the previous
image again. Only the first server boot seeds the policy and export. The
other two must match the original stored policy bytes and find their earlier
checkpoints with the mapped anonymous ownership. Each isolated NFSv3 client
reads the earlier files and creates, syncs and reads back a different file.
It also verifies the restored ACL and the denial for an unlisted peer. Each
server verifies the new data on the original disposable volume, drains the
export and unmounts both disks.

The local ARM926 replay used the 112 MiB archived candidate at `82fb07c`
and the 128 MiB fallback at `d386c2c`. Both peers reported the expected
root size in each of the three phases. The fallback read both earlier
checkpoints and completed the third write, and all three server boots
unmounted cleanly.
[112 MiB candidate](https://github.com/PhantoNull/phantowd-ex4/actions/runs/46675423255) ·
[128 MiB fallback](https://github.com/PhantoNull/phantowd-ex4/actions/runs/46661510267)

The runner checks the original boot files after the rehearsal. Use the
[recorded rehearsal above](#record-a-rollback-rehearsal-with-verified-images)
to connect those files to their full comparison receipts.

Run the same command with `nfs-interruption` as the final argument to test
an abrupt stop. The candidate client syncs and reads back its file while
the NFS mount remains active. The server verifies both files and their
ownership, syncs its data and state disks and checks that NFS is still
admitted. The host checks both observations, terminates the two guests with
SIGKILL and boots the fallback with the same disks. The NFS client must
read the first two checkpoints and preserve the ACL behavior before it can
finish with a third synced write and a clean unmount. The dedicated EX4
campaign covers the physical boot path and recovery.

With the same archived images, the fallback reported ext4 journal recovery
on both disks. It recovered the original policy and both files with their
anonymous ownership, enforced the restored ACLs and verified a third synced
write before both disks were cleanly unmounted.

## Rehearse iSCSI across a return to the previous image

Use the two independently verified RC0 archives and private scratch
directory described above. Build the ARMv5 fixture initiator with the
repository's [pinned libiscsi recipe](../../../support/container/build-qemu-iscsi-client.sh).
Pass the absolute path of that fixture binary as `FIXTURE_INITIATOR`.

```sh
TMPDIR="$FIXTURE_SCRATCH" PHANTOWD_RC0_ISCSI_ROLLBACK_FROM="$FALLBACK_DIR" \
  PHANTOWD_RC0_ISCSI_CLIENT="$FIXTURE_INITIATOR" \
  sh support/qemu-rc0-management.sh "$CANDIDATE_DIR" "$HOST_GO" "$LOG_PREFIX" iscsi-rollback
```

The three isolated QEMU pairs share the same disposable ext4 state and
data disks. The first server boot provisions the policy and CHAP
credentials and restores the original leading blocks. Successive boots
must use the retained state and present the same two LUNs. On each boot
the client reads the original leading blocks and the last contents of
the second block on each LUN. It writes the next distinct data pattern,
issues SCSI SYNCHRONIZE CACHE for each write, reads the bytes back and
logs out. Each server drains the target, compares both complete backing
files and unmounts the disposable disks. The original boot images remain
the inputs for the post-test checksum verification.

The ARM926 replay used the 112 MiB archived candidate at `82fb07c` and the
128 MiB fallback at `d386c2c`. Both LUNs retained their leading blocks and
the second-block write from the preceding boot. The returned fallback
flushed and read back a third data pattern on both units.
[112 MiB candidate](https://github.com/PhantoNull/phantowd-ex4/actions/runs/46675423255) ·
[128 MiB fallback](https://github.com/PhantoNull/phantowd-ex4/actions/runs/46661510267)

Run the same command with `iscsi-interruption` as the final argument.
The candidate's client completes the cache flush and readback
while keeping its authenticated session open. The server verifies both
backing files, syncs the state and data filesystems and confirms the
transport is still active. The host then terminates both candidate guests
with SIGKILL and checks their exit status. It boots the fallback with the
same disks and requires it to read the candidate's last confirmed blocks
before accepting its own write. This covers a virtual interruption after
acknowledged writes.

With the same archived images, the fallback reported ext4 journal recovery
on both the state and data disks. It authenticated again with the retained
CHAP credentials, read the interrupted candidate's last confirmed block on
each LUN, then flushed and read back a third pattern.

## Review a NAS configuration backup offline

Keep a fresh export of the current configuration and the backup proposed for
restore. Use the Linux management binary with private regular files owned by
the invoking user and mode `0600` or `0400`. Both inputs use the
`phantowd-nas-policy-backup` envelope from the dashboard.

```bash
phantowd-api --review-nas-backup 3<"$CURRENT_BACKUP" 4<"$PROPOSED_BACKUP"
```

A successful review reports both original SHA-256 digests, the current
export's revision, the rebased revision and the digest of the exact
candidate policy JSON. It also reports whether the definitions match.
Keep the original exports with the report. The current revision comes from
the supplied export. Before a live save, load the current configuration and
run the dashboard review and explicit save against its revision.

The RC0 QEMU management fixture rehearses the authenticated restore preview,
explicit save and exact readback over two boots on one disposable state disk.
It uses an independently prepared confirmation on the second boot.

## Physical installation, rollback and recovery evidence

The [installation design](INSTALLATION-DESIGN.md) and [hardware matrix](HARDWARE-QUALIFICATION.md)
record the evidence still required for each advertised board revision.
The dedicated-unit campaign must demonstrate a verified boot path and an
independent rescue path before relying on a rollback. Record the exact
artifact digest, candidate and fallback boot outcomes, behavior after an
interrupted update, and preservation of configuration, device identity
and user data. Release the physical procedure only after an independent
operator reproduces installation and recovery on that revision.
Use the [physical recovery evidence worksheet](INSTALLATION-DESIGN.md#physical-recovery-evidence-worksheet)
to bind each result to the dedicated unit, signed artifacts and observed boot.
