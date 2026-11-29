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
Set `EVIDENCE_DIR` to a new private directory for the binary and small
JSON reports. The example builds the current host tool for its staging
rehearsal.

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
  --artifacts "$bundle"
  --model phantowd-ex4-research
  --revision qemu-armv5-only
  --channel nightly
  --installer-version "$release"
)
"$lab" inspect-release "${args[@]}" > "$evidence/release.json"
jq -e --arg release "$release" '.release_version == $release
       and .valid and .signature_valid and .artifacts_valid
       and .target_matched and .channel_matched
       and .hardware_qualified == false
       and .installation_authorized == false' "$evidence/release.json"
```

The command exits 0 when the signed research target and all payload hashes
match. The report records the manifest digest and signing key fingerprint.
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

## Rehearse a data restore

On a Linux host with GNU tar and POSIX ACL tools, run the synthetic restore
test. It creates and removes its own temporary files. The positive comparison
must pass and the test must detect the deliberately incomplete metadata
restore.

```bash
python3 -B support/tests/test-migration-restore.py
```

Keep independent backups of data, share configuration and each iSCSI LUN
before an approved hardware trial. Follow the [storage restore requirements](../../../STORAGE-COMPATIBILITY.md#backup-and-restore-qualification)
for verified media, ownership, metadata and protocol-level access checks.

## Physical installation, rollback and recovery evidence

The [installation design](INSTALLATION-DESIGN.md) and [hardware matrix](HARDWARE-QUALIFICATION.md)
record the evidence still required for each advertised board revision.
The dedicated-unit campaign must demonstrate a verified boot path and an
independent rescue path before relying on a rollback. Record the exact
artifact digest, candidate and fallback boot outcomes, behavior after an
interrupted update, and preservation of configuration, device identity
and user data. Release the physical procedure only after an independent
operator reproduces installation and recovery on that revision.
