#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors
set -eu
umask 077

case "$#:${10:-}" in
    9:|11:--release-preview) ;;
    *)
        echo "Usage: $0 MODE HOST_GO NEW_EVIDENCE_DIR CANDIDATE_CHECKOUT CANDIDATE_ARCHIVE CANDIDATE_RECEIPT FALLBACK_CHECKOUT FALLBACK_ARCHIVE FALLBACK_RECEIPT [--release-preview FILE]" >&2
        exit 2 ;;
esac
release_preview=${11:-}
if [ "$#" -eq 11 ] && { [ ! -f "$release_preview" ] || [ -L "$release_preview" ]; }; then
    echo 'The release preview must be a regular file' >&2
    exit 2
fi
mode=$1
smb_archive=0
case "$mode" in
    nfs-rollback|nfs-interruption|iscsi-rollback|iscsi-interruption) ;;
    smb-rollback|smb-interruption) smb_archive=1 ;;
    *) echo 'Choose an RC0 rollback or interruption mode' >&2; exit 2 ;;
esac
support=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
host_go=$(realpath -s -- "$2")
evidence=$(realpath -s -- "$3")
scratch=$(mktemp -d "${TMPDIR:-/tmp}/phantowd-rc0-archive.XXXXXX")
trap 'rm -rf -- "$scratch"' EXIT
trap 'exit 1' INT TERM
scratch=$(realpath -- "$scratch")

stage_archive() (
    role=$1
    checkout=$(realpath -s -- "$2")
    archive=$(realpath -s -- "$3")
    receipt=$4
    source="$archive/source.txt"
    if [ ! -f "$source" ] || [ -L "$source" ] || [ ! -f "$receipt" ] || [ -L "$receipt" ]; then
        echo "$role requires regular source and comparison records" >&2; exit 1
    fi
    head -c 2049 -- "$source" > "$scratch/$role-source.txt"
    head -c 8193 -- "$receipt" > "$scratch/$role-comparison.txt"
    if [ "$(wc -c < "$scratch/$role-source.txt")" -gt 2048 ] ||
        [ "$(wc -c < "$scratch/$role-comparison.txt")" -gt 8192 ]; then
        echo "$role source or comparison record exceeds its size limit" >&2; exit 1
    fi
    run=$(sed -n '4s/^run_id=//p' "$scratch/$role-source.txt")
    attempt=$(sed -n '5s/^run_attempt=//p' "$scratch/$role-source.txt")
    lane=$(sed -n '6s/^lane=//p' "$scratch/$role-source.txt")
    cd "$checkout"
    GIT_NO_REPLACE_OBJECTS=1 sh "$support/rc0-reproducibility-receipt.sh" --verify-candidate \
        "$archive" "$scratch/$role-comparison.txt" "$run" "$attempt" "$lane" > "$scratch/$role-check.txt"
    cmp -- "$source" "$scratch/$role-source.txt"

    destination="$scratch/$role"
    mkdir -- "$destination"
    for boot_file in zImage versatile-pb.dtb rootfs.ext2; do
        cp -- "$archive/rc0-armv5/$boot_file" "$destination/"
    done
    awk '/^sha256sums=$/ { for (i = 0; i < 3; i++) { getline; print }; exit }' \
        "$scratch/$role-comparison.txt" > "$scratch/$role-boot.sha256"
    (cd "$destination" && sha256sum --strict -c "$scratch/$role-boot.sha256")
)

stage_archive candidate "$4" "$5" "$6"
stage_archive fallback "$7" "$8" "$9"
if [ -n "$release_preview" ]; then
    head -c 65537 -- "$release_preview" > "$scratch/release-preview.json"
    python3 -B "$support/verify-rc0-release-preview.py" "$scratch/release-preview.json" \
        "$scratch/candidate-comparison.txt" "$scratch/fallback-comparison.txt"
fi
if cmp -s -- "$scratch/candidate/rootfs.ext2" "$scratch/fallback/rootfs.ext2"; then
    echo 'The verified candidate and fallback must have different root filesystems' >&2
    exit 1
fi

initiator=
case "$mode" in
    iscsi-*)
        supplied=${PHANTOWD_RC0_ISCSI_CLIENT:?set the pinned ARMv5 fixture initiator}
        [ -f "$supplied" ] && [ ! -L "$supplied" ] || exit 1
        initiator="$scratch/iscsi-initiator"
        cp -- "$supplied" "$initiator"
        (cd "$scratch" && sha256sum iscsi-initiator) > "$scratch/initiator.sha256"
        ;;
esac

mkdir -- "$evidence"
cp -- "$scratch/"*-source.txt "$scratch/"*-comparison.txt "$scratch/"*-check.txt \
    "$scratch/"*-boot.sha256 "$evidence/"
if [ -n "$initiator" ]; then
    cp -- "$scratch/initiator.sha256" "$evidence/"
fi
if [ -n "$release_preview" ]; then
    cp -- "$scratch/release-preview.json" "$evidence/"
fi
PHANTOWD_RC0_NFS_ROLLBACK_FROM="$scratch/fallback" PHANTOWD_RC0_ISCSI_ROLLBACK_FROM="$scratch/fallback" \
    PHANTOWD_RC0_SMB_UPGRADE_FROM="$scratch/fallback" PHANTOWD_RC0_SMB_ARCHIVE_ROLLBACK="$smb_archive" \
    PHANTOWD_RC0_ISCSI_CLIENT="$initiator" sh "$support/qemu-rc0-management.sh" \
    "$scratch/candidate" "$host_go" "$evidence/rc0-management" "$mode" > "$evidence/runner.log" 2>&1
for role in candidate fallback; do
    (cd "$scratch/$role" && sha256sum --strict -c "$scratch/$role-boot.sha256")
done
if [ -n "$initiator" ]; then
    (cd "$scratch" && sha256sum --strict -c initiator.sha256)
fi

cd "$evidence"
if [ -n "$initiator" ]; then
    set -- initiator.sha256
else
    set --
fi
if [ -n "$release_preview" ]; then
    set -- "$@" release-preview.json
fi
sha256sum -- ./*-source.txt ./*-comparison.txt ./*-check.txt ./*-boot.sha256 ./*.log "$@" > evidence.sha256
digest=$(sha256sum < evidence.sha256)
{
    printf '%s\n' format=phantowd-rc0-archive-rehearsal-v1 "mode=$mode" scope=qemu-armv5 \
        checkout_records=verified boot_files_before_and_after=verified flashable=no installable=no
    if [ -n "$release_preview" ]; then
        printf '%s\n' release_preview=matched
    fi
    printf '%s\n' "evidence_sha256=${digest%% *}"
} > rehearsal.txt
cat rehearsal.txt
