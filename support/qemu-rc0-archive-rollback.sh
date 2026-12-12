#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors
set -eu
umask 077

with_manifests=false
native_image=
fallback_xz_image=
if [ "${1:-}" = --native-xz ]; then
    if [ "$#" -lt 5 ]; then
        echo '--native-xz requires an image, comparison and approved SHA-256' >&2
        exit 2
    fi
    native_image=$2
    native_comparison=$3
    native_pin=$4
    if [ ! -f "$native_image" ] || [ -L "$native_image" ] || [ ! -s "$native_image" ]; then
        echo 'A regular native XZ image is required' >&2
        exit 2
    fi
    shift 4
fi
if [ "${1:-}" = --native-fallback-xz ]; then
    if [ "$#" -lt 5 ] || [ ! -f "$2" ] || [ -L "$2" ] || [ ! -s "$2" ]; then
        echo '--native-fallback-xz requires a regular image, comparison and approved SHA-256' >&2
        exit 2
    fi
    fallback_xz_image=$2
    fallback_xz_comparison=$3
    fallback_xz_pin=$4
    shift 4
fi
case "$#:${10:-}:${12:-}" in
    9::|11:--release-preview:) ;;
    14:--release-preview:--approved-manifests) with_manifests=true ;;
    *)
        echo "Usage: $0 [--native-xz IMAGE COMPARISON APPROVED_SHA256] [--native-fallback-xz IMAGE COMPARISON APPROVED_SHA256] MODE HOST_GO NEW_EVIDENCE_DIR CANDIDATE_CHECKOUT CANDIDATE_ARCHIVE CANDIDATE_RECEIPT FALLBACK_CHECKOUT FALLBACK_ARCHIVE FALLBACK_RECEIPT [--release-preview FILE [--approved-manifests CANDIDATE FALLBACK]]" >&2
        exit 2 ;;
esac
release_preview=${11:-}
if [ "$#" -ge 11 ] && { [ ! -f "$release_preview" ] || [ -L "$release_preview" ]; }; then
    echo 'The release preview must be a regular file' >&2
    exit 2
fi
mode=$1
smb_archive=0
native_trial=0
native_signed=0
native_fallback=0
case "$mode" in
    native-xz-trial-interruption) native_trial=1 ;;
    native-xz-fallback-trial-interruption) native_trial=1; native_fallback=1 ;;
    native-xz-fallback-interruption|native-xz-fallback-staged-interruption|native-xz-fallback-partial-interruption|native-xz-fallback-password-interruption|native-xz-fallback-nfs-interruption|native-xz-fallback-smb-interruption|native-xz-fallback-iscsi-interruption) native_fallback=1 ;;
esac
case "$native_fallback:$fallback_xz_image" in
    0:|1:?*) ;;
    *) echo '--native-fallback-xz applies to the native XZ fallback modes and is required for both' >&2; exit 2 ;;
esac
case "$mode" in
    native-xz-trial-interruption|native-xz-fallback-trial-interruption|native-xz-fallback-interruption|native-xz-staged-interruption|native-xz-partial-interruption|native-xz-fallback-staged-interruption|native-xz-fallback-partial-interruption|native-xz-password-interruption|native-xz-fallback-password-interruption|native-xz-nfs-interruption|native-xz-fallback-nfs-interruption|native-xz-smb-interruption|native-xz-fallback-smb-interruption|native-xz-iscsi-interruption|native-xz-fallback-iscsi-interruption)
        native_signed=1 ;;
esac
case "$mode" in
    native-xz-*)
        if [ -z "$native_image" ] || [ -z "$release_preview" ]; then
            echo 'Native XZ recovery requires an approved XZ comparison and a paired release preview' >&2
            exit 2
        fi ;;
esac
case "$mode" in
    native-xz-rollback|native-xz-interruption|native-xz-fallback-interruption|native-xz-trial-interruption|native-xz-fallback-trial-interruption|native-xz-staged-interruption|native-xz-partial-interruption|native-xz-fallback-staged-interruption|native-xz-fallback-partial-interruption|native-xz-password-interruption|native-xz-fallback-password-interruption|native-xz-nfs-interruption|native-xz-fallback-nfs-interruption|native-xz-iscsi-interruption|native-xz-fallback-iscsi-interruption) ;;
    management-rollback|management-interruption|management-staged-interruption|management-partial-interruption|nfs-rollback|nfs-interruption|iscsi-rollback|iscsi-interruption|trial-interruption) ;;
    smb-rollback|smb-interruption|native-xz-smb-interruption|native-xz-fallback-smb-interruption) smb_archive=1 ;;
    *) echo 'Choose an RC0 rollback or interruption mode' >&2; exit 2 ;;
esac
if [ "$native_signed" = 1 ] && ! "$with_manifests"; then
    echo 'This native XZ rehearsal requires both approved manifests' >&2
    exit 2
fi
case "$mode:$native_image" in
    native-xz-*:*|*:) ;;
    *) echo '--native-xz requires a native XZ recovery mode' >&2; exit 2 ;;
esac
support=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
host_go=$(realpath -s -- "$2")
evidence=$(realpath -s -- "$3")
scratch=$(mktemp -d "${TMPDIR:-/tmp}/phantowd-rc0-archive.XXXXXX")
trap 'rm -rf -- "$scratch"' EXIT
trap 'exit 1' INT TERM
scratch=$(realpath -- "$scratch")

retain_metadata() {
    if [ ! -f "$1" ] || [ -L "$1" ]; then
        echo "A regular ${2##*/} is required" >&2
        exit 1
    fi
    head -c "$(( $3 + 1 ))" -- "$1" > "$2"
    if [ "$(wc -c < "$2")" -gt "$3" ]; then
        echo "${2##*/} exceeds its size limit" >&2
        exit 1
    fi
}

stage_archive() (
    role=$1
    checkout=$(realpath -s -- "$2")
    archive=$(realpath -s -- "$3")
    source="$archive/source.txt"
    retain_metadata "$source" "$scratch/$role-source.txt" 2048
    python3 -B "$support/verify-rc0-release-preview.py" --image-receipt \
        "$scratch/$role-comparison.txt" > "$scratch/$role-image.txt"
    run=$(sed -n '4s/^run_id=//p' "$scratch/$role-source.txt")
    attempt=$(sed -n '5s/^run_attempt=//p' "$scratch/$role-source.txt")
    lane=$(sed -n '6s/^lane=//p' "$scratch/$role-source.txt")
    cd "$checkout"
    GIT_NO_REPLACE_OBJECTS=1 sh "$support/rc0-reproducibility-receipt.sh" --verify-candidate \
        "$archive" "$scratch/$role-image.txt" "$run" "$attempt" "$lane" > "$scratch/$role-check.txt"
    cmp -- "$source" "$scratch/$role-source.txt"
    if [ "$smb_archive" = 1 ]; then
        license="$scratch/$role-samba-license.csv"
        retain_metadata "$archive/rc0-armv5/license-manifest.csv" "$license" 65536
        version=$(python3 -B "$support/verify-rc0-recovery-evidence.py" --samba-version \
            "$scratch/$role-comparison.txt" "$license")
        locked=$(GIT_NO_REPLACE_OBJECTS=1 git show HEAD:versions.env | sed -n 's/^RC0_SAMBA_VERSION=//p')
        if [ -n "$locked" ] && [ "$version" != "$locked" ]; then
            echo "The $role Samba package differs from the verified checkout" >&2
            exit 1
        fi
        printf '%s\n' "$version" > "$scratch/$role-samba-version.txt"
    fi

    destination="$scratch/$role"
    mkdir -- "$destination"
    for boot_file in zImage versatile-pb.dtb rootfs.ext2; do
        cp -- "$archive/rc0-armv5/$boot_file" "$destination/"
    done
    awk '/^sha256sums=$/ { for (i = 0; i < 3; i++) { getline; print }; exit }' \
        "$scratch/$role-image.txt" > "$scratch/$role-boot.sha256"
    (cd "$destination" && sha256sum --strict -c "$scratch/$role-boot.sha256")
)

stage_native_image() (
    role=$1
    retain_metadata "$3" "$scratch/$role-xz-comparison.txt" 8192
    python3 -B "$support/verify-rc0-release-preview.py" --xz-receipt \
        "$scratch/$role-comparison.txt" > "$scratch/$role-embedded-xz-comparison.txt"
    if [ -s "$scratch/$role-embedded-xz-comparison.txt" ] &&
        ! cmp -s -- "$scratch/$role-embedded-xz-comparison.txt" "$scratch/$role-xz-comparison.txt"; then
        echo "The XZ comparison differs from the signed $role payload roster" >&2
        exit 1
    fi
    python3 -B "$support/verify-rc0-recovery-evidence.py" --native-xz-input \
        "$scratch/$role-xz-comparison.txt" "$4" \
        "$scratch/$role-source.txt" "$scratch/$role-boot.sha256" > "$scratch/$role-xz-boot.sha256"
    cp -- "$2" "$scratch/$role/rootfs.squashfs"
    (cd "$scratch/$role" && sha256sum --strict -c "$scratch/$role-xz-boot.sha256")
)

retain_metadata "$6" "$scratch/candidate-comparison.txt" 8192
retain_metadata "$9" "$scratch/fallback-comparison.txt" 8192
if [ "$#" -ge 11 ]; then
    retain_metadata "$release_preview" "$scratch/release-preview.json" 65536
    (
        if "$with_manifests"; then
            retain_metadata "${13}" "$scratch/candidate-manifest.json" 65536
            retain_metadata "${14}" "$scratch/fallback-manifest.json" 65536
            set -- --approved-manifests "$scratch/candidate-manifest.json" "$scratch/fallback-manifest.json"
        else
            set --
        fi
        if [ "$native_fallback" = 1 ]; then
            set -- "$@" --native-fallback-trial
        elif [ "$native_signed" = 1 ]; then
            set -- "$@" --native-trial
        fi
        python3 -B "$support/verify-rc0-release-preview.py" "$scratch/release-preview.json" \
            "$scratch/candidate-comparison.txt" "$scratch/fallback-comparison.txt" "$@"
        if "$with_manifests"; then
            (cd "$scratch" && sha256sum -- candidate-manifest.json fallback-manifest.json) > "$scratch/approved-manifests.sha256"
        fi
    )
fi
stage_archive candidate "$4" "$5"
stage_archive fallback "$7" "$8"
if cmp -s -- "$scratch/candidate/rootfs.ext2" "$scratch/fallback/rootfs.ext2"; then
    echo 'The verified candidate and fallback must have different root filesystems' >&2
    exit 1
fi
if [ -n "$native_image" ]; then
    stage_native_image candidate "$native_image" "$native_comparison" "$native_pin"
fi
if [ "$native_fallback" = 1 ]; then
    stage_native_image fallback "$fallback_xz_image" "$fallback_xz_comparison" "$fallback_xz_pin"
fi

initiator=
trial_api=
trial_host_tools=
case "$mode" in
    iscsi-*|native-xz-iscsi-interruption|native-xz-fallback-iscsi-interruption)
        supplied=${PHANTOWD_RC0_ISCSI_CLIENT:?set the pinned ARMv5 fixture initiator}
        [ -f "$supplied" ] && [ ! -L "$supplied" ] || exit 1
        initiator="$scratch/iscsi-initiator"
        cp -- "$supplied" "$initiator"
        (cd "$scratch" && sha256sum iscsi-initiator) > "$scratch/initiator.sha256"
        ;;
    trial-interruption|native-xz-trial-interruption|native-xz-fallback-trial-interruption)
        host_bin=${host_go%/go}
        trial_output=${host_bin%/host/bin}
        if [ -n "${PHANTOWD_RC0_TRIAL_E2FS_DIR:-}" ]; then
            case "$PHANTOWD_RC0_TRIAL_E2FS_DIR" in
                /*) ;;
                *) echo 'The trial e2fsprogs directory must be absolute' >&2; exit 1 ;;
            esac
            go_version=$(GIT_NO_REPLACE_OBJECTS=1 git -C "$4" show HEAD:versions.env | sed -n 's/^GO_VERSION=//p')
            e2fs_version=$(awk -F '"' '$2 == "e2fsprogs" {print $4}' "$5/rc0-armv5/host-license-manifest.csv")
            if [ ! -x "$host_go" ] || [ -z "$go_version" ] || [ -z "$e2fs_version" ] ||
                [ "$(GOTOOLCHAIN=local "$host_go" env GOVERSION)" != "go$go_version" ]; then
                echo 'The standalone trial tools must match the candidate Go and e2fsprogs versions' >&2
                exit 1
            fi
            trial_output="$scratch/trial-host-tools"
            mkdir -p -- "$trial_output/host/bin" "$trial_output/host/sbin"
            ln -s -- "$host_go" "$trial_output/host/bin/go"
            trial_host_tools="trial_host_tools=standalone go=$go_version e2fsprogs=$e2fs_version"
            for tool in debugfs resize2fs mke2fs; do
                executable="$PHANTOWD_RC0_TRIAL_E2FS_DIR/$tool"
                if [ ! -f "$executable" ] || [ ! -x "$executable" ] ||
                    ! (LC_ALL=C "$executable" -V 2>&1 || true) | awk -v name="$tool" -v version="$e2fs_version" \
                        'NR == 1 { found = ($1 == name && $2 == version) } END { exit !found }'; then
                    echo "The standalone trial $tool must match candidate e2fsprogs $e2fs_version" >&2
                    exit 1
                fi
                ln -s -- "$executable" "$trial_output/host/sbin/$tool"
            done
        elif [ "$host_go" != "$trial_output/host/bin/go" ] || [ ! -x "$host_go" ]; then
            echo 'Trial interruption requires the pinned Buildroot host/bin/go or explicit standalone tools' >&2
            exit 1
        fi
        for tool in debugfs resize2fs mke2fs; do
            [ -x "$trial_output/host/sbin/$tool" ] || exit 1
        done
        case "$scratch" in *[!a-zA-Z0-9_./:-]*) exit 1 ;; esac
        for role in candidate fallback; do
            cp -- "$scratch/$role-boot.sha256" "$scratch/$role/SHA256SUMS"
        done
        if [ "$native_trial" = 1 ]; then
            tail -n 1 "$scratch/candidate-xz-boot.sha256" >> "$scratch/candidate/SHA256SUMS"
        fi
        if [ "$native_fallback" = 1 ]; then
            tail -n 1 "$scratch/fallback-xz-boot.sha256" >> "$scratch/fallback/SHA256SUMS"
        fi
        trial_api="$scratch/fallback-review-api"
        "$trial_output/host/sbin/debugfs" -R "dump /usr/bin/phantowd-api $trial_api" \
            "$scratch/fallback/rootfs.ext2" >/dev/null
        if [ ! -f "$trial_api" ] || [ -L "$trial_api" ] || [ ! -s "$trial_api" ]; then
            echo 'The verified fallback must contain its packaged review API' >&2
            exit 1
        fi
        if [ "$native_fallback" = 1 ]; then
            unsquashfs -cat "$scratch/fallback/rootfs.squashfs" usr/bin/phantowd-api > "$scratch/fallback-xz-review-api"
            cmp -- "$trial_api" "$scratch/fallback-xz-review-api"
        fi
        (cd "$scratch" && sha256sum fallback-review-api) > "$scratch/fallback-review-api.sha256"
        ;;
esac

mkdir -- "$evidence"
candidate_samba=
fallback_samba=
if [ "$smb_archive" = 1 ]; then
    candidate_samba=$(cat "$scratch/candidate-samba-version.txt")
    fallback_samba=$(cat "$scratch/fallback-samba-version.txt")
    cp -- "$scratch/candidate-samba-license.csv" "$scratch/fallback-samba-license.csv" "$evidence/"
fi
for role in candidate fallback; do
    cp -- "$scratch/$role-source.txt" "$scratch/$role-comparison.txt" \
        "$scratch/$role-check.txt" "$scratch/$role-boot.sha256" "$evidence/"
done
if [ -n "$native_image" ]; then
    cp -- "$scratch/candidate-xz-comparison.txt" "$scratch/candidate-xz-boot.sha256" "$evidence/"
fi
if [ "$native_fallback" = 1 ]; then
    cp -- "$scratch/fallback-xz-comparison.txt" "$scratch/fallback-xz-boot.sha256" "$evidence/"
fi
if [ -n "$initiator" ]; then
    cp -- "$scratch/initiator.sha256" "$evidence/"
fi
if [ -n "$trial_api" ]; then
    cp -- "$scratch/fallback-review-api.sha256" "$evidence/"
fi
if [ -n "$release_preview" ]; then
    cp -- "$scratch/release-preview.json" "$evidence/"
fi
if "$with_manifests"; then
    cp -- "$scratch/approved-manifests.sha256" "$evidence/"
fi
if [ -n "$trial_api" ]; then
    if [ -n "$trial_host_tools" ]; then
        printf '%s\n' "$trial_host_tools" > "$evidence/runner.log"
    fi
    PHANTOWD_RC0_TRIAL_NATIVE_XZ="$native_trial" PHANTOWD_RC0_TRIAL_FALLBACK_XZ="$native_fallback" PHANTOWD_UPDATE_TRIAL_REVIEW_API="$trial_api" \
        bash "$support/tests/test-revisionstore-media-qemu.sh" \
        "$scratch/candidate" "$trial_output" "$support/.." trial "$scratch/fallback" >> "$evidence/runner.log" 2>&1
    trial_log_mode=verify-trial-fallback-approval
    candidate_boot_file="$scratch/candidate-boot.sha256"
    fallback_boot_file="$scratch/fallback-boot.sha256"
    if [ "$native_trial" = 1 ]; then
        trial_log_mode=verify-native-trial-fallback-approval
        candidate_boot_file="$scratch/candidate-xz-boot.sha256"
    fi
    if [ "$native_fallback" = 1 ]; then
        trial_log_mode=verify-native-trial-native-fallback-approval
        fallback_boot_file="$scratch/fallback-xz-boot.sha256"
        python3 -B "$support/verify-rc0-release-preview.py" "$scratch/release-preview.json" \
            "$scratch/candidate-comparison.txt" "$scratch/fallback-comparison.txt" \
            --approved-manifests "$scratch/candidate-manifest.json" "$scratch/fallback-manifest.json" \
            --native-fallback-trial --trial-log "$evidence/runner.log"
    fi
    candidate_set=$(sha256sum < "$candidate_boot_file")
    fallback_set=$(sha256sum < "$fallback_boot_file")
    if ! grep -Fxq "RC0 trial boot sets candidate_sha256=${candidate_set%% *} fallback_sha256=${fallback_set%% *}" "$evidence/runner.log" ||
        ! awk -v mode="$trial_log_mode" -f "$support/tests/verify-rc0-update-trial-log.awk" "$evidence/runner.log"; then
        echo 'The journal rehearsal lacks verified boot sets or ordered deadline and fallback approval evidence' >&2
        exit 1
    fi
    (cd "$scratch" && sha256sum --strict -c fallback-review-api.sha256)
else
    PHANTOWD_RC0_NFS_ROLLBACK_FROM="$scratch/fallback" PHANTOWD_RC0_ISCSI_ROLLBACK_FROM="$scratch/fallback" \
        PHANTOWD_RC0_MANAGEMENT_ROLLBACK_FROM="$scratch/fallback" \
        PHANTOWD_RC0_SMB_UPGRADE_FROM="$scratch/fallback" PHANTOWD_RC0_SMB_ARCHIVE_ROLLBACK="$smb_archive" \
        PHANTOWD_RC0_SAMBA_CANDIDATE_VERSION="$candidate_samba" PHANTOWD_RC0_SAMBA_FALLBACK_VERSION="$fallback_samba" \
        PHANTOWD_RC0_ISCSI_CLIENT="$initiator" sh "$support/qemu-rc0-management.sh" \
        "$scratch/candidate" "$host_go" "$evidence/rc0-management" "$mode" > "$evidence/runner.log" 2>&1
fi
for role in candidate fallback; do
    (cd "$scratch/$role" && sha256sum --strict -c "$scratch/$role-boot.sha256")
done
if [ -n "$native_image" ]; then
    (cd "$scratch/candidate" && sha256sum --strict -c "$scratch/candidate-xz-boot.sha256")
fi
if [ "$native_fallback" = 1 ]; then
    (cd "$scratch/fallback" && sha256sum --strict -c "$scratch/fallback-xz-boot.sha256")
fi
if [ -n "$initiator" ]; then
    (cd "$scratch" && sha256sum --strict -c initiator.sha256)
fi

cd "$evidence"
if [ -n "$initiator" ]; then
    set -- initiator.sha256
else
    set --
fi
if [ -n "$trial_api" ]; then
    set -- "$@" fallback-review-api.sha256
fi
if [ -n "$release_preview" ]; then
    set -- "$@" release-preview.json
fi
if "$with_manifests"; then
    set -- "$@" approved-manifests.sha256
fi
if [ "$smb_archive" = 1 ]; then
    set -- "$@" candidate-samba-license.csv fallback-samba-license.csv
fi
sha256sum -- ./*-source.txt ./*-comparison.txt ./*-check.txt ./*-boot.sha256 ./*.log "$@" > evidence.sha256
digest=$(sha256sum < evidence.sha256)
{
    printf '%s\n' format=phantowd-rc0-archive-rehearsal-v1 "mode=$mode" scope=qemu-armv5 \
        checkout_records=verified boot_files_before_and_after=verified flashable=no installable=no
    if [ -n "$release_preview" ]; then
        printf '%s\n' release_preview=matched
    fi
    if "$with_manifests"; then
        printf '%s\n' preboot_approved_manifests=matched
    fi
    if [ -n "$native_image" ]; then
        printf '%s\n' native_xz_comparison=matched
    fi
    if [ "$native_fallback" = 1 ]; then
        printf '%s\n' native_fallback_xz_comparison=matched
    fi
    printf '%s\n' "evidence_sha256=${digest%% *}"
} > rehearsal.txt
cat rehearsal.txt
