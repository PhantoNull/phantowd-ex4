#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors
set -eu
export GIT_NO_REPLACE_OBJECTS=1

usage() {
    echo "Usage: $0 [--guest-reports-only | --with-source] [--with-sbom HOST-GO SPDX-SCHEMA] EXTRACTED-ARTIFACT-DIR EXACT-CHECKOUT RUN-ID RUN-ATTEMPT" >&2
    echo "       $0 --list-artifacts [--guest-reports-only | --with-source] EXACT-CHECKOUT RUN-ID RUN-ATTEMPT" >&2
    exit 2
}

with_source=false
guest_reports_only=false
list_artifacts=false
operands=4
if [ "${1:-}" = --list-artifacts ]; then
    list_artifacts=true
    operands=3
    shift
fi
sbom_go=
while [ "$#" -gt "$operands" ]; do
    case "$1" in
        --guest-reports-only)
            "$guest_reports_only" && usage
            guest_reports_only=true
            shift ;;
        --with-source)
            "$with_source" && usage
            with_source=true
            shift ;;
        --with-sbom)
            ! "$list_artifacts" && [ -z "$sbom_go" ] && [ "$#" -ge 7 ] && [ -f "$2" ] && [ -x "$2" ] && [ -f "$3" ] || usage
            sbom_go=$(realpath -- "$2")
            sbom_schema=$(realpath -- "$3")
            shift 3 ;;
        *) usage ;;
    esac
done
[ "$#" -eq "$operands" ] || usage
if "$guest_reports_only" && { "$with_source" || [ -n "$sbom_go" ]; }; then
    usage
fi
if "$list_artifacts"; then
    set -- "" "$@"
fi
for number in "$3" "$4"; do
    case "$number" in
        ''|0*|*[!0123456789]*) echo 'Run ID and attempt must be positive decimal integers' >&2; exit 2 ;;
    esac
done
run_id=$3
attempt=$4
if ! "$list_artifacts"; then
    if [ ! -d "$1" ] || [ -L "$1" ]; then
        echo 'A regular directory of extracted RC0 artifacts is required' >&2
        exit 1
    fi
    artifacts=$(realpath -- "$1")
fi
cd -- "$2"
checkout=$(pwd -P)
if [ "$(git rev-parse --show-toplevel)" != "$checkout" ]; then
    echo 'Use the root of the exact trusted RC0 checkout' >&2
    exit 1
fi
commit=$(git rev-parse --verify 'HEAD^{commit}')
tree=$(git rev-parse --verify "$commit^{tree}")
if ! git diff --quiet "$commit" -- support .github/workflows/rc0-reproducibility.yml versions.env; then
    echo 'The RC0 verification tools must match the exact checkout' >&2
    exit 1
fi
if [ -n "$sbom_go" ]; then
    . ./versions.env
    schema_digest=$(sha256sum < "$sbom_schema")
    if [ "${schema_digest%% *}" != "$CYCLONEDX_SPDX_SCHEMA_SHA256" ]; then
        echo 'The SPDX schema differs from the RC0 checkout pin' >&2
        exit 1
    fi
    if ! debugfs=$(command -v debugfs); then
        echo 'The SBOM replay requires debugfs on PATH' >&2
        exit 1
    fi
fi
workflow=$(git show "$commit:.github/workflows/rc0-reproducibility.yml")
case "$workflow" in
    *'--verify-trial-fallback-approval '*) trial_check=trial-fallback-approval ;;
    *'--verify-trial-first-boot-deadline '*) trial_check=trial-first-boot-deadline ;;
    *'--verify-trial-preparation-boot '*) trial_check=trial-preparation-boot ;;
    *'--verify-trial-post-reboot '*) trial_check=trial-post-reboot ;;
    *) echo 'The recorded RC0 workflow has no supported update-trial comparison' >&2; exit 1 ;;
esac
case "$workflow" in
    *'--verify-cooling-trial-history '*) cooling_check=cooling-trial-history ;;
    *'--verify-cooling-console '*) cooling_check=cooling-console ;;
    *'--verify-cooling-hold '*) cooling_check=cooling-hold ;;
    *) echo 'The recorded RC0 workflow has no supported cooling comparison' >&2; exit 1 ;;
esac
initial_check=initial-recovery
case "$workflow" in
    *'--verify-initial-recovery-repeated-retention '*) initial_check=initial-recovery-repeated-retention ;;
    *'--verify-initial-recovery-console '*) initial_check=initial-recovery-console ;;
esac
restore_check=nas-restore
case "$workflow" in
    *'--verify-nas-restore-repeated-unpublished '*) restore_check=nas-restore-repeated-unpublished ;;
    *'--verify-nas-restore-repeated-receipt '*) restore_check=nas-restore-repeated-receipt ;;
    *'--verify-nas-restore-old-receipt '*) restore_check=nas-restore-old-receipt ;;
    *'--verify-nas-restore-recovery '*) restore_check=nas-restore-recovery ;;
esac
case "$workflow" in
    *'--verify-tls-repeated-media '*) management_check=tls-repeated-media ;;
    *'--verify-tls-and-boot-resumption '*) management_check=tls-and-boot-resumption ;;
    *'--verify-tls-persistence '*) management_check=tls-persistence ;;
    *) echo 'The recorded RC0 workflow has no supported management boot comparison' >&2; exit 1 ;;
esac

set -- mixed:mixed-resources "$trial_check:update-trial" network-trial:network-trial \
    "$cooling_check:cooling-hold" "$initial_check:initial-recovery" "$management_check:tls-persistence" "$restore_check:nas-restore"
case "$workflow" in
    *'--verify-cooling-runtime-iscsi '*) set -- "$@" cooling-runtime-iscsi:cooling-runtime ;;
    *'--verify-cooling-runtime '*) set -- "$@" cooling-runtime:cooling-runtime ;;
esac
case "$workflow" in
    *'--verify-storage-read-only '*) set -- "$@" storage-read-only:storage-read-only ;;
esac
case "$workflow" in
    *'--verify-storage-detach '*) set -- "$@" storage-detach:storage-detach ;;
esac
case "$workflow" in
    *'--verify-mixed-samba-disable '*) set -- "$@" mixed-samba-disable:mixed-samba-disable ;;
esac
case "$workflow" in
    *'--verify-volume-registry-capacity '*) set -- "$@" volume-registry-capacity:volume-registry ;;
    *'--verify-volume-registry-resume '*) set -- "$@" volume-registry-resume:volume-registry ;;
    *'--verify-volume-registry '*) set -- "$@" volume-registry:volume-registry ;;
esac
case "$workflow" in
    *'--verify-state-recovery '*) set -- "$@" state-recovery:state-recovery ;;
esac
case "$workflow" in
    *'--verify-nfs-recovery '*) set -- "$@" nfs-recovery:nfs-recovery ;;
esac
case "$workflow" in
    *'--verify-smb-with-read-only '*) set -- "$@" smb-with-read-only:smb ;;
    *'--verify-smb '*) set -- "$@" smb:smb ;;
esac
case "$workflow" in
    *'--verify-iscsi '*) set -- "$@" iscsi:iscsi ;;
esac
state_recovery_layout=complete
case "$workflow" in
    *'--files state-block-save)'*) state_recovery_layout=state-block-save ;;
    *'--files stopped-nas-review)'*) state_recovery_layout=stopped-nas-review ;;
    *'--files state-inode-save)'*) state_recovery_layout=state-inode-save ;;
    *'--files stopped-network-review)'*) state_recovery_layout=stopped-network-review ;;
    *'--files file-services-staged-chap)'*) state_recovery_layout=file-services-staged-chap ;;
    *'--files file-services-read-only-save)'*) state_recovery_layout=file-services-read-only-save ;;
    *'--files read-only-save)'*) state_recovery_layout=read-only-save ;;
esac

with_xz=false
case "$workflow" in *'support/compare-rc0-xz.py '*) with_xz=true ;; esac
with_native_release=false
case "$workflow" in *'--native-release '*) with_native_release=true ;; esac

if "$list_artifacts"; then
    if "$guest_reports_only"; then
        printf '%s\n' "phantowd-rc0-reproducibility-$attempt"
    else
        printf '%s\n' "phantowd-rc0-images-$attempt-one" "phantowd-rc0-images-$attempt-two" \
            "phantowd-rc0-reproducibility-$attempt"
        if "$with_xz"; then
            printf '%s\n' "phantowd-rc0-xz-$attempt-one" "phantowd-rc0-xz-$attempt-two" "phantowd-rc0-xz-comparison-$attempt"
        fi
    fi
    for lane in one two; do
        for evidence do
            printf '%s\n' "phantowd-rc0-${evidence#*:}-$attempt-$lane"
        done
    done
    if "$with_source"; then
        printf '%s\n' "phantowd-rc0-source-evidence-$attempt" "phantowd-rc0-research-release-$attempt" \
            "phantowd-rc0-research-release-checksums-$attempt"
        if "$with_native_release"; then
            printf '%s\n' "phantowd-rc0-native-release-$attempt"
        fi
    fi
    exit 0
fi

artifact_file() {
    directory="$artifacts/$1-$attempt"
    file="$directory/$2"
    if [ ! -f "$file" ] || [ -L "$file" ] || [ -L "$directory" ]; then
        printf 'Expected a regular hosted artifact file at %s/%s\n' "$1-$attempt" "$2" >&2
        return 1
    fi
    printf '%s\n' "$file"
}

checker=support/rc0-reproducibility-receipt.sh
receipt=$(artifact_file phantowd-rc0-reproducibility rc0-reproducibility.txt)
images="$artifacts/phantowd-rc0-images-$attempt"
if ! "$guest_reports_only"; then
    reproduced=$(sh "$checker" "$images-one" "$images-two" "$run_id" "$attempt")
    if ! printf '%s\n' "$reproduced" | cmp -s -- "$receipt" -; then
        echo 'The locally reconstructed comparison differs from the hosted receipt' >&2
        exit 1
    fi
fi
replay_xz() {
    hosted_xz=$(artifact_file phantowd-rc0-xz-comparison rc0-xz-comparison.txt)
    xz="$artifacts/phantowd-rc0-xz-$attempt"
    set --
    case "$workflow" in
        *'--require-persistence '*) set -- --require-persistence ;;
    esac
    case "$workflow" in
        *'--require-mixed '*) set -- "$@" --require-mixed ;;
    esac
    reproduced_xz=$(python3 -B support/compare-rc0-xz.py --verify-filesystem "$@" \
        "$images-one" "$xz-one" "$images-two" "$xz-two")
    if ! printf '%s\n' "$reproduced_xz" | cmp -s -- "$hosted_xz" -; then
        echo 'The locally reconstructed XZ comparison differs from the hosted receipt' >&2
        return 1
    fi
    xz_digest=$(printf '%s\n' "$reproduced_xz" | sha256sum)
}

xz_digest=
if "$with_xz" && ! "$guest_reports_only"; then
    replay_xz
fi

for lane in one two; do
    for evidence do
        evidence_layout=
        if [ "$evidence" = state-recovery:state-recovery ]; then
            evidence_layout=$state_recovery_layout
        fi
        sh "$checker" "--verify-${evidence%%:*}" \
            "$artifacts/phantowd-rc0-${evidence#*:}-$attempt-$lane" "$receipt" "$run_id" "$attempt" "$lane" ${evidence_layout:+"$evidence_layout"} >&2
    done
done

if "$guest_reports_only"; then
    digest=$(sha256sum < "$receipt")
    printf '%s\n' format=phantowd-rc0-verified-guest-reports-v1 "commit=$commit" "tree=$tree" \
        "run_id=$run_id" "run_attempt=$attempt" lanes=one,two "hosted_comparison_sha256=${digest%% *}" \
        "guest_reports_verified=$(($# * 2))" image_payloads_verified=no flashable=no installable=no
    exit 0
fi

if [ -n "$sbom_go" ]; then
    for lane in one two; do
        image_dir="$images-$lane/rc0-armv5"
        python3 -B support/container/augment-cyclonedx.py "$sbom_go" "$debugfs" \
            "$image_dir/rootfs.ext2" --verify-archived \
            --expected-go-version "$GO_VERSION" < "$image_dir/sbom.cdx.json" >&2
        python3 -B support/container/rc0-license-coverage.py \
            "$image_dir" "$BUILDROOT_VERSION" "$sbom_schema" --check-collected >&2
        printf 'Verified packaged Go modules and Buildroot license coverage for lane %s\n' "$lane" >&2
    done
fi

native_release_digest=
if "$with_source"; then
    hosted_release=$(artifact_file phantowd-rc0-research-release rc0-research-release.txt)
    hosted_checksums=$(artifact_file phantowd-rc0-research-release-checksums rc0-research-release-checksums.txt)
    source="$artifacts/phantowd-rc0-source-evidence-$attempt"
    research=$(python3 -B support/container/rc0-source-evidence.py --verify-bundle \
        "$source" "$images-one" "$checkout" --require-spdx-schema --require-local-sources \
        --comparison-receipt "$receipt" --run-id "$run_id" --run-attempt "$attempt" --lane one \
        --release-receipt)
    if ! printf '%s\n' "$research" | cmp -s -- "$hosted_release" -; then
        echo 'The locally reconstructed research release receipt differs from the hosted receipt' >&2
        exit 1
    fi
    checksums=$(printf '%s\n' "$research" | awk '/^(sha256sums|source_sha256sums)=$/ { rows=1; next } rows')
    if ! printf '%s\n' "$checksums" | cmp -s -- "$hosted_checksums" -; then
        echo 'The locally reconstructed research release checksums differ from the hosted inventory' >&2
        exit 1
    fi
    buildroot_version=$(printf '%s\n' "$research" | sed -n 's/^buildroot_version=//p')
    python3 -B support/container/rc0-license-coverage.py \
        "$images-one/rc0-armv5" "$buildroot_version" "$source/spdx.schema.json" --check-collected >&2
    research_digest=$(printf '%s\n' "$research" | sha256sum)
    if "$with_native_release"; then
        hosted_native=$(artifact_file phantowd-rc0-native-release rc0-native-release.txt)
        native=$(python3 -B support/verify-rc0-release-preview.py --native-release "$hosted_release" "$hosted_xz")
        if ! printf '%s\n' "$native" | cmp -s -- "$hosted_native" -; then
            echo 'The locally reconstructed native XZ release receipt differs from the hosted receipt' >&2
            exit 1
        fi
        native_release_digest=$(printf '%s\n' "$native" | sha256sum)
    fi
fi

digest=$(printf '%s\n' "$reproduced" | sha256sum)
printf '%s\n' format=phantowd-rc0-verified-run-v1 "commit=$commit" "tree=$tree" \
    "run_id=$run_id" "run_attempt=$attempt" lanes=one,two "comparison_sha256=${digest%% *}" \
    "guest_reports_verified=$(($# * 2))" flashable=no installable=no
if [ -n "$xz_digest" ]; then
    printf '%s\n' "xz_comparison_sha256=${xz_digest%% *}"
fi
if "$with_source"; then
    printf '%s\n' "research_release_sha256=${research_digest%% *}"
fi
if [ -n "$native_release_digest" ]; then
    printf '%s\n' "native_release_sha256=${native_release_digest%% *}"
fi
if [ -n "$sbom_go" ]; then
    printf '%s\n' sbom_lanes_verified=one,two "spdx_schema_sha256=${schema_digest%% *}"
fi
