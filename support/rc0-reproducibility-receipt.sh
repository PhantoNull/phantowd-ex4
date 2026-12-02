#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

set -eu

case "${1:-}" in
    --lane-source)
        if [ "$#" -ne 4 ]; then
            echo "usage: $0 --lane-source RUN-ID RUN-ATTEMPT {one|two}" >&2
            exit 2
        fi
        mode=source
        run_id=$2
        run_attempt=$3
        lane=$4
        ;;
    --verify-candidate|--verify-trial|--verify-trial-post-reboot|--verify-trial-preparation-boot|--verify-mixed|--verify-cooling-hold|--verify-network-trial|--verify-initial-recovery|--verify-tls-persistence|--verify-nas-restore)
        if [ "$#" -ne 6 ]; then
            echo "usage: $0 $1 EVIDENCE-DIRECTORY RECEIPT RUN-ID RUN-ATTEMPT {one|two}" >&2
            exit 2
        fi
        mode=${1#--}
        left=$2
        receipt=$3
        run_id=$4
        run_attempt=$5
        lane=$6
        ;;
    *)
        mode=full
        if [ "${1:-}" = --compiled ]; then
            mode=compiled
            shift
        fi
        if [ "$#" -ne 4 ]; then
            echo "usage: $0 [--compiled] BUILD-A-DIRECTORY BUILD-B-DIRECTORY RUN-ID RUN-ATTEMPT" >&2
            exit 2
        fi
        left=$1
        right=$2
        run_id=$3
        run_attempt=$4
        ;;
esac
case "$mode" in
    source|verify-*)
        case "$lane" in
            one|two) ;;
            *) echo 'build lane must be one or two' >&2; exit 2 ;;
        esac
        ;;
esac
for number in "$run_id" "$run_attempt"; do
    case "$number" in
        ''|0*|*[!0123456789]*)
            echo "run ID and attempt must be positive decimal integers" >&2
            exit 2
            ;;
    esac
done

commit=$(git rev-parse --verify 'HEAD^{commit}')
tree=$(git rev-parse --verify "$commit^{tree}")
lane_source() {
    printf '%s\n' format=phantowd-rc0-research-source-v2 "commit=$commit" "tree=$tree" \
        "run_id=$run_id" "run_attempt=$run_attempt" "lane=$1" flashable=no installable=no
}

if [ "$mode" = source ]; then
    lane_source "$lane"
    exit 0
fi

check_lane() {
    if [ ! -d "$1" ] || [ -L "$1" ] || [ ! -f "$1/source.txt" ] || [ -L "$1/source.txt" ] ||
        ! lane_source "$2" | cmp -s -- "$1/source.txt" -; then
        echo "build evidence for lane $2 has a mismatched identity, source or workflow attempt" >&2
        return 1
    fi
}
check_checkout_source() {
    source="$1/source-commit.txt"
    if [ ! -f "$source" ] || [ -L "$source" ] || ! printf '%s\n' "$commit" | cmp -s -- "$source" -; then
        echo "build source commit does not match the checkout: $1" >&2
        return 1
    fi
}

write_full_receipt() {
    printf '%s\n' format=phantowd-rc0-reproducibility-v2 "commit=$commit" "tree=$tree" \
        "run_id=$run_id" "run_attempt=$run_attempt" lanes=one,two flashable=no installable=no \
        comparison=byte-for-byte sha256sums=
    cat -- "$1"
}

validate_checksum_manifest() {
    [ -f "$1" ] && [ ! -L "$1" ] && python3 -B - "$@" <<'PY'
import re
import sys

names = [name.encode("ascii") for name in sys.argv[2:]]
pattern = b"".join(rb"[0-9a-f]{64}  " + re.escape(name) + b"\n" for name in names)
limit = sum(67 + len(name) for name in names)
with open(sys.argv[1], "rb") as manifest:
    if re.fullmatch(pattern, manifest.read(limit + 1)) is None:
        sys.exit(1)
PY
}

matches_full_receipt_from_checksums() {
    validate_checksum_manifest "$1" zImage versatile-pb.dtb rootfs.ext2 \
        buildroot.config linux.config buildroot-show-info.json sbom.cdx.json license-manifest.csv \
        host-license-manifest.csv legal-files.sha256 &&
        write_full_receipt "$1" | cmp -s -- "$receipt" -
}

script_dir=$(dirname "$0")
comparator="$script_dir/compare-build-artifacts.sh"
case "$mode" in
    verify-*)
        if [ ! -f "$receipt" ] || [ -L "$receipt" ]; then
            echo 'a regular full RC0 comparison receipt is required' >&2
            exit 1
        fi
        check_lane "$left" "$lane"
        ;;
esac
if [ "$mode" = verify-candidate ]; then
    check_checkout_source "$left"
    sh "$comparator" --verify-one --rc0-with-lane-evidence "$left" >&2
    if ! write_full_receipt "$left/rc0-armv5/SHA256SUMS" | cmp -s -- "$receipt" -; then
        echo 'candidate does not match the full comparison receipt' >&2
        exit 1
    fi
    printf '%s\n' format=phantowd-rc0-candidate-check-v1 "commit=$commit" "tree=$tree" \
        "run_id=$run_id" "run_attempt=$run_attempt" "lane=$lane" flashable=no installable=no \
        matches_comparison_receipt=yes
    exit 0
fi

case "$mode" in
verify-trial|verify-trial-post-reboot|verify-trial-preparation-boot)
    for name in rc0-update-trial.log SHA256SUMS evidence.sha256; do
        if [ ! -f "$left/$name" ] || [ -L "$left/$name" ]; then
            echo "update-trial evidence requires a regular $name" >&2
            exit 1
        fi
    done
    if ! (cd "$left" && sha256sum rc0-update-trial.log source.txt SHA256SUMS) | cmp -s -- "$left/evidence.sha256" -; then
        echo 'update-trial evidence checksums differ' >&2
        exit 1
    fi
    if ! matches_full_receipt_from_checksums "$left/SHA256SUMS"; then
        echo 'update-trial evidence does not match the full comparison receipt' >&2
        exit 1
    fi
    if ! awk -v mode="$mode" '
        BEGIN {
            strict = mode == "verify-trial-preparation-boot"
            expected[1] = "PHANTOWD_UPDATE_TRIAL_EXT4 status=verified short_write=verified enospc=verified intent=verified diagnostic=verified normal_unmount=true"
            expected[2] = "PHANTOWD_UPDATE_TRIAL_BOOT_SEED persisted=boot-observed reset=awaited"
            expected[3] = "PHANTOWD_UPDATE_TRIAL_GUEST_RESET kill=SIGKILL same_ext4=true"
            expected[4] = "PHANTOWD_UPDATE_TRIAL_BOOT_REOPEN original_boot=retained replay=refused review=boot-mismatch fallback=confirmed normal_unmount=true"
            expected[5] = "PHANTOWD_REVISIONSTORE_MEDIA_COMPLETE base_unchanged=true authority=false scope=qemu-only"
            audit = "PHANTOWD_UPDATE_TRIAL_BOOT_AUDIT fallback=retained current_boot=different review=required normal_unmount=true"
            proof[1] = "Unobserved candidate: fallback reader verified the preparation format before trial staging."
            proof[2] = "Unobserved candidate: review distinguished the running preparation boot from an unrecorded candidate."
            proof[3] = "Unobserved candidate: fallback confirmed on a distinct boot after rejecting stale health."
            proof[4] = "Unobserved candidate: read-only reboot preserved the fallback confirmation and required review."
            phase[1] = 1
            phase[2] = 1
            phase[3] = 3
            phase[4] = 4
        }
        { sub(/\r$/, "") }
        strict && /^[[:space:]]*journal_reboot_qemu_linux_test[.]go:[0-9]+: Unobserved candidate: (fallback reader|review distinguished|fallback confirmed on|read-only reboot)/ {
            line = $0
            sub(/^[[:space:]]*journal_reboot_qemu_linux_test[.]go:[0-9]+: /, "", line)
            if (line != proof[++proved] || seen != phase[proved] || audited) refused = 1
        }
        /^PHANTOWD_(UPDATE_TRIAL_(EXT4 |BOOT_SEED |GUEST_RESET |BOOT_REOPEN |BOOT_AUDIT )|REVISIONSTORE_MEDIA_COMPLETE )/ {
            if ($0 == audit && seen == 4 && !audited) audited = 1
            else if ($0 != expected[++seen]) refused = 1
        }
        /--- (FAIL|SKIP):|^FAIL$|Kernel panic|WARNING: DATA RACE/ { refused = 1 }
        NF { last = $0 }
        END {
            if ((mode != "verify-trial" && !audited) || (strict && proved != 4)) refused = 1
            exit !(seen == 5 && !refused && last == expected[5])
        }
    ' "$left/rc0-update-trial.log"; then
        echo 'update-trial evidence lacks ordered completion markers' >&2
        exit 1
    fi
    printf 'Verified RC0 update-trial evidence for run %s attempt %s lane %s\n' "$run_id" "$run_attempt" "$lane"
    exit 0
    ;;
esac

if [ "$mode" = verify-mixed ]; then
    for name in rc0-management.mixed-server.log rc0-management.mixed-client.log rc0-mixed-resource.json; do
        if [ ! -f "$left/$name" ] || [ -L "$left/$name" ]; then
            echo "mixed-load evidence requires a regular $name" >&2
            exit 1
        fi
    done
    if ! matches_full_receipt_from_checksums "$left/SHA256SUMS"; then
        echo 'mixed-load evidence does not match the full comparison receipt' >&2
        exit 1
    fi
    observation=$(python3 -B "$script_dir/qemu-rc0-pair.py" --mixed-evidence \
        "$left/rc0-management.mixed-server.log" "$left/rc0-management.mixed-client.log" \
        "$left/source.txt" "$left/SHA256SUMS")
    if ! printf '%s\n' "$observation" | cmp -s -- "$left/rc0-mixed-resource.json" -; then
        echo 'mixed-load resource report differs from the guest evidence' >&2
        exit 1
    fi
    printf 'Verified RC0 mixed-load evidence for run %s attempt %s lane %s\n' "$run_id" "$run_attempt" "$lane"
    exit 0
fi

case "$mode" in
verify-cooling-hold|verify-network-trial|verify-initial-recovery|verify-tls-persistence|verify-nas-restore)
    evidence_mode=${mode#verify-}
    case "$evidence_mode" in
        cooling-hold) set -- rc0-management.cooling-hold.log ;;
        network-trial) set -- rc0-network-trial.log ;;
        initial-recovery) set -- rc0-management.initial-recovery-stage.log rc0-management.initial-recovery-resume.log ;;
        tls-persistence) set -- rc0-management.seed.log rc0-management.verify.log rc0-management.rotated.log ;;
        nas-restore) set -- rc0-management.restore-seed.log rc0-management.restore-reopen.log ;;
    esac
    for name in "$@" SHA256SUMS evidence.sha256; do
        if [ ! -f "$left/$name" ] || [ -L "$left/$name" ]; then
            echo "$evidence_mode evidence requires a regular $name" >&2
            exit 1
        fi
    done
    if ! (cd "$left" && sha256sum "$@" source.txt SHA256SUMS) | cmp -s -- "$left/evidence.sha256" -; then
        echo "$evidence_mode evidence checksums differ" >&2
        exit 1
    fi
    if ! matches_full_receipt_from_checksums "$left/SHA256SUMS"; then
        echo "$evidence_mode evidence does not match the full comparison receipt" >&2
        exit 1
    fi
    case "$evidence_mode" in
        cooling-hold)
            if ! sh "$script_dir/qemu-rc0-check-cooling-hold.sh" "$left/$1" >&2; then
                echo 'cooling-hold evidence lacks ordered trial, hold, listener, unmount and reboot markers' >&2
                exit 1
            fi
            ;;
        network-trial)
            if ! awk -v profile=network-pair -f "$script_dir/tests/verify-revisionstore-media-log.awk" "$left/$1"; then
                echo 'network-trial evidence lacks ordered preparation, recovery, unmount and reboot markers' >&2
                exit 1
            fi
            ;;
        initial-recovery)
            if ! sh "$script_dir/qemu-rc0-check-initial-recovery.sh" "$left/$1" "$left/$2" >&2; then
                echo 'initial-recovery evidence lacks ordered staging, interruption, recovery and reboot markers' >&2
                exit 1
            fi
            ;;
        tls-persistence)
            set -- "$left/$1" "$left/$2" "$left/$3"
            if grep -Eq '^PHANTOWD_RC0_TLS_(FULL_MEDIA |CERTIFICATE phase=full-media-recovery )' "$2"; then
                set -- --full-media "$@"
            fi
            if ! sh "$script_dir/qemu-rc0-check-tls-persistence.sh" "$@" >&2; then
                echo 'TLS persistence evidence lacks ordered authenticated boots and matching certificate generations' >&2
                exit 1
            fi
            ;;
        nas-restore)
            if ! sh "$script_dir/qemu-rc0-check-nas-restore.sh" "$left/$1" "$left/$2" >&2; then
                echo 'NAS restore evidence lacks ordered save, readback, unmount and reboot markers' >&2
                exit 1
            fi
            ;;
    esac
    printf 'Verified RC0 %s evidence for run %s attempt %s lane %s\n' "$evidence_mode" "$run_id" "$run_attempt" "$lane"
    exit 0 ;;
esac

# The Linux builder uses an inode comparison to reject directory aliases.
# shellcheck disable=SC3013
if [ "$left" -ef "$right" ]; then
    echo "comparison requires two distinct build directories" >&2
    exit 1
fi

check_lane "$left" one
check_lane "$right" two

if [ "$mode" = compiled ]; then
    validate_compiled_receipt() {
        build=$1
        manifest="$build/rc0-compiled-images.sha256"
        if ! validate_checksum_manifest "$manifest" zImage versatile-pb.dtb rootfs.ext2; then
            echo 'compiled image manifest is missing or malformed' >&2
            return 1
        fi
    }
    validate_compiled_receipt "$left"
    validate_compiled_receipt "$right"
    # shellcheck disable=SC3013
    if [ "$left/rc0-compiled-images.sha256" -ef "$right/rc0-compiled-images.sha256" ]; then
        echo 'compiled hash manifests share one file object' >&2
        exit 1
    fi
    if ! cmp -s -- "$left/rc0-compiled-images.sha256" "$right/rc0-compiled-images.sha256"; then
        echo 'compiled image hashes differ between the two build lanes' >&2
        exit 1
    fi
    printf '%s\n' format=phantowd-rc0-compiled-image-comparison-v2 \
        "commit=$commit" "tree=$tree" "run_id=$run_id" "run_attempt=$run_attempt" lanes=one,two \
        flashable=no installable=no qemu_qualified=no comparison=sha256-manifests sha256sums=
    cat -- "$left/rc0-compiled-images.sha256"
    exit 0
fi

check_checkout_source "$left"
check_checkout_source "$right"
sh "$comparator" --rc0-with-lane-evidence "$left" "$right" >&2
write_full_receipt "$left/rc0-armv5/SHA256SUMS"
