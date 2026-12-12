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
    --verify-candidate|--verify-trial|--verify-trial-post-reboot|--verify-trial-preparation-boot|--verify-trial-first-boot-deadline|--verify-trial-fallback-approval|--verify-mixed|--verify-cooling-hold|--verify-cooling-console|--verify-cooling-trial-history|--verify-cooling-runtime|--verify-cooling-runtime-iscsi|--verify-network-trial|--verify-initial-recovery|--verify-initial-recovery-console|--verify-initial-recovery-repeated-retention|--verify-tls-persistence|--verify-tls-and-boot-resumption|--verify-tls-repeated-media|--verify-nas-restore|--verify-nas-restore-recovery|--verify-nas-restore-old-receipt|--verify-nas-restore-repeated-receipt|--verify-nas-restore-repeated-unpublished|--verify-volume-registry|--verify-volume-registry-resume|--verify-volume-registry-capacity|--verify-state-recovery|--verify-smb|--verify-smb-with-read-only|--verify-mixed-samba-disable|--verify-storage-read-only|--verify-storage-detach|--verify-iscsi|--verify-nfs-recovery)
        if [ "$#" -ne 6 ] && { [ "$1" != --verify-state-recovery ] || [ "$#" -ne 7 ]; }; then
            echo "usage: $0 $1 EVIDENCE-DIRECTORY RECEIPT RUN-ID RUN-ATTEMPT {one|two} [STATE-RECOVERY-LAYOUT]" >&2
            exit 2
        fi
        mode=${1#--}
        left=$2
        receipt=$3
        run_id=$4
        run_attempt=$5
        lane=$6
        state_recovery_layout=${7:-complete}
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
verify-trial|verify-trial-post-reboot|verify-trial-preparation-boot|verify-trial-first-boot-deadline|verify-trial-fallback-approval)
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
    if ! awk -v mode="$mode" -f "$script_dir/tests/verify-rc0-update-trial-log.awk" "$left/rc0-update-trial.log"; then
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
verify-cooling-hold|verify-cooling-console|verify-cooling-trial-history|verify-cooling-runtime|verify-cooling-runtime-iscsi|verify-network-trial|verify-initial-recovery|verify-initial-recovery-console|verify-initial-recovery-repeated-retention|verify-tls-persistence|verify-tls-and-boot-resumption|verify-tls-repeated-media|verify-nas-restore|verify-nas-restore-recovery|verify-nas-restore-old-receipt|verify-nas-restore-repeated-receipt|verify-nas-restore-repeated-unpublished|verify-volume-registry|verify-volume-registry-resume|verify-volume-registry-capacity|verify-state-recovery|verify-smb|verify-smb-with-read-only|verify-mixed-samba-disable|verify-storage-read-only|verify-storage-detach|verify-iscsi|verify-nfs-recovery)
    evidence_mode=${mode#verify-}
    case "$evidence_mode" in
        cooling-hold|cooling-console|cooling-trial-history) set -- rc0-management.cooling-hold.log ;;
        cooling-runtime|cooling-runtime-iscsi) set -- rc0-management.mixed-cooling-loss-server.log rc0-management.mixed-cooling-loss-client.log ;;
        mixed-samba-disable) set -- rc0-management.mixed-samba-disable-server.log rc0-management.mixed-samba-disable-client.log ;;
        storage-read-only) set -- rc0-management.mixed-storage-read-only-server.log rc0-management.mixed-storage-read-only-client.log ;;
        storage-detach)
            set -- rc0-management.mixed-disk-detach-server.log rc0-management.mixed-disk-detach-client.log \
                rc0-management.mixed-disk-detach-checkpoints.txt ;;
        network-trial) set -- rc0-network-trial.log ;;
        initial-recovery|initial-recovery-console|initial-recovery-repeated-retention) set -- rc0-management.initial-recovery-stage.log rc0-management.initial-recovery-resume.log ;;
        tls-persistence|tls-and-boot-resumption|tls-repeated-media) set -- rc0-management.seed.log rc0-management.verify.log rc0-management.rotated.log ;;
        volume-registry|volume-registry-resume|volume-registry-capacity) set -- rc0-management.registry-seed.log rc0-management.registry-reopen.log ;;
        smb|smb-with-read-only)
            set -- rc0-management.smb-server.log rc0-management.smb-client.log
            if [ "$evidence_mode" = smb-with-read-only ]; then
                set -- "$@" rc0-management.smb-storage-read-only-server.log rc0-management.smb-storage-read-only-client.log
            fi ;;
        iscsi) set -- rc0-management.iscsi-server.log rc0-management.iscsi-client.log ;;
        nfs-recovery)
            files=$(python3 -B "$script_dir/qemu-rc0-pair.py" --nfs-recovery-files)
            # Only the trusted checker supplies the fixed list of filenames.
            set -- $files ;;
        state-recovery)
            files=$(sh "$script_dir/qemu-rc0-check-state-recovery.sh" --files "$state_recovery_layout")
            # Only the trusted checker supplies the fixed list of filenames.
            set -- $files ;;
        nas-restore|nas-restore-recovery|nas-restore-old-receipt|nas-restore-repeated-receipt|nas-restore-repeated-unpublished)
            set -- rc0-management.restore-seed.log rc0-management.restore-reopen.log
            if [ "$evidence_mode" != nas-restore ]; then
                set -- "$@" rc0-management.restore-recovery.log
            fi ;;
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
    for name in "$@"; do
        if awk '
            { sub(/\r$/, "") }
            $0 == "VFS: Mounted root (squashfs filesystem) readonly on device 8:0." { squashfs = 1 }
            END { exit !squashfs }
        ' "$left/$name"; then
            echo "$evidence_mode evidence requires the archived ext2 root" >&2
            exit 1
        fi
    done
    case "$evidence_mode" in
        smb|smb-with-read-only)
            python3 -B "$script_dir/qemu-rc0-pair.py" --smb-evidence "$left/$1" "$left/$2" >&2
            if [ "$evidence_mode" = smb-with-read-only ]; then
                python3 -B "$script_dir/qemu-rc0-pair.py" --smb-read-only-evidence "$left/$3" "$left/$4" >&2
            fi
            ;;
        iscsi)
            python3 -B "$script_dir/qemu-rc0-pair.py" --iscsi-evidence "$left/$1" "$left/$2" >&2
            ;;
        cooling-hold|cooling-console|cooling-trial-history)
            set -- "$left/$1"
            case "$evidence_mode" in
                cooling-console) set -- --require-console "$@" ;;
                cooling-trial-history) set -- --require-trial-history "$@" ;;
            esac
            if ! sh "$script_dir/qemu-rc0-check-cooling-hold.sh" "$@" >&2; then
                echo "$evidence_mode evidence lacks ordered trial, cooling, listener, unmount and reboot markers" >&2
                exit 1
            fi
            ;;
        volume-registry|volume-registry-resume|volume-registry-capacity)
            set -- "$left/$1" "$left/$2"
            case "$evidence_mode" in
                volume-registry-capacity) set -- --require-capacity "$@" ;;
                volume-registry-resume) set -- --require-resume "$@" ;;
            esac
            if ! sh "$script_dir/qemu-rc0-check-volume-registry.sh" "$@" >&2; then
                if [ "$evidence_mode" = volume-registry-capacity ]; then
                    echo 'volume-registry evidence lacks ordered recovery and authenticated volume capacity on the same state disk' >&2
                else
                    echo 'volume-registry evidence lacks ordered recovery on the same state disk' >&2
                fi
                exit 1
            fi
            ;;
        state-recovery)
            state_recovery_checks=$state_recovery_layout
            case "$state_recovery_checks" in
                stopped-nas-review|state-block-save) state_recovery_checks=state-inode-save ;;
            esac
            for name do
                phase=${name#rc0-management.}
                phase=${phase%.log}
                check_option=
                case "$state_recovery_checks:$phase" in
                    state-inode-save:state-media)
                        case "$state_recovery_layout" in
                            state-block-save) check_option=--require-state-block-save ;;
                            stopped-nas-review) check_option=--require-stopped-nas-review ;;
                            *) check_option=--require-state-inode-save ;;
                        esac ;;
                    read-only-save:state-media|file-services-read-only-save:state-media|file-services-staged-chap:state-media|stopped-network-review:state-media)
                        check_option=--require-repeated-full-media-save ;;
                    file-services-read-only-save:state-media-read-only|file-services-staged-chap:state-media-read-only|stopped-network-review:state-media-read-only|state-inode-save:state-media-read-only)
                        check_option=--require-file-service-read-only-save ;;
                    file-services-staged-chap:chap-rotation-review|stopped-network-review:chap-rotation-review|state-inode-save:chap-rotation-review)
                        check_option=--require-chap-stage ;;
                    stopped-network-review:network-boot-review|state-inode-save:network-boot-review)
                        check_option=--require-stopped-network-review ;;
                esac
                if ! sh "$script_dir/qemu-rc0-check-state-recovery.sh" ${check_option:+"$check_option"} "$phase" "$left/$name" >&2; then
                    echo "state-recovery evidence lacks an ordered result and shutdown in $name" >&2
                    exit 1
                fi
            done
            case "$state_recovery_checks" in
                admin-console|complete|read-only-save|file-services-read-only-save|file-services-staged-chap|stopped-network-review|state-inode-save)
                    if ! awk '
                        /^EXT4-fs \(sdb\): mounted filesystem / { disk[FILENAME] = $5 }
                        END { exit !(disk[ARGV[1]] != "" && disk[ARGV[1]] == disk[ARGV[2]]) }
                    ' "$left/rc0-management.admin-console-recovery.log" "$left/rc0-management.admin-console-reopen.log"; then
                        echo 'state-recovery evidence lacks both administrator recovery boots on the same state disk' >&2
                        exit 1
                    fi ;;
            esac
            ;;
        cooling-runtime|cooling-runtime-iscsi)
            set -- "$left/$1" "$left/$2"
            if [ "$evidence_mode" = cooling-runtime-iscsi ]; then
                set -- --require-held-iscsi-read "$@"
            fi
            python3 -B "$script_dir/qemu-rc0-pair.py" --mixed-cooling-loss-evidence "$@"
            ;;
        nfs-recovery)
            python3 -B "$script_dir/qemu-rc0-pair.py" --nfs-recovery-evidence "$left"
            ;;
        mixed-samba-disable)
            python3 -B "$script_dir/qemu-rc0-pair.py" --mixed-samba-disable-evidence "$left/$1" "$left/$2"
            ;;
        storage-read-only)
            python3 -B "$script_dir/qemu-rc0-pair.py" --mixed-storage-read-only-evidence "$left/$1" "$left/$2"
            ;;
        storage-detach)
            python3 -B "$script_dir/qemu-rc0-pair.py" --mixed-disk-detach-evidence "$left/$1" "$left/$2" "$left/$3"
            ;;
        network-trial)
            if ! awk -v profile=network-pair -f "$script_dir/tests/verify-revisionstore-media-log.awk" "$left/$1"; then
                echo 'network-trial evidence lacks ordered preparation, recovery, unmount and reboot markers' >&2
                exit 1
            fi
            ;;
        initial-recovery|initial-recovery-console|initial-recovery-repeated-retention)
            set -- "$left/$1" "$left/$2"
            case "$evidence_mode" in
                initial-recovery-console) set -- --require-console "$@" ;;
                initial-recovery-repeated-retention) set -- --require-console --require-repeated-retention "$@" ;;
            esac
            if ! sh "$script_dir/qemu-rc0-check-initial-recovery.sh" "$@" >&2; then
                echo 'initial-recovery evidence lacks ordered staging, interruption, recovery and reboot markers' >&2
                exit 1
            fi
            ;;
        tls-persistence|tls-and-boot-resumption|tls-repeated-media)
            set -- "$left/$1" "$left/$2" "$left/$3"
            failure='TLS persistence evidence lacks ordered authenticated boots and matching certificate generations'
            if [ "$evidence_mode" = tls-repeated-media ]; then
                set -- --repeated-full-media-boot-resumption "$@"
                failure='TLS evidence lacks ordered repeated media recovery or matching certificate generations'
            elif [ "$evidence_mode" = tls-and-boot-resumption ]; then
                set -- --full-media-boot-resumption "$@"
                failure='TLS and boot resumption evidence lacks ordered completion markers or matching certificate generations'
            elif grep -Eq '^PHANTOWD_RC0_TLS_(FULL_MEDIA |CERTIFICATE phase=full-media-recovery )' "$2"; then
                set -- --full-media "$@"
            fi
            if ! sh "$script_dir/qemu-rc0-check-tls-persistence.sh" "$@" >&2; then
                echo "$failure" >&2
                exit 1
            fi
            ;;
        nas-restore|nas-restore-recovery|nas-restore-old-receipt|nas-restore-repeated-receipt|nas-restore-repeated-unpublished)
            set -- "$left/$1" "$left/$2" ${3:+"$left/$3"}
            case "$evidence_mode" in
                nas-restore-old-receipt) set -- --require-old-receipt-recovery "$@" ;;
                nas-restore-repeated-receipt) set -- --require-repeated-receipt-recovery "$@" ;;
                nas-restore-repeated-unpublished) set -- --require-repeated-unpublished-recovery "$@" ;;
            esac
            if ! sh "$script_dir/qemu-rc0-check-nas-restore.sh" "$@" >&2; then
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
