#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors
# Run inside the pinned Buildroot container. The workspace contains only the
# shared authenticated source/download cache and a disposable RC0 build.
set -eu

[ "$#" -le 1 ] || { echo "Usage: $0 [REPORT_DIRECTORY]" >&2; exit 2; }
reports=${1:-}
source_commit=${PHANTOWD_RC0_SOURCE_COMMIT:-}
source_tree=${PHANTOWD_RC0_SOURCE_TREE:-}
trial_tmpfs=${PHANTOWD_RC0_UPDATE_TRIAL_TMPFS:-}
if [ -n "$trial_tmpfs" ] && { [ -z "$reports" ] || [ ! -d "$trial_tmpfs" ]; }; then
    echo 'RC0 update trial requires a report directory and fixture tmpfs' >&2
    exit 2
fi
if [ -n "$source_commit$source_tree" ] &&
    { [ -z "$reports" ] || [ -z "$source_commit" ] || [ -z "$source_tree" ]; }; then
    echo 'Source export requires reports and both source identifiers' >&2
    exit 2
fi
if [ -n "$reports" ]; then
    mkdir -p -- "$reports"
    reports=$(CDPATH='' cd -- "$reports" && pwd)
    for prior in comparison rc0-compiled-images.sha256; do
        if [ -e "$reports/$prior" ] || [ -L "$reports/$prior" ]; then
            echo "RC0 report directory already contains $prior: $reports" >&2
            exit 2
        fi
    done
fi

external=${PHANTOWD_EXTERNAL_DIR:-/external}
workspace=${PHANTOWD_WORKSPACE_DIR:-/workspace}
# shellcheck disable=SC1091
. "$external/versions.env"

PHANTOWD_REPRO_PHASE=all PHANTOWD_PREPARE_ONLY=1 \
    sh "$external/support/container/build-qemu.sh"
# Keep the RC0 recipe and its output together. The shared source also serves
# the separately version-bound Samba ABI and VFS research fixtures.
scratch=$(mktemp -d "$workspace/rc0-build.XXXXXX")
compiled_stage=
trap 'rm -rf -- "$scratch"; if [ -n "$compiled_stage" ]; then rm -f -- "$compiled_stage"; fi' EXIT
trap 'exit 1' INT TERM
buildroot="$scratch/buildroot"
output="$scratch/output"
cp -a -- "$workspace/buildroot-$BUILDROOT_VERSION" "$buildroot"
mkdir -- "$output"
sh "$external/support/container/apply-buildroot-go-maintenance.sh" "$buildroot" \
    "$external/support/buildroot-patches/$BUILDROOT_VERSION/0008-go-1.26.12-maintenance.patch"
sh "$external/support/tests/test-buildroot-samba-maintenance.sh" "$buildroot"
sh "$external/support/container/apply-buildroot-samba-maintenance.sh" "$buildroot" \
    "$external/support/buildroot-patches/$BUILDROOT_VERSION/0007-samba4-4.25.1-maintenance.patch" \
    "$external/support/buildroot-patches/$BUILDROOT_VERSION/0009-samba4-4.25.3-maintenance.patch"
grep -Fx "SAMBA4_VERSION = $RC0_SAMBA_VERSION" "$buildroot/package/samba4/samba4.mk" >/dev/null
grep -Fx "sha256  $RC0_SAMBA_ARCHIVE_SHA256  samba-$RC0_SAMBA_VERSION.tar.gz" \
    "$buildroot/package/samba4/samba4.hash" >/dev/null
sh "$external/support/container/apply-buildroot-samba-json-patch.sh" "$buildroot" \
    "$external/support/buildroot-patches/$BUILDROOT_VERSION/0002-samba4-json-without-ad-dc.patch"
grep -Fx "GO_VERSION = $GO_VERSION" "$buildroot/package/go/go.mk" >/dev/null
patch --directory "$buildroot" --strip=1 --fuzz=0 --forward --batch --no-backup-if-mismatch \
    < "$external/support/buildroot-patches/$BUILDROOT_VERSION/0012-smartmontools-$RC0_SMARTMONTOOLS_VERSION.patch"
grep -Fx "SMARTMONTOOLS_VERSION = $RC0_SMARTMONTOOLS_VERSION" "$buildroot/package/smartmontools/smartmontools.mk" >/dev/null
grep -Fx "sha256  $RC0_SMARTMONTOOLS_ARCHIVE_SHA256  smartmontools-$RC0_SMARTMONTOOLS_VERSION.tar.gz" \
    "$buildroot/package/smartmontools/smartmontools.hash" >/dev/null

jobs=$(python3 -B "$external/support/container/build_jobs.py")
build() {
    make -C "$buildroot" BR2_EXTERNAL="$external" BR2_DL_DIR="$workspace/dl" \
        O="$output" PARALLEL_JOBS="$jobs" "$@"
}
build phantowd_rc0_armv5_defconfig
grep -Fx 'BR2_PACKAGE_PHANTOWD_API=y' "$output/.config" >/dev/null
grep -Fx '# BR2_PACKAGE_PHANTOWD_API_QEMU_SELFTEST is not set' "$output/.config" >/dev/null
grep -Fx '# BR2_TARGET_ENABLE_ROOT_LOGIN is not set' "$output/.config" >/dev/null
grep -Fx '# BR2_TARGET_GENERIC_REMOUNT_ROOTFS_RW is not set' "$output/.config" >/dev/null
grep -Fx 'BR2_TOOLCHAIN_GLIBC_GCONV_LIBS_LIST="IBM850"' "$output/.config" >/dev/null
grep -Fx 'BR2_PACKAGE_NFS_UTILS_RPC_NFSD=y' "$output/.config" >/dev/null
grep -Fx 'BR2_PACKAGE_LIBCAP=y' "$output/.config" >/dev/null
grep -Fx 'BR2_PACKAGE_RPCBIND=y' "$output/.config" >/dev/null
grep -Fx 'BR2_PACKAGE_SAMBA4=y' "$output/.config" >/dev/null
grep -Fx 'BR2_PACKAGE_ACL=y' "$output/.config" >/dev/null
grep -Fx 'BR2_PACKAGE_SMARTMONTOOLS=y' "$output/.config" >/dev/null
grep -Fx 'BR2_PACKAGE_JANSSON=y' "$output/.config" >/dev/null
grep -Fx 'BR2_TARGET_ROOTFS_SQUASHFS4_XZ=y' "$output/.config" >/dev/null
if grep -Fx 'BR2_PACKAGE_SAMBA4_AD_DC=y' "$output/.config" >/dev/null; then
    echo 'RC0 Samba must use the standalone file-server profile' >&2
    exit 1
fi
build all
sh "$external/support/container/check-buildroot-e2fsprogs-tool.sh" \
    "$output/host" "$E2FSPROGS_VERSION"
for program in rpc.statd sm-notify; do
    elf_dynamic=$(LC_ALL=C readelf -d -- "$output/target/usr/sbin/$program")
    if ! printf '%s\n' "$elf_dynamic" | grep -Eq '\(NEEDED\).*\[libcap\.so\.2\]$'; then
        printf 'RC0 %s must include nfs-utils capability reduction\n' "$program" >&2
        exit 1
    fi
done
if [ -e "$output/target/etc/init.d/S01seedrng" ] || [ -L "$output/target/etc/init.d/S01seedrng" ]; then
    echo 'RC0 must refresh the random seed through admitted state' >&2
    exit 1
fi
if [ -n "$(find "$output/target/usr/lib" \( -name ceph.so -o -name ceph_new.so \
    -o -name ceph_snapshots.so -o -name ceph_rgw.so \) -print -quit)" ]; then
    echo 'RC0 must not package Samba Ceph VFS modules' >&2
    exit 1
fi
sh "$external/support/container/check-buildroot-go-sdk.sh" \
    "$output/host/bin/go" "$GO_VERSION"
kernel_config="$output/build/linux-$LINUX_VERSION/.config"
python3 -B "$external/support/container/qemu_kernel_inputs.py" audit "$kernel_config" --rc0
python3 -B "$external/support/container/qemu_lio_inputs.py" "$kernel_config" --idle-guard
evidence=${reports:-$output}
if [ -n "$reports" ]; then
    # Preserve this small receipt even if the subsequent guest or legal
    # packaging fails. Only a complete fixed set becomes visible to CI.
    compiled_stage=$(mktemp -- "$reports/.rc0-compiled-images.XXXXXX")
    (
        cd "$output/images"
        for name in zImage versatile-pb.dtb rootfs.ext2; do
            [ -f "$name" ] && [ -s "$name" ] && [ ! -L "$name" ] || exit 1
        done
        sha256sum zImage versatile-pb.dtb rootfs.ext2
    ) > "$compiled_stage"
    chmod 0644 "$compiled_stage"
    mv -T -- "$compiled_stage" "$reports/rc0-compiled-images.sha256"
    compiled_stage=
fi

# Use the e2fsprogs already compiled for generating the root filesystem.
export PATH="$output/host/sbin:$PATH"
mkdir -- "$evidence/xz"
images="$output/images"
PATH="$output/host/bin:$PATH" python3 -B "$external/support/build-rc0-squashfs.py" --check-native \
    "$images/rootfs.ext2" "$images/rootfs.squashfs" > "$evidence/xz/packing.json"
python3 -B "$external/support/qemu-rc0-compressed-boot.py" \
    "$evidence/xz/packing.json" "$images/rootfs.squashfs" "$images/zImage" \
    "$images/versatile-pb.dtb" "$evidence/xz/serial.log" > "$evidence/xz/boot.json"
PHANTOWD_RC0_SEED_FIXTURE=1 PHANTOWD_RC0_ADMIN_REVIEW_FIXTURE=1 sh "$external/support/qemu-rc0-management.sh" \
    "$images" "$output/host/bin/go" "$evidence/xz/persistence" native-xz-persistence
install -m 0644 "$images/rootfs.squashfs" "$evidence/xz/rootfs.squashfs"
sh "$external/support/qemu-rc0-profile.sh" "$output/images" "$output/host/bin/go" \
    "$evidence/rc0-profile-serial.log"
sh "$external/support/qemu-rc0-samba-child.sh" "$output/images" "$output/host/bin/go" \
    "$evidence/rc0-samba-child.log"
# Autotools executes configure and its helpers. Use the private build
# workspace so the container's shared-memory mount can retain noexec.
build host-autoconf host-automake host-libtool
iscsi_build="$output/iscsi-fixture"
mkdir -- "$iscsi_build"
curl --fail --location --max-time 60 --proto '=https' --tlsv1.2 \
    --output "$output/libiscsi-1.20.0.tar.gz" \
    https://codeload.github.com/sahlberg/libiscsi/tar.gz/refs/tags/1.20.0
sh "$external/support/container/build-qemu-iscsi-client.sh" "$external" \
    "$output/libiscsi-1.20.0.tar.gz" "$output/host" "$iscsi_build"
PHANTOWD_RC0_ISCSI_CLIENT="$iscsi_build/phantowd-iscsi-fixture-client" \
    sh "$external/support/qemu-rc0-management.sh" "$output/images" "$output/host/bin/go" \
    "$evidence/xz/network" native-xz-mixed
PHANTOWD_RC0_SEED_FIXTURE=1 PHANTOWD_RC0_CONSOLE_ENROLLMENT=1 \
    PHANTOWD_RC0_ISCSI_CLIENT="$iscsi_build/phantowd-iscsi-fixture-client" \
    sh "$external/support/qemu-rc0-management.sh" "$output/images" "$output/host/bin/go" \
    "$evidence/rc0-management"
if ! tr -d '\r' < "$evidence/rc0-management.nfs-server.log" |
    grep -Fxq 'PHANTOWD_RC0_NFS_STATE ext4=verified fixed_owner=verified duplicate=refused root_lock=verified stage_redirect=refused staged_data=preserved resume=verified final_data=preserved private_parent=verified'; then
    echo 'RC0 requires the ARMv5 NFS monitor state provisioning and recovery proof' >&2
    exit 1
fi
if ! tr -d '\r' < "$evidence/rc0-management.nfs-server.log" |
    grep -Fxq 'PHANTOWD_RC0_NFS_STATE_BOOT_FENCE published_grant=refused'; then
    echo 'RC0 requires the ARMv5 NFS monitor state boot exclusion proof' >&2
    exit 1
fi
if ! tr -d '\r' < "$evidence/rc0-management.nfs-server.log" |
    grep -Fxq 'PHANTOWD_RC0_NFS_LOCK_MONITOR conflict=verified acquire=verified release=verified supervised_drain=verified'; then
    echo 'RC0 requires managed ARMv5 NFS byte-range locking and drain' >&2
    exit 1
fi
if ! tr -d '\r' < "$evidence/rc0-management.nfs-server.log" |
    grep -Fxq 'PHANTOWD_RC0_NSM_DIRTY_STATE start=refused peer=preserved monitor=absent'; then
    echo 'RC0 requires the dirty NFS monitor state refusal proof' >&2
    exit 1
fi
for recovery in nfs-lock-recovery-boot nfs-lock-recovery-unreachable; do
    log="$evidence/rc0-management.$recovery.driver.log"
    if ! sh "$external/support/qemu-rc0-management.sh" "$output/images" "$output/host/bin/go" \
        "$evidence/rc0-management.$recovery" "$recovery" > "$log" 2>&1; then
        cat "$log" >&2
        exit 1
    fi
    cat "$log"
done
python3 -B "$external/support/qemu-rc0-pair.py" --nfs-recovery-evidence "$evidence"

if [ -n "$reports" ]; then
    recovery_logs=$(python3 -B "$external/support/qemu-rc0-pair.py" --nfs-recovery-files)
    for name in $recovery_logs; do
        chmod a+r "$reports/$name"
    done
    comparison="$reports/comparison/rc0-armv5"
    mkdir -p -- "$comparison"
    for artifact in zImage versatile-pb.dtb rootfs.ext2; do
        cp --sparse=always -- "$output/images/$artifact" "$comparison/$artifact"
    done
    install -m 0644 "$output/.config" "$comparison/buildroot.config"
    install -m 0644 "$kernel_config" "$comparison/linux.config"

    schema="$workspace/dl/cyclonedx/spdx-$CYCLONEDX_SPEC_VERSION.schema.json"
    if [ ! -f "$schema" ]; then
        curl --fail --location --proto '=https' --tlsv1.2 \
            --output "$output/spdx.schema.json" \
            "https://raw.githubusercontent.com/CycloneDX/specification/$CYCLONEDX_SPEC_VERSION/schema/spdx.schema.json"
        printf '%s  %s\n' "$CYCLONEDX_SPDX_SCHEMA_SHA256" "$output/spdx.schema.json" | sha256sum --check --status
        mv -- "$output/spdx.schema.json" "$schema"
    fi
    printf '%s  %s\n' "$CYCLONEDX_SPDX_SCHEMA_SHA256" "$schema" | sha256sum --check --status
    build --no-print-directory show-info > "$comparison/buildroot-show-info.json"
    (
        cd "$buildroot"
        O="$output" BR2_EXTERNAL="$external" BR2_DL_DIR="$workspace/dl" \
            ./utils/generate-cyclonedx \
            --cdx-version "$CYCLONEDX_SPEC_VERSION" \
            --project-name "PhantoWD EX4 RC0 ARMv5" \
            --project-version "dev-buildroot-$BUILDROOT_VERSION-linux-$LINUX_VERSION" \
            < "$comparison/buildroot-show-info.json" > "$output/buildroot-sbom.cdx.json"
    )
    python3 -B "$external/support/container/augment-cyclonedx.py" \
        "$output/host/bin/go" "$output/host/sbin/debugfs" \
        "$comparison/rootfs.ext2" "$output/target/usr/bin/phantowd-api" \
        --expected-go-version "$GO_VERSION" \
        < "$output/buildroot-sbom.cdx.json" > "$comparison/sbom.cdx.json"
    build legal-info
    install -m 0644 "$output/legal-info/manifest.csv" "$comparison/license-manifest.csv"
    install -m 0644 "$output/legal-info/host-manifest.csv" "$comparison/host-license-manifest.csv"
    buildroot_archive="buildroot-$BUILDROOT_VERSION.tar.xz"
    sh "$external/support/container/collect-buildroot-source.sh" \
        "$workspace/$buildroot_archive" "$output/legal-info" \
        "$BUILDROOT_VERSION" "$BUILDROOT_ARCHIVE_SHA256"
    set --
    if [ -n "$source_commit" ]; then
        set -- --bundle "$reports/source" --project-git "$external" \
            --commit "$source_commit" --tree "$source_tree" --spdx-schema "$schema"
    fi
    python3 -B "$external/support/container/rc0-source-evidence.py" \
        "$output/legal-info" "$buildroot_archive" "$comparison" "$@"
    python3 -B "$external/support/container/rc0-license-coverage.py" \
        "$comparison" "$BUILDROOT_VERSION" "$schema" --applied-patches "$output/build"
    (
        cd "$comparison"
        sha256sum zImage versatile-pb.dtb rootfs.ext2 buildroot.config linux.config \
            buildroot-show-info.json sbom.cdx.json license-manifest.csv host-license-manifest.csv \
            legal-files.sha256 > SHA256SUMS
        if ! head -n 3 SHA256SUMS | cmp -s -- - "$reports/rc0-compiled-images.sha256"; then
            echo 'RC0 comparison images differ from the pre-boot receipt' >&2
            exit 1
        fi
    )
    if [ -n "$trial_tmpfs" ]; then
        trial_log="$reports/rc0-update-trial.log"
        if ! TMPDIR="$trial_tmpfs" PHANTOWD_UPDATE_TRIAL_REVIEW_API="$output/target/usr/bin/phantowd-api" \
            bash "$external/support/tests/test-revisionstore-media-qemu.sh" \
            "$comparison" "$output" "$external" trial > "$trial_log" 2>&1; then
            echo 'RC0 update-trial QEMU fixture failed' >&2
            tail -n 80 "$trial_log" >&2
            exit 1
        fi
        tail -n 1 "$trial_log"
        network_log="$reports/rc0-network-trial.log"
        if ! TMPDIR="$trial_tmpfs" bash "$external/support/tests/test-revisionstore-media-qemu.sh" \
            "$comparison" "$output" "$external" network > "$network_log" 2>&1; then
            echo 'RC0 network-trial QEMU fixture failed' >&2
            tail -n 80 "$network_log" >&2
            exit 1
        fi
        grep -F 'PHANTOWD_NETWORK_TRIAL_MEDIA_DONE ' "$network_log"
    fi
fi
