#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors
set -eu

case "$#:${4:-}" in
    4:squashfs-persistence|4:native-xz-persistence|4:native-xz-mixed|4:native-xz-rollback|4:native-xz-interruption|4:native-xz-fallback-interruption|4:native-xz-staged-interruption|4:native-xz-partial-interruption|4:native-xz-fallback-staged-interruption|4:native-xz-fallback-partial-interruption|4:native-xz-password-interruption|4:native-xz-fallback-password-interruption|4:native-xz-nfs-interruption|4:native-xz-fallback-nfs-interruption|4:native-xz-smb-interruption|4:native-xz-fallback-smb-interruption|4:native-xz-iscsi-interruption|4:native-xz-fallback-iscsi-interruption) ;;
    3:|4:cooling-hold|4:file-service-overlap|4:state-media|4:state-media-read-only|4:network-boot-review|4:network-publication-recovery|4:chap-rotation-review|4:maintenance-stop|4:boot-publication-recovery|4:admin-console-recovery|4:initial-recovery|4:restore|4:registry-publication|4:admin-stage-recovery|4:admin-password-interruption|4:management-rollback|4:management-interruption|4:management-staged-interruption|4:management-partial-interruption|4:nfs|4:nfs-rollback|4:nfs-interruption|4:nfs-lock-interruption|4:nfs-lock-live|4:nfs-lock-recovery-boot|4:nfs-lock-recovery-unreachable|4:nfs-storage-loss|4:smb|4:smb-state-recovery|4:smb-legacy|4:smb-loss|4:smb-storage-loss|4:smb-storage-read-only|4:smb-upgrade|4:smb-rollback|4:smb-interruption|4:iscsi|4:iscsi-rollback|4:iscsi-interruption|4:iscsi-loss|4:iscsi-storage-loss|4:mixed|4:mixed-samba-disable|4:mixed-cooling-loss|4:mixed-storage-read-only|4:mixed-disk-detach) ;;
    *)
        echo 'Usage: qemu-rc0-management.sh IMAGES_DIR HOST_GO LOG_PREFIX [cooling-hold|file-service-overlap|state-media|state-media-read-only|network-boot-review|network-publication-recovery|chap-rotation-review|maintenance-stop|boot-publication-recovery|admin-console-recovery|initial-recovery|restore|registry-publication|admin-stage-recovery|admin-password-interruption|squashfs-persistence|native-xz-persistence|native-xz-mixed|native-xz-rollback|native-xz-interruption|native-xz-fallback-interruption|native-xz-staged-interruption|native-xz-partial-interruption|native-xz-fallback-staged-interruption|native-xz-fallback-partial-interruption|native-xz-password-interruption|native-xz-fallback-password-interruption|native-xz-nfs-interruption|native-xz-fallback-nfs-interruption|native-xz-smb-interruption|native-xz-fallback-smb-interruption|native-xz-iscsi-interruption|native-xz-fallback-iscsi-interruption|management-rollback|management-interruption|management-staged-interruption|management-partial-interruption|nfs|nfs-rollback|nfs-interruption|nfs-lock-interruption|nfs-lock-live|nfs-lock-recovery-boot|nfs-lock-recovery-unreachable|nfs-storage-loss|smb|smb-state-recovery|smb-legacy|smb-loss|smb-storage-loss|smb-storage-read-only|smb-upgrade|smb-rollback|smb-interruption|iscsi|iscsi-rollback|iscsi-interruption|iscsi-loss|iscsi-storage-loss|mixed|mixed-samba-disable|mixed-cooling-loss|mixed-storage-read-only|mixed-disk-detach]' >&2
        exit 2 ;;
esac
images=$1
host_go=$2
log_prefix=$3
mode=${4:-all}
seed_fixture=${PHANTOWD_RC0_SEED_FIXTURE:-0}
case "$seed_fixture:$mode" in
    0:*|1:all|1:squashfs-persistence|1:native-xz-persistence|rollback:management-rollback|rollback:native-xz-rollback) ;;
    *) echo 'The seed fixture requires the three-boot management rehearsal' >&2; exit 2 ;;
esac
console_fixture=${PHANTOWD_RC0_CONSOLE_ENROLLMENT:-0}
case "$console_fixture:$mode" in
    0:*|1:all|1:initial-recovery) ;;
    *) echo 'The console fixture requires initial state recovery' >&2; exit 2 ;;
esac
admin_review_fixture=${PHANTOWD_RC0_ADMIN_REVIEW_FIXTURE:-0}
[ "$mode" != admin-stage-recovery ] || admin_review_fixture=1
case "$admin_review_fixture:$mode" in
    0:*|1:all|1:admin-stage-recovery|1:native-xz-persistence) ;;
    *) echo 'The administrator review fixture requires a current management image' >&2; exit 2 ;;
esac
persistence_kernel=${PHANTOWD_RC0_PERSISTENCE_SQUASHFS_KERNEL:-}
case "$mode:$persistence_kernel" in
    squashfs-persistence:?*)
        if [ ! -f "$persistence_kernel" ] || [ -L "$persistence_kernel" ] || [ ! -s "$persistence_kernel" ]; then
            echo 'The persistence fixture requires a regular SquashFS evaluation kernel' >&2
            exit 2
        fi ;;
    squashfs-persistence:|*:?*)
        echo 'Set PHANTOWD_RC0_PERSISTENCE_SQUASHFS_KERNEL only for squashfs-persistence mode' >&2
        exit 2 ;;
esac
case "$mode" in
    admin-stage-recovery|admin-password-interruption|squashfs-persistence|native-xz-persistence|native-xz-rollback|native-xz-interruption|native-xz-fallback-interruption|native-xz-staged-interruption|native-xz-partial-interruption|native-xz-fallback-staged-interruption|native-xz-fallback-partial-interruption|native-xz-password-interruption|native-xz-fallback-password-interruption)
        for phase in seed verify rotated; do
            if [ -e "$log_prefix.$phase.log" ] || [ -L "$log_prefix.$phase.log" ]; then
                echo 'Choose a new log prefix for the SquashFS management fixture' >&2
                exit 2
            fi
        done ;;
esac
case "$mode" in
    native-xz-*)
        if [ ! -f "$images/rootfs.squashfs" ] || [ -L "$images/rootfs.squashfs" ] ||
            [ ! -s "$images/rootfs.squashfs" ]; then
            echo 'A regular Buildroot SquashFS image is required' >&2
            exit 2
        fi ;;
esac
if [ -n "${PHANTOWD_RC0_MIXED_SQUASHFS_KERNEL:-}" ] && [ "$mode" != mixed ]; then
    echo 'The SquashFS evaluation kernel requires the mixed fixture' >&2
    exit 2
fi
archive_rollback=${PHANTOWD_RC0_SMB_ARCHIVE_ROLLBACK:-0}
samba_version=
case "$archive_rollback:$mode" in
    1:native-xz-smb-interruption|1:native-xz-fallback-smb-interruption|1:smb-rollback|1:smb-interruption) ;;
    0:native-xz-smb-interruption|0:native-xz-fallback-smb-interruption) echo 'Native SMB interruption requires signed archive rollback' >&2; exit 2 ;;
    0:*) ;;
    *) echo 'Archive rollback requires an SMB rollback or interruption mode' >&2; exit 2 ;;
esac
initiator=${PHANTOWD_RC0_ISCSI_CLIENT:-}
case "$mode:$initiator" in
    native-xz-persistence:?*|native-xz-rollback:?*|native-xz-interruption:?*|native-xz-fallback-interruption:?*|native-xz-staged-interruption:?*|native-xz-fallback-staged-interruption:?*|native-xz-partial-interruption:?*|native-xz-fallback-partial-interruption:?*|native-xz-password-interruption:?*|native-xz-fallback-password-interruption:?*) exit 2 ;;
    iscsi:*|iscsi-*:*|native-xz-iscsi-interruption:*|native-xz-fallback-iscsi-interruption:*|mixed:*|mixed-samba-disable:*|mixed-cooling-loss:*|mixed-storage-read-only:*|mixed-disk-detach:*|native-xz-mixed:*|*:?*)
        [ -f "$initiator" ] && [ ! -L "$initiator" ] || exit 1 ;;
esac
qemu=${QEMU_SYSTEM_ARM:-qemu-system-arm}
support=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
verify_original_images() {
    for name in rootfs.ext2 zImage versatile-pb.dtb; do
        [ -f "$1/$name" ] && [ ! -L "$1/$name" ] || exit 1
    done
    [ -z "$(debugfs -R 'stat /rc0-fixture' "$1/rootfs.ext2" 2>/dev/null)" ]
}
verify_original_images "$images"
archive_service=
case "$mode" in
    management-rollback|management-interruption|management-staged-interruption|management-partial-interruption|native-xz-rollback|native-xz-interruption|native-xz-fallback-interruption|native-xz-staged-interruption|native-xz-partial-interruption|native-xz-fallback-staged-interruption|native-xz-fallback-partial-interruption|native-xz-password-interruption|native-xz-fallback-password-interruption)
        archive_service=management
        archive_fallback=${PHANTOWD_RC0_MANAGEMENT_ROLLBACK_FROM:?set the directory of the retained management fallback image} ;;
    nfs-rollback|nfs-interruption|native-xz-nfs-interruption|native-xz-fallback-nfs-interruption)
        archive_service=nfs
        archive_fallback=${PHANTOWD_RC0_NFS_ROLLBACK_FROM:?set the directory of the retained NFS fallback image} ;;
    iscsi-rollback|iscsi-interruption|native-xz-iscsi-interruption|native-xz-fallback-iscsi-interruption)
        archive_service=iscsi
        archive_fallback=${PHANTOWD_RC0_ISCSI_ROLLBACK_FROM:?set the directory of the retained iSCSI fallback image} ;;
esac
if [ -n "$archive_service" ]; then
    verify_original_images "$archive_fallback"
    if cmp -s -- "$images/rootfs.ext2" "$archive_fallback/rootfs.ext2"; then
        echo "$archive_service rollback requires different candidate and fallback roots" >&2
        exit 1
    fi
fi

umask 077
scratch=$(mktemp -d "${TMPDIR:-/tmp}/phantowd-rc0-management.XXXXXX")
trap 'rm -rf -- "$scratch"' EXIT
trap 'exit 1' INT TERM
case "$scratch" in *[!a-zA-Z0-9_./:-]*) echo 'Unsupported fixture path' >&2; exit 1 ;; esac
record_original_images() {
    sha256sum -- "$1/rootfs.ext2" "$1/zImage" "$1/versatile-pb.dtb" >> "$scratch/base.sha256"
}
record_original_images "$images"
image="$scratch/rootfs.ext2"
data="$scratch/virtual-state.ext4"
volume="$scratch/virtual-volume.ext2"
truncate -s 32M "$data"
mkfs.ext4 -F -q "$data"
truncate -s 16M "$volume"
mkfs.ext2 -F -q -U 11111111-2222-3333-4444-555555555555 "$volume"
(
    cd "$support/../src/phantowd-api"
    CGO_ENABLED=0 GOOS='' GOARCH='' GOPROXY=off GOTOOLCHAIN=local GOWORK=off \
        "$host_go" test -tags=qemu -mod=vendor ./cmd/rc0-management-fixture
    CGO_ENABLED=0 GOOS=linux GOARCH=arm GOARM=5 GOPROXY=off GOTOOLCHAIN=local GOWORK=off \
        "$host_go" build -tags=qemu -mod=vendor -buildvcs=false -trimpath -ldflags='-s -w' \
        -o "$scratch/runner" ./cmd/rc0-management-fixture
)
od -An -N24 -tx1 /dev/urandom | tr -d ' \n' > "$scratch/password"
[ "$(wc -c < "$scratch/password")" -eq 48 ]
cat > "$scratch/init" <<'SH'
#!/bin/sh
set -eu
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
fixture="${0%/*}"
mount -t proc proc /proc
mount -t sysfs sysfs /sys
# This fixture enters through a private init and therefore runs the same
# early RC0 profile explicitly when the archived image contains it.
nfs_profile=/etc/init.d/S06phantowd-nfs-profile
if [ -x "$nfs_profile" ]; then
    "$nfs_profile" start
fi
case " $(cat /proc/cmdline) " in
    *' phantowd.state=seed '*) phase=seed ;;
    *' phantowd.state=verify '*) phase=verify ;;
    *' phantowd.state=rotated '*) phase=rotated ;;
    *' phantowd.state=cooling-hold '*) phase=cooling-hold ;;
    *' phantowd.state=file-service-overlap '*) phase=file-service-overlap ;;
    *' phantowd.state=file-service-overlap-reopen '*) phase=file-service-overlap-reopen ;;
    *' phantowd.state=state-media '*) phase=state-media ;;
    *' phantowd.state=state-media-read-only '*) phase=state-media-read-only ;;
    *' phantowd.state=network-boot-review '*) phase=network-boot-review ;;
    *' phantowd.state=network-publication-recovery '*) phase=network-publication-recovery ;;
    *' phantowd.state=chap-rotation-review '*) phase=chap-rotation-review ;;
    *' phantowd.state=maintenance-stop '*) phase=maintenance-stop ;;
    *' phantowd.state=boot-publication-recovery '*) phase=boot-publication-recovery ;;
    *' phantowd.state=admin-console-recovery '*) phase=admin-console-recovery ;;
    *' phantowd.state=admin-console-reopen '*) phase=admin-console-reopen ;;
    *' phantowd.state=initial-recovery-stage '*) phase=initial-recovery-stage ;;
    *' phantowd.state=initial-recovery-resume '*) phase=initial-recovery-resume ;;
    *' phantowd.state=restore-seed '*) phase=restore-seed ;;
    *' phantowd.state=restore-reopen '*) phase=restore-reopen ;;
    *' phantowd.state=restore-recovery '*) phase=restore-recovery ;;
    *' phantowd.state=registry-seed '*) phase=registry-seed ;;
    *' phantowd.state=registry-reopen '*) phase=registry-reopen ;;
    *' phantowd.state=nfs-server '*) phase=nfs-server ;;
    *' phantowd.state=nfs-client '*) phase=nfs-client ;;
    *' phantowd.state=nfs-lock-interrupt-server '*) phase=nfs-lock-interrupt-server ;;
    *' phantowd.state=nfs-lock-interrupt-client '*) phase=nfs-lock-interrupt-client ;;
    *' phantowd.state=nfs-lock-reopen-server '*) phase=nfs-lock-reopen-server ;;
    *' phantowd.state=nfs-lock-intent-verify-server '*) phase=nfs-lock-intent-verify-server ;;
    *' phantowd.state=nfs-lock-live-client '*) phase=nfs-lock-live-client ;;
    *' phantowd.state=nfs-lock-reclaim-server '*) phase=nfs-lock-reclaim-server ;;
    *' phantowd.state=nfs-lock-boot-recovery-server '*) phase=nfs-lock-boot-recovery-server ;;
    *' phantowd.state=nfs-lock-boot-preparation-server '*) phase=nfs-lock-boot-preparation-server ;;
    *' phantowd.state=nfs-lock-boot-recovery-unreachable-server '*) phase=nfs-lock-boot-recovery-unreachable-server ;;
    *' phantowd.state=nfs-lock-boot-promoted-server '*) phase=nfs-lock-boot-promoted-server ;;
    *' phantowd.state=nfs-lock-boot-retry-review-server '*) phase=nfs-lock-boot-retry-review-server ;;
    *' phantowd.state=nfs-storage-loss-server '*) phase=nfs-storage-loss-server ;;
    *' phantowd.state=nfs-storage-loss-client '*) phase=nfs-storage-loss-client ;;
    *' phantowd.state=nfs-archive-seed-server '*) phase=nfs-archive-seed-server ;;
    *' phantowd.state=nfs-archive-seed-client '*) phase=nfs-archive-seed-client ;;
    *' phantowd.state=nfs-archive-candidate-server '*) phase=nfs-archive-candidate-server ;;
    *' phantowd.state=nfs-archive-candidate-client '*) phase=nfs-archive-candidate-client ;;
    *' phantowd.state=nfs-archive-interrupt-server '*) phase=nfs-archive-interrupt-server ;;
    *' phantowd.state=nfs-archive-interrupt-client '*) phase=nfs-archive-interrupt-client ;;
    *' phantowd.state=nfs-archive-fallback-server '*) phase=nfs-archive-fallback-server ;;
    *' phantowd.state=nfs-archive-fallback-client '*) phase=nfs-archive-fallback-client ;;
    *' phantowd.state=smb-server '*) phase=smb-server ;;
    *' phantowd.state=smb-client '*) phase=smb-client ;;
    *' phantowd.state=smb-legacy-server '*) phase=smb-legacy-server ;;
    *' phantowd.state=smb-legacy-client '*) phase=smb-legacy-client ;;
    *' phantowd.state=smb-loss-server '*) phase=smb-loss-server ;;
    *' phantowd.state=smb-loss-client '*) phase=smb-loss-client ;;
    *' phantowd.state=smb-storage-loss-server '*) phase=smb-storage-loss-server ;;
    *' phantowd.state=smb-storage-loss-client '*) phase=smb-storage-loss-client ;;
    *' phantowd.state=smb-storage-read-only-server '*) phase=smb-storage-read-only-server ;;
    *' phantowd.state=smb-storage-read-only-client '*) phase=smb-storage-read-only-client ;;
    *' phantowd.state=smb-upgrade-seed-server '*) phase=smb-upgrade-seed-server ;;
    *' phantowd.state=smb-upgrade-seed-client '*) phase=smb-upgrade-seed-client ;;
    *' phantowd.state=smb-upgrade-reopen-server '*) phase=smb-upgrade-reopen-server ;;
    *' phantowd.state=smb-upgrade-reopen-client '*) phase=smb-upgrade-reopen-client ;;
    *' phantowd.state=smb-upgrade-rollback-server '*) phase=smb-upgrade-rollback-server ;;
    *' phantowd.state=smb-upgrade-rollback-client '*) phase=smb-upgrade-rollback-client ;;
    *' phantowd.state=smb-upgrade-interrupt-server '*) phase=smb-upgrade-interrupt-server ;;
    *' phantowd.state=smb-upgrade-interrupt-client '*) phase=smb-upgrade-interrupt-client ;;
    *' phantowd.state=iscsi-server '*) phase=iscsi-server ;;
    *' phantowd.state=iscsi-client '*) phase=iscsi-client ;;
    *' phantowd.state=iscsi-loss-server '*) phase=iscsi-loss-server ;;
    *' phantowd.state=iscsi-loss-client '*) phase=iscsi-loss-client ;;
    *' phantowd.state=iscsi-storage-loss-server '*) phase=iscsi-storage-loss-server ;;
    *' phantowd.state=iscsi-storage-loss-client '*) phase=iscsi-storage-loss-client ;;
    *' phantowd.state=iscsi-archive-seed-server '*) phase=iscsi-archive-seed-server ;;
    *' phantowd.state=iscsi-archive-seed-client '*) phase=iscsi-archive-seed-client ;;
    *' phantowd.state=iscsi-archive-candidate-server '*) phase=iscsi-archive-candidate-server ;;
    *' phantowd.state=iscsi-archive-candidate-client '*) phase=iscsi-archive-candidate-client ;;
    *' phantowd.state=iscsi-archive-interrupt-server '*) phase=iscsi-archive-interrupt-server ;;
    *' phantowd.state=iscsi-archive-interrupt-client '*) phase=iscsi-archive-interrupt-client ;;
    *' phantowd.state=iscsi-archive-fallback-server '*) phase=iscsi-archive-fallback-server ;;
    *' phantowd.state=iscsi-archive-fallback-client '*) phase=iscsi-archive-fallback-client ;;
    *' phantowd.state=mixed-server '*) phase=mixed-server ;;
    *' phantowd.state=mixed-client '*) phase=mixed-client ;;
    *' phantowd.state=mixed-samba-disable-server '*) phase=mixed-samba-disable-server ;;
    *' phantowd.state=mixed-samba-disable-client '*) phase=mixed-samba-disable-client ;;
    *' phantowd.state=mixed-cooling-loss-server '*) phase=mixed-cooling-loss-server ;;
    *' phantowd.state=mixed-cooling-loss-client '*) phase=mixed-cooling-loss-client ;;
    *' phantowd.state=mixed-storage-read-only-server '*) phase=mixed-storage-read-only-server ;;
    *' phantowd.state=mixed-storage-read-only-client '*) phase=mixed-storage-read-only-client ;;
    *' phantowd.state=mixed-disk-detach-server '*) phase=mixed-disk-detach-server ;;
    *' phantowd.state=mixed-disk-detach-client '*) phase=mixed-disk-detach-client ;;
    *) exit 1 ;;
esac
# Retained NSM records include the real UTS name on both server boots.
case "$phase" in
    nfs-lock-*-server) hostname rc0-nfs-server ;;
    nfs-lock-*-client) hostname rc0-nfs-peer ;;
esac
case " $(cat /proc/cmdline) " in
    *' phantowd.smb_archive_rollback=1 '*)
        export PHANTOWD_RC0_SMB_ARCHIVE_ROLLBACK=1
        samba_version=$(awk '{ for (i = 1; i <= NF; i++) if ($i ~ /^phantowd[.]smb_version=/) {
            sub(/^phantowd[.]smb_version=/, "", $i); print $i
        } }' /proc/cmdline)
        export PHANTOWD_RC0_SAMBA_VERSION="$samba_version" ;;
    *' phantowd.samba-state-recovery=1 '*)
        [ "$phase" = smb-server ]
        export PHANTOWD_RC0_SAMBA_STATE_RECOVERY=1 ;;
    *' phantowd.tls-interruption=1 '*)
        [ "$phase" = verify ]
        export PHANTOWD_RC0_TLS_INTERRUPTION=1 ;;
    *' phantowd.tls-full=1 '*)
        [ "$phase" = verify ]
        export PHANTOWD_RC0_TLS_FULL=1 ;;
    *' phantowd.tls-pending=1 '*)
        case "$phase" in verify|rotated) ;; *) exit 1 ;; esac
        export PHANTOWD_RC0_TLS_PENDING=1 ;;
    *' phantowd.tls-incomplete=1 '*)
        case "$phase" in verify|rotated) ;; *) exit 1 ;; esac
        export PHANTOWD_RC0_TLS_INCOMPLETE=1 ;;
    *' phantowd.admin-password-interruption=1 '*)
        case "$phase" in verify|rotated) ;; *) exit 1 ;; esac
        export PHANTOWD_RC0_ADMIN_PASSWORD_INTERRUPTION=1 ;;
    *' phantowd.admin-password-interruption=rollback '*)
        [ "$phase" = rotated ]
        export PHANTOWD_RC0_ADMIN_PASSWORD_INTERRUPTION=rollback ;;
esac
case " $(cat /proc/cmdline) " in
    *' phantowd.admin-review=1 '*)
        [ "$phase" = verify ]
        export PHANTOWD_RC0_ADMIN_REVIEW_FIXTURE=1 ;;
esac
mount -t tmpfs -o mode=0755,size=64m tmpfs /run
case " $(cat /proc/cmdline) " in
    *' phantowd.init-status-fixture=1 '*) export PHANTOWD_RC0_INIT_STATUS_FIXTURE=1 ;;
esac
ifconfig lo 127.0.0.1 up
case "$phase" in
    iscsi-client|iscsi-loss-client|iscsi-storage-loss-client|iscsi-archive-*-client)
        mkdir /run/phantowd-lio
        ifconfig eth0 192.0.2.2 netmask 255.255.255.0 up
        ip addr add 192.0.2.3/24 dev eth0 ;;
esac
case "$phase" in
    *-client)
        "$fixture/runner" "$phase" || echo PHANTOWD_RC0_SUPERVISOR_FAILED
        exec reboot -f ;;
esac
if [ ! -r /proc/mdstat ]; then
    echo 'RC0 storage fixture requires the kernel MD census' >&2
    exit 1
fi
test "$(tr -d '\000' < /sys/firmware/devicetree/base/model)" = 'ARM Versatile PB'
test "$(cat /sys/class/block/sdb/size)" = 65536
test "$(cat /sys/class/block/sdc/size)" = 32768
case "$(cat /sys/class/misc/hw_random/rng_current)" in
    virtio_rng.*) ;;
    *) echo 'RC0 fixture requires the virtual entropy source' >&2; exit 1 ;;
esac
mount -t ext4 /dev/sdb /mnt
case "$phase" in
    admin-console-recovery|smb-server)
        mkdir -p /dev/pts
        mount -t devpts -o mode=0600 devpts /dev/pts ;;
esac
case "$phase" in
    initial-recovery-*)
        mkdir -m 0700 /run/rc0-recovery-confirmation
        mount -t ext4 /dev/sdc /run/rc0-recovery-confirmation
        case " $(cat /proc/cmdline) " in
            *' phantowd.console-enrollment=1 '*)
                mkdir -p /dev/pts
                mount -t devpts -o mode=0600 devpts /dev/pts
                export PHANTOWD_RC0_CONSOLE_ENROLLMENT=1 ;;
        esac
        if ! "$fixture/runner" "$phase"; then
            echo PHANTOWD_RC0_SUPERVISOR_FAILED
            exec reboot -f
        fi
        if [ "${PHANTOWD_RC0_CONSOLE_ENROLLMENT:-0}" = 1 ]; then
            umount /dev/pts
        fi
        if [ "$phase" = initial-recovery-stage ]; then
            sync
            echo 'PHANTOWD_RC0_INITIAL_RECOVERY_STAGE roles=complete synced=true shutdown=awaited'
            while :; do sleep 60; done
        fi
        umount /run/rc0-recovery-confirmation
        umount /mnt
        echo 'PHANTOWD_RC0_INITIAL_RECOVERY_READY mismatch=refused aliases=refused unknown=retained roles=unchanged retry=verified https_admin=verified unmounted=true'
        exec reboot -f ;;
esac
mount -t tmpfs -o mode=0755,size=1m tmpfs /srv
mkdir -m 0700 /run/phantowd-data-sources
mkdir -m 0700 /run/phantowd-data-sources/boot-data
mkdir -p /srv/phantowd/volumes/boot-data
mount -t ext4 /dev/sdc /run/phantowd-data-sources/boot-data
case "$phase" in
    registry-*)
        test "$(cat /sys/class/block/sdd/size)" = 32768
        mkdir -m 0700 /run/phantowd-data-sources/second-data
        mkdir /srv/phantowd/volumes/second-data
        mount -t ext4 /dev/sdd /run/phantowd-data-sources/second-data ;;
esac
case "$phase" in
    maintenance-stop|file-service-overlap-reopen|nfs-server|nfs-storage-loss-server|nfs-lock-*-server|nfs-archive-*-server|mixed-server|mixed-samba-disable-server|mixed-cooling-loss-server|mixed-storage-read-only-server|mixed-disk-detach-server)
        mkdir /run/rpcbind
        mount -t nfsd nfsd /proc/fs/nfsd ;;
esac
if [ "$phase" = seed ]; then
    table=phantowd_rc0_nft_fixture
    printf '%s\n' \
        "create table inet $table" \
        "add chain inet $table input { type filter hook input priority -10; policy accept; }" \
        "add rule inet $table input tcp dport 2049 drop" |
        /usr/sbin/nft -f -
    /usr/sbin/nft -j list table inet "$table" > /run/rc0-nft-present.json
    grep -Eq '"json_schema_version":[[:space:]]*1' /run/rc0-nft-present.json
    grep -F "\"$table\"" /run/rc0-nft-present.json >/dev/null
    /usr/sbin/nft delete table inet "$table"
    /usr/sbin/nft -j list tables > /run/rc0-nft-after.json
    if grep -F "\"$table\"" /run/rc0-nft-after.json; then exit 1; fi
    echo 'PHANTOWD_RC0_NFT_READY inet=verified json=1 table=removed scope=nicless-qemu'
fi
seed_fixture=0
case " $(cat /proc/cmdline) " in
    *' phantowd.seed-fixture=1 '*) seed_fixture=1 ;;
    *' phantowd.seed-fixture=rollback '*) seed_fixture=rollback ;;
esac
check_private_seed() {
    test -f "$seed_file" && test ! -L "$seed_file" || return 1
    set -- $(ls -ln "$seed_file")
    test "$1:$2:$3" = "-r--------:1:0" && test "$5" -ge 32 && test "$5" -le 256
}
expect_no_seed() {
    test ! -e "$seed_file" && test ! -L "$seed_file"
}
if [ "$seed_fixture" != 0 ]; then
    seed_file=/mnt/rc0-state/seedrng/seed.credit
    if [ "$seed_fixture" = rollback ]; then
        seed_witness=/mnt/.rc0-fixture-seed-witness
    fi
    case "$seed_fixture:$phase" in
        1:seed|rollback:seed|rollback:verify) expect_no_seed ;;
        1:verify|1:rotated)
            check_private_seed
            cp "$seed_file" /run/rc0-previous-seed ;;
        rollback:rotated)
            check_private_seed
            test -f "$seed_witness"
            test ! -L "$seed_witness"
            cmp -s -- "$seed_witness" "$seed_file" ;;
        *) exit 1 ;;
    esac
    if [ "$seed_fixture:$phase" = 1:rotated ]; then
        mv "$seed_file" /run/rc0-seed-outside-state
        ln -s /run/rc0-seed-outside-state "$seed_file"
    fi
fi
if ! "$fixture/runner" "$phase"; then
    echo PHANTOWD_RC0_SUPERVISOR_FAILED
    sync
    exec reboot -f
fi
if [ "$seed_fixture" = 1 ]; then
    case "$phase" in
        seed) check_private_seed ;;
        verify)
            check_private_seed
            comparison=0
            cmp -s -- /run/rc0-previous-seed "$seed_file" || comparison=$?
            if [ "$comparison" -ne 1 ]; then
                echo 'RC0 seed replacement could not be verified' >&2
                exit 1
            fi ;;
        rotated)
            test -L "$seed_file"
            test "$(readlink "$seed_file")" = /run/rc0-seed-outside-state
            cmp -s -- /run/rc0-previous-seed /run/rc0-seed-outside-state
            test ! -e /mnt/rc0-state/seedrng/seed.no-credit ;;
    esac
    echo "PHANTOWD_RC0_SEED_CONTROL phase=$phase verified=true"
elif [ "$seed_fixture" = rollback ]; then
    case "$phase" in
        seed) expect_no_seed ;;
        verify)
            check_private_seed
            test ! -e "$seed_witness"
            test ! -L "$seed_witness"
            (umask 077; cp "$seed_file" "$seed_witness")
            sync ;;
        rotated)
            check_private_seed
            cmp -s -- "$seed_witness" "$seed_file" ;;
    esac
    echo "PHANTOWD_RC0_SEED_ROLLBACK phase=$phase verified=true"
fi
if [ "$phase" = nfs-lock-reopen-server ]; then
    sync
    echo 'PHANTOWD_RC0_NFS_INTENT_CUT_READY intent=synced originals=retained'
    while :; do sleep 60; done
fi
# The review fixtures retain storage and their firewall. The emulator
# discards both disposable disks after the verified reboot.
case "$phase" in
    nfs-lock-boot-recovery-unreachable-server|nfs-storage-loss-server|smb-legacy-server|smb-loss-server|smb-storage-loss-server|smb-storage-read-only-server|iscsi-loss-server|iscsi-storage-loss-server|mixed-cooling-loss-server|mixed-storage-read-only-server|mixed-disk-detach-server)
        sync
        exec reboot -f ;;
esac
case "$phase" in maintenance-stop|file-service-overlap-reopen|nfs-server|nfs-lock-*-server|nfs-archive-*-server|mixed-server|mixed-samba-disable-server) umount /proc/fs/nfsd ;; esac
case "$phase" in admin-console-recovery|smb-server) umount /dev/pts ;; esac
umount /srv
case "$phase" in registry-*) umount /run/phantowd-data-sources/second-data ;; esac
umount /run/phantowd-data-sources/boot-data
umount /mnt
echo "PHANTOWD_RC0_STATE_UNMOUNTED phase=$phase"
reboot -f
SH

install_fixture() {
    target="/rc0-fixture/$1"
    debugfs -w -R "write $scratch/$1 $target" "$image"
    debugfs -w -R "set_inode_field $target mode $2" "$image"
    debugfs -R "dump $target $scratch/check-$1" "$image"
    cmp -- "$scratch/$1" "$scratch/check-$1"
}
if [ -n "$initiator" ]; then
    cp -- "$initiator" "$scratch/initiator"
fi
prepare_image() {
    cp --sparse=always -- "$1" "$image"
    debugfs -w -R 'mkdir /rc0-fixture' "$image"
    if ! debugfs -R 'stat /srv' "$image" 2>/dev/null | grep -F 'Type: directory' >/dev/null; then
        debugfs -w -R 'mkdir /srv' "$image"
    fi
    install_fixture runner 0100755
    install_fixture init 0100755
    install_fixture password 0100600
    if [ -n "$initiator" ]; then
        install_fixture initiator 0100700
    fi
    chmod a-w "$image"
}
case "$mode" in
    native-xz-*) ;;
    *) prepare_image "$images/rootfs.ext2" ;;
esac

prepare_nfs_volume() {
    reader_uid=$(debugfs -R 'cat /etc/passwd' "$1" | awk -F: '
        $1 == "phantowd" && $3 ~ /^[1-9][0-9]*$/ { uid = $3; matches++ }
        END { if (matches != 1) exit 1; print uid }
    ')
    python3 -B "$support/qemu-rc0-share-restore.py" "$scratch" nfs "$reader_uid"
    mkfs.ext4 -F -q -U 11111111-2222-3333-4444-555555555555 -d "$scratch/nfs-share-volume" "$2"
}

run_pair() {
    protocol=$1
    state="$scratch/$protocol-state.ext4"
    data="$scratch/$protocol-data.ext2"
    truncate -s 32M "$state"
    mkfs.ext4 -F -q "$state"
    truncate -s 16M "$data"
    case "$protocol" in
        smb)
            python3 -B "$support/qemu-rc0-share-restore.py" "$scratch" smb 23000
            mkfs.ext4 -F -q -U 11111111-2222-3333-4444-555555555555 -d "$scratch/smb-share-volume" "$data" ;;
        nfs|nfs-lock-interrupt|nfs-lock-live|nfs-lock-recovery-boot|nfs-lock-recovery-unreachable) prepare_nfs_volume "$image" "$data" ;;
        iscsi|iscsi-loss|iscsi-storage-loss|mixed|mixed-samba-disable|mixed-cooling-loss|mixed-storage-read-only|mixed-disk-detach) mkfs.ext4 -F -q -U 11111111-2222-3333-4444-555555555555 "$data" ;;
        *) mkfs.ext2 -F -q -U 11111111-2222-3333-4444-555555555555 "$data" ;;
    esac
    (
        umask 022
        case "$protocol" in
            nfs-lock-live)
                : > "$log_prefix.nfs-lock-original-server.log"
                : > "$log_prefix.nfs-lock-reclaim-server.log" ;;
            nfs-lock-recovery-boot)
                : > "$log_prefix.nfs-lock-original-server.log"
                : > "$log_prefix.nfs-lock-boot-preparation-server.log"
                : > "$log_prefix.nfs-lock-boot-promoted-server.log"
                : > "$log_prefix.nfs-lock-boot-recovery-server.log" ;;
            nfs-lock-recovery-unreachable)
                : > "$log_prefix.nfs-lock-original-server.log"
                : > "$log_prefix.nfs-lock-boot-retry-review-server.log"
                : > "$log_prefix.nfs-lock-boot-recovery-unreachable-server.log" ;;
            *) : > "$log_prefix.$protocol-server.log" ;;
        esac
        : > "$log_prefix.$protocol-client.log"
    )
    set -- "$qemu" "$images" "$image" "$state" "$data" "$log_prefix" "$protocol"
    if [ "$mode" = native-xz-mixed ]; then
        set -- --native-fixture "$fixture_disk" "$@"
    fi
    case "$mode:$protocol" in
        all:smb|smb-state-recovery:smb)
            PHANTOWD_RC0_SAMBA_STATE_RECOVERY=1 python3 -B "$support/qemu-rc0-pair.py" "$@" ;;
        *) python3 -B "$support/qemu-rc0-pair.py" "$@" ;;
    esac
}

run_boot() {
    boot_phase=$1
    boot_source=${4:-$images}
    log="$log_prefix.$boot_phase.log"
    boot_kernel="$boot_source/zImage"
    root_arguments=
    init_arguments='init=/rc0-fixture/init'
    native_boot=false
    case "$mode:$boot_phase" in
        squashfs-persistence:*)
            boot_kernel=$persistence_kernel
            root_arguments=' rootfstype=squashfs' ;;
        native-xz-persistence:*|native-xz-fallback-interruption:*|native-xz-fallback-staged-interruption:*|native-xz-fallback-partial-interruption:*|native-xz-fallback-password-interruption:*|native-xz-rollback:verify|native-xz-interruption:verify|native-xz-staged-interruption:verify|native-xz-partial-interruption:verify|native-xz-password-interruption:verify)
            native_boot=true
            root_arguments=' rootfstype=squashfs'
            init_arguments='init=/bin/sh' ;;
    esac
    fixture_arguments=
    cut_option=
    # Older archive fallback images use the original init hook.
    case "$mode:$boot_phase" in
        all:seed|all:rotated|*-persistence:seed|*-persistence:rotated)
            fixture_arguments=' phantowd.init-status-fixture=1' ;;
        all:verify|*-persistence:verify) fixture_arguments=' phantowd.tls-full=1' ;;
        management-interruption:verify|native-xz-interruption:verify|native-xz-fallback-interruption:verify)
            fixture_arguments=' phantowd.tls-interruption=1'
            cut_option=--tls-replacement ;;
        management-staged-interruption:verify|native-xz-staged-interruption:verify|native-xz-fallback-staged-interruption:verify)
            fixture_arguments=' phantowd.tls-pending=1'
            cut_option=--tls-staged-replacement ;;
        management-staged-interruption:rotated|native-xz-staged-interruption:rotated|native-xz-fallback-staged-interruption:rotated) fixture_arguments=' phantowd.tls-pending=1' ;;
        management-partial-interruption:verify|native-xz-partial-interruption:verify|native-xz-fallback-partial-interruption:verify)
            fixture_arguments=' phantowd.tls-incomplete=1'
            cut_option=--tls-incomplete-replacement ;;
        management-partial-interruption:rotated|native-xz-partial-interruption:rotated|native-xz-fallback-partial-interruption:rotated) fixture_arguments=' phantowd.tls-incomplete=1' ;;
        admin-password-interruption:verify|native-xz-password-interruption:verify|native-xz-fallback-password-interruption:verify)
            fixture_arguments=' phantowd.admin-password-interruption=1'
            cut_option=--admin-password ;;
        admin-password-interruption:rotated) fixture_arguments=' phantowd.admin-password-interruption=1' ;;
        native-xz-password-interruption:rotated|native-xz-fallback-password-interruption:rotated) fixture_arguments=' phantowd.admin-password-interruption=rollback' ;;
        nfs-lock-interruption:nfs-lock-reopen-server) cut_option=--nfs-recovery-intent ;;
    esac
    case "$seed_fixture:$boot_phase" in
        1:seed|1:verify|1:rotated|rollback:seed|rollback:verify|rollback:rotated)
            fixture_arguments="$fixture_arguments phantowd.seed-fixture=$seed_fixture" ;;
    esac
    case "$console_fixture:$boot_phase" in
        1:initial-recovery-*) fixture_arguments="$fixture_arguments phantowd.console-enrollment=1" ;;
    esac
    case "$admin_review_fixture:$boot_phase" in
        1:verify) fixture_arguments="$fixture_arguments phantowd.admin-review=1" ;;
    esac
    # The hosted reader has a different UID. Keep the fixture inputs private.
    (umask 022; : > "$log")
    set -- "$qemu" \
        -M versatilepb -cpu arm926 -m 256M -display none -serial stdio -monitor none -no-reboot -nic none \
        -kernel "$boot_kernel" -dtb "$boot_source/versatile-pb.dtb" \
        -drive "file=$image,if=none,id=rootdisk,format=raw,readonly=on" \
        -device lsi53c895a,id=scsi0 -device scsi-hd,bus=scsi0.0,drive=rootdisk,serial=RC0-ROOT \
        -drive "file=$2,if=none,id=statedisk,format=raw,cache=writethrough" \
        -device scsi-hd,bus=scsi0.0,drive=statedisk,serial=RC0-STATE \
        -drive "file=$3,if=none,id=datadisk,format=raw,cache=writethrough" \
        -device scsi-hd,bus=scsi0.0,drive=datadisk,serial=PHANTOWD-RC0-FIXTURE-DATA,wwn=0x500f000000000003,device_id=PHANTOWD-RC0-DATA \
        -object rng-random,id=rng0,filename=/dev/urandom -device virtio-rng-pci,rng=rng0
    case "$boot_phase" in
        network-boot-review|network-publication-recovery|maintenance-stop|file-service-overlap-reopen|nfs-lock-reopen-server|nfs-lock-intent-verify-server)
            set -- "$@" -netdev hubport,id=trial,hubid=0 \
                -device rtl8139,netdev=trial,mac=52:54:00:12:34:01,romfile= ;;
        registry-*)
            set -- "$@" -drive "file=$registry_extra,if=none,id=registryextra,format=raw,cache=writethrough" \
                -device scsi-hd,bus=scsi0.0,drive=registryextra,serial=PHANTOWD-RC0-FIXTURE-SECOND,wwn=0x500f000000000004,device_id=PHANTOWD-RC0-SECOND ;;
    esac
    if "$native_boot"; then
        set -- "$@" -drive "file=$fixture_disk,if=none,id=fixturedisk,format=raw,readonly=on" \
            -device scsi-hd,bus=scsi0.0,drive=fixturedisk
        # The stock shell starts the test runner from its own disposable disk.
        root_arguments="$root_arguments -- -c \"mount -t ext2 -o ro,nosuid,nodev /dev/sdd /media && exec /media/init\""
    fi
    set -- "$@" -append "console=ttyAMA0 root=/dev/sda rootwait ro panic=-1 $init_arguments phantowd.state=$boot_phase$fixture_arguments$root_arguments"
    if [ "$boot_phase" = initial-recovery-stage ]; then
        python3 -B "$support/qemu-rc0-initial-interrupt.py" "$log" "$@"
        return
    fi
    if [ -n "$cut_option" ]; then
        python3 -B "$support/qemu-rc0-initial-interrupt.py" "$cut_option" "$log" "$@"
    elif ! timeout --signal=TERM --kill-after=5 75 "$@" > "$log" 2>&1; then
        tail -n 25 "$log" >&2
        exit 1
    fi
    if [ -n "$root_arguments" ] && ! awk '
        { sub(/\r$/, "") }
        $0 == "VFS: Mounted root (squashfs filesystem) readonly on device 8:0." { roots++ }
        END { exit !(roots == 1) }
    ' "$log"; then
        echo "The $boot_phase boot did not confirm a read-only SquashFS root" >&2
        exit 1
    fi
}

run_nfs_lock_interruption() {
    run_pair nfs-lock-interrupt
    run_boot nfs-lock-reopen-server "$state" "$data"
    awk '
        FNR == 1 { file++ }
        { sub(/\r$/, "") }
        /^PHANTOWD_RC0_NFS_LOCK_FINGERPRINT peer=[a-f0-9]+ state=[a-f0-9]+$/ &&
            length($2) == 69 && length($3) == 70 { marker[file] = $0; count[file]++ }
        $0 == "PHANTOWD_RC0_NFS_LOCK_REOPEN_SERVER start=refused runtime=absent state=preserved data=verified" { refused++ }
        $0 == "PHANTOWD_RC0_NFS_RECOVERY_REVIEW active=matched retired=reported policy=checked bytes=preserved" { reviewed++ }
        $0 == "PHANTOWD_RC0_NFS_INTENT_GUEST_INTERRUPTED guest=armv5 signal=SIGKILL synced=true" { cut++ }
        /PHANTOWD_RC0_STATE_UNMOUNTED|reboot: Restarting system|PHANTOWD_RC0_SUPERVISOR_FAILED|Kernel panic/ { bad++ }
        END {
            exit !(file == 2 && count[1] == 1 && count[2] == 1 && marker[1] == marker[2] &&
                   refused == 1 && reviewed == 1 && cut == 1 && !bad)
        }
    ' "$log_prefix.nfs-lock-interrupt-server.log" "$log"
    prepared="$log"
    run_boot nfs-lock-intent-verify-server "$state" "$data"
    awk '
        FNR == 1 { file++ }
        { sub(/\r$/, "") }
        file == 1 && /^PHANTOWD_RC0_NFS_INTENT evidence=[a-f0-9]+ exact_record=verified lost_reply=reconciled conflict=preserved$/ &&
            length($2) == 73 { initial = $2; prepared++ }
        file == 1 && $0 == "PHANTOWD_RC0_NFS_INTENT_FENCE queue=empty start=refused runtime=absent" { fenced++ }
        file == 2 && /^PHANTOWD_RC0_NFS_INTENT_REBOOT evidence=[a-f0-9]+ counter=unchanged record=matched$/ &&
            length($2) == 73 { confirmed = $2; verified++ }
        file == 2 && $0 == "PHANTOWD_RC0_STATE_UNMOUNTED phase=nfs-lock-intent-verify-server" { unmounted++ }
        /PHANTOWD_RC0_SUPERVISOR_FAILED|Kernel panic/ { bad++ }
        END {
            exit !(file == 2 && prepared == 1 && fenced == 1 && verified == 1 &&
                   unmounted == 1 && initial == confirmed && !bad)
        }
    ' "$prepared" "$log"
    echo 'PHANTOWD_RC0_NFS_LOCK_INTERRUPTION_READY peer=matched state=matched runtime=absent data=verified host_network=none'
    echo 'PHANTOWD_RC0_NFS_INTENT_READY durable=verified lost_reply=reconciled boot_fence=verified'
}

run_initial_recovery() {
    recovery_disk="$scratch/initial-recovery-state.ext4"
    confirmation_disk="$scratch/initial-recovery-confirmation.ext4"
    truncate -s 32M "$recovery_disk"
    mkfs.ext4 -F -q "$recovery_disk"
    truncate -s 16M "$confirmation_disk"
    mkfs.ext4 -F -q "$confirmation_disk"
    run_boot initial-recovery-stage "$recovery_disk" "$confirmation_disk"
    run_boot initial-recovery-resume "$recovery_disk" "$confirmation_disk"
    stage_log="$log_prefix.initial-recovery-stage.log"
    set -- --require-repeated-retention "$stage_log" "$log"
    if [ "$console_fixture" = 1 ]; then
        set -- --require-console "$@"
    fi
    if ! sh "$support/qemu-rc0-check-initial-recovery.sh" "$@"; then
        tail -n 30 "$stage_log" "$log" >&2
        exit 1
    fi
}

run_cooling_hold() {
    cooling_disk="$scratch/cooling-state.ext4"
    truncate -s 32M "$cooling_disk"
    mkfs.ext4 -F -q "$cooling_disk"
    run_boot cooling-hold "$cooling_disk" "$volume"
    if ! sh "$support/qemu-rc0-check-cooling-hold.sh" --require-trial-history "$log"; then
        tail -n 30 "$log" >&2
        exit 1
    fi
}

run_admin_password_interruption() {
    password_candidate=$image
    password_fallback_root=${1:-}
    password_scope=ext2
    password_fallback_name=rootfs.ext2
    case "$mode" in
        native-xz-password-interruption) password_scope=native-xz ;;
        native-xz-fallback-password-interruption)
            password_scope=native-xz-fallback
            password_fallback_name=rootfs.squashfs ;;
    esac
    for phase in seed verify rotated; do
        image=$password_candidate
        phase_source=$images
        if [ -n "$password_fallback_root" ]; then
            if [ "$phase" = verify ]; then
                record_archive_boot ADMIN_PASSWORD "$phase" candidate "$images" rootfs.squashfs
            else
                record_archive_boot ADMIN_PASSWORD "$phase" fallback "$archive_fallback" "$password_fallback_name"
                phase_source=$archive_fallback
                image=$password_fallback_root
            fi
        fi
        run_boot "$phase" "$data" "$volume" "$phase_source"
    done
    python3 -B "$support/verify-rc0-recovery-evidence.py" --admin-password-logs "$password_scope" \
        "$log_prefix.seed.log" "$log_prefix.verify.log" "$log_prefix.rotated.log"
}

run_state_recovery() {
    recovery_phase=$1
    shift
    state_disk="$scratch/$recovery_phase.ext4"
    truncate -s 32M "$state_disk"
    case "$recovery_phase" in
        # The guest checks the virtual device size independently of ext4.
        state-media) mkfs.ext4 -F -q -b 1024 "$@" "$state_disk" 16384 ;;
        *) mkfs.ext4 -F -q "$@" "$state_disk" ;;
    esac
    run_boot "$recovery_phase" "$state_disk" "$volume"
    check_state_recovery "$recovery_phase"
}

check_state_recovery() {
    checked_phase=$1
    set -- "$1" "$log"
    case "$1" in
        state-media) set -- --require-state-block-save "$@" ;;
        state-media-read-only) set -- --require-file-service-read-only-save "$@" ;;
        chap-rotation-review) set -- --require-chap-stage "$@" ;;
        network-boot-review) set -- --require-stopped-network-review "$@" ;;
    esac
    if ! sh "$support/qemu-rc0-check-state-recovery.sh" "$@"; then
        tail -n 25 "$log" >&2
        exit 1
    fi
    case "$checked_phase" in
        chap-rotation-review)
            tr -d '\r' < "$log" |
                grep -Fx 'PHANTOWD_RC0_CHAP_BOOT_STATUS published=stopped stage=review intent=review invalid=review evidence=retained recovery=stopped' ;;
        maintenance-stop)
            debugfs -R "dump /usr/bin/phantowd-api $scratch/installed-api" "$images/rootfs.ext2"
            if [ ! -s "$scratch/installed-api" ]; then
                echo 'The RC0 root filesystem did not supply the installed management executable' >&2
                exit 1
            fi
            packaged=$(sha256sum < "$scratch/installed-api")
            if ! awk -v packaged="${packaged%% *}" '
                { sub(/\r$/, "") }
                /^PHANTOWD_RC0_MANAGEMENT_EXECUTABLE / {
                    observations++
                    if ($0 == "PHANTOWD_RC0_MANAGEMENT_EXECUTABLE https=authenticated sha256=" packaged) matches++
                }
                END { exit !(observations == 1 && matches == 1) }
            ' "$log"; then
                echo 'Authenticated management executable observation differs from the RC0 root filesystem' >&2
                exit 1
            fi
            printf 'PHANTOWD_RC0_MANAGEMENT_EXECUTABLE_CHECK image=original https=authenticated sha256=%s\n' "${packaged%% *}" ;;
    esac
}

run_admin_console_recovery() {
    run_state_recovery admin-console-recovery
    run_boot admin-console-reopen "$scratch/admin-console-recovery.ext4" "$volume"
    check_state_recovery admin-console-reopen
}

run_restore() {
    restore_disk="$scratch/restore-state.ext4"
    restore_volume="$scratch/restore-data.ext2"
    truncate -s 32M "$restore_disk"
    mkfs.ext4 -F -q "$restore_disk"
    truncate -s 16M "$restore_volume"
    mkfs.ext2 -F -q -U 11111111-2222-3333-4444-555555555555 "$restore_volume"
    for phase in restore-seed restore-reopen restore-recovery; do
        run_boot "$phase" "$restore_disk" "$restore_volume"
    done
    set -- "$log_prefix.restore-seed.log" "$log_prefix.restore-reopen.log" "$log_prefix.restore-recovery.log"
    if ! sh "$support/qemu-rc0-check-nas-restore.sh" --require-repeated-unpublished-recovery "$@"; then
        tail -n 30 "$@" >&2
        exit 1
    fi
}

run_registry_publication() {
    registry_state="$scratch/registry-state.ext4"
    registry_primary="$scratch/registry-primary.ext4"
    registry_extra="$scratch/registry-extra.ext4"
    truncate -s 32M "$registry_state"
    mkfs.ext4 -F -q "$registry_state"
    truncate -s 16M "$registry_primary" "$registry_extra"
    mkfs.ext4 -F -q -U 11111111-2222-3333-4444-555555555555 "$registry_primary"
    mkfs.ext4 -F -q -U 22222222-3333-4444-5555-666666666666 "$registry_extra"
    for phase in registry-seed registry-reopen; do
        run_boot "$phase" "$registry_state" "$registry_primary"
    done
    set -- "$log_prefix.registry-seed.log" "$log_prefix.registry-reopen.log"
    if ! sh "$support/qemu-rc0-check-volume-registry.sh" --require-capacity "$@"; then
        tail -n 30 "$@" >&2
        exit 1
    fi
}

record_archive_boot() {
    boot_hashes=$(cd "$4" && sha256sum -- zImage versatile-pb.dtb "${5:-rootfs.ext2}")
    boot_set=$(printf '%s\n' "$boot_hashes" | sha256sum)
    printf 'PHANTOWD_RC0_%s_ARCHIVE_BOOT phase=%s role=%s boot_set_sha256=%s\n' \
        "$1" "$2" "$3" "${boot_set%% *}"
}

run_archive_pair() {
    (umask 022; : > "$log_prefix.$phase-server.log"; : > "$log_prefix.$phase-client.log")
    root_kind=rootfs.ext2
    set -- "$qemu" "$boot_images" "$image" "$data" "$volume" "$log_prefix" "$phase"
    case "$mode:$role" in
        native-xz-fallback-nfs-interruption:*|native-xz-fallback-smb-interruption:*|native-xz-fallback-iscsi-interruption:*|native-xz-*:candidate)
            root_kind=rootfs.squashfs
            set -- --native-fixture "$fixture_disk" "$@" ;;
    esac
    if [ "$archive_rollback" = 1 ] || [ -n "$archive_service" ]; then
        record_archive_boot SERVICE "$phase" "$role" "$boot_images" "$root_kind"
    fi
    PHANTOWD_RC0_SAMBA_VERSION="$samba_version" python3 -B "$support/qemu-rc0-pair.py" "$@"
}

run_smb_upgrade() {
    old_images=${PHANTOWD_RC0_SMB_UPGRADE_FROM:?set the directory of the retained fallback image}
    verify_original_images "$old_images"
    if [ "$archive_rollback" = 1 ] && cmp -s -- "$images/rootfs.ext2" "$old_images/rootfs.ext2"; then
        echo 'Archive rollback requires different candidate and fallback roots' >&2
        exit 1
    fi
    record_original_images "$old_images"
    new_image=$image
    if [ "$mode" = native-xz-fallback-smb-interruption ]; then
        old_image="$old_images/rootfs.squashfs"
        check_native_fallback "$old_images"
    else
        old_image="$scratch/old-rootfs.ext2"
        image=$old_image
        prepare_image "$old_images/rootfs.ext2"
    fi
    set -- smb-upgrade-seed smb-upgrade-reopen
    case "$mode" in
        smb-rollback) set -- "$@" smb-upgrade-rollback ;;
        smb-interruption|native-xz-smb-interruption|native-xz-fallback-smb-interruption)
            mkfs.ext4 -F -q -U 11111111-2222-3333-4444-555555555555 "$volume"
            set -- smb-upgrade-seed smb-upgrade-interrupt smb-upgrade-rollback
            ;;
    esac
    for phase do
        case "$phase" in
            smb-upgrade-reopen|smb-upgrade-interrupt)
                role=candidate; boot_images=$images; image=$new_image
                samba_version=${PHANTOWD_RC0_SAMBA_CANDIDATE_VERSION:-} ;;
            *)
                role=fallback; boot_images=$old_images; image=$old_image
                samba_version=${PHANTOWD_RC0_SAMBA_FALLBACK_VERSION:-} ;;
        esac
        run_archive_pair
    done
}

run_archive_rollback() {
    record_original_images "$archive_fallback"
    new_image=$image
    case "$mode" in
        native-xz-fallback-nfs-interruption|native-xz-fallback-iscsi-interruption)
            old_image="$archive_fallback/rootfs.squashfs"
            check_native_fallback "$archive_fallback"
            ;;
        *)
            old_image="$scratch/fallback-root.ext2"
            image=$old_image
            prepare_image "$archive_fallback/rootfs.ext2"
            ;;
    esac
    case "$archive_service" in
        nfs) prepare_nfs_volume "$archive_fallback/rootfs.ext2" "$volume" ;;
        iscsi) mkfs.ext4 -F -q -U 11111111-2222-3333-4444-555555555555 "$volume" ;;
    esac
    set -- seed candidate fallback
    case "$mode" in *-interruption) set -- seed interrupt fallback ;; esac
    for stage do
        phase="$archive_service-archive-$stage"
        case "$stage" in
            candidate|interrupt) role=candidate; boot_images=$images; image=$new_image ;;
            *) role=fallback; boot_images=$archive_fallback; image=$old_image ;;
        esac
        run_archive_pair
    done
}

run_tls_boots() {
    candidate_fixture=$image
    fallback_source=${1:-}
    fallback_fixture=${2:-}
    for phase in seed verify rotated; do
        role=candidate
        phase_source=$images
        image=$candidate_fixture
        if [ "$phase" != verify ] && [ -n "$fallback_source" ]; then
            role=fallback
            phase_source=$fallback_source
            image=$fallback_fixture
        fi
        if [ -n "$fallback_source" ]; then
            original_root=rootfs.ext2
            case "$mode:$role" in
                native-xz-fallback-interruption:*|native-xz-fallback-staged-interruption:*|native-xz-fallback-partial-interruption:*|native-xz-*:candidate) original_root=rootfs.squashfs ;;
            esac
            record_archive_boot TLS "$phase" "$role" "$phase_source" "$original_root"
        fi
        run_boot "$phase" "$data" "$volume" "$phase_source"
        if [ "$admin_review_fixture:$phase" = 1:verify ]; then
            for record in \
                'PHANTOWD_RC0_ADMIN_REVIEW active=refused current=verified pending=retained credential_details=omitted' \
                'PHANTOWD_RC0_ADMIN_BOOT_GATE staged_after_grant=review start=refused publication=refused direct_publication=refused evidence=preserved' \
                'PHANTOWD_RC0_ADMIN_STAGE_RECOVERY wrong_revision=refused current=unchanged stage_inode=retained retry=verified collision=refused publication=verified https=authenticated'; do
                tr -d '\r' < "$log_prefix.verify.log" | grep -Fx "$record"
            done
        fi
        case "$mode:$phase" in
            management-interruption:verify|management-staged-interruption:verify|management-partial-interruption:verify|native-xz-interruption:verify|native-xz-fallback-interruption:verify|native-xz-staged-interruption:verify|native-xz-fallback-staged-interruption:verify|native-xz-partial-interruption:verify|native-xz-fallback-partial-interruption:verify)
                continue ;;
        esac
        expected="PHANTOWD_RC0_SUPERVISOR_READY phase=$phase https_login=true tls=local_provisioned policy=confirmed same_file=refused wrong_bytes=refused synthetic_state=true clean_stop=true"
        identities="PHANTOWD_RC0_SERVICE_IDENTITIES_READY phase=$phase original=true runtime_lock=verified release=verified"
        storage="PHANTOWD_RC0_BOOT_STORAGE_READY phase=$phase exact_bind=true registry_lock=verified release=verified"
        samba="PHANTOWD_RC0_SAMBA_STATE_READY phase=$phase original=true runtime_lock=verified release=verified"
        chap="PHANTOWD_RC0_ISCSI_CREDENTIALS phase=$phase opaque=true original=true lock_released=true"
        case "$seed_fixture" in
            1) seed_marker=PHANTOWD_RC0_SEED_CONTROL ;;
            *) seed_marker= ;;
        esac
        if [ -n "$seed_marker" ] && ! awk -v expected="$seed_marker phase=$phase verified=true" '
            { sub(/\r$/, "") }
            $0 == expected { verified++ }
            END { exit !(verified == 1) }
        ' "$log"; then
            echo "The $phase boot did not verify the RC0 seed lifecycle" >&2
            exit 1
        fi
        if ! awk -v ready="$expected" -v identities="$identities" -v storage="$storage" -v samba="$samba" -v chap="$chap" -v stopped="PHANTOWD_RC0_STATE_UNMOUNTED phase=$phase" '
            { sub(/\r$/, "") }
            $0 == ready { startup++ }
            $0 == identities { identity++ }
            $0 == storage { roster++ }
            $0 == samba { samba_state++ }
            $0 == chap { credential_state++ }
            $0 == stopped { unmount++ }
            END { exit !(startup == 1 && identity == 1 && roster == 1 && samba_state == 1 && credential_state == 1 && unmount == 1) }
        ' "$log" || ! grep -F 'reboot: Restarting system' "$log" >/dev/null ||
            grep -Eq 'PHANTOWD_RC0_SUPERVISOR_FAILED|Kernel panic' "$log"; then
            tail -n 25 "$log" >&2
            exit 1
        fi
        printf '%s\n' "$expected"
    done
    set -- "$log_prefix.seed.log" "$log_prefix.verify.log" "$log_prefix.rotated.log"
    case "$mode:$seed_fixture" in
        all:*|squashfs-persistence:*|native-xz-persistence:*) set -- --repeated-full-media-boot-resumption "$@" ;;
        management-interruption:*) set -- --interrupted "$@" ;;
        management-staged-interruption:*) set -- --pending-publication "$@" ;;
        management-partial-interruption:*) set -- --incomplete-publication "$@" ;;
        management-rollback:rollback) set -- --seed-rollback "$@" ;;
        native-xz-rollback:rollback) set -- --native-xz-seed-rollback "$@" ;;
        native-xz-rollback:*) set -- --native-xz-rollback "$@" ;;
        native-xz-interruption:*) set -- --native-xz-interruption "$@" ;;
        native-xz-fallback-interruption:*) set -- --native-xz-fallback-interruption "$@" ;;
        native-xz-staged-interruption:*) set -- --native-xz-staged-interruption "$@" ;;
        native-xz-fallback-staged-interruption:*) set -- --native-xz-fallback-staged-interruption "$@" ;;
        native-xz-partial-interruption:*) set -- --native-xz-partial-interruption "$@" ;;
        native-xz-fallback-partial-interruption:*) set -- --native-xz-fallback-partial-interruption "$@" ;;
    esac
    if ! sh "$support/qemu-rc0-check-tls-persistence.sh" "$@"; then
        echo 'RC0 management boots did not meet the TLS and boot lifecycle evidence requirements' >&2
        exit 1
    fi
}

check_native_fallback() {
    fallback_squashfs="$1/rootfs.squashfs"
    if [ ! -f "$fallback_squashfs" ] || [ -L "$fallback_squashfs" ] || [ ! -s "$fallback_squashfs" ] ||
        cmp -s -- "$images/rootfs.squashfs" "$fallback_squashfs"; then
        echo 'Rollback requires a different, regular native SquashFS fallback' >&2
        exit 1
    fi
    python3 -B "$support/build-rc0-squashfs.py" --check-native "$1/rootfs.ext2" "$fallback_squashfs"
    sha256sum -- "$fallback_squashfs" >> "$scratch/base.sha256"
}

run_management_rollback() {
    record_original_images "$archive_fallback"
    candidate_root=$image
    case "$mode" in
        native-xz-fallback-interruption|native-xz-fallback-staged-interruption|native-xz-fallback-partial-interruption|native-xz-fallback-password-interruption)
            fallback_root="$archive_fallback/rootfs.squashfs"
            check_native_fallback "$archive_fallback" ;;
        *)
            fallback_root="$scratch/fallback-root.ext2"
            image=$fallback_root
            prepare_image "$archive_fallback/rootfs.ext2"
            image=$candidate_root ;;
    esac
    case "$mode" in
        native-xz-password-interruption|native-xz-fallback-password-interruption) run_admin_password_interruption "$fallback_root" ;;
        *) run_tls_boots "$archive_fallback" "$fallback_root" ;;
    esac
}

run_squashfs_persistence() {
    packed="$scratch/rootfs.squashfs"
    mkdir "$scratch/pack"
    sha256sum -- "$persistence_kernel" "$image" >> "$scratch/base.sha256"
    python3 -B - "$support/build-rc0-squashfs.py" "$image" "$packed" "$scratch/pack" <<'PY'
from pathlib import Path
import runpy
import sys

module = runpy.run_path(sys.argv[1])
source, packed, scratch = map(Path, sys.argv[2:])
paths = module["pack_ext"](source, packed, "xz", "0", scratch)
print(f"PHANTOWD_RC0_SQUASHFS_FIXTURE codec=xz paths={paths} bytes={packed.stat().st_size} "
      f"sha256={module['sha256'](packed)}")
PY
    chmod a-w "$packed"
    sha256sum -- "$packed" >> "$scratch/base.sha256"
    image=$packed
    run_tls_boots
    sha256sum -c "$scratch/base.sha256"
    echo 'PHANTOWD_RC0_SQUASHFS_PERSISTENCE scope=qemu-armv5 roots=readonly boots=3 state=retained host_network=none'
}

if [ "$mode" = squashfs-persistence ]; then
    run_squashfs_persistence
    exit
fi

prepare_native_fixture() {
    fixture_disk="$scratch/fixture.ext2"
    mkdir -- "$scratch/fixture"
    install -m 0755 "$scratch/init" "$scratch/runner" "$scratch/fixture/"
    install -m 0600 "$scratch/password" "$scratch/fixture/"
    if [ -n "$initiator" ]; then
        install -m 0700 "$initiator" "$scratch/fixture/initiator"
    fi
    truncate -s 16M "$fixture_disk"
    mkfs.ext2 -F -q -d "$scratch/fixture" "$fixture_disk"
    image="$images/rootfs.squashfs"
    sha256sum -- "$image" "$fixture_disk" >> "$scratch/base.sha256"
}

case "$mode" in
    native-xz-rollback|native-xz-interruption|native-xz-fallback-interruption|native-xz-staged-interruption|native-xz-partial-interruption|native-xz-fallback-staged-interruption|native-xz-fallback-partial-interruption|native-xz-password-interruption|native-xz-fallback-password-interruption|native-xz-nfs-interruption|native-xz-fallback-nfs-interruption|native-xz-smb-interruption|native-xz-fallback-smb-interruption|native-xz-iscsi-interruption|native-xz-fallback-iscsi-interruption)
        python3 -B "$support/build-rc0-squashfs.py" --check-native "$images/rootfs.ext2" "$images/rootfs.squashfs"
        prepare_native_fixture
        case "$mode" in
            native-xz-nfs-interruption|native-xz-fallback-nfs-interruption|native-xz-iscsi-interruption|native-xz-fallback-iscsi-interruption) run_archive_rollback ;;
            native-xz-smb-interruption|native-xz-fallback-smb-interruption) run_smb_upgrade ;;
            *) run_management_rollback ;;
        esac
        sha256sum -c "$scratch/base.sha256"
        exit ;;
    native-xz-persistence)
        prepare_native_fixture
        run_tls_boots
        sha256sum -c "$scratch/base.sha256"
        echo 'PHANTOWD_RC0_NATIVE_XZ_PERSISTENCE scope=qemu-armv5 roots=readonly boots=3 state=retained host_network=none'
        exit ;;
    native-xz-mixed)
        prepare_native_fixture
        run_pair mixed
        sha256sum -c "$scratch/base.sha256"
        exit ;;
esac

if [ "$mode" != all ]; then
    case "$mode" in
        cooling-hold) run_cooling_hold ;;
        file-service-overlap)
            run_boot file-service-overlap "$data" "$volume"
            tr -d '\r' < "$log" | grep -Fx 'PHANTOWD_RC0_FILE_SERVICE_OVERLAP_READY smb=held nfs=held https=authenticated repair=retained scope=qemu-armv5'
            tr -d '\r' < "$log" | grep -Fx 'PHANTOWD_RC0_STATE_UNMOUNTED phase=file-service-overlap'
            run_boot file-service-overlap-reopen "$data" "$volume"
            tr -d '\r' < "$log" | grep -Fx 'PHANTOWD_RC0_FILE_SERVICE_REPAIRED_READY smb=admitted nfs=admitted revision=2 https=authenticated drained=verified scope=qemu-armv5'
            tr -d '\r' < "$log" | grep -Fx 'PHANTOWD_RC0_STATE_UNMOUNTED phase=file-service-overlap-reopen' ;;
        state-media) run_state_recovery state-media -N 128 -m 1 ;;
        state-media-read-only) run_state_recovery state-media-read-only ;;
        network-boot-review|network-publication-recovery|chap-rotation-review|maintenance-stop|boot-publication-recovery) run_state_recovery "$mode" ;;
        admin-console-recovery) run_admin_console_recovery ;;
        initial-recovery) run_initial_recovery ;;
        restore) run_restore ;;
        registry-publication) run_registry_publication ;;
        admin-stage-recovery) run_tls_boots ;;
        admin-password-interruption) run_admin_password_interruption ;;
        management-rollback|management-interruption|management-staged-interruption|management-partial-interruption) run_management_rollback ;;
        nfs-rollback|nfs-interruption|iscsi-rollback|iscsi-interruption) run_archive_rollback ;;
        nfs-lock-interruption) run_nfs_lock_interruption ;;
        smb-upgrade|smb-rollback|smb-interruption) run_smb_upgrade ;;
        smb-state-recovery) run_pair smb ;;
        *) run_pair "$mode" ;;
    esac
    sha256sum -c "$scratch/base.sha256"
    exit
fi

run_cooling_hold
run_state_recovery state-media -N 128 -m 1
run_state_recovery state-media-read-only
run_state_recovery network-boot-review
run_state_recovery network-publication-recovery
run_state_recovery chap-rotation-review
run_state_recovery maintenance-stop
run_state_recovery boot-publication-recovery
run_admin_console_recovery
run_tls_boots
tr -d '\r' < "$log_prefix.verify.log" |
    grep -Fx 'PHANTOWD_RC0_STATE_MEDIA before=space_available full=no_available_blocks restored=space_available https=authenticated' >/dev/null
tr -d '\r' < "$log_prefix.rotated.log" |
    grep -Fx 'PHANTOWD_RC0_CONSOLE_STATE_MEDIA stopped=observed full=reported restored=reported wrong_mount=unavailable absent=unavailable' >/dev/null
tr -d '\r' < "$log_prefix.rotated.log" |
    grep -Fx 'PHANTOWD_RC0_CONSOLE_TRIAL stopped=observed previous_boot=review pair=matched swapped=review missing_journal=review invalid_args=refused intent=retained absent_grant=refused unprivileged=refused' >/dev/null

tr -d '\r' < "$log_prefix.seed.log" |
    grep -Fx 'PHANTOWD_RC0_NFT_READY inet=verified json=1 table=removed scope=nicless-qemu' >/dev/null
tr -d '\r' < "$log_prefix.seed.log" |
    grep -Fx 'PHANTOWD_RC0_BOOT_HANDOFF wrong_mount=refused wrong_inode=refused wrong_policy=refused wrong_tls=refused' >/dev/null
tr -d '\r' < "$log_prefix.rotated.log" |
    grep -Fx 'PHANTOWD_RC0_INIT symlink=refused address_in_use=refused duplicate=refused immediate_stop=confirmed https=verified shutdown=confirmed' >/dev/null
tr -d '\r' < "$log_prefix.rotated.log" |
    grep -Fx 'PHANTOWD_RC0_STARTUP_DIAGNOSTIC stage=readiness reason=closed' >/dev/null
tr -d '\r' < "$log_prefix.rotated.log" |
    grep -Fx 'PHANTOWD_RC0_GRANT interrupted=refused self_confirmation=refused wrong_tls=refused duplicate=refused live_withdraw=refused withdraw=confirmed' >/dev/null
tr -d '\r' < "$log_prefix.rotated.log" |
    grep -Fx 'PHANTOWD_RC0_NFS_DRAIN management_only=refused https=preserved' >/dev/null
tr -d '\r' < "$log_prefix.rotated.log" |
    grep -Fx 'PHANTOWD_RC0_NETWORK_OBSERVATION_READY https=authenticated scope=local-kernel-network rules=observed' >/dev/null
tr -d '\r' < "$log_prefix.rotated.log" |
    grep -Fx 'PHANTOWD_RC0_NETWORK_REFRESH address=added-and-removed session=retained counts=restored' >/dev/null
tr -d '\r' < "$log_prefix.rotated.log" |
    grep -Fx 'PHANTOWD_RC0_CLOCK_OBSERVATION_READY https=authenticated uid=non-root clock=kernel-unsynchronized' >/dev/null
tr -d '\r' < "$log_prefix.rotated.log" |
    grep -Fx 'PHANTOWD_RC0_SOC_TEMPERATURE_ABSENT target=versatilepb status=not-applicable' >/dev/null
tr -d '\r' < "$log_prefix.seed.log" |
    grep -Fx 'PHANTOWD_RC0_INIT_REVIEW supervisor_exit=unsolicited listener=closed stop=refused start=refused withdraw=refused grant=retained' >/dev/null
for state in waiting-for-grant stopped ready review-required; do
    tr -d '\r' < "$log_prefix.rotated.log" |
        grep -Fx "PHANTOWD_RC0_INIT_STATUS state=$state" >/dev/null
done
tr -d '\r' < "$log_prefix.seed.log" |
    grep -Fx 'PHANTOWD_RC0_INIT_REVIEW_REASON reason=supervisor-unconfirmed' >/dev/null
for reason in boot-staging-unconfirmed boot-grant-unconfirmed control-directory-unconfirmed policy-confirmation-unavailable \
    tls-identity-unconfirmed iscsi-credentials-staging-unconfirmed samba-state-unconfirmed \
    storage-registry-unconfirmed storage-source-unconfirmed storage-target-unconfirmed; do
    tr -d '\r' < "$log_prefix.rotated.log" |
        grep -Fx "PHANTOWD_RC0_INIT_REVIEW_REASON reason=$reason" >/dev/null
done
tr -d '\r' < "$log_prefix.rotated.log" |
    grep -Fx 'PHANTOWD_RC0_STOPPED_STATE_REVIEW tls_changed=review tls_start=refused tls_staged=review chap_staged=review samba_staged=review evidence=retained restored=stopped' >/dev/null
tr -d '\r' < "$log_prefix.rotated.log" |
    grep -Fx 'PHANTOWD_RC0_STOPPED_STORAGE_REVIEW registry=review source=review source_start=refused target=review mounts=retained restored=stopped' >/dev/null
tr -d '\r' < "$log_prefix.rotated.log" |
    grep -Fx 'PHANTOWD_RC0_STORAGE_ACCESS_MODE writable_source=review startup=refused target=unused readonly_source=accepted service_mount=readonly drain=verified' >/dev/null
tr -d '\r' < "$log_prefix.rotated.log" |
    grep -Fx 'PHANTOWD_RC0_BOOT_POLICY_DRIFT phase=stopped status=review start=refused state_media=available update_trial=observed evidence=retained' >/dev/null
tr -d '\r' < "$log_prefix.rotated.log" |
    grep -Fx 'PHANTOWD_RC0_BOOT_POLICY_DRIFT phase=ready status=review https=authenticated evidence=retained' >/dev/null
tr -d '\r' < "$log_prefix.rotated.log" |
    grep -Fx 'PHANTOWD_RC0_CONTROL_MISSING status=review stop=refused start=refused withdraw=refused state_media=available https=authenticated' >/dev/null
for role in policy.json storage.json; do
    tr -d '\r' < "$log_prefix.rotated.log" |
        grep -Fx "PHANTOWD_RC0_STATE_INSPECTION missing=$role start=refused state_media=available update_trial=observed evidence=retained" >/dev/null
done
tr -d '\r' < "$log_prefix.rotated.log" |
    grep -Fx 'PHANTOWD_RC0_INIT_STATUS unprivileged=refused' >/dev/null
tr -d '\r' < "$log_prefix.seed.log" |
    grep -Fx 'PHANTOWD_RC0_SAMBA_STATE_REFUSAL duplicate=refused interrupted=refused mount_alias=refused' >/dev/null
tr -d '\r' < "$log_prefix.seed.log" |
    grep -Fx 'PHANTOWD_RC0_STATE_PROVISION input_refusal=clean concurrent=refused orphan_stage=retained state=published replay=refused roles=admin,policy,tls' >/dev/null
tr -d '\r' < "$log_prefix.seed.log" |
    grep -Fx 'PHANTOWD_RC0_ISCSI_PROVISION policy=confirmed mismatch=refused reuse=refused interrupted=retained pending=retained published=true replay=refused' >/dev/null
tr -d '\r' < "$log_prefix.rotated.log" |
    grep -Fx 'PHANTOWD_RC0_STATE_PUBLICATION absent=refused symlink=refused staging=refused credentials_pending=refused stale_policy=refused independent_tls=verified storage_hash=verified grant=published' >/dev/null
run_initial_recovery
run_restore
run_registry_publication
run_pair nfs
run_pair nfs-storage-loss
run_pair smb
run_pair smb-loss
run_pair smb-storage-loss
run_pair smb-storage-read-only
if [ -n "$initiator" ]; then
    run_pair iscsi
    run_pair iscsi-loss
    run_pair iscsi-storage-loss
    run_pair mixed
    run_pair mixed-samba-disable
    run_pair mixed-cooling-loss
    run_pair mixed-storage-read-only
    run_pair mixed-disk-detach
fi
sha256sum -c "$scratch/base.sha256"
