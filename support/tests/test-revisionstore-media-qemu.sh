#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors
set -eu
base=${1:?base artifacts required}
output=${2:?existing output required}
source=${3:?repository required}
profile=${4:-policy}
fallback=${5:-}
review_api=${PHANTOWD_UPDATE_TRIAL_REVIEW_API:-}
native_xz=${PHANTOWD_RC0_TRIAL_NATIVE_XZ:-0}
fallback_xz=${PHANTOWD_RC0_TRIAL_FALLBACK_XZ:-0}
[ "$#" -le 5 ] || exit 1
if [ "$#" -eq 5 ] && { [ "$profile" != trial ] || [ -z "$fallback" ]; }; then
    echo 'A separate fallback archive requires the trial profile' >&2
    exit 1
fi
case "$native_xz:$profile:$fallback" in
    0:*|1:trial:?*) ;;
    *) echo 'The native XZ trial requires a separate fallback archive' >&2; exit 1 ;;
esac
case "$fallback_xz:$native_xz" in
    0:*|1:1) ;;
    *) echo 'A native XZ fallback requires a native XZ candidate' >&2; exit 1 ;;
esac
compile_timeout=30
case "$profile" in
    policy) package=revisionstore; marker=phantowd_revisionstore_media_fixture; image_size=128M ;;
    trial) package=updatetrial; marker=phantowd_update_trial_media; image_size=176M ;;
    network) package=networkpolicy; marker=phantowd_network_trial_media; image_size=160M; compile_timeout=60 ;;
    *) exit 1 ;;
esac
review_mode=
if [ -n "$review_api" ]; then
    case "$review_api" in /*) ;; *) exit 1 ;; esac
    case "$review_api" in *[!a-zA-Z0-9_./:-]*) exit 1 ;; esac
    if [ "$profile" != trial ] || [ ! -f "$review_api" ] || [ -L "$review_api" ] || [ ! -s "$review_api" ]; then
        echo 'The update-trial review binary requires trial mode and a regular file' >&2
        exit 1
    fi
    review_mode=phantowd_update_trial_review_cli=1
fi
tmpdir=${TMPDIR:-/tmp}
case "$base:$output:$source:$tmpdir" in *[!a-zA-Z0-9_./:-]*) exit 1 ;; esac
case "$base:$output:$source:$tmpdir" in /*:/*:/*:/*) ;; *) exit 1 ;; esac
awk -v target="$tmpdir" '$3 == "tmpfs" && (target == $2 || index(target, $2 "/") == 1) { found = 1 } END { exit !found }' /proc/mounts
verify_base() {
    local archive=$1 name
    shift
    [ -f "$archive/SHA256SUMS" ] && [ ! -L "$archive/SHA256SUMS" ] || return 1
    for name in zImage versatile-pb.dtb rootfs.ext2 "$@"; do
        [ -f "$archive/$name" ] && [ -s "$archive/$name" ] && [ ! -L "$archive/$name" ] || return 1
        awk -v input="$name" '$2 == input { count++ } END { exit count != 1 }' "$archive/SHA256SUMS" || return 1
    done
    (cd "$archive" && sha256sum --strict -c SHA256SUMS)
}
boot_set_digest() {
    local checksums
    checksums=$(cd "$1" && sha256sum zImage versatile-pb.dtb "${2:-rootfs.ext2}") || return 1
    printf '%s\n' "$checksums" | sha256sum | cut -d ' ' -f 1
}
verify_trial_image() {
    if [ "$2" = rootfs.squashfs ]; then
        verify_base "$1" rootfs.squashfs
    else
        verify_base "$1"
    fi
}
candidate_root_name=rootfs.ext2
[ "$native_xz" = 0 ] || candidate_root_name=rootfs.squashfs
fallback_root_name=rootfs.ext2
[ "$fallback_xz" = 0 ] || fallback_root_name=rootfs.squashfs
verify_trial_image "$base" "$candidate_root_name"
base_hash=$(sha256sum "$base/rootfs.ext2" | cut -d ' ' -f 1)
image_binding=
base_boot_set=
fallback_boot_set=
if [ -n "$fallback" ]; then
    case "$fallback" in /*) ;; *) exit 1 ;; esac
    case "$fallback" in *[!a-zA-Z0-9_./:-]*) exit 1 ;; esac
    verify_trial_image "$fallback" "$fallback_root_name"
    fallback_hash=$(sha256sum "$fallback/rootfs.ext2" | cut -d ' ' -f 1)
    if [ "$base_hash" = "$fallback_hash" ]; then
        echo 'A separate fallback archive must have a different root filesystem' >&2
        exit 1
    fi
    if [ "$fallback_xz" = 1 ] && cmp -s -- "$base/$candidate_root_name" "$fallback/$fallback_root_name"; then
        echo 'A native XZ fallback must differ from the native candidate root' >&2
        exit 1
    fi
    base_boot_set=$(boot_set_digest "$base" "$candidate_root_name")
    fallback_boot_set=$(boot_set_digest "$fallback" "$fallback_root_name")
    image_binding="phantowd_update_trial_images=$base_boot_set:$fallback_boot_set"
    printf 'RC0 trial boot sets candidate_sha256=%s fallback_sha256=%s\n' "$base_boot_set" "$fallback_boot_set"
fi
scratch=$(mktemp -d "$tmpdir/phantowd-revisionstore-media.XXXXXX")
worker=
cleanup() {
    if [ -n "$worker" ]; then
        kill -KILL "$worker" 2>/dev/null || true
        wait "$worker" 2>/dev/null || true
    fi
    rm -rf -- "$scratch"
}
trap cleanup EXIT
trap 'exit 1' INT TERM
go="$output/host/bin/go"
export GOPROXY=off GOTOOLCHAIN=local GOFLAGS='-mod=vendor -buildvcs=false'
export GOCACHE="$scratch/go-cache" GOPATH="$scratch/go-path"
(cd "$source/src/phantowd-api" && CGO_ENABLED=0 GOOS=linux GOARCH=arm GOARM=5 \
    timeout --signal=TERM --kill-after=1 "$compile_timeout" "$go" test -tags=qemu -c -trimpath -o "$scratch/tests" "./internal/$package")
debugfs="$output/host/sbin/debugfs"
insert_fixture_file() {
    local input=$1 name=$2 root=$3 metadata
    [ -f "$input" ] && [ ! -L "$input" ] || return 1
    "$debugfs" -w -R "write $input $name" "$root" >/dev/null 2>&1
    "$debugfs" -w -R "set_inode_field $name mode 0100555" "$root" >/dev/null 2>&1
    "$debugfs" -w -R "set_inode_field $name uid 0" "$root" >/dev/null 2>&1
    "$debugfs" -w -R "set_inode_field $name gid 0" "$root" >/dev/null 2>&1
    "$debugfs" -R "dump $name $scratch/readback" "$root" >/dev/null 2>&1
    cmp "$input" "$scratch/readback"
    metadata=$("$debugfs" -R "stat $name" "$root" 2>/dev/null)
    printf '%s\n' "$metadata" | grep -Eq '^Inode: [0-9]+ +Type: regular +Mode: +0555 +'
    printf '%s\n' "$metadata" | grep -Eq '^User: +0 +Group: +0 +'
    rm "$scratch/readback"
}
prepare_fixture_files() {
    local root=$1 directory=$2 digest=$3
    insert_fixture_file "$scratch/tests" "$directory/phantowd-revisionstore-media-tests" "$root"
    insert_fixture_file "$source/support/tests/revisionstore-media-init.sh" "$directory/phantowd-revisionstore-media-init" "$root"
    if [ -n "$review_api" ]; then
        insert_fixture_file "$review_api" "$directory/phantowd-revisionstore-media-api" "$root"
    fi
    if [ -n "$image_binding" ]; then
        printf '%s\n' "$digest" > "$scratch/source-boot-set-sha256"
        insert_fixture_file "$scratch/source-boot-set-sha256" "$directory/phantowd-revisionstore-media-boot-set-sha256" "$root"
    fi
}
prepare_fixture_root() {
    local archive=$1 root=$2 digest=$3
    cp --sparse=always "$archive/rootfs.ext2" "$root"
    [ "$(wc -c < "$root")" -le 134217728 ] || return 1
    truncate -s "$image_size" "$root"
    "$output/host/sbin/resize2fs" -f "$root" >/dev/null 2>&1
    prepare_fixture_files "$root" /usr/sbin "$digest"
}
prepare_fixture_disk() {
    local disk=$1 digest=$2
    truncate -s 48M "$disk"
    "$output/host/sbin/mke2fs" -q -F -t ext2 -m 0 "$disk"
    prepare_fixture_files "$disk" "" "$digest"
}
if [ "$native_xz" = 1 ]; then
    candidate_root="$base/$candidate_root_name"
    fallback_base=$fallback
    fallback_root="$fallback/$fallback_root_name"
    prepare_fixture_disk "$scratch/candidate-fixture.ext2" "$base_boot_set"
    prepare_fixture_disk "$scratch/fallback-fixture.ext2" "$fallback_boot_set"
else
    candidate_root="$scratch/rootfs.ext2"
    prepare_fixture_root "$base" "$candidate_root" "$base_boot_set"
    fallback_base=$base
    fallback_root=$candidate_root
    if [ -n "$fallback" ]; then
        fallback_base=$fallback
        fallback_root="$scratch/fallback.ext2"
        prepare_fixture_root "$fallback" "$fallback_root" "$fallback_boot_set"
    fi
fi
truncate -s 32M "$scratch/media.ext4"
"$output/host/sbin/mke2fs" -q -F -t ext4 -m 0 -E lazy_itable_init=0,lazy_journal_init=0 "$scratch/media.ext4"
export TMPDIR="$scratch"
run_guest() {
    local media=$1 phase=$2 archive=$3 root=$4
    local args drive fixture fstype role
    shift 4
    args="console=ttyAMA0 root=/dev/sda rootwait ro panic=-1 $marker=1 $phase $image_binding $review_mode"
    drive="file=$root,format=raw,if=scsi,snapshot=on"
    if [ "$native_xz" = 1 ]; then
        fstype=${fallback_root_name#rootfs.}
        role=fallback
        if [ "$root" = "$candidate_root" ]; then
            fstype=squashfs
            role=candidate
        fi
        drive="file=$root,format=raw,if=scsi,readonly=on"
        fixture="file=$scratch/$role-fixture.ext2,format=raw,if=scsi,readonly=on"
        args="$args rootfstype=$fstype init=/bin/sh -- -c \"mount -t ext2 -o ro,nosuid,nodev /dev/sdc /media && exec /media/phantowd-revisionstore-media-init\""
    else
        args="$args init=/usr/sbin/phantowd-revisionstore-media-init"
    fi
    set -- "$@" qemu-system-arm -M versatilepb -cpu arm926 -m 256M \
        -object rng-random,id=media-rng,filename=/dev/urandom -device virtio-rng-pci,rng=media-rng \
        -kernel "$archive/zImage" -dtb "$archive/versatile-pb.dtb" \
        -append "$args" -drive "$drive" \
        -drive "$media" -display none -serial stdio -monitor none -nic none -no-reboot
    if [ "$native_xz" = 1 ]; then
        set -- "$@" -drive "$fixture"
    fi
    case "$phase" in
    phantowd_network_trial_phase=prepare)
        # Both Ethernet ports terminate in a guest-only QEMU hub.
        set -- "$@" -netdev hubport,id=trial,hubid=0 \
            -device rtl8139,netdev=trial,mac=52:54:00:12:34:01,romfile= \
            -netdev hubport,id=trial-peer,hubid=0 \
            -device rtl8139,netdev=trial-peer,mac=52:54:00:12:34:02,romfile= ;;
    phantowd_network_trial_phase=recover)
        # Enumerate the peer first so the approved MAC gets another ifindex.
        set -- "$@" -netdev hubport,id=trial-peer,hubid=0 \
            -device rtl8139,netdev=trial-peer,mac=52:54:00:12:34:02,romfile= \
            -netdev hubport,id=trial,hubid=0 \
            -device rtl8139,netdev=trial,mac=52:54:00:12:34:01,romfile= ;;
    esac
    exec "$@"
}
verify_log="$source/support/tests/verify-revisionstore-media-log.awk"
status=0
if [ "$profile" = network ]; then
    for phase in prepare recover; do
        status=0
        (run_guest "file=$scratch/media.ext4,format=raw,if=scsi,cache=writethrough" \
            "phantowd_network_trial_phase=$phase" "$base" "$candidate_root" timeout --signal=TERM --kill-after=2 60) \
            >"$scratch/$phase.log" 2>&1 || status=$?
        cat "$scratch/$phase.log"
        [ "$status" -eq 0 ] || exit 1
        awk -v profile="network-$phase" -f "$verify_log" "$scratch/$phase.log"
    done
    verify_base "$base"
else
    (run_guest "file=$scratch/media.ext4,format=raw,if=scsi,snapshot=on" "" "$base" "$candidate_root" timeout --signal=TERM --kill-after=2 60) \
        >"$scratch/guest.log" 2>&1 || status=$?
    cat "$scratch/guest.log"
    [ "$status" -eq 0 ] || exit 1
    awk -v profile="$profile" -f "$verify_log" "$scratch/guest.log"
fi

if [ "$profile" = trial ]; then
    retained="$scratch/retained.ext4"
    truncate -s 32M "$retained"
    "$output/host/sbin/mke2fs" -q -F -t ext4 -m 0 -E lazy_itable_init=0,lazy_journal_init=0 "$retained"
    media="file=$retained,format=raw,if=scsi,cache=writethrough"
    seed_log="$scratch/seed.log"
    run_guest "$media" "phantowd_update_trial_reboot=seed" "$base" "$candidate_root" >"$seed_log" 2>&1 &
    worker=$!
    seed_boundary='PHANTOWD_UPDATE_TRIAL_BOOT_SEED persisted=boot-observed reset=awaited'
    deadline=$((SECONDS + 60))
    until grep -Fq -- "$seed_boundary" "$seed_log"; do
        if ! kill -0 "$worker" 2>/dev/null || (( SECONDS >= deadline )); then
            cat "$seed_log"
            echo 'guest did not reach the persisted update trial reset point' >&2
            exit 1
        fi
        sleep 0.2
    done
    kill -KILL "$worker"
    status=0
    wait "$worker" 2>/dev/null || status=$?
    worker=
    cat "$seed_log"
    [ "$status" -eq 137 ]
    awk -v profile=trial-boot-seed -f "$verify_log" "$seed_log"
    echo 'PHANTOWD_UPDATE_TRIAL_GUEST_RESET kill=SIGKILL same_ext4=true'

    reopen_log="$scratch/reopen.log"
    status=0
    (run_guest "$media" "phantowd_update_trial_reboot=reopen" "$fallback_base" "$fallback_root" timeout --signal=TERM --kill-after=2 60) \
        >"$reopen_log" 2>&1 || status=$?
    cat "$reopen_log"
    [ "$status" -eq 0 ]
    awk -v profile=trial-boot-reopen -f "$verify_log" "$reopen_log"

    retained_sha256=$(sha256sum "$retained")
    audit_log="$scratch/audit.log"
    status=0
    (run_guest "file=$retained,format=raw,if=scsi,readonly=on" "phantowd_update_trial_reboot=audit" \
        "$fallback_base" "$fallback_root" timeout --signal=TERM --kill-after=2 60) \
        >"$audit_log" 2>&1 || status=$?
    cat "$audit_log"
    [ "$status" -eq 0 ]
    awk -v profile=trial-boot-audit -f "$verify_log" "$audit_log"
    [ "$(sha256sum "$retained")" = "$retained_sha256" ]
fi

[ "$(sha256sum "$base/rootfs.ext2" | cut -d ' ' -f 1)" = "$base_hash" ]
if [ -n "$fallback" ]; then
    [ "$(boot_set_digest "$base" "$candidate_root_name")" = "$base_boot_set" ]
    [ "$(boot_set_digest "$fallback" "$fallback_root_name")" = "$fallback_boot_set" ]
    verify_trial_image "$base" "$candidate_root_name"
    verify_trial_image "$fallback" "$fallback_root_name"
fi
echo 'PHANTOWD_REVISIONSTORE_MEDIA_COMPLETE base_unchanged=true authority=false scope=qemu-only'
