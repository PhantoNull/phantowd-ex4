#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors
set -eu
base=${1:?base artifacts required}
output=${2:?existing output required}
source=${3:?repository required}
profile=${4:-policy}
[ "$#" -le 4 ] || exit 1
case "$profile" in
    policy) package=revisionstore; marker=phantowd_revisionstore_media_fixture; image_size=128M ;;
    trial) package=updatetrial; marker=phantowd_update_trial_media; image_size=176M ;;
    *) exit 1 ;;
esac
tmpdir=${TMPDIR:-/tmp}
case "$base:$output:$source:$tmpdir" in *[!a-zA-Z0-9_./:-]*) exit 1 ;; esac
case "$base:$output:$source:$tmpdir" in /*:/*:/*:/*) ;; *) exit 1 ;; esac
awk -v target="$tmpdir" '$3 == "tmpfs" && (target == $2 || index(target, $2 "/") == 1) { found = 1 } END { exit !found }' /proc/mounts
(cd "$base" && sha256sum -c SHA256SUMS)
base_hash=$(sha256sum "$base/rootfs.ext2" | cut -d ' ' -f 1)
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
    timeout --signal=TERM --kill-after=1 30 "$go" test -tags=qemu -c -trimpath -o "$scratch/tests" "./internal/$package")
cp "$base/rootfs.ext2" "$scratch/rootfs.ext2"
[ "$(wc -c < "$scratch/rootfs.ext2")" -le 134217728 ] || exit 1
truncate -s "$image_size" "$scratch/rootfs.ext2"
"$output/host/sbin/resize2fs" -f "$scratch/rootfs.ext2" >/dev/null 2>&1
debugfs="$output/host/sbin/debugfs"
for pair in "$scratch/tests /usr/sbin/phantowd-revisionstore-media-tests" \
    "$source/support/tests/revisionstore-media-init.sh /usr/sbin/phantowd-revisionstore-media-init"; do
    input=${pair%% *}; name=${pair#* }
    [ -f "$input" ] && [ ! -L "$input" ] || exit 1
    "$debugfs" -w -R "write $input $name" "$scratch/rootfs.ext2" >/dev/null 2>&1
    "$debugfs" -w -R "set_inode_field $name mode 0100555" "$scratch/rootfs.ext2" >/dev/null 2>&1
    "$debugfs" -w -R "set_inode_field $name uid 0" "$scratch/rootfs.ext2" >/dev/null 2>&1
    "$debugfs" -w -R "set_inode_field $name gid 0" "$scratch/rootfs.ext2" >/dev/null 2>&1
    "$debugfs" -R "dump $name $scratch/readback" "$scratch/rootfs.ext2" >/dev/null 2>&1
    cmp "$input" "$scratch/readback"
    metadata=$("$debugfs" -R "stat $name" "$scratch/rootfs.ext2" 2>/dev/null)
    printf '%s\n' "$metadata" | grep -Eq '^Inode: [0-9]+ +Type: regular +Mode: +0555 +'
    printf '%s\n' "$metadata" | grep -Eq '^User: +0 +Group: +0 +'
    rm "$scratch/readback"
done
truncate -s 32M "$scratch/media.ext4"
"$output/host/sbin/mke2fs" -q -F -t ext4 -m 0 -E lazy_itable_init=0,lazy_journal_init=0 "$scratch/media.ext4"
export TMPDIR="$scratch"
run_guest() {
    local media=$1 phase=$2
    shift 2
    exec "$@" qemu-system-arm -M versatilepb -cpu arm926 -m 256M \
        -object rng-random,id=media-rng,filename=/dev/urandom -device virtio-rng-pci,rng=media-rng \
        -kernel "$base/zImage" -dtb "$base/versatile-pb.dtb" \
        -append "console=ttyAMA0 root=/dev/sda rootwait ro panic=-1 $marker=1 $phase init=/usr/sbin/phantowd-revisionstore-media-init" \
        -drive "file=$scratch/rootfs.ext2,format=raw,if=scsi,snapshot=on" \
        -drive "$media" -display none -serial stdio -monitor none -nic none -no-reboot
}
verify_log="$source/support/tests/verify-revisionstore-media-log.awk"
status=0
(run_guest "file=$scratch/media.ext4,format=raw,if=scsi,snapshot=on" "" timeout --signal=TERM --kill-after=2 60) \
    >"$scratch/guest.log" 2>&1 || status=$?
cat "$scratch/guest.log"
[ "$status" -eq 0 ] || exit 1
awk -v profile="$profile" -f "$verify_log" "$scratch/guest.log"

if [ "$profile" = trial ]; then
    retained="$scratch/retained.ext4"
    truncate -s 32M "$retained"
    "$output/host/sbin/mke2fs" -q -F -t ext4 -m 0 -E lazy_itable_init=0,lazy_journal_init=0 "$retained"
    media="file=$retained,format=raw,if=scsi,cache=writethrough"
    seed_log="$scratch/seed.log"
    run_guest "$media" "phantowd_update_trial_reboot=seed" >"$seed_log" 2>&1 &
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
    (run_guest "$media" "phantowd_update_trial_reboot=reopen" timeout --signal=TERM --kill-after=2 60) \
        >"$reopen_log" 2>&1 || status=$?
    cat "$reopen_log"
    [ "$status" -eq 0 ]
    awk -v profile=trial-boot-reopen -f "$verify_log" "$reopen_log"
fi

[ "$(sha256sum "$base/rootfs.ext2" | cut -d ' ' -f 1)" = "$base_hash" ]
echo 'PHANTOWD_REVISIONSTORE_MEDIA_COMPLETE base_unchanged=true authority=false scope=qemu-only'
