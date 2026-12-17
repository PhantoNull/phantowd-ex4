#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors
# Exercise restart and replacement on three private virtual RAID1 member files.
set -eu

[ "$#" -eq 2 ] || { echo 'Usage: qemu-md-reboot.sh IMAGES_DIR NEW_LOG_DIRECTORY' >&2; exit 2; }
images=$(realpath -- "$1")
logs=$(realpath -s -- "$2")
qemu=${QEMU_SYSTEM_ARM:-qemu-system-arm}
support=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
tmpdir=${TMPDIR:-/tmp}
case "$images:$logs:$tmpdir:$support" in
    *[!a-zA-Z0-9_./:-]*) echo 'Use paths without spaces or QEMU drive separators' >&2; exit 2 ;;
esac
for file in zImage versatile-pb.dtb rootfs.ext2; do
    [ -f "$images/$file" ] && [ ! -L "$images/$file" ]
done
mkdir -- "$logs"
scratch=$(mktemp -d "$tmpdir/phantowd-md-reboot.XXXXXXXX")
pid=
cleanup() {
    if [ -n "$pid" ]; then
        kill "$pid" 2>/dev/null || true
        wait "$pid" 2>/dev/null || true
    fi
    find "$scratch" -xdev -depth -delete
}
trap cleanup EXIT
trap 'exit 1' INT TERM
(
    cd "$images"
    sha256sum zImage versatile-pb.dtb rootfs.ext2
) > "$logs/base.sha256"
root=$scratch/fixture-root.ext2
guest_init=/usr/lib/phantowd/qemu-md-reboot-init.sh
cp -- "$images/rootfs.ext2" "$root"
debugfs -w -R "write $support/fixtures/md-reboot-init.sh $guest_init" "$root" >/dev/null
debugfs -w -R "set_inode_field $guest_init mode 0100755" "$root"
debugfs -R "cat $guest_init" "$root" > "$scratch/embedded-init"
cmp -- "$support/fixtures/md-reboot-init.sh" "$scratch/embedded-init"
truncate -s 64M "$scratch/survivor.raw" "$scratch/original.raw" "$scratch/replacement.raw"

boot() {
    phase=$1
    marker=$2
    shift 2
    log=$logs/$phase.log
    "$qemu" -M versatilepb -cpu arm926 -m 256M \
        -kernel "$images/zImage" -dtb "$images/versatile-pb.dtb" \
        -drive "file=$root,format=raw,if=none,id=root,readonly=on" \
        -device lsi53c895a,id=scsi \
        -device "scsi-hd,bus=scsi.0,scsi-id=0,drive=root,wwn=0x500f000000000220" \
        -object rng-random,id=rng0,filename=/dev/urandom \
        -device virtio-rng-pci,rng=rng0 \
        "$@" -append "rootwait root=/dev/sda ro console=ttyAMA0,115200 init=$guest_init phantowd.md-reboot=$phase" \
        -display none -serial stdio -monitor none -no-reboot -nic none > "$log" 2>&1 &
    pid=$!
    elapsed=0
    while kill -0 "$pid" 2>/dev/null && [ "$elapsed" -lt 120 ]; do
        if grep -Eq 'PHANTOWD_MD_REBOOT_ERROR|Kernel panic' "$log"; then
            break
        fi
        if [ "$phase" = degraded ] && grep -F "$marker" "$log" >/dev/null; then
            kill -KILL "$pid"
            break
        fi
        elapsed=$((elapsed + 1))
        sleep 1
    done
    if [ "$elapsed" -ge 120 ] || grep -Eq 'PHANTOWD_MD_REBOOT_ERROR|Kernel panic' "$log"; then
        tail -n 25 "$log" >&2
        return 1
    fi
    status=0
    wait "$pid" || status=$?
    pid=
    if [ "$(tr -d '\r' < "$log" | grep -Fxc "$marker")" != 1 ]; then
        tail -n 25 "$log" >&2
        return 1
    fi
    if [ "$phase" = degraded ]; then
        [ "$status" -eq 137 ]
        if grep -F 'reboot: Restarting system' "$log" >/dev/null; then
            return 1
        fi
    else
        [ "$status" -eq 0 ]
        grep -F 'reboot: Restarting system' "$log" >/dev/null
    fi
    printf '%s exit=%s\n' "$phase" "$status"
}

boot seed 'PHANTOWD_MD_REBOOT_SEED raid1=healthy seed=durable stopped=true' \
    -drive "file=$scratch/survivor.raw,format=raw,if=none,id=survivor,cache=writeback" \
    -device "scsi-hd,bus=scsi.0,scsi-id=1,drive=survivor,wwn=0x500f000000000221" \
    -drive "file=$scratch/original.raw,format=raw,if=none,id=original,cache=writeback" \
    -device "scsi-hd,bus=scsi.0,scsi-id=2,drive=original,wwn=0x500f000000000222"
sha256sum "$scratch/original.raw" > "$scratch/original.sha256"
boot degraded 'PHANTOWD_MD_REBOOT_CUT_READY raid1=degraded survivor=original checkpoint=synced ext4=mounted' \
    -drive "file=$scratch/survivor.raw,format=raw,if=none,id=survivor,cache=writeback" \
    -device "scsi-hd,bus=scsi.0,scsi-id=1,drive=survivor,wwn=0x500f000000000221"
boot rebuild 'PHANTOWD_MD_REBOOT_REBUILD checkpoints=verified replacement=in_sync stopped=true' \
    -drive "file=$scratch/survivor.raw,format=raw,if=none,id=survivor,cache=writeback" \
    -device "scsi-hd,bus=scsi.0,scsi-id=1,drive=survivor,wwn=0x500f000000000221" \
    -drive "file=$scratch/replacement.raw,format=raw,if=none,id=replacement,cache=writeback" \
    -device "scsi-hd,bus=scsi.0,scsi-id=2,drive=replacement,wwn=0x500f000000000223"
test "$(grep -Fc 'EXT4-fs (md0): recovery complete' "$logs/rebuild.log")" = 1
sha256sum "$scratch/replacement.raw" > "$scratch/replacement.sha256"
# mdadm opens members for metadata even when assembling the array read-only.
# Compare the entire guest-visible copy so the test detects any such writes.
cp --sparse=always -- "$scratch/replacement.raw" "$scratch/replacement-check.raw"
boot replacement 'PHANTOWD_MD_REBOOT_REPLACEMENT member=reconstructed checkpoints=verified array_uuid=retained filesystem_uuid=retained read_only=true stopped=true' \
    -drive "file=$scratch/replacement-check.raw,format=raw,if=none,id=replacement,cache=writeback" \
    -device "scsi-hd,bus=scsi.0,scsi-id=1,drive=replacement,wwn=0x500f000000000223"
cmp -- "$scratch/replacement.raw" "$scratch/replacement-check.raw"
sha256sum -c "$scratch/original.sha256" "$scratch/replacement.sha256"
(cd "$images" && sha256sum -c "$logs/base.sha256")
echo 'PHANTOWD_MD_REBOOT_VERIFIED boots=4 abrupt_stop=verified journal=replayed replacement=verified source_unchanged=true scope=disposable-qemu-only'
