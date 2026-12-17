#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors
set -efu

phase=initialization
step=prerequisites
trap 'printf "PHANTOWD_MD_REBOOT_ERROR phase=%s step=%s\n" "$phase" "$step"; exec /sbin/reboot -f' EXIT
[ "$$" -eq 1 ]
[ "$(uname -m)" = armv5tejl ]
mount -t proc proc /proc
mount -t sysfs sysfs /sys
[ "$(tr -d '\000' < /sys/firmware/devicetree/base/model)" = 'ARM Versatile PB' ]
grep -q ' /dev devtmpfs ' /proc/mounts
mount -t tmpfs -o mode=0755,nosuid,nodev,size=1m tmpfs /run
/sbin/mdev -s
phase=$(tr ' ' '\n' < /proc/cmdline | sed -n 's/^phantowd.md-reboot=//p')
array=/dev/md0
array_sys=/sys/class/block/md0
array_uuid=379ee980:92e6380a:d9ad02d3:54c1c429
fs_uuid=623d803b-fb6b-4a58-b723-08bc7a510939
volume=/run/raid
mkdir "$volume"
[ ! -e "$array_sys" ]
[ -b /dev/sda ]
[ "$(cat /sys/class/block/sda/ro)" = 1 ]

require_disk() {
    [ -b "/dev/$1" ]
    [ "$(cat "/sys/class/block/$1/device/wwid")" = "naa.$2" ]
    [ "$(cat "/sys/class/block/$1/size")" = 131072 ]
    [ "$(cat "/sys/class/block/$1/ro")" = "$3" ]
}

check_array() {
    [ "$(cat "$array_sys/md/level")" = raid1 ]
    [ "$(cat "$array_sys/md/metadata_version")" = 1.2 ]
    [ "$(cat "$array_sys/md/raid_disks")" = 2 ]
    [ "$(cat "$array_sys/md/degraded")" = "$1" ]
    [ "$(tr -d ':-' < "$array_sys/md/uuid")" = "$(printf '%s' "$array_uuid" | tr -d ':')" ]
    blkid "$array" | grep -F " UUID=\"$fs_uuid\"" >/dev/null
}

wait_for_mirror() {
    remaining=40
    until [ "$(cat "$array_sys/md/degraded")" = 0 ] &&
        [ "$(cat "$array_sys/md/sync_action")" = idle ]; do
        [ "$remaining" -gt 0 ] || return 1
        remaining=$((remaining - 1))
        sleep 1
    done
}

check_checkpoints() {
    printf 'first boot checkpoint\n' | cmp -s - "$volume/seed"
    printf 'degraded boot checkpoint\n' | cmp -s - "$volume/degraded"
}

stop_array() {
    umount "$volume"
    mdadm --stop "$array"
    [ ! -e "$array_sys/md/array_state" ]
}

step=media
case "$phase" in
    seed)
        require_disk sdb 500f000000000221 0
        require_disk sdc 500f000000000222 0
        step=create
        mdadm --create "$array" --metadata=1.2 --level=1 --raid-devices=2 \
            --uuid="$array_uuid" --bitmap=none --run /dev/sdb /dev/sdc
        wait_for_mirror
        step=format
        mkfs.ext4 -q -F -U "$fs_uuid" "$array"
        step=seed
        check_array 0
        mount -t ext4 -o nosuid,nodev,noexec "$array" "$volume"
        printf 'first boot checkpoint\n' > "$volume/seed"
        sync
        step=stop
        stop_array
        echo 'PHANTOWD_MD_REBOOT_SEED raid1=healthy seed=durable stopped=true'
        ;;
    degraded)
        require_disk sdb 500f000000000221 0
        [ ! -e /sys/class/block/sdc ]
        step=degraded
        mdadm --assemble "$array" --uuid="$array_uuid" --run /dev/sdb
        check_array 1
        mount -t ext4 -o nosuid,nodev,noexec "$array" "$volume"
        printf 'first boot checkpoint\n' | cmp -s - "$volume/seed"
        printf 'degraded boot checkpoint\n' > "$volume/degraded"
        sync
        echo 'PHANTOWD_MD_REBOOT_CUT_READY raid1=degraded survivor=original checkpoint=synced ext4=mounted'
        while :; do sleep 1; done
        ;;
    rebuild)
        require_disk sdb 500f000000000221 0
        require_disk sdc 500f000000000223 0
        step=reopen
        mdadm --assemble "$array" --uuid="$array_uuid" --run /dev/sdb
        check_array 1
        mount -t ext4 -o nosuid,nodev,noexec "$array" "$volume"
        check_checkpoints
        step=rebuild
        mdadm --add "$array" /dev/sdc
        wait_for_mirror
        check_array 0
        [ "$(cat "$array_sys/md/dev-sdc/state")" = in_sync ]
        check_checkpoints
        step=stop
        stop_array
        echo 'PHANTOWD_MD_REBOOT_REBUILD checkpoints=verified replacement=in_sync stopped=true'
        ;;
    replacement)
        require_disk sdb 500f000000000223 0
        [ ! -e /sys/class/block/sdc ]
        step=replacement
        mdadm --assemble "$array" --uuid="$array_uuid" --readonly --run /dev/sdb
        check_array 1
        [ "$(cat "$array_sys/ro")" = 1 ]
        mount -t ext4 -o ro,noload,nosuid,nodev,noexec "$array" "$volume"
        awk -v target="$volume" '
            $1 == "/dev/md0" && $2 == target && $3 == "ext4" && $4 ~ /^ro(,|$)/ { found++ }
            END { exit(found != 1) }
        ' /proc/mounts
        check_checkpoints
        step=stop
        stop_array
        echo 'PHANTOWD_MD_REBOOT_REPLACEMENT member=reconstructed checkpoints=verified array_uuid=retained filesystem_uuid=retained read_only=true stopped=true'
        ;;
    *) exit 1 ;;
esac
trap - EXIT
exec /sbin/reboot -f
