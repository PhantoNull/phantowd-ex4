#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors
# Normal-init probe executed only inside the NIC-less RC0 smoke guest.
iscsi_inactive() {
    [ -r /proc/net/tcp ] || return 1
    for table in /proc/net/tcp /proc/net/tcp6; do
        [ -e "$table" ] || continue
        awk 'NR > 1 && $2 ~ /:0CBC$/ { active=1 } END { exit active }' "$table" || return 1
    done
    awk '$5 == "/sys/kernel/config" { mounted=1 } END { exit mounted }' /proc/self/mountinfo
}
check_iscsi() {
    config=/sys/kernel/config
    iscsi_inactive || return 1
    # Test-only objects in this NIC-less guest. The TPG has no portal or LUN.
    mount -t configfs -o nosuid,nodev,noexec configfs "$config" || return 1
    fabric="$config/target/iscsi"
    fileio="$config/target/core/fileio_0"
    target="$fabric/iqn.2026-11.invalid.phantowd:rc0-dormant"
    tpg="$target/tpgt_1"
    if mkdir "$fabric" "$fileio" && mkdir "$target" "$tpg" &&
        [ "$(cat "$tpg/enable")" = 0 ] &&
        [ -f "$tpg/disable_if_idle" ] && [ -w "$tpg/disable_if_idle" ] &&
        ! cat "$tpg/disable_if_idle" >/dev/null 2>&1 &&
        ! (printf '0\n' > "$tpg/disable_if_idle") 2>/dev/null &&
        [ "$(cat "$tpg/enable")" = 0 ] &&
        rmdir "$tpg" "$target" "$fileio" "$fabric" && umount "$config"; then
        iscsi_inactive
    else
        return 1
    fi
}
if check_iscsi; then
    echo 'PHANTOWD_RC0_ISCSI_DORMANT fileio=verified guard=write-only listeners=absent'
else
    echo 'PHANTOWD_RC0_ISCSI_ERROR guarded dormant target verification failed'
    exit 1
fi
