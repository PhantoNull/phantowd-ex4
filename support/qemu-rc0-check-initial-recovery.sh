#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors
set -eu

if [ "$#" -ne 2 ] || [ ! -f "$1" ] || [ -L "$1" ] || [ ! -f "$2" ] || [ -L "$2" ]; then
    echo 'Regular initial state staging and recovery logs are required' >&2
    exit 1
fi

awk '
    BEGIN {
        stage[1] = "PHANTOWD_RC0_INITIAL_RECOVERY_STAGE roles=complete synced=true shutdown=awaited"
        stage[2] = "PHANTOWD_RC0_INITIAL_RECOVERY_INTERRUPTED guest=armv5 signal=SIGKILL synced=true"
        resume[2] = "PHANTOWD_RC0_INITIAL_RETENTION_READY original_inode=retained partial_bytes=unchanged no_replace=verified retry=verified renewed_provisioning=verified published_state=protected"
        resume[3] = "PHANTOWD_RC0_INITIAL_REVIEW_READY busy=refused empty=verified incomplete=verified fifo=refused conflict=flagged unknown=flagged published=verified"
        resume[4] = "PHANTOWD_RC0_INITIAL_RECOVERY_READY mismatch=refused aliases=refused unknown=retained roles=unchanged retry=verified https_admin=verified unmounted=true"
    }
    { sub(/\r$/, "") }
    /PHANTOWD_RC0_SUPERVISOR_FAILED|Kernel panic/ { failed = 1 }
    FILENAME == ARGV[1] {
        if ($0 ~ /^PHANTOWD_RC0_INITIAL_/ && $0 != stage[++staged]) failed = 1
        if ($0 ~ /reboot: Restarting system/) failed = 1
        if (NF) last_stage = $0
        next
    }
    /EXT4-fs \(sdb\): recovery complete/ { if (++recovered != 1) failed = 1 }
    /^PHANTOWD_RC0_INITIAL_/ { if ($0 != resume[++recovered]) failed = 1 }
    /reboot: Restarting system/ { if (++recovered != 5) failed = 1 }
    END {
        if (failed || staged != 2 || last_stage != stage[2] || recovered != 5) exit 1
        print resume[2]
        print resume[3]
        print resume[4]
    }
' "$1" "$2"
