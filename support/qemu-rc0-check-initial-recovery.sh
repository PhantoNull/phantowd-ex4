#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors
set -eu

console=0
repeated=0
if [ "${1:-}" = --require-console ]; then
    console=1
    shift
fi
if [ "${1:-}" = --require-repeated-retention ]; then
    repeated=1
    shift
fi
if [ "$#" -ne 2 ] || [ ! -f "$1" ] || [ -L "$1" ] || [ ! -f "$2" ] || [ -L "$2" ]; then
    echo 'Regular initial state staging and recovery logs are required' >&2
    exit 1
fi

awk -v console="$console" -v repeated="$repeated" '
    BEGIN {
        resume_count = 1
        if (console) {
            stage[++stage_count] = "PHANTOWD_RC0_CONSOLE_ENROLLMENT action=provision-rc0-state echo_restored=true"
            console_resume = "PHANTOWD_RC0_CONSOLE_ENROLLMENT action=resume-rc0-state echo_restored=true"
            resume[++resume_count] = console_resume
            resume[++resume_count] = console_resume
        }
        stage[++stage_count] = "PHANTOWD_RC0_INITIAL_RECOVERY_STAGE roles=complete synced=true shutdown=awaited"
        stage[++stage_count] = "PHANTOWD_RC0_INITIAL_RECOVERY_INTERRUPTED guest=armv5 signal=SIGKILL synced=true"
        tail_start = resume_count + 1
        resume[++resume_count] = "PHANTOWD_RC0_INITIAL_RETENTION_READY original_inode=retained partial_bytes=unchanged no_replace=verified retry=verified renewed_provisioning=verified published_state=protected"
        if (repeated)
            resume[++resume_count] = "PHANTOWD_RC0_INITIAL_REPEATED_RETENTION retained=3 slots=contiguous originals=matched unavailable=refused full=refused renewed=verified"
        resume[++resume_count] = "PHANTOWD_RC0_INITIAL_REVIEW_READY busy=refused empty=verified incomplete=verified fifo=refused conflict=flagged unknown=flagged published=verified"
        resume[++resume_count] = "PHANTOWD_RC0_INITIAL_RECOVERY_READY mismatch=refused aliases=refused unknown=retained roles=unchanged retry=verified https_admin=verified unmounted=true"
    }
    { sub(/\r$/, "") }
    /PHANTOWD_RC0_SUPERVISOR_FAILED|Kernel panic/ { failed = 1 }
    /^VFS: Mounted root \(ext2 filesystem\) readonly on device 8:0\.$/ { roots[FILENAME]++ }
    /^EXT4-fs \(sdb\): mounted filesystem [0-9a-f-]+ r\/w / {
        state_mounts[FILENAME]++
        state_id[FILENAME] = $5
    }
    FILENAME == ARGV[1] {
        if (($0 ~ /^PHANTOWD_RC0_INITIAL_/ || console && $0 ~ /^PHANTOWD_RC0_CONSOLE_ENROLLMENT/) &&
            $0 != stage[++staged]) failed = 1
        if ($0 ~ /reboot: Restarting system/) failed = 1
        if (NF) last_stage = $0
        next
    }
    /EXT4-fs \(sdb\): recovery complete/ { if (++recovered != 1) failed = 1 }
    /^PHANTOWD_RC0_INITIAL_/ || console && /^PHANTOWD_RC0_CONSOLE_ENROLLMENT/ {
        if ($0 != resume[++recovered]) failed = 1
    }
    /reboot: Restarting system/ { if (++recovered != resume_count + 1) failed = 1 }
    END {
        if (failed || staged != stage_count || last_stage != stage[stage_count] || recovered != resume_count + 1) exit 1
        if (repeated && (roots[ARGV[1]] != 1 || roots[ARGV[2]] != 1 ||
            state_mounts[ARGV[1]] != 1 || state_mounts[ARGV[2]] != 1 || state_id[ARGV[1]] != state_id[ARGV[2]])) exit 1
        for (i = tail_start; i <= resume_count; i++) print resume[i]
    }
' "$1" "$2"
