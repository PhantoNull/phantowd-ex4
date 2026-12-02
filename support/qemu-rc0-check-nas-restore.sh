#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors
set -eu

if [ "$#" -ne 2 ] || [ ! -f "$1" ] || [ -L "$1" ] || [ ! -f "$2" ] || [ -L "$2" ]; then
    echo 'Regular NAS restore save and reopen guest logs are required' >&2
    exit 1
fi

awk '
    BEGIN {
        phases[ARGV[1]] = "restore-seed"
        phases[ARGV[2]] = "restore-reopen"
        expected["restore-seed"] = "PHANTOWD_RC0_NAS_RESTORE_SAVED https=verified preview=unchanged explicit_put=verified stale=refused revision=2"
        expected["restore-reopen"] = "PHANTOWD_RC0_NAS_RESTORE_REOPENED https=verified stale_confirmation=refused exact_bytes=verified revision=2"
    }
    { sub(/\r$/, ""); phase = phases[FILENAME] }
    /^PHANTOWD_RC0_NAS_RESTORE_/ {
        if (++seen[phase] != 1 || $0 != expected[phase]) failed = 1
    }
    /^PHANTOWD_RC0_STATE_UNMOUNTED / {
        if (++seen[phase] != 2 || $0 != "PHANTOWD_RC0_STATE_UNMOUNTED phase=" phase) failed = 1
    }
    /reboot: Restarting system/ { if (++seen[phase] != 3) failed = 1 }
    /PHANTOWD_RC0_SUPERVISOR_FAILED|Kernel panic/ { failed = 1 }
    END {
        if (failed || seen["restore-seed"] != 3 || seen["restore-reopen"] != 3) exit 1
        print expected["restore-seed"]
        print expected["restore-reopen"]
    }
' "$1" "$2"
