#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors
set -eu

require_console=0
require_trial_history=0
case "${1:-}" in
    --require-console) require_console=1; shift ;;
    --require-trial-history) require_console=1; require_trial_history=1; shift ;;
esac
if [ "$#" -ne 1 ] || [ ! -f "$1" ] || [ -L "$1" ]; then
    echo 'A regular RC0 cooling-hold guest log is required' >&2
    exit 1
fi

awk -v require_console="$require_console" -v require_trial_history="$require_trial_history" '
    BEGIN {
        expected[1] = "PHANTOWD_RC0_UPDATE_TRIAL_STATUS absent=unavailable empty=no_trial retained_intent=review_required https=authenticated"
        expected[2] = "PHANTOWD_RC0_UNRECORDED_CANDIDATE https=authenticated state=review_required journal=unchanged"
        expected[3] = "PHANTOWD_RC0_COOLING_HOLD smb=held nfs=held iscsi=held storage=unbound https=authenticated policy=unchanged"
        expected[4] = "PHANTOWD_RC0_COOLING_LISTENERS before=none tcp4=https-loopback-only tcp6=none udp4=none udp6=none after=none"
        expected[5] = "PHANTOWD_RC0_STATE_UNMOUNTED phase=cooling-hold"
    }
    { sub(/\r$/, "") }
    /^PHANTOWD_RC0_TRIAL_CONFIRMATION_HISTORY([[:space:]]|$)/ {
        history_record = "PHANTOWD_RC0_TRIAL_CONFIRMATION_HISTORY candidate=deadline_expired fallback_current=confirmed fallback_previous=review https=authenticated journal=unchanged"
        if (++history != 1 || seen != 2 || console || $0 != history_record) failed = 1
    }
    /^PHANTOWD_RC0_COOLING_CONSOLE([[:space:]]|$)/ {
        if (++console != 1 || seen != 2 || $0 != "PHANTOWD_RC0_COOLING_CONSOLE qemu=observed unverified=observed sensor=not-applicable unprivileged=refused") failed = 1
    }
    /^PHANTOWD_RC0_(UPDATE_TRIAL_STATUS|UNRECORDED_CANDIDATE|COOLING_HOLD|COOLING_LISTENERS|STATE_UNMOUNTED) / {
        if ($0 != expected[++seen]) failed = 1
    }
    /reboot: Restarting system/ { if (++seen != 6) failed = 1 }
    /PHANTOWD_RC0_SUPERVISOR_FAILED|Kernel panic/ { failed = 1 }
    END {
        if (failed || seen != 6 || (require_console && console != 1) || (require_trial_history && history != 1)) exit 1
        print expected[3]
        print expected[4]
        print expected[1]
        print expected[2]
        if (history) print history_record
    }
' "$1"
