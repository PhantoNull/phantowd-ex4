#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors
set -eu

if [ "$#" -ne 2 ]; then
    echo 'Volume registry seed and reopen logs are required' >&2
    exit 1
fi
for log do
    if [ ! -f "$log" ] || [ -L "$log" ]; then
        echo 'Volume registry evidence requires regular guest logs' >&2
        exit 1
    fi
done

awk '
    BEGIN {
        phases[ARGV[1]] = "registry-seed"
        phases[ARGV[2]] = "registry-reopen"
        expected["registry-seed"] = "PHANTOWD_RC0_REGISTRY_SEED original=bound second=unclaimed live_commit=refused live_review=refused stage_review=verified pending=retained stage_and_intent=preserved base_boot=verified append=published intent=retained revision=2"
        expected["registry-reopen"] = "PHANTOWD_RC0_REGISTRY_REOPEN retained_evidence=verified intent_review=verified interrupted_boot=refused same_file=refused stale_grant=refused incomplete_grant=refused wrong_uuid=refused publication=confirmed inode=retained original=bound second=bound data=verified https=verified revision=2"
    }
    { sub(/\r$/, ""); phase = phases[FILENAME] }
    /^VFS: Mounted root / {
        if (++seen[phase] != 1 || $0 != "VFS: Mounted root (ext2 filesystem) readonly on device 8:0.") failed = 1
    }
    /^EXT4-fs \(sdb\): mounted filesystem / {
        if (++seen[phase] != 2 || $6 != "r/w" ||
            $5 !~ /^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/ ||
            $5 == "00000000-0000-0000-0000-000000000000") failed = 1
        state_disk[phase] = $5
    }
    /^PHANTOWD_RC0_REGISTRY_/ {
        if (++seen[phase] != 3 || $0 != expected[phase]) failed = 1
    }
    /^EXT4-fs \(sdb\): unmounting filesystem / {
        uuid = $5
        sub(/\.$/, "", uuid)
        if (++seen[phase] != 4 || uuid != state_disk[phase]) failed = 1
    }
    /^PHANTOWD_RC0_STATE_UNMOUNTED / {
        if (++seen[phase] != 5 || $0 != "PHANTOWD_RC0_STATE_UNMOUNTED phase=" phase) failed = 1
    }
    /reboot: Restarting system/ { if (++seen[phase] != 6) failed = 1 }
    /PHANTOWD_RC0_SUPERVISOR_FAILED|Kernel panic/ { failed = 1 }
    END {
        if (failed || seen["registry-seed"] != 6 || seen["registry-reopen"] != 6 ||
            state_disk["registry-seed"] != state_disk["registry-reopen"]) exit 1
        print expected["registry-seed"]
        print expected["registry-reopen"]
    }
' "$@"
