#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors
set -eu

resume=0
capacity=0
case "${1:-}" in
    --require-capacity) resume=1; capacity=1; shift ;;
    --require-resume) resume=1; shift ;;
esac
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

awk -v resume="$resume" -v capacity="$capacity" '
    function valid_uuid(uuid, groups) {
        return uuid !~ /[^0-9a-f-]/ && split(uuid, groups, "-") == 5 &&
            length(groups[1]) == 8 && length(groups[2]) == 4 && length(groups[3]) == 4 &&
            length(groups[4]) == 4 && length(groups[5]) == 12 &&
            uuid != "00000000-0000-0000-0000-000000000000"
    }
    function observe_shutdown(event, order) {
        order = ++seen[phase]
        if ((order != 4 && order != 5) || ++shutdown[phase, event] != 1) failed = 1
    }
    BEGIN {
        phases[ARGV[1]] = "registry-seed"
        phases[ARGV[2]] = "registry-reopen"
        admissions["registry-seed"] = 1
        admissions["registry-reopen"] = 2
        observations["registry-seed"] = 2
        observations["registry-reopen"] = 1
        expected["registry-seed"] = "PHANTOWD_RC0_REGISTRY_SEED original=bound second=unclaimed live_commit=refused live_review=refused stage_review=verified pending=retained stage_and_intent=preserved base_boot=verified append=published intent=retained revision=2"
        expected["registry-reopen"] = "PHANTOWD_RC0_REGISTRY_REOPEN retained_evidence=verified intent_review=verified interrupted_boot=refused same_file=refused stale_grant=refused incomplete_grant=refused wrong_uuid=refused publication=confirmed inode=retained original=bound second=bound data=verified https=verified revision=2"
        if (resume) {
            sub("append=published", "append=resumed inode=retained absent_intent=refused alias=refused retry=verified", expected["registry-seed"])
            sub("publication=confirmed inode=retained", "publication=confirmed stage_inode=retained", expected["registry-reopen"])
        }
    }
    { sub(/\r$/, ""); phase = phases[FILENAME] }
    /^VFS: Mounted root / {
        if (++seen[phase] != 1 || $0 != "VFS: Mounted root (ext2 filesystem) readonly on device 8:0.") failed = 1
    }
    /^EXT4-fs \(sdb\): mounted filesystem / {
        if (++seen[phase] != 2 || $6 != "r/w" || !valid_uuid($5)) failed = 1
        state_disk[phase] = $5
    }
    /^PHANTOWD_RC0_DATA_VOLUME_CAPACITY([[:space:]]|$)/ && capacity {
        report = "PHANTOWD_RC0_DATA_VOLUME_CAPACITY admitted=" admissions[phase] " ext4=matched https=authenticated"
        if (seen[phase] != 2 || $0 != report || ++observed[phase] > observations[phase]) failed = 1
    }
    /^PHANTOWD_RC0_REGISTRY_/ {
        if (++seen[phase] != 3 || $0 != expected[phase]) failed = 1
    }
    /^EXT4-fs \(sdb\): unmounting filesystem / {
        uuid = $5
        sub(/\.$/, "", uuid)
        if (uuid != state_disk[phase]) failed = 1
        observe_shutdown("kernel")
    }
    /^PHANTOWD_RC0_STATE_UNMOUNTED / {
        if ($0 != "PHANTOWD_RC0_STATE_UNMOUNTED phase=" phase) failed = 1
        # Kernel console delivery can follow the init message from umount.
        observe_shutdown("init")
    }
    /reboot: Restarting system/ { if (++seen[phase] != 6) failed = 1 }
    /PHANTOWD_RC0_SUPERVISOR_FAILED|Kernel panic/ { failed = 1 }
    END {
        if (failed || seen["registry-seed"] != 6 || seen["registry-reopen"] != 6 ||
            state_disk["registry-seed"] != state_disk["registry-reopen"]) exit 1
        if (capacity && (observed["registry-seed"] != observations["registry-seed"] ||
            observed["registry-reopen"] != observations["registry-reopen"])) exit 1
        print expected["registry-seed"]
        print expected["registry-reopen"]
    }
' "$@"
