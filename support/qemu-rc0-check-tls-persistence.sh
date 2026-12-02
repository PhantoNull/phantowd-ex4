#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors
set -eu

interrupted=0
if [ "${1:-}" = --interrupted ]; then
    interrupted=1
    shift
fi
if [ "$#" -ne 3 ]; then
    echo 'Regular seed, verify and rotated guest logs are required' >&2
    exit 1
fi
for log do
    [ -f "$log" ] && [ ! -L "$log" ] || exit 1
done

awk -v interrupted="$interrupted" '
    function observe(event) {
        if (index(remaining[phase], event " ") != 1) failed = 1
        else remaining[phase] = substr(remaining[phase], length(event) + 2)
    }
    BEGIN {
        phases[ARGV[1]] = "seed"
        phases[ARGV[2]] = "verify"
        phases[ARGV[3]] = "rotated"
        remaining["seed"] = "seed ready unmount reboot "
        remaining["verify"] = "verify rotation replacement ready unmount reboot "
        remaining["rotated"] = "rotated ready unmount reboot "
        if (interrupted) {
            remaining["verify"] = "verify rotation replacement checkpoint interrupted "
            remaining["rotated"] = "journal rotated ready unmount reboot "
        }
        cert_prefix = "PHANTOWD_RC0_TLS_CERTIFICATE phase="
        ready = " https_login=true tls=local_provisioned policy=confirmed same_file=refused wrong_bytes=refused synthetic_state=true clean_stop=true"
        rotation = "PHANTOWD_RC0_TLS_ROTATION live=refused wrong_fingerprint=refused stale=refused replacement=published"
    }
    { sub(/\r$/, ""); phase = phases[FILENAME] }
    /^PHANTOWD_RC0_TLS_CERTIFICATE / {
        identity = phase
        if (phase == "verify" && index($0, cert_prefix "replacement sha256=") == 1) identity = "replacement"
        prefix = cert_prefix identity " sha256="
        digest = substr($0, length(prefix) + 1)
        if (index($0, prefix) != 1 || length(digest) != 64 || digest !~ /^[0-9a-f]+$/) failed = 1
        fingerprints[identity] = "sha256:" digest
        observe(identity)
    }
    /^PHANTOWD_RC0_TLS_ROTATION / {
        if ($0 != rotation) failed = 1
        observe("rotation")
    }
    /^PHANTOWD_RC0_TLS_INTERRUPT_READY / {
        if ($0 != "PHANTOWD_RC0_TLS_INTERRUPT_READY replacement=authenticated synced=true supervisor=live") failed = 1
        observe("checkpoint")
    }
    /^PHANTOWD_RC0_TLS_GUEST_INTERRUPTED / {
        if ($0 != "PHANTOWD_RC0_TLS_GUEST_INTERRUPTED guest=armv5 signal=SIGKILL synced=true") failed = 1
        observe("interrupted")
    }
    /EXT4-fs \(sdb\): recovery complete$/ {
        if (interrupted && phase == "rotated") observe("journal")
    }
    /^PHANTOWD_RC0_SUPERVISOR_READY / {
        if ($0 != "PHANTOWD_RC0_SUPERVISOR_READY phase=" phase ready) failed = 1
        observe("ready")
    }
    /^PHANTOWD_RC0_STATE_UNMOUNTED / {
        if ($0 != "PHANTOWD_RC0_STATE_UNMOUNTED phase=" phase) failed = 1
        observe("unmount")
    }
    /reboot: Restarting system/ { observe("reboot") }
    /PHANTOWD_RC0_SUPERVISOR_FAILED|Kernel panic/ { failed = 1 }
    END {
        if (failed || remaining["seed"] != "" || remaining["verify"] != "" || remaining["rotated"] != "" ||
            fingerprints["seed"] != fingerprints["verify"] || fingerprints["seed"] == fingerprints["replacement"] ||
            fingerprints["replacement"] != fingerprints["rotated"]) exit 1
        print "PHANTOWD_RC0_TLS_PERSISTENCE initial=verified replacement=verified" (interrupted ? " interruption=verified" : "")
    }
' "$1" "$2" "$3"
