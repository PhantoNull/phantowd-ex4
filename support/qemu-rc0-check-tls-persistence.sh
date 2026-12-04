#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors
set -eu

interrupted=0
pending=0
incomplete=0
full_media=0
boot_resumption=0
repeated_full_media=0
seed_rollback=0
native_xz=0
native_fallback=0
case "${1:-}" in
    --full-media) full_media=1; shift ;;
    --full-media-boot-resumption) full_media=1; boot_resumption=1; shift ;;
    --repeated-full-media-boot-resumption) full_media=1; boot_resumption=1; repeated_full_media=1; shift ;;
    --interrupted) interrupted=1; shift ;;
    --pending-publication) interrupted=1; pending=1; shift ;;
    --incomplete-publication) interrupted=1; incomplete=1; shift ;;
    --seed-rollback) seed_rollback=1; shift ;;
    --native-xz-rollback) native_xz=1; shift ;;
    --native-xz-seed-rollback) native_xz=1; seed_rollback=1; shift ;;
    --native-xz-interruption) native_xz=1; interrupted=1; shift ;;
    --native-xz-fallback-interruption) native_xz=1; native_fallback=1; interrupted=1; shift ;;
    --native-xz-staged-interruption) native_xz=1; interrupted=1; pending=1; shift ;;
    --native-xz-partial-interruption) native_xz=1; interrupted=1; incomplete=1; shift ;;
    --native-xz-fallback-staged-interruption) native_xz=1; native_fallback=1; interrupted=1; pending=1; shift ;;
    --native-xz-fallback-partial-interruption) native_xz=1; native_fallback=1; interrupted=1; incomplete=1; shift ;;
esac
if [ "$#" -ne 3 ]; then
    echo 'Regular seed, verify and rotated guest logs are required' >&2
    exit 1
fi
for log do
    [ -f "$log" ] && [ ! -L "$log" ] || exit 1
done

awk -v interrupted="$interrupted" -v pending="$pending" -v incomplete="$incomplete" \
    -v full_media="$full_media" -v boot_resumption="$boot_resumption" -v seed_rollback="$seed_rollback" \
    -v native_xz="$native_xz" -v native_fallback="$native_fallback" -v repeated_full_media="$repeated_full_media" '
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
        if (full_media) remaining["verify"] = "verify full-media-recovery full_media rotation replacement ready unmount reboot "
        if (repeated_full_media) sub(/full_media /, "full_media repeated_full_media ", remaining["verify"])
        remaining["rotated"] = "rotated ready unmount reboot "
        if (seed_rollback) {
            for (phase in remaining) sub(/ready unmount/, "ready seed-rollback unmount", remaining[phase])
        }
        if (boot_resumption) remaining["rotated"] = "publication withdrawal " remaining["rotated"]
        generation = "replacement"
        if (interrupted) {
            remaining["verify"] = "verify rotation replacement checkpoint interrupted "
            remaining["rotated"] = "journal rotated ready unmount reboot "
        }
        if (pending) {
            generation = "staged"
            remaining["verify"] = "verify staged stage_checkpoint interrupted "
            remaining["rotated"] = "journal review rotated ready unmount reboot "
        }
        if (incomplete) {
            remaining["verify"] = "verify partial_checkpoint interrupted "
            remaining["rotated"] = "journal retention rotated ready unmount reboot "
        }
        check_state = native_xz && (pending || incomplete || native_fallback)
        if (check_state) {
            remaining["seed"] = "state " remaining["seed"]
            remaining["verify"] = "state " remaining["verify"]
            sub(/^journal /, "journal state ", remaining["rotated"])
        }
        if (native_xz) {
            for (phase in remaining) remaining[phase] = "root " remaining[phase]
        }
        cert_prefix = "PHANTOWD_RC0_TLS_CERTIFICATE phase="
        ready = " https_login=true tls=local_provisioned policy=confirmed same_file=refused wrong_bytes=refused synthetic_state=true clean_stop=true"
        rotation = "PHANTOWD_RC0_TLS_ROTATION live=refused wrong_fingerprint=refused stale=refused replacement=published"
    }
    { sub(/\r$/, ""); phase = phases[FILENAME] }
    native_xz && /^VFS: Mounted root / {
        filesystem = phase == "verify" || native_fallback ? "squashfs" : "ext2"
        if ($0 != "VFS: Mounted root (" filesystem " filesystem) readonly on device 8:0.") failed = 1
        observe("root")
    }
    check_state && /^EXT4-fs \(sdb\): mounted filesystem / {
        if (split($5, uuid, "-") != 5 || $5 !~ /^[0-9a-f-]+$/ || $6 != "r/w" ||
            length(uuid[1]) != 8 || length(uuid[2]) != 4 || length(uuid[3]) != 4 ||
            length(uuid[4]) != 4 || length(uuid[5]) != 12) failed = 1
        if (phase == "seed") state_disk = $5
        else if (state_disk != $5) failed = 1
        observe("state")
    }
    /^PHANTOWD_RC0_TLS_CERTIFICATE / {
        identity = phase
        if (phase == "verify" && index($0, cert_prefix generation " sha256=") == 1) identity = generation
        if (full_media && phase == "verify" && index($0, cert_prefix "full-media-recovery sha256=") == 1) identity = "full-media-recovery"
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
    /^PHANTOWD_RC0_TLS_FULL_MEDIA / {
        if ($0 != "PHANTOWD_RC0_TLS_FULL_MEDIA replace=refused reason=enospc original=unchanged stage=retained https=restored") failed = 1
        observe("full_media")
    }
    repeated_full_media && /^PHANTOWD_RC0_TLS_FULL_MEDIA_REPEATED / {
        if ($0 != "PHANTOWD_RC0_TLS_FULL_MEDIA_REPEATED failures=2 original_inodes=retained retention_retry=verified https=restored") failed = 1
        observe("repeated_full_media")
    }
    boot_resumption && /^PHANTOWD_RC0_PUBLICATION_RESUME([[:space:]]|$)/ {
        if ($0 != "PHANTOWD_RC0_PUBLICATION_RESUME incomplete=refused changed=retained complete=resumed clone=original startup=held withdrawal=verified") failed = 1
        observe("publication")
    }
    boot_resumption && /^PHANTOWD_RC0_WITHDRAWAL_RESUME([[:space:]]|$)/ {
        if ($0 != "PHANTOWD_RC0_WITHDRAWAL_RESUME busy=reviewed attached=resumed detached=resumed partial_cleanup=resumed unknown=preserved original_state=unchanged") failed = 1
        observe("withdrawal")
    }
    /^PHANTOWD_RC0_TLS_INTERRUPT_READY / {
        if ($0 != "PHANTOWD_RC0_TLS_INTERRUPT_READY replacement=authenticated synced=true supervisor=live") failed = 1
        observe("checkpoint")
    }
    /^PHANTOWD_RC0_TLS_STAGE_READY / {
        if ($0 != "PHANTOWD_RC0_TLS_STAGE_READY previous=authenticated approved=separate-volume stage=synced publication=pending") failed = 1
        observe("stage_checkpoint")
    }
    /^PHANTOWD_RC0_TLS_STAGE_RECOVERY / {
        if ($0 != "PHANTOWD_RC0_TLS_STAGE_RECOVERY startup=refused wrong_approval=refused resume=verified original_inode=retained retry=verified") failed = 1
        observe("review")
    }
    /^PHANTOWD_RC0_TLS_PARTIAL_READY / {
        if ($0 != "PHANTOWD_RC0_TLS_PARTIAL_READY previous=authenticated approved=separate-volume stage=synced publication=incomplete") failed = 1
        observe("partial_checkpoint")
    }
    /^PHANTOWD_RC0_TLS_PARTIAL_RECOVERY / {
        if ($0 != "PHANTOWD_RC0_TLS_PARTIAL_RECOVERY startup=refused resume=refused wrong_approval=refused retained=verified original_inode=true retry=verified") failed = 1
        observe("retention")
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
    seed_rollback && /^PHANTOWD_RC0_SEED_ROLLBACK([[:space:]]|$)/ {
        if ($0 != "PHANTOWD_RC0_SEED_ROLLBACK phase=" phase " verified=true") failed = 1
        observe("seed-rollback")
    }
    /^PHANTOWD_RC0_STATE_UNMOUNTED / {
        if ($0 != "PHANTOWD_RC0_STATE_UNMOUNTED phase=" phase) failed = 1
        observe("unmount")
    }
    /reboot: Restarting system/ { observe("reboot") }
    /PHANTOWD_RC0_SUPERVISOR_FAILED|Kernel panic/ { failed = 1 }
    END {
        if (failed || remaining["seed"] != "" || remaining["verify"] != "" || remaining["rotated"] != "" ||
            fingerprints["seed"] != fingerprints["verify"]) exit 1
        if (full_media && fingerprints["seed"] != fingerprints["full-media-recovery"]) exit 1
        if (incomplete) {
            if (fingerprints["seed"] != fingerprints["rotated"]) exit 1
            print "PHANTOWD_RC0_TLS_PERSISTENCE initial=verified replacement=unpublished interruption=verified incomplete=retained"
            exit
        }
        if (fingerprints["seed"] == fingerprints[generation] || fingerprints[generation] != fingerprints["rotated"]) exit 1
        print "PHANTOWD_RC0_TLS_PERSISTENCE initial=verified replacement=verified" \
            (interrupted ? " interruption=verified" : "") (pending ? " publication=reviewed" : "")
    }
' "$1" "$2" "$3"
