#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors
set -eu

require_review=0
require_intent_gap=0
require_old_receipt=0
require_repeated_receipt=0
require_repeated_unpublished=0
case "${1:-}" in
    --require-publication-review|--require-intent-gap-recovery|--require-old-receipt-recovery|--require-repeated-receipt-recovery|--require-repeated-unpublished-recovery)
        require_review=1
        [ "$1" = --require-publication-review ] || require_intent_gap=1
        case "$1" in
            --require-old-receipt-recovery) require_old_receipt=1 ;;
            --require-repeated-receipt-recovery) require_old_receipt=1; require_repeated_receipt=1 ;;
            --require-repeated-unpublished-recovery)
                require_old_receipt=1; require_repeated_receipt=1; require_repeated_unpublished=1 ;;
        esac
        shift
        [ "$#" = 3 ] || exit 1 ;;
esac
case "$#" in
    2|3) ;;
    *) echo 'NAS restore save and reopen logs and an optional recovery log are required' >&2; exit 1 ;;
esac
for log do
    if [ ! -f "$log" ] || [ -L "$log" ]; then
        echo 'NAS restore evidence requires regular guest logs' >&2
        exit 1
    fi
done

awk -v require_review="$require_review" -v require_intent_gap="$require_intent_gap" \
    -v require_old_receipt="$require_old_receipt" -v require_repeated_receipt="$require_repeated_receipt" \
    -v require_repeated_unpublished="$require_repeated_unpublished" '
    BEGIN {
        phases[ARGV[1]] = "restore-seed"
        phases[ARGV[2]] = "restore-reopen"
        expected["restore-seed"] = "PHANTOWD_RC0_NAS_RESTORE_SAVED https=verified preview=unchanged explicit_put=verified stale=refused revision=2"
        expected["restore-reopen"] = "PHANTOWD_RC0_NAS_RESTORE_REOPENED https=verified stale_confirmation=refused exact_bytes=verified revision=2"
        intent_gap["restore-seed"] = "PHANTOWD_RC0_NAS_INTENT_GAP_RETAINED prior_receipt=false boot_before_recovery=refused original=retained retry=verified revision=1"
        if (ARGC == 4) {
            phases[ARGV[3]] = "restore-recovery"
            expected["restore-recovery"] = "PHANTOWD_RC0_NAS_RESTORE_RECOVERED stale=refused pending=retained same_file=refused incomplete_boot=refused live_recovery=refused receipt=verified inode=retained https=verified revision=2"
            intent_gap["restore-recovery"] = "PHANTOWD_RC0_NAS_INTENT_GAP_RETAINED prior_receipt=true boot_before_recovery=refused original=retained retry=verified revision=3"
        }
    }
    { sub(/\r$/, ""); phase = phases[FILENAME] }
    /^PHANTOWD_RC0_NAS_PUBLICATION_REVIEW/ {
        if (++review != 1 || phase != "restore-recovery" || seen[phase] ||
            $0 != "PHANTOWD_RC0_NAS_PUBLICATION_REVIEW missing_receipt=observed pending=observed confirmed=observed live=refused original=retained revision=2") failed = 1
    }
    /^PHANTOWD_RC0_NAS_INTENT_GAP_RETAINED/ {
        if (++intent_seen[phase] != 1 || seen[phase] || $0 != intent_gap[phase]) failed = 1
    }
    /^PHANTOWD_RC0_NAS_OLD_RECEIPT_RETAINED/ {
        if (++old_receipt_seen != 1 || phase != "restore-recovery" || seen[phase] || intent_seen[phase] != 1 ||
            $0 != "PHANTOWD_RC0_NAS_OLD_RECEIPT_RETAINED review=observed boot_before_recovery=refused original=retained retry=verified https=verified revision=4") failed = 1
    }
    /^PHANTOWD_RC0_NAS_RECEIPT_CONFIRM_RETRIED/ {
        if (++repeated_receipt != 1 || phase != "restore-recovery" || seen[phase] || intent_seen[phase] ||
            $0 != "PHANTOWD_RC0_NAS_RECEIPT_CONFIRM_RETRIED full_media=verified stages=2 original_inodes=retained boot_before_confirmation=refused receipt=verified revision=2") failed = 1
    }
    /^PHANTOWD_RC0_NAS_UNPUBLISHED_REPEATED/ {
        if (++repeated_unpublished != 1 || phase != "restore-recovery" || seen[phase] || intent_seen[phase] || repeated_receipt != 1 ||
            $0 != "PHANTOWD_RC0_NAS_UNPUBLISHED_REPEATED attempts=2 originals=retained interrupted_move=resumed default_collision=refused revision=2") failed = 1
    }
    /^PHANTOWD_RC0_NAS_RESTORE_/ {
        if (++seen[phase] != 1 || $0 != expected[phase]) failed = 1
    }
    /^PHANTOWD_RC0_STATE_UNMOUNTED / {
        if (++seen[phase] != 2 || $0 != "PHANTOWD_RC0_STATE_UNMOUNTED phase=" phase) failed = 1
    }
    /reboot: Restarting system/ { if (++seen[phase] != 3) failed = 1 }
    /PHANTOWD_RC0_SUPERVISOR_FAILED|Kernel panic/ { failed = 1 }
    END {
        if (failed || (require_review && review != 1) || (require_old_receipt && old_receipt_seen != 1) ||
            (require_repeated_receipt && repeated_receipt != 1) || (require_repeated_unpublished && repeated_unpublished != 1) ||
            (require_intent_gap && (intent_seen["restore-seed"] != 1 || intent_seen["restore-recovery"] != 1))) exit 1
        for (i = 1; i < ARGC; i++) {
            if (seen[phases[ARGV[i]]] != 3) exit 1
            print expected[phases[ARGV[i]]]
        }
    }
' "$@"
