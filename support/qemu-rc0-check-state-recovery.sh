#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors
set -eu

if [ "${1:-}" = --files ] && [ "$#" -eq 2 ]; then
    layout=$2
    set -- state-media
    case "$layout" in
        file-services-read-only-save|file-services-staged-chap|stopped-network-review|state-inode-save|stopped-nas-review|state-block-save) layout=read-only-save ;;
    esac
    if [ "$layout" = read-only-save ]; then
        set -- "$@" state-media-read-only
    fi
    set -- "$@" network-boot-review
    case "$layout" in
        legacy|boot-publication) ;;
        network-publication|admin-console|complete|read-only-save) set -- "$@" network-publication-recovery ;;
        *) echo 'Unknown state recovery evidence layout' >&2; exit 2 ;;
    esac
    set -- "$@" chap-rotation-review
    if [ "$layout" != legacy ]; then
        set -- "$@" boot-publication-recovery
    fi
    case "$layout" in
        admin-console|complete|read-only-save) set -- "$@" admin-console-recovery admin-console-reopen ;;
    esac
    case "$layout" in
        complete|read-only-save) set -- "$@" maintenance-stop ;;
    esac
    printf 'rc0-management.%s.log\n' "$@"
    exit 0
fi

require_full_media_save=0
require_repeated_save=0
require_file_service_save=0
require_chap_stage=0
require_stopped_network_review=0
require_inode_save=0
require_stopped_nas_review=0
require_block_save=0
case "${1:-}" in
    --require-state-inode-save|--require-stopped-nas-review|--require-state-block-save)
        require_inode_save=1
        require_full_media_save=1
        require_repeated_save=1
        [ "$1" = --require-state-inode-save ] || require_stopped_nas_review=1
        [ "$1" != --require-state-block-save ] || require_block_save=1
        shift
        if [ "${1:-}" != state-media ]; then
            echo 'The inode exhaustion save applies only to the state-media phase' >&2
            exit 2
        fi ;;
    --require-stopped-network-review)
        require_stopped_network_review=1
        shift
        if [ "${1:-}" != network-boot-review ]; then
            echo 'Stopped IPv4 trial evidence applies only to the network-boot-review phase' >&2
            exit 2
        fi ;;
    --require-chap-stage)
        require_chap_stage=1
        shift
        if [ "${1:-}" != chap-rotation-review ]; then
            echo 'Staged CHAP publication applies only to the chap-rotation-review phase' >&2
            exit 2
        fi ;;
    --require-file-service-read-only-save)
        require_file_service_save=1
        shift
        if [ "${1:-}" != state-media-read-only ]; then
            echo 'A file-service read-only save record applies only to the state-media-read-only phase' >&2
            exit 2
        fi ;;
    --require-full-media-save|--require-repeated-full-media-save)
        require_full_media_save=1
        [ "$1" != --require-repeated-full-media-save ] || require_repeated_save=1
        shift
        if [ "${1:-}" != state-media ]; then
            echo 'A full media save record applies only to the state-media phase' >&2
            exit 2
        fi ;;
esac

if [ "$#" -ne 2 ] || [ ! -f "$2" ] || [ -L "$2" ]; then
    echo 'A state recovery phase and its regular guest log are required' >&2
    exit 1
fi

phase=$1
case "$phase" in
    state-media)
        summary='PHANTOWD_RC0_STATE_MEDIA_ALLOCATIONS inodes=exhausted blocks=available read_only=observed writes=refused restored=available https=authenticated policy=unchanged' ;;
    state-media-read-only)
        summary='PHANTOWD_RC0_NAS_READ_ONLY_SAVE save=refused reason=read_only https=authenticated policy=original stage=absent explicit_retry=verified revision=2' ;;
    network-boot-review)
        summary='PHANTOWD_RC0_NETWORK_BOOT_REVIEW https=authenticated policy=preserved status=review-required start=refused confirm=refused stage=retained' ;;
    network-publication-recovery)
        summary='PHANTOWD_RC0_NETWORK_PUBLICATION_RECOVERY review=observed proof=independent boot_grant=refused stage=retained intent=confirmed current=unchanged prior_address=selected candidate=absent https=authenticated' ;;
    chap-rotation-review)
        summary='PHANTOWD_RC0_CHAP_ROTATION_REVIEW missing=observed initial=observed before_rename=refused after_rename=observed stage=retained inode=retained resumed=verified live=refused https=authenticated' ;;
    maintenance-stop)
        summary='PHANTOWD_RC0_MAINTENANCE_STOP nfs_unconfirmed=refused grant=retained https=authenticated drained=verified withdrawn=verified retry=verified stale_restart=withheld' ;;
    boot-publication-recovery)
        summary='PHANTOWD_RC0_BOOT_PUBLICATION_RECOVERY empty=refused ordinary=refused proof=independent unknown=retained partial=retained missing=restored clone=original https=authenticated withdrawal=verified' ;;
    admin-console-recovery)
        summary='PHANTOWD_RC0_ADMIN_CONSOLE_RECOVERY console=masked granted=refused stale=refused pending=retained unknown=retained worker=refused identity=retained reused=refused old=refused old_session=refused new=authenticated revision=2 tls=retained policy=retained' ;;
    admin-console-reopen)
        summary='PHANTOWD_RC0_ADMIN_CONSOLE_REOPEN boot=distinct revision=2 new=authenticated old=refused tls=retained policy=retained' ;;
    *) echo 'Unknown state recovery phase' >&2; exit 1 ;;
esac

awk -v phase="$phase" -v summary="$summary" -v require_full_media_save="$require_full_media_save" \
    -v require_repeated_save="$require_repeated_save" -v require_file_service_save="$require_file_service_save" \
    -v require_chap_stage="$require_chap_stage" -v require_stopped_network_review="$require_stopped_network_review" \
    -v require_inode_save="$require_inode_save" -v require_stopped_nas_review="$require_stopped_nas_review" -v require_block_save="$require_block_save" '
    BEGIN {
        expected_status[1] = "PHANTOWD_RC0_INIT_STATUS state=review-required"
        expected_status[2] = "PHANTOWD_RC0_INIT_REVIEW_REASON reason=network-trial-state-unconfirmed"
        expected_status[3] = "PHANTOWD_RC0_INIT_STATUS state=stopped"
        expected_status[4] = expected_status[1]
        expected_status[5] = "PHANTOWD_RC0_INIT_REVIEW_REASON reason=network-trial-publication-unconfirmed"
        expected_status[6] = expected_status[1]
        expected_status[7] = expected_status[5]
        expected_stopped_network = "PHANTOWD_RC0_STOPPED_NETWORK_REVIEW missing=review empty=stopped intent=review stage=review evidence=retained"
        expected_inode_save = "PHANTOWD_RC0_NAS_INODE_SAVE_REFUSAL nas=refused file_services=refused no_stage=verified policy=original explicit_retry=verified"
        expected_block_save = "PHANTOWD_RC0_NAS_BLOCK_SAVE_REFUSAL nas=refused file_services=refused no_stage=verified policy=original explicit_retry=verified"
        expected_stopped_nas = "PHANTOWD_RC0_STOPPED_NAS_POLICY pending=review evidence=retained recovered=stopped stale_grant=review confirmed_grant=stopped"
        expected_nas_status[1] = "PHANTOWD_RC0_INIT_REVIEW_REASON reason=nas-policy-publication-unconfirmed"
        expected_nas_status[2] = expected_nas_status[1]
        expected_nas_status[3] = "PHANTOWD_RC0_INIT_STATUS state=stopped"
        expected_nas_status[4] = "PHANTOWD_RC0_INIT_REVIEW_REASON reason=nas-policy-confirmation-unavailable"
        expected_nas_status[5] = expected_nas_status[3]
    }
    function valid_uuid(uuid, groups) {
        return uuid !~ /[^0-9a-f-]/ && split(uuid, groups, "-") == 5 &&
            length(groups[1]) == 8 && length(groups[2]) == 4 && length(groups[3]) == 4 &&
            length(groups[4]) == 4 && length(groups[5]) == 12 &&
            uuid != "00000000-0000-0000-0000-000000000000"
    }
    function observe_unmount(source, order) {
        order = ++step
        if ((order != 4 && order != 5) || ++unmount[source] != 1) failed = 1
    }
    { sub(/\r$/, "") }
    /^VFS: Mounted root / {
        if (++step != 1 || $0 != "VFS: Mounted root (ext2 filesystem) readonly on device 8:0.") failed = 1
    }
    /^EXT4-fs \(sdb\): mounted filesystem / {
        if (++step != 2 || $6 != "r/w" || !valid_uuid($5)) failed = 1
        state_disk = $5
    }
    /^EXT4-fs \(sdb\): re-mounted / {
        remounts++
        mode = (remounts == 1 ? "ro." : "r/w.")
        if ((phase != "state-media" && phase != "state-media-read-only") || step < 2 || unmount["kernel"] || $4 != state_disk || $5 != mode) failed = 1
    }
    /^PHANTOWD_RC0_NAS_FULL_MEDIA( |$)/ {
        if (++full_media != 1 || phase != "state-media" || step != 2 || remounts != 2 || (require_block_save && block_save != 1) ||
            $0 != "PHANTOWD_RC0_NAS_FULL_MEDIA save=refused reason=enospc console=review pending=retained policy=original tls=original https=restored") failed = 1
    }
    /^PHANTOWD_RC0_NAS_INODE_SAVE_REFUSAL( |$)/ && require_inode_save {
        if (++inode_save != 1 || phase != "state-media" || step != 2 || remounts != 2 || full_media ||
            $0 != expected_inode_save) failed = 1
    }
    /^PHANTOWD_RC0_NAS_BLOCK_SAVE_REFUSAL( |$)/ && require_block_save {
        if (++block_save != 1 || phase != "state-media" || step != 2 || inode_save != 1 || full_media ||
            $0 != expected_block_save) failed = 1
    }
    /^PHANTOWD_RC0_NAS_REPEATED_FULL_MEDIA( |$)/ {
        if (++repeated != 1 || phase != "state-media" || step != 2 || full_media != 1 ||
            $0 != "PHANTOWD_RC0_NAS_REPEATED_FULL_MEDIA saves=2 enospc=verified originals=retained policy=original tls=original https=restored") failed = 1
    }
    (/^PHANTOWD_RC0_INIT_REVIEW_REASON reason=nas-policy-/ || $0 == expected_nas_status[3]) && require_stopped_nas_review {
        if (step != 2 || stopped_nas || $0 != expected_nas_status[++nas_status]) failed = 1
    }
    /^PHANTOWD_RC0_STOPPED_NAS_POLICY( |$)/ && require_stopped_nas_review {
        if (step != 2 || ++stopped_nas != 1 || nas_status != 5 || repeated != 1 || $0 != expected_stopped_nas) failed = 1
    }
    /^PHANTOWD_RC0_FILE_SERVICES_READ_ONLY_SAVE( |$)/ {
        if (++file_service_save != 1 || phase != "state-media-read-only" || step != 2 || remounts != 2 ||
            $0 != "PHANTOWD_RC0_FILE_SERVICES_READ_ONLY_SAVE save=refused reason=read_only https=authenticated policy=original") failed = 1
    }
    /^PHANTOWD_RC0_INIT_(STATUS|REVIEW_REASON)( |$)/ && require_stopped_network_review {
        if (step != 2 || stopped_network || $0 != expected_status[++network_status]) failed = 1
    }
    /^PHANTOWD_RC0_STOPPED_NETWORK_REVIEW( |$)/ && require_stopped_network_review {
        if (step != 2 || ++stopped_network != 1 || network_status != 7 || $0 != expected_stopped_network) failed = 1
    }
    /^PHANTOWD_RC0_(STATE_MEDIA_ALLOCATIONS|NAS_READ_ONLY_SAVE|NETWORK_BOOT_REVIEW|NETWORK_PUBLICATION_RECOVERY|CHAP_ROTATION_REVIEW|MAINTENANCE_STOP|BOOT_PUBLICATION_RECOVERY|ADMIN_CONSOLE_RECOVERY|ADMIN_CONSOLE_REOPEN)( |$)/ {
        if (++step != 3 || $0 != summary || (require_stopped_network_review && stopped_network != 1)) failed = 1
    }
    /^PHANTOWD_RC0_CHAP_STAGE_PUBLICATION( |$)/ {
        chap_stage_record = $0
        if (++chap_stage != 1 || phase != "chap-rotation-review" || step != 3 ||
            $0 != "PHANTOWD_RC0_CHAP_STAGE_PUBLICATION exact=verified mismatch=refused same_object=refused staged_inode=retained retry=verified confirmation=separate") failed = 1
    }
    /^EXT4-fs \(sdb\): unmounting filesystem / {
        if ($5 != state_disk ".") failed = 1
        observe_unmount("kernel")
    }
    /^PHANTOWD_RC0_STATE_UNMOUNTED / {
        if ($0 != "PHANTOWD_RC0_STATE_UNMOUNTED phase=" phase) failed = 1
        # Kernel console delivery can follow the init message from umount.
        observe_unmount("init")
    }
    /reboot: Restarting system/ { if (++step != 6) failed = 1 }
    /PHANTOWD_RC0_SUPERVISOR_FAILED|Kernel panic/ { failed = 1 }
    END {
        if (failed || step != 6 || ((phase == "state-media" || phase == "state-media-read-only") && remounts != 2) ||
            (require_full_media_save && full_media != 1) || (require_repeated_save && repeated != 1) ||
            (require_file_service_save && file_service_save != 1) || (require_chap_stage && chap_stage != 1) ||
            (require_inode_save && inode_save != 1) || (require_stopped_nas_review && stopped_nas != 1)) exit 1
        if (require_inode_save) print expected_inode_save
        if (require_stopped_nas_review) print expected_stopped_nas
        if (require_stopped_network_review) print expected_stopped_network
        print summary
        if (chap_stage) print chap_stage_record
    }
' "$2"
