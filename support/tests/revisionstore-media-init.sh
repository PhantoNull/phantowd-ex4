#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors
# Dedicated synthetic storage only; no service/API/NAS or physical disks.
set -eu
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
export PHANTOWD_REVISIONSTORE_FIXTURE_DIR=${0%/*}
tests="$PHANTOWD_REVISIONSTORE_FIXTURE_DIR/phantowd-revisionstore-media-tests"
mount -t proc proc /proc
mount -t sysfs sysfs /sys
awk '$2 == "/dev" && $3 == "devtmpfs" { found = 1 } END { exit !found }' /proc/mounts
mount -t tmpfs -o nosuid,nodev,noexec,size=16m,mode=0755 tmpfs /run
mkdir /run/phantowd-revisionstore-media
command_line=" $(cat /proc/cmdline) "
mount_options=rw
case "$command_line" in
    *' phantowd_update_trial_reboot=audit '*) mount_options=ro,noload ;;
esac
mount -t ext4 -o "$mount_options,nosuid,nodev,noexec" /dev/sdb /run/phantowd-revisionstore-media
export TMPDIR=/run/phantowd-revisionstore-media
case "$command_line" in
    *' phantowd_network_trial_media=1 '*)
        case "$command_line" in
            *' phantowd_network_trial_phase=prepare '*)
                phase=prepare; evidence=previous_pending,interrupted_confirmation
                [ "$(cat /sys/class/net/eth0/address)" = 52:54:00:12:34:01 ]
                [ "$(cat /sys/class/net/eth1/address)" = 52:54:00:12:34:02 ]
                ip link set dev eth0 up
                ip addr add 192.0.2.10/24 dev eth0 ;;
            *' phantowd_network_trial_phase=recover '*)
                phase=recover; evidence=previous_selected,replay_withheld
                [ "$(cat /sys/class/net/eth0/address)" = 52:54:00:12:34:02 ]
                [ "$(cat /sys/class/net/eth1/address)" = 52:54:00:12:34:01 ]
                ip link set dev eth1 up
                ip addr add 192.0.2.10/24 dev eth1 ;;
            *) echo PHANTOWD_NETWORK_TRIAL_MEDIA_FAILED; exec reboot -f ;;
        esac
        echo "PHANTOWD_NETWORK_TRIAL_MEDIA_PREPARED phase=$phase synthetic_ext4=true"
        export PHANTOWD_NETWORK_TRIAL_GUEST="$phase"
        if "$tests" -test.run '^TestNetworkTrialAcrossGuestBoots$' -test.timeout 45s -test.count 1 -test.v &&
            umount "$TMPDIR"; then
            echo "PHANTOWD_NETWORK_TRIAL_MEDIA_DONE phase=$phase evidence=$evidence normal_unmount=true"
        else
            echo PHANTOWD_NETWORK_TRIAL_MEDIA_FAILED
        fi
        exec reboot -f
        ;;
    *' phantowd_update_trial_media=1 '*)
        case "$command_line" in
            *' phantowd_update_trial_reboot=seed '*)
                echo 'PHANTOWD_UPDATE_TRIAL_BOOT_SEED_PREPARED synthetic_ext4=true'
                if "$tests" -test.run '^TestPersistTrialBeforeGuestReset$' -test.timeout 45s -test.count 1 -test.v; then
                    echo 'PHANTOWD_UPDATE_TRIAL_BOOT_SEED persisted=boot-observed reset=awaited'
                    # Keep the journal filesystem mounted until the VM is killed.
                    while :; do sleep 60; done
                fi
                echo PHANTOWD_UPDATE_TRIAL_EXT4_FAILED
                exec reboot -f
                ;;
            *' phantowd_update_trial_reboot=reopen '*)
                echo 'PHANTOWD_UPDATE_TRIAL_BOOT_REOPEN_PREPARED synthetic_ext4=true'
                if "$tests" -test.run '^TestTrialAfterGuestResetRetainsOriginalBoot$' -test.timeout 45s -test.count 1 -test.v &&
                    umount "$TMPDIR"; then
                    echo 'PHANTOWD_UPDATE_TRIAL_BOOT_REOPEN original_boot=retained replay=refused review=boot-mismatch fallback=confirmed normal_unmount=true'
                else
                    echo PHANTOWD_UPDATE_TRIAL_EXT4_FAILED
                fi
                sync
                exec reboot -f
                ;;
            *' phantowd_update_trial_reboot=audit '*)
                echo 'PHANTOWD_UPDATE_TRIAL_BOOT_AUDIT_PREPARED synthetic_ext4=true readonly=true'
                if "$tests" -test.run '^TestRetainedFallbackAfterAnotherBootRequiresReview$' -test.timeout 45s -test.count 1 -test.v &&
                    umount "$TMPDIR"; then
                    echo 'PHANTOWD_UPDATE_TRIAL_BOOT_AUDIT fallback=retained current_boot=different review=required normal_unmount=true'
                else
                    echo PHANTOWD_UPDATE_TRIAL_EXT4_FAILED
                fi
                exec reboot -f
                ;;
        esac
        echo 'PHANTOWD_UPDATE_TRIAL_EXT4_PREPARED synthetic_ext4=true snapshot=true'
        if "$tests" -test.run '^(TestFullTrialMediaPreservesReview|TestTrialDeadlineSurvivesReopeningOnExt4|TestInspectReviewClassifiesWithoutChangingEvidence|TestInspectReviewRefusesBusyAndUnsafeDirectory|TestTrialRecordAfterProcessExit|TestInterruptedStageRequiresReview|TestRetainedPublicationIntentRequiresTrialReview|TestJournalRequiresPristineStateAndExclusiveLock|TestUnrecognizedEvidenceBlocksTrialAdvance|TestFallbackPublicationRequiresDurableReceiptAndStillFreshHealth|TestFallbackConfirmationRechecksBootAndHealthBeforeRetiringIntent|TestCandidateConfirmationRechecksDeadlineBeforePublishing|TestFirstCandidateObservationIsCurrentWhenPublished|TestRetainUnpublishedFallbackKeepsCandidateReview|TestRestoreUnconfirmedFallbackReviewRequiresIntentAndFreshNextAttempt)$' -test.timeout 45s -test.count 1 -test.v; then
            umount "$TMPDIR"
            echo 'PHANTOWD_UPDATE_TRIAL_EXT4 status=verified short_write=verified enospc=verified intent=verified diagnostic=verified normal_unmount=true'
        else
            echo PHANTOWD_UPDATE_TRIAL_EXT4_FAILED
        fi
        sync
        exec reboot -f
        ;;
esac
echo 'PHANTOWD_REVISIONSTORE_MEDIA_PREPARED synthetic_ext4=true snapshot=true profiles=2 stages=7 scope=qemu-only'
if "$tests" -test.run '^(TestBootstrap.*|TestNASBootstrapAdapterNeverImportsLegacyState|TestBundleSIGKILLRecovery|TestNASBundleSIGKILLRecovery|TestRevisionStoreMediaReadOnlyRetainsConfirmedPolicyAndReview|TestRevisionStoreMediaFullFilesystemRetainsConfirmedPolicyAndReview|TestNASEvidenceMedia.*)$' -test.timeout 45s -test.count 1 -test.v; then
    umount /run/phantowd-revisionstore-media
    echo 'PHANTOWD_REVISIONSTORE_MEDIA_DONE sigkill=14 readonly=true enospc=true bootstrap=true normal_unmount=true scope=qemu-only'
else
    echo PHANTOWD_REVISIONSTORE_MEDIA_FAILED
fi
sync
reboot -f
