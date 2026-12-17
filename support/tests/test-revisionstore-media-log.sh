#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors
set -eu
source=${1:?repository required}
[ "$#" -eq 1 ] || exit 1
stage='PHANTOWD_REVISIONSTORE_MEDIA_PREPARED synthetic_ext4=true snapshot=true profiles=2 stages=7 scope=qemu-only'
done='PHANTOWD_REVISIONSTORE_MEDIA_DONE sigkill=14 readonly=true enospc=true bootstrap=true normal_unmount=true scope=qemu-only'
proof="$stage"
for name in TestBootstrapAuthorityRetainsOneLockAcrossFreshReadOnlyObservations \
    TestBootstrapAuthorityWritableLifetimeDriftKeepsReviewAndLockWithUnchangedMetadata \
    TestBootstrapAuthorityCanceledReadRetainsReviewButPreworkCancelHasNoEffects \
    TestBootstrapAuthorityRejectsCopiesSerializationAndInvalidConstruction \
    TestBootstrapAuthorityUncertainCloseRetainsUnattemptedRootWithoutRetry; do
    proof+=$'\n'"--- PASS: $name (0.01s)"
done
for name in TestBootstrapEmptyDirectoryObservationDoesNotInitializeOrChangeMetadata \
    TestBootstrapPendingEvidenceIsNeverPromotedOrDiscarded \
    TestBootstrapPendingEvidenceIsNeverPromotedOrDiscarded/false \
    TestBootstrapPendingEvidenceIsNeverPromotedOrDiscarded/true \
    TestBootstrapValidCurrentPolicyObservationDoesNotChangeFilesOrReturnPolicy \
    TestBootstrapInvalidOrUnsupportedPolicyIsNeverMissingOrReset; do
    proof+=$'\n'"--- PASS: $name (0.01s)"
done
for value in 0 11 2 50; do proof+=$'\n'"--- PASS: TestBootstrapInvalidOrUnsupportedPolicyIsNeverMissingOrReset/$value (0.01s)"; done
proof+=$'\n--- PASS: TestBootstrapUnrecognizedEntriesArePreservedWithoutClaimingEmptyOrConfirmed (0.01s)'
for value in 1 16; do proof+=$'\n'"--- PASS: TestBootstrapUnrecognizedEntriesArePreservedWithoutClaimingEmptyOrConfirmed/$value (0.01s)"; done
proof+=$'\n--- PASS: TestBootstrapRefusesUnsafeNamedObjectsWithoutOpeningTheirData (0.01s)'
for role in shares.json .shares.pending; do
    for kind in symlink hardlink fifo directory permissions; do
        proof+=$'\n'"--- PASS: TestBootstrapRefusesUnsafeNamedObjectsWithoutOpeningTheirData/$role/$kind (0.01s)"
    done
done
for name in TestBootstrapRefusesBusyCanceledMissingAndOversizedStateWithoutMutation \
    TestBootstrapWritableOpenDuringDecodeRefusesEvenWithUnchangedMetadata \
    TestBootstrapCancellationDuringDecodeReturnsNoObservation \
    TestBootstrapRefusesInvalidCodecDirectoryAndMissingRootWithoutInitialization; do
    proof+=$'\n'"--- PASS: $name (0.01s)"
done
for name in TestBundleSIGKILLRecovery TestNASBundleSIGKILLRecovery; do
    proof+=$'\n'"--- PASS: $name (0.02s)"
    for point in partial-write full-write file-sync file-close before-rename after-rename directory-sync; do
        proof+=$'\n'"    --- PASS: $name/$point (0.01s)"
    done
done
proof+=$'\n--- PASS: TestRevisionStoreMediaReadOnlyRetainsConfirmedPolicyAndReview (0.01s)\n--- PASS: TestRevisionStoreMediaFullFilesystemRetainsConfirmedPolicyAndReview (0.01s)'
roles=(nas-evidence.json nas-services.json .nas-services.pending .nas-services.intent .nas-services.receipt .nas-services.base)
proof+=$'\n--- PASS: TestNASEvidenceMediaForeignOwner (0.01s)\n--- PASS: TestNASEvidenceMediaForeignOwner/container (0.01s)'
for role in "${roles[@]}"; do proof+=$'\n'"--- PASS: TestNASEvidenceMediaForeignOwner/$role (0.01s)"; done
proof+=$'\n--- PASS: TestNASEvidenceMediaMountCrossings (0.01s)'
for kind in same-dev other-dev; do
    for role in "${roles[@]}"; do
        if [ "$kind" = same-dev ] && [ "$role" = .nas-services.pending ]; then continue; fi
        proof+=$'\n'"--- PASS: TestNASEvidenceMediaMountCrossings/$kind-$role (0.01s)"
    done
done
proof+=$'\n--- PASS: TestNASBootstrapAdapterNeverImportsLegacyState (0.01s)\nPASS\n'"$done"
verify() { awk -f "$source/support/tests/verify-revisionstore-media-log.awk"; }
printf '%s\n' "$proof" | verify
printf '%s\r\n' "${proof//$'\n'/$'\r\n'}" | verify
negative=0
refused() {
    if printf '%s\n' "$1" | verify; then echo 'Media verifier accepted incomplete proof' >&2; exit 1; fi
    negative=$((negative + 1))
}
for value in '' "$stage" "$done" "${proof/readonly=true/readonly=false}" \
    "${proof/sigkill=14/sigkill=7}" "${proof/normal_unmount=true/normal_unmount=false}" \
    "${proof/scope=qemu-only/scope=product}" "${proof/synthetic_ext4=true/synthetic_ext4=false}" \
    "${proof/snapshot=true/snapshot=false}" "${proof/enospc=true/enospc=false}" "${proof/bootstrap=true/bootstrap=false}" "${proof/--- PASS:/--- SKIP:}" \
    "${proof/--- PASS:/--- FAIL:}" "${proof/TestNASBundleSIGKILLRecovery/ForeignTest}" \
    "${proof/partial-write/foreign}" "${proof/TestRevisionStoreMediaReadOnlyRetainsConfirmedPolicyAndReview/ForeignTest}" \
    "${proof/TestRevisionStoreMediaFullFilesystemRetainsConfirmedPolicyAndReview/ForeignTest}" \
    "${proof/PASS$'\n'/MISSING$'\n'}" "$proof suffix" "$proof"$'\nKernel panic' \
    "$proof"$'\nruntime error:' "$proof"$'\nWARNING: DATA RACE' \
    "$proof"$'\n--- PASS: ForeignTest (0.01s)' "$proof"$'\nPASS'; do refused "$value"; done
while IFS= read -r line; do
    case "$line" in *'--- PASS: '*) ;;
        *) continue ;; esac
    # Every required top-level and stage receipt must occur exactly once.
    refused "${proof/"$line"/}"
    refused "${proof/"$line"/"$line"$'\n'"$line"}"
done <<<"$proof"
swapped=${proof/TestBundleSIGKILLRecovery\/partial-write/temporary-point}
swapped=${swapped/TestBundleSIGKILLRecovery\/full-write/TestBundleSIGKILLRecovery\/partial-write}
swapped=${swapped/temporary-point/TestBundleSIGKILLRecovery\/full-write}
refused "$swapped"
refused "$stage"$'\nPASS\n'"$done"
refused "$stage"$'\n'"$proof"
refused "$done"$'\n'"$proof"
refused "$proof"$'\nPHANTOWD_FOREIGN_READY'
printf 'PHANTOWD_REVISIONSTORE_MEDIA_LOG_CONTROLS_DONE positive=2 negative=%s scope=host-parser-only guest=false\n' "$negative"

trial_stage='PHANTOWD_UPDATE_TRIAL_EXT4_PREPARED synthetic_ext4=true snapshot=true'
trial_done='PHANTOWD_UPDATE_TRIAL_EXT4 status=verified short_write=verified enospc=verified intent=verified diagnostic=verified normal_unmount=true'
trial_proof="$trial_stage"
trial_proof+=$'\n--- PASS: TestRetainUnpublishedFallbackKeepsCandidateReview (0.01s)'
for result in incomplete_stage synced_intent stage_already_retained; do
    trial_proof+=$'\n'"    --- PASS: TestRetainUnpublishedFallbackKeepsCandidateReview/$result (0.01s)"
done
trial_proof+=$'\n--- PASS: TestRestoreUnconfirmedFallbackReviewRequiresIntentAndFreshNextAttempt (0.01s)'
trial_proof+=$'\n--- PASS: TestFallbackConfirmationRechecksBootAndHealthBeforeRetiringIntent (0.01s)'
for result in last_fresh_sample expired_readiness different_boot clock_moved_backward unavailable_clock; do
    trial_proof+=$'\n'"    --- PASS: TestFallbackConfirmationRechecksBootAndHealthBeforeRetiringIntent/$result (0.01s)"
done
trial_proof+=$'\n--- PASS: TestFirstCandidateObservationIsCurrentWhenPublished (0.01s)'
for result in deadline new_boot clock_regression unavailable_clock still_in_time; do
    trial_proof+=$'\n'"    --- PASS: TestFirstCandidateObservationIsCurrentWhenPublished/$result (0.01s)"
done
trial_proof+=$'\n--- PASS: TestCandidateConfirmationRechecksDeadlineBeforePublishing (0.01s)'
for result in deadline_at_publication readiness_expired boot_changed readiness_still_current; do
    trial_proof+=$'\n'"    --- PASS: TestCandidateConfirmationRechecksDeadlineBeforePublishing/$result (0.01s)"
done
trial_proof+=$'\n--- PASS: TestFullTrialMediaPreservesReview (0.01s)\n--- PASS: TestTrialDeadlineSurvivesReopeningOnExt4 (4.01s)\n--- PASS: TestInspectReviewClassifiesWithoutChangingEvidence (0.01s)'
for result in empty terminal_record partial_stage intent_only intent_and_stage lone_intent invalid_record unfamiliar_evidence; do
    trial_proof+=$'\n'"    --- PASS: TestInspectReviewClassifiesWithoutChangingEvidence/$result (0.01s)"
done
for result in TestInspectReviewRefusesBusyAndUnsafeDirectory TestFallbackPublicationRequiresDurableReceiptAndStillFreshHealth \
    TestTrialRecordAfterProcessExit \
    TestTrialRecordAfterProcessExit/same_boot_requires_new_confirmation \
    TestTrialRecordAfterProcessExit/different_boot_enters_review \
    TestInterruptedStageRequiresReview TestRetainedPublicationIntentRequiresTrialReview \
    TestJournalRequiresPristineStateAndExclusiveLock TestUnrecognizedEvidenceBlocksTrialAdvance; do
    trial_proof+=$'\n'"--- PASS: $result (0.01s)"
done
trial_proof+=$'\nPASS\n'"$trial_done"
verify_trial() { awk -v profile=trial -f "$source/support/tests/verify-revisionstore-media-log.awk"; }
printf '%s\n' "$trial_proof" | verify_trial
printf '%s\r\n' "${trial_proof//$'\n'/$'\r\n'}" | verify_trial
for value in "$proof" "$trial_done" "${trial_proof/enospc=verified/enospc=unknown}" \
    "${trial_proof/ intent=verified/}" "${trial_proof/ diagnostic=verified/}" \
    "${trial_proof/--- PASS:/--- SKIP:}" "${trial_proof/TestInterruptedStageRequiresReview/ForeignTest}" \
    "$trial_proof"$'\nPHANTOWD_UPDATE_TRIAL_EXT4_FAILED'; do
    if printf '%s\n' "$value" | verify_trial; then
        echo 'Media verifier accepted incomplete update trial proof' >&2
        exit 1
    fi
done
while IFS= read -r line; do
    case "$line" in *'--- PASS: '*) ;;
        *) continue ;; esac
    if printf '%s\n' "${trial_proof/"$line"/}" | verify_trial; then
        echo 'Media verifier accepted a missing update trial receipt' >&2
        exit 1
    fi
done <<<"$trial_proof"
printf '%s\n' 'PHANTOWD_UPDATE_TRIAL_LOG_CONTROLS_DONE intent=verified diagnostic=verified scope=host-parser-only guest=false'

reboot_line='reboot: Restarting system'
for phase in seed reopen audit; do
    fallback_proof=
    case "$phase" in
        seed)
            stage='PHANTOWD_UPDATE_TRIAL_BOOT_SEED_PREPARED synthetic_ext4=true'
            done='PHANTOWD_UPDATE_TRIAL_BOOT_SEED persisted=boot-observed reset=awaited'
            expected=TestPersistTrialBeforeGuestReset
            ;;
        reopen)
            stage='PHANTOWD_UPDATE_TRIAL_BOOT_REOPEN_PREPARED synthetic_ext4=true'
            done='PHANTOWD_UPDATE_TRIAL_BOOT_REOPEN original_boot=retained replay=refused review=boot-mismatch fallback=confirmed normal_unmount=true'
            expected=TestTrialAfterGuestResetRetainsOriginalBoot
            fallback_proof=$'\n    --- PASS: TestTrialAfterGuestResetRetainsOriginalBoot/retain-stage (0.01s)\n    --- PASS: TestTrialAfterGuestResetRetainsOriginalBoot/restore-review (0.01s)'
            ;;
        audit)
            stage='PHANTOWD_UPDATE_TRIAL_BOOT_AUDIT_PREPARED synthetic_ext4=true readonly=true'
            done='PHANTOWD_UPDATE_TRIAL_BOOT_AUDIT fallback=retained current_boot=different review=required normal_unmount=true'
            expected=TestRetainedFallbackAfterAnotherBootRequiresReview
            ;;
    esac
    proof="$stage"$'\n'"--- PASS: $expected (0.01s)$fallback_proof"$'\nPASS\n'"$done"
    invalid_reboot="$proof"$'\n'"$reboot_line"
    if [ "$phase" != seed ]; then
        proof="$invalid_reboot"
        invalid_reboot=${proof%$'\n'*}
    fi
    verify_boot() { awk -v profile="trial-boot-$phase" -f "$source/support/tests/verify-revisionstore-media-log.awk"; }
    printf '%s\n' "$proof" | verify_boot
    printf '%s\r\n' "${proof//$'\n'/$'\r\n'}" | verify_boot
    for value in "$invalid_reboot" "${proof/--- PASS:/--- SKIP:}" "${proof/"$done"/}" "$proof"$'\n'"$done"; do
        if printf '%s\n' "$value" | verify_boot; then
            echo 'Media verifier accepted incomplete reset or reboot evidence' >&2
            exit 1
        fi
    done
    if [ "$phase" = reopen ] && printf '%s\n' "${proof/"$fallback_proof"/}" | verify_boot; then
        echo 'Media verifier accepted reboot evidence without fallback interruption recovery' >&2
        exit 1
    fi
done
printf '%s\n' 'PHANTOWD_UPDATE_TRIAL_REBOOT_LOG_CONTROLS_DONE seed_requires_no_reboot=true reopen_requires_reboot=true audit_requires_reboot=true'

for phase in prepare recover; do
    case "$phase" in
        prepare) evidence=previous_pending,interrupted_confirmation ;;
        recover) evidence=previous_selected,replay_withheld ;;
    esac
    stage="PHANTOWD_NETWORK_TRIAL_MEDIA_PREPARED phase=$phase synthetic_ext4=true"
    done="PHANTOWD_NETWORK_TRIAL_MEDIA_DONE phase=$phase evidence=$evidence normal_unmount=true"
    replay=
    if [ "$phase" = recover ]; then
        replay='PHANTOWD_NETWORK_TRIAL_KERNEL_REPLAY port=reindexed original=retained unconfirmed=absent confirmed=permanent'
        replay+=$'\n'
    fi
    proof="$stage"$'\n'"$replay"$'--- PASS: TestNetworkTrialAcrossGuestBoots (0.01s)\nPASS\n'"$done"$'\n'"$reboot_line"
    verify_network() { awk -v profile="network-$phase" -f "$source/support/tests/verify-revisionstore-media-log.awk"; }
    printf '%s\n' "$proof" | verify_network
    if [ "$phase" = prepare ]; then
        network_prepare_proof="$proof"
    fi
    for value in "${proof/"$reboot_line"/}" "${proof/--- PASS:/--- SKIP:}" "${proof/evidence=$evidence/evidence=unavailable}"; do
        if printf '%s\n' "$value" | verify_network; then
            echo 'Media verifier accepted incomplete network trial evidence' >&2
            exit 1
        fi
    done
    if [ -n "$replay" ]; then
        for value in "${proof/"$replay"/}" "${proof/"$replay"/"$replay$replay"}"; do
            if printf '%s\n' "$value" | verify_network; then
                echo 'Media verifier accepted missing or repeated kernel replay evidence' >&2
                exit 1
            fi
        done
    fi
done
completion='PHANTOWD_REVISIONSTORE_MEDIA_COMPLETE base_unchanged=true authority=false scope=qemu-only'
printf -v network_pair_proof '%s\n%s\n%s' "$network_prepare_proof" "$proof" "$completion"
verify_network_pair() { awk -v profile=network-pair -f "$source/support/tests/verify-revisionstore-media-log.awk"; }
printf '%s\n' "$network_pair_proof" | verify_network_pair
if printf '%s\n' "${network_pair_proof/"$replay"/}" | verify_network_pair; then
    echo 'Media verifier accepted the paired network trial without kernel replay evidence' >&2
    exit 1
fi
printf '%s\n' 'PHANTOWD_NETWORK_TRIAL_LOG_CONTROLS_DONE prepare_and_recover=verified scope=host-parser-only'
