# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors
function policy() {
    stage = "PHANTOWD_REVISIONSTORE_MEDIA_PREPARED synthetic_ext4=true snapshot=true profiles=2 stages=7 scope=qemu-only"
    done = "PHANTOWD_REVISIONSTORE_MEDIA_DONE sigkill=14 readonly=true enospc=true bootstrap=true normal_unmount=true scope=qemu-only"
    expected[++required] = "TestBootstrapEmptyDirectoryObservationDoesNotInitializeOrChangeMetadata"
    expected[++required] = "TestBootstrapPendingEvidenceIsNeverPromotedOrDiscarded"
    expected[++required] = "TestBootstrapPendingEvidenceIsNeverPromotedOrDiscarded/false"
    expected[++required] = "TestBootstrapPendingEvidenceIsNeverPromotedOrDiscarded/true"
    expected[++required] = "TestBootstrapValidCurrentPolicyObservationDoesNotChangeFilesOrReturnPolicy"
    expected[++required] = "TestBootstrapInvalidOrUnsupportedPolicyIsNeverMissingOrReset"
    split("0 11 2 50", invalid, " ")
    for (i = 1; i <= 4; i++) { expected[++required] = "TestBootstrapInvalidOrUnsupportedPolicyIsNeverMissingOrReset/" invalid[i] }
    expected[++required] = "TestBootstrapUnrecognizedEntriesArePreservedWithoutClaimingEmptyOrConfirmed"
    expected[++required] = "TestBootstrapUnrecognizedEntriesArePreservedWithoutClaimingEmptyOrConfirmed/1"
    expected[++required] = "TestBootstrapUnrecognizedEntriesArePreservedWithoutClaimingEmptyOrConfirmed/16"
    expected[++required] = "TestBootstrapRefusesUnsafeNamedObjectsWithoutOpeningTheirData"
    split("shares.json .shares.pending", roles, " ")
    split("symlink hardlink fifo directory permissions", objects, " ")
    for (r = 1; r <= 2; r++) {
        for (i = 1; i <= 5; i++) { expected[++required] = "TestBootstrapRefusesUnsafeNamedObjectsWithoutOpeningTheirData/" roles[r] "/" objects[i] }
    }
    expected[++required] = "TestBootstrapRefusesBusyCanceledMissingAndOversizedStateWithoutMutation"
    expected[++required] = "TestBootstrapWritableOpenDuringDecodeRefusesEvenWithUnchangedMetadata"
    expected[++required] = "TestBootstrapCancellationDuringDecodeReturnsNoObservation"
    expected[++required] = "TestBootstrapRefusesInvalidCodecDirectoryAndMissingRootWithoutInitialization"
    split("partial-write full-write file-sync file-close before-rename after-rename directory-sync", points, " ")
    # bootstrap_authority_linux_test.go sorts before bootstrap_linux_test.go.
    # Prepend its independently required receipts to the existing collector list.
    for (i = required; i >= 1; i--) { expected[i+5] = expected[i] }
    expected[1] = "TestBootstrapAuthorityRetainsOneLockAcrossFreshReadOnlyObservations"
    expected[2] = "TestBootstrapAuthorityWritableLifetimeDriftKeepsReviewAndLockWithUnchangedMetadata"
    expected[3] = "TestBootstrapAuthorityCanceledReadRetainsReviewButPreworkCancelHasNoEffects"
    expected[4] = "TestBootstrapAuthorityRejectsCopiesSerializationAndInvalidConstruction"
    expected[5] = "TestBootstrapAuthorityUncertainCloseRetainsUnattemptedRootWithoutRetry"
    required += 5
    split("TestBundleSIGKILLRecovery TestNASBundleSIGKILLRecovery", profiles, " ")
    for (p = 1; p <= 2; p++) {
        expected[++required] = profiles[p]
        for (i = 1; i <= 7; i++) { expected[++required] = profiles[p] "/" points[i] }
    }
    expected[++required] = "TestRevisionStoreMediaReadOnlyRetainsConfirmedPolicyAndReview"
    expected[++required] = "TestRevisionStoreMediaFullFilesystemRetainsConfirmedPolicyAndReview"
    split("nas-evidence.json nas-services.json .nas-services.pending .nas-services.intent .nas-services.receipt .nas-services.base", nasRoles, " ")
    expected[++required] = "TestNASEvidenceMediaForeignOwner"
    expected[++required] = "TestNASEvidenceMediaForeignOwner/container"
    for (i = 1; i <= 6; i++) { expected[++required] = "TestNASEvidenceMediaForeignOwner/" nasRoles[i] }
    expected[++required] = "TestNASEvidenceMediaMountCrossings"
    split("same-dev other-dev", mounts, " ")
    for (m = 1; m <= 2; m++) {
        for (i = 1; i <= 6; i++) {
            if (m == 1 && i == 3) continue # Pending is metadata-only, never opened.
            expected[++required] = "TestNASEvidenceMediaMountCrossings/" mounts[m] "-" nasRoles[i]
        }
    }
    expected[++required] = "TestNASBootstrapAdapterNeverImportsLegacyState"
}
function network(phase, evidence) {
    evidence = phase == "prepare" ? "previous_pending,interrupted_confirmation" : "previous_selected,replay_withheld"
    stage = "PHANTOWD_NETWORK_TRIAL_MEDIA_PREPARED phase=" phase " synthetic_ext4=true"
    done = "PHANTOWD_NETWORK_TRIAL_MEDIA_DONE phase=" phase " evidence=" evidence " normal_unmount=true"
    required = 1
    expected[1] = "TestNetworkTrialAcrossGuestBoots"
    kernel_replay = (phase == "recover") ? "PHANTOWD_NETWORK_TRIAL_KERNEL_REPLAY port=reindexed original=retained unconfirmed=absent confirmed=permanent" : ""
}
BEGIN {
    if (profile == "trial-boot-seed") {
        stage = "PHANTOWD_UPDATE_TRIAL_BOOT_SEED_PREPARED synthetic_ext4=true"
        done = "PHANTOWD_UPDATE_TRIAL_BOOT_SEED persisted=boot-observed reset=awaited"
        expected[++required] = "TestPersistTrialBeforeGuestReset"
    } else if (profile == "trial-boot-reopen") {
        stage = "PHANTOWD_UPDATE_TRIAL_BOOT_REOPEN_PREPARED synthetic_ext4=true"
        done = "PHANTOWD_UPDATE_TRIAL_BOOT_REOPEN original_boot=retained replay=refused review=boot-mismatch fallback=confirmed normal_unmount=true"
        expected[++required] = "TestTrialAfterGuestResetRetainsOriginalBoot"
        expected[++required] = "TestTrialAfterGuestResetRetainsOriginalBoot/retain-stage"
        expected[++required] = "TestTrialAfterGuestResetRetainsOriginalBoot/restore-review"
    } else if (profile == "trial-boot-audit") {
        stage = "PHANTOWD_UPDATE_TRIAL_BOOT_AUDIT_PREPARED synthetic_ext4=true readonly=true"
        done = "PHANTOWD_UPDATE_TRIAL_BOOT_AUDIT fallback=retained current_boot=different review=required normal_unmount=true"
        expected[++required] = "TestRetainedFallbackAfterAnotherBootRequiresReview"
    } else if (profile == "network-pair") {
        network("prepare")
        expected_reboots = 2
        completion = "PHANTOWD_REVISIONSTORE_MEDIA_COMPLETE base_unchanged=true authority=false scope=qemu-only"
    } else if (profile == "network-prepare" || profile == "network-recover") {
        network(substr(profile, 9))
        expected_reboots = 1
    } else if (profile == "trial") {
        stage = "PHANTOWD_UPDATE_TRIAL_EXT4_PREPARED synthetic_ext4=true snapshot=true"
        done = "PHANTOWD_UPDATE_TRIAL_EXT4 status=verified short_write=verified enospc=verified intent=verified diagnostic=verified normal_unmount=true"
        expected[++required] = "TestRetainUnpublishedFallbackKeepsCandidateReview"
        split("incomplete_stage synced_intent stage_already_retained", unpublished, " ")
        for (i = 1; i <= 3; i++) { expected[++required] = "TestRetainUnpublishedFallbackKeepsCandidateReview/" unpublished[i] }
        expected[++required] = "TestRestoreUnconfirmedFallbackReviewRequiresIntentAndFreshNextAttempt"
        expected[++required] = "TestFallbackConfirmationRechecksBootAndHealthBeforeRetiringIntent"
        split("last_fresh_sample expired_readiness different_boot clock_moved_backward unavailable_clock", fallback, " ")
        for (i = 1; i <= 5; i++) { expected[++required] = "TestFallbackConfirmationRechecksBootAndHealthBeforeRetiringIntent/" fallback[i] }
        expected[++required] = "TestFirstCandidateObservationIsCurrentWhenPublished"
        split("deadline new_boot clock_regression unavailable_clock still_in_time", firstObservation, " ")
        for (i = 1; i <= 5; i++) { expected[++required] = "TestFirstCandidateObservationIsCurrentWhenPublished/" firstObservation[i] }
        expected[++required] = "TestCandidateConfirmationRechecksDeadlineBeforePublishing"
        split("deadline_at_publication readiness_expired boot_changed readiness_still_current", candidate, " ")
        for (i = 1; i <= 4; i++) { expected[++required] = "TestCandidateConfirmationRechecksDeadlineBeforePublishing/" candidate[i] }
        expected[++required] = "TestFullTrialMediaPreservesReview"
        expected[++required] = "TestTrialDeadlineSurvivesReopeningOnExt4"
        expected[++required] = "TestInspectReviewClassifiesWithoutChangingEvidence"
        split("empty terminal_record partial_stage intent_only intent_and_stage lone_intent invalid_record unfamiliar_evidence", review, " ")
        for (i = 1; i <= 8; i++) { expected[++required] = "TestInspectReviewClassifiesWithoutChangingEvidence/" review[i] }
        expected[++required] = "TestInspectReviewRefusesBusyAndUnsafeDirectory"
        expected[++required] = "TestFallbackPublicationRequiresDurableReceiptAndStillFreshHealth"
        expected[++required] = "TestTrialRecordAfterProcessExit"
        expected[++required] = "TestTrialRecordAfterProcessExit/same_boot_requires_new_confirmation"
        expected[++required] = "TestTrialRecordAfterProcessExit/different_boot_enters_review"
        expected[++required] = "TestInterruptedStageRequiresReview"
        expected[++required] = "TestRetainedPublicationIntentRequiresTrialReview"
        expected[++required] = "TestJournalRequiresPristineStateAndExclusiveLock"
        expected[++required] = "TestUnrecognizedEvidenceBlocksTrialAdvance"
    } else {
        policy()
    }
}
{ sub(/\r$/, "") }
NF { last = $0 }
/^[ \t]*--- PASS: / {
    name = $0
    sub(/^[ \t]*--- PASS: /, "", name)
    if (!sub(/ \([0-9]+(\.[0-9]+)?s\)$/, "", name) || state != 1 || name != expected[++passed]) { refused = 1 }
    next
}
/^PASS$/ {
    if (state != 1 || passed != required) { refused = 1 }
    state = 2
    next
}
/PHANTOWD_/ {
    if (state == 0 && $0 == stage) { state = 1; next }
    if (state == 1 && passed == 0 && $0 == kernel_replay && !replayed) { replayed = 1; next }
    if (state == 2 && $0 == done) { state = 3; next }
    if (profile == "network-pair" && state == 3 && rebooted == 2 && $0 == completion && !completed) {
        completed = 1
        next
    }
    refused = 1
}
/--- (FAIL|SKIP):|^FAIL$|testing: warning: no tests to run|Kernel panic|INTERNAL ERROR|AddressSanitizer|runtime error:|WARNING: DATA RACE/ { refused = 1 }
/reboot: Restarting system/ {
    rebooted++
    if (profile == "network-pair") {
        if (state != 3) { refused = 1 }
        if (rebooted == 1) {
            network("recover")
            state = passed = 0
        }
    }
}
END {
    if (state != 3 || passed != required || refused ||
        (profile == "network-recover" && !replayed) ||
        (profile == "trial-boot-seed" && rebooted != 0) ||
        ((profile == "trial-boot-reopen" || profile == "trial-boot-audit") && rebooted != 1) ||
        (expected_reboots && rebooted != expected_reboots) ||
        (profile == "network-pair" && (!completed || last != completion))) exit 1
}
