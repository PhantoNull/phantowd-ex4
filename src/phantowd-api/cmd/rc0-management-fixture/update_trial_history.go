// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

//go:build linux && qemu

package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/bootidentity"
	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/updatetrial"
)

func proveTrialConfirmationHistory(role string, check func(string) error) error {
	bootID, elapsed, err := bootidentity.ReadWithElapsed()
	bootID = strings.ReplaceAll(bootID, "-", "")
	if err != nil || elapsed < time.Millisecond {
		return errors.New("fixture could not observe the running boot clock")
	}
	previousBootID := strings.Repeat("6", 32)
	if bootID == previousBootID {
		previousBootID = strings.Repeat("7", 32)
	}
	binding := updatetrial.Binding{
		TrialID: strings.Repeat("3", 32), CandidateSHA256: strings.Repeat("4", 64), FallbackSHA256: strings.Repeat("5", 64),
	}
	pending, err := updatetrial.NewPendingWithHealthDeadline(binding, elapsed/2)
	if err != nil {
		return err
	}
	candidateBoot := updatetrial.BootObservation{
		TrialID: binding.TrialID, ImageSHA256: binding.CandidateSHA256, BootID: bootID, At: elapsed / 4,
	}
	expired, err := pending.ObserveBoot(candidateBoot)
	if err != nil {
		return err
	}
	fallbackBoot := updatetrial.BootObservation{
		TrialID: binding.TrialID, ImageSHA256: binding.FallbackSHA256, BootID: previousBootID, At: elapsed / 4,
	}
	historical, err := trialHistoryFallback(expired, fallbackBoot)
	if err != nil {
		return err
	}
	candidateBoot.BootID, fallbackBoot.BootID = previousBootID, bootID
	previousCandidate, err := pending.ObserveBoot(candidateBoot)
	if err != nil {
		return err
	}
	confirmed, err := trialHistoryFallback(previousCandidate, fallbackBoot)
	if err != nil {
		return err
	}
	for _, test := range []struct {
		record updatetrial.Record
		status string
	}{
		{expired, "candidate_confirmation_expired"},
		{confirmed, "fallback_confirmed"},
		{historical, "fallback_confirmation_historical"},
	} {
		path := role + "/trial.json"
		data, err := json.Marshal(test.record)
		if err != nil {
			return err
		}
		if err := os.WriteFile(path, data, 0600); err != nil {
			return err
		}
		if err := errors.Join(checkTrialRecordObservation(path, test.status, check), os.Remove(path)); err != nil {
			return err
		}
	}
	fmt.Println("PHANTOWD_RC0_TRIAL_CONFIRMATION_HISTORY candidate=deadline_expired fallback_current=confirmed fallback_previous=review https=authenticated journal=unchanged")
	return nil
}

func trialHistoryFallback(candidate updatetrial.Record, boot updatetrial.BootObservation) (updatetrial.Record, error) {
	review, err := candidate.MarkInterrupted()
	if err != nil {
		return updatetrial.Record{}, err
	}
	ready := updatetrial.HealthObservation{Status: updatetrial.Ready, BootID: boot.BootID, At: boot.At}
	return review.ConfirmFallback(boot, updatetrial.Health{Management: ready, Storage: ready, Identity: ready, Cooling: ready}, time.Second)
}
