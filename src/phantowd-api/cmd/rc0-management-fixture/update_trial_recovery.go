// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

//go:build linux && qemu

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/updatetrial"
)

type trialEvidenceFile struct {
	name, retained string
	data           []byte
	info           os.FileInfo
}

type fallbackStageFixture struct {
	proof, digest string
	files         []trialEvidenceFile
}

func stageFixtureFallbackConfirmation() (fallbackStageFixture, error) {
	binding := consoleTrialBinding()
	initial, err := updatetrial.NewPendingWithHealthDeadline(binding, time.Minute)
	if err != nil {
		return fallbackStageFixture{}, err
	}
	observed, err := initial.ObserveBoot(updatetrial.BootObservation{
		TrialID: binding.TrialID, ImageSHA256: binding.CandidateSHA256, BootID: strings.Repeat("d", 32), At: time.Second,
	})
	if err != nil {
		return fallbackStageFixture{}, err
	}
	review, err := observed.MarkInterrupted()
	if err != nil {
		return fallbackStageFixture{}, err
	}
	boot := updatetrial.BootObservation{
		TrialID: binding.TrialID, ImageSHA256: binding.FallbackSHA256, BootID: strings.Repeat("e", 32), At: 2 * time.Second,
	}
	ready := updatetrial.HealthObservation{Status: updatetrial.Ready, BootID: boot.BootID, At: boot.At}
	approved, err := review.ConfirmFallback(boot, updatetrial.Health{
		Management: ready, Storage: ready, Identity: ready, Cooling: ready,
	}, time.Second)
	if err != nil {
		return fallbackStageFixture{}, err
	}
	currentBytes, err := json.Marshal(review)
	if err != nil {
		return fallbackStageFixture{}, err
	}
	approvalBytes, err := json.Marshal(approved)
	if err != nil {
		return fallbackStageFixture{}, err
	}
	digest := sha256.Sum256(approvalBytes)
	prefix := root + "/.update-trial-" + base64.RawURLEncoding.EncodeToString(digest[:])
	fixture := fallbackStageFixture{
		proof: "/run/rc0-fixture-fallback-approval.json", digest: fmt.Sprintf("%x", digest),
		files: []trialEvidenceFile{
			{name: fixtureBootTrialRoot + "/trial.json", data: currentBytes},
			{name: fixtureBootTrialRoot + "/trial.pending", retained: prefix + "-stage", data: approvalBytes},
			{name: fixtureBootTrialRoot + "/trial.intent", retained: prefix + "-intent"},
		},
	}
	if err := os.Mkdir(fixtureBootTrialRoot, 0700); err != nil {
		return fallbackStageFixture{}, err
	}
	if err := os.WriteFile(fixture.proof, approvalBytes, 0600); err != nil {
		return fallbackStageFixture{}, err
	}
	for i := range fixture.files {
		file := &fixture.files[i]
		if err := os.WriteFile(file.name, file.data, 0600); err != nil {
			return fallbackStageFixture{}, err
		}
		file.info, err = os.Lstat(file.name)
		if err != nil {
			return fallbackStageFixture{}, err
		}
	}
	return fixture, nil
}

func (f fallbackStageFixture) retain(ctx context.Context) error {
	stage := f.files[1]
	if err := f.refuse(ctx, stage.name, f.digest); err != nil {
		return err
	}
	if err := f.refuse(ctx, f.proof, strings.Repeat("0", 64)); err != nil {
		return err
	}
	if err := f.refuse(ctx, f.proof, ""); err != nil {
		return err
	}
	if err := f.check(false); err != nil {
		return err
	}
	for range 2 {
		if err := runFixtureTrialRecovery(ctx, "retain-update-trial-stage", f.proof, f.digest); err != nil {
			return fmt.Errorf("retain approved fallback stage: %w", err)
		}
	}
	if err := f.refuse(ctx, stage.retained, f.digest); err != nil {
		return err
	}
	if err := f.check(true); err != nil {
		return err
	}
	directory, err := os.Open(fixtureBootTrialRoot)
	if err != nil {
		return err
	}
	journal, err := updatetrial.OpenJournal(directory)
	if err != nil {
		return errors.Join(err, directory.Close())
	}
	record, err := journal.Load()
	if err := errors.Join(err, journal.Close(), directory.Close()); err != nil || record.Phase() != updatetrial.ReviewRequired || record.Revision() != 3 {
		return fmt.Errorf("retained candidate review unavailable: %v", err)
	}
	fmt.Println("PHANTOWD_RC0_FALLBACK_STAGE_RETAINED active=refused wrong_pin=refused aliased_proof=refused evidence=preserved review=original retry=verified")
	return nil
}

func (f fallbackStageFixture) refuse(ctx context.Context, approval, digest string) error {
	var exit *exec.ExitError
	if err := runFixtureTrialRecovery(ctx, "retain-update-trial-stage", approval, digest); !errors.As(err, &exit) || ctx.Err() != nil {
		return fmt.Errorf("fallback retention did not refuse: %v", err)
	}
	return nil
}

func (f fallbackStageFixture) check(retained bool) error {
	for _, file := range f.files {
		role := file.name
		if retained && file.retained != "" {
			role = file.retained
			if _, err := os.Lstat(file.name); !errors.Is(err, os.ErrNotExist) {
				return fmt.Errorf("trial evidence was not moved out of the journal: %v", err)
			}
		}
		info, err := os.Lstat(role)
		if err != nil || !os.SameFile(info, file.info) || info.Mode() != file.info.Mode() {
			return fmt.Errorf("trial evidence inode or mode changed: %v", err)
		}
		data, err := os.ReadFile(role)
		if err != nil || !bytes.Equal(data, file.data) {
			return fmt.Errorf("trial evidence bytes changed: %v", err)
		}
	}
	return nil
}

func (f fallbackStageFixture) restoreReview(ctx context.Context) error {
	current, stage, intent := f.files[0], f.files[1], f.files[2]
	if err := os.WriteFile(current.name, stage.data, 0600); err != nil {
		return err
	}
	restore := func(proof string) error {
		return runFixtureTrialRecovery(ctx, "restore-update-trial-review", proof, f.digest)
	}
	var exit *exec.ExitError
	if err := restore(f.proof); !errors.As(err, &exit) || ctx.Err() != nil {
		return fmt.Errorf("console allowed restoration of a completed fallback: %v", err)
	}
	if data, err := os.ReadFile(current.name); err != nil || !bytes.Equal(data, stage.data) {
		return fmt.Errorf("console refusal changed a completed fallback: %v", err)
	}
	if err := os.WriteFile(intent.name, nil, 0600); err != nil {
		return err
	}
	partial := current.data[:16]
	if err := os.WriteFile(stage.name, partial, 0600); err != nil {
		return err
	}
	if err := restore(current.name); !errors.As(err, &exit) || ctx.Err() != nil {
		return fmt.Errorf("console allowed current record as independent approval: %v", err)
	}
	for range 2 {
		if err := restore(f.proof); err != nil {
			return fmt.Errorf("console could not restore the original review: %w", err)
		}
	}
	if data, err := os.ReadFile(current.name); err != nil || !bytes.Equal(data, current.data) {
		return fmt.Errorf("console did not restore the exact prior review: %v", err)
	}
	recoveredStage := strings.TrimSuffix(stage.retained, "-stage") + "-r1"
	if data, err := os.ReadFile(recoveredStage); err != nil || !bytes.Equal(data, partial) {
		return fmt.Errorf("console lost the interrupted restoration evidence: %v", err)
	}
	if _, err := os.Lstat(intent.name); !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("restored review is still fenced by intent: %v", err)
	}
	fmt.Println("PHANTOWD_RC0_FALLBACK_REVIEW_RESTORED completed=refused aliased_proof=refused interrupted_restore=retained review=original retry=verified")
	return nil
}

func runFixtureTrialRecovery(ctx context.Context, action, approval, digest string) error {
	state, err := os.Open(root)
	if err != nil {
		return err
	}
	proof, err := os.Open(approval)
	if err != nil {
		return errors.Join(err, state.Close())
	}
	cmd := exec.CommandContext(ctx, initHook, action, digest)
	cmd.ExtraFiles = []*os.File{state, proof}
	_, err = cmd.Output()
	return errors.Join(err, closeBootGrants(cmd))
}
