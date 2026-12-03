// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

//go:build linux && qemu

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"time"

	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/updatetrial"
	"golang.org/x/sys/unix"
)

const fixtureBootTrialRoot = root + "/update-trial"

func consoleTrialBinding() updatetrial.Binding {
	return updatetrial.Binding{
		TrialID: strings.Repeat("a", 32), CandidateSHA256: strings.Repeat("b", 64),
		FallbackSHA256: strings.Repeat("c", 64),
	}
}

func seedConsoleUpdateTrial() (result error) {
	if err := os.Mkdir(fixtureBootTrialRoot, 0700); err != nil {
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
	defer func() { result = errors.Join(result, journal.Close(), directory.Close()) }()
	binding := consoleTrialBinding()
	pending, err := updatetrial.NewPendingWithHealthDeadline(binding, 5*time.Minute)
	if err != nil {
		return err
	}
	if err := journal.Begin(pending); err != nil {
		return err
	}
	observed, err := journal.ObserveBoot(pending.Revision(), binding.TrialID, binding.CandidateSHA256)
	if err != nil || observed.Phase() != updatetrial.BootObserved {
		return errors.Join(errors.New("failed to record the original guest boot"), err)
	}
	return nil
}

func refuseConsoleUpdateTrial(cmd *exec.Cmd) error {
	output, err := cmd.Output()
	var exit *exec.ExitError
	if !errors.As(err, &exit) || len(output) != 0 ||
		!bytes.Contains(exit.Stderr, []byte("update trial evidence unavailable")) {
		return errors.New("unavailable console trial review did not refuse")
	}
	return nil
}

func checkConsoleUpdateTrial(cmd *exec.Cmd, want updatetrial.ReviewReport) error {
	expected, err := json.Marshal(want)
	if err != nil {
		return err
	}
	output, err := cmd.Output()
	if err != nil || !bytes.Equal(output, append(expected, '\n')) {
		return fmt.Errorf("console trial review got %q, want %s: %v", output, expected, err)
	}
	return nil
}

func proveConsoleUpdateTrial(ctx context.Context) error {
	ordinary := func() *exec.Cmd { return exec.CommandContext(ctx, initHook, "update-trial") }
	refused := ordinary()
	refused.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 65534, Gid: 65534}}
	if err := refuseConsoleUpdateTrial(refused); err != nil {
		return err
	}
	const current = fixtureBootTrialRoot + "/trial.json"
	var before, after unix.Stat_t
	if err := unix.Stat(current, &before); err != nil {
		return err
	}
	want := updatetrial.ReviewReport{
		SchemaVersion: 1, State: "current-record", ReviewRequired: true,
		Revision: 2, Phase: updatetrial.BootObserved, RunningBoot: "different-boot",
		HealthDeadlineStatus: "unavailable",
	}
	if err := checkConsoleUpdateTrial(ordinary(), want); err != nil {
		return err
	}
	checkPair := func(candidate, fallback, expected string) error {
		pair := exec.CommandContext(ctx, initHook, "update-trial", candidate, fallback)
		result := want
		result.ExpectedImageBinding = expected
		return checkConsoleUpdateTrial(pair, result)
	}
	binding := consoleTrialBinding()
	if err := checkPair(binding.CandidateSHA256, binding.FallbackSHA256, "matched"); err != nil {
		return err
	}
	if err := checkPair(binding.FallbackSHA256, binding.CandidateSHA256, "mismatched"); err != nil {
		return err
	}
	for _, args := range [][]string{{"update-trial", binding.CandidateSHA256}, {"update-trial", binding.CandidateSHA256, binding.FallbackSHA256, "extra"}} {
		output, err := exec.CommandContext(ctx, initHook, args...).Output()
		var exit *exec.ExitError
		if !errors.As(err, &exit) || exit.ExitCode() != 2 || len(output) != 0 {
			return errors.New("console trial review accepted the wrong number of operands")
		}
	}
	if err := refuseConsoleUpdateTrial(exec.CommandContext(ctx, initHook, "update-trial", "", "")); err != nil {
		return err
	}
	if err := refuseConsoleUpdateTrial(exec.CommandContext(ctx, api, "--review-update-trial", "--from-rc0-boot",
		"--expected-trial-candidate=", "--expected-trial-fallback=")); err != nil {
		return err
	}
	const intent = fixtureBootTrialRoot + "/trial.intent"
	if err := os.WriteFile(intent, nil, 0600); err != nil {
		return err
	}
	if err := checkRetainedConsoleTrialIntent(ctx); err != nil {
		return err
	}
	if err := unix.Stat(current, &after); err != nil || after != before {
		return errors.New("console trial review changed the retained record")
	}
	retained := fixtureBootTrialRoot + ".fixture"
	if err := os.Rename(fixtureBootTrialRoot, retained); err != nil {
		return err
	}
	emptyErr := os.Mkdir(fixtureBootTrialRoot, 0700)
	if emptyErr == nil {
		empty := updatetrial.ReviewReport{SchemaVersion: 1, State: "empty-directory", RunningBoot: "not-recorded"}
		ordinaryErr := checkConsoleUpdateTrial(ordinary(), empty)
		empty.ReviewRequired, empty.ExpectedImageBinding = true, "unavailable"
		pairErr := checkConsoleUpdateTrial(exec.CommandContext(ctx, initHook, "update-trial",
			binding.CandidateSHA256, binding.FallbackSHA256), empty)
		emptyErr = errors.Join(ordinaryErr, pairErr, os.Remove(fixtureBootTrialRoot))
	}
	return errors.Join(emptyErr, os.Rename(retained, fixtureBootTrialRoot))
}

func checkRetainedConsoleTrialIntent(ctx context.Context) error {
	return checkConsoleUpdateTrial(exec.CommandContext(ctx, initHook, "update-trial"), updatetrial.ReviewReport{
		SchemaVersion: 1, State: "publication-intent", ReviewRequired: true, RunningBoot: "unavailable",
	})
}
