// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

//go:build linux && qemu

package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"strconv"

	"golang.org/x/sys/unix"
)

const (
	retainedPolicyStage = "/.nas-policy.provisioning"
	retainedEvidence    = "/nas-evidence.json"
	retainedPolicy      = "/nas-services.json"
	retainedFixtureData = "synthetic partial policy record"
	retainedInodeProof  = recoveryInputs + "/retained-inode"
)

func retainInitialStage(ctx context.Context, allow bool) error {
	parent, err := os.Open(initialStateParent)
	if err != nil {
		return err
	}
	cmd := exec.CommandContext(ctx, api, "--retain-incomplete-rc0-state")
	cmd.Env, cmd.ExtraFiles = []string{}, []*os.File{parent}
	raw, err := cmd.Output()
	if closeErr := parent.Close(); closeErr != nil {
		return closeErr
	}
	var exit *exec.ExitError
	refused := errors.As(err, &exit) && exit.ExitCode() == 1
	if len(raw) != 0 || ctx.Err() != nil || (allow && err != nil) || (!allow && !refused) {
		return fmt.Errorf("unexpected retained initial-state result (allowed=%v): %w", allow, err)
	}
	return nil
}

func rehearseIncompleteRetention(ctx context.Context) error {
	if err := retainInitialStage(ctx, false); err != nil {
		return err
	}
	if err := os.Mkdir(initialStateStage, 0700); err != nil {
		return err
	}
	// The TLS writer can leave a zero-mode file before chmod.
	tlsStage := initialStateStage + "/.management-tls.provisioning"
	if err := os.WriteFile(tlsStage, nil, 0000); err != nil {
		return err
	}
	if err := checkInitialStateReview(ctx, "stage-incomplete", "absent", "incomplete", "", 0, "accounts", "management-tls.pem", "nas-policy"); err != nil {
		return err
	}
	if err := os.Remove(tlsStage); err != nil {
		return err
	}
	if err := reviewPendingInitialAccount(ctx); err != nil {
		return err
	}
	unfamiliar := initialStateStage + "/unfamiliar"
	if err := os.WriteFile(unfamiliar, []byte("fixture"), 0600); err != nil {
		return err
	}
	if err := retainInitialStage(ctx, false); err != nil {
		return err
	}
	if err := os.Remove(unfamiliar); err != nil {
		return err
	}
	for i := 1; i <= 3; i++ {
		if i > 1 {
			if err := os.Mkdir(initialStateStage, 0700); err != nil {
				return err
			}
		}
		if err := prepareIncompleteRetention(i); err != nil {
			return err
		}
		if i == 2 {
			if err := rehearseUnavailableRetention(ctx); err != nil {
				return err
			}
		}
		for range 2 {
			if err := retainInitialStage(ctx, true); err != nil {
				return err
			}
		}
		if err := checkInitialStateReview(ctx, "incomplete-stage-retained", "absent", "absent", "present", i); err != nil {
			return err
		}
	}
	if err := os.Mkdir(initialStateStage, 0700); err != nil {
		return err
	}
	var before, after unix.Stat_t
	if err := unix.Lstat(initialStateStage, &before); err != nil {
		return err
	}
	if err := retainInitialStage(ctx, false); err != nil {
		return err
	}
	if err := unix.Lstat(initialStateStage, &after); err != nil || before != after {
		return errors.New("retention changed the active stage when all slots were full")
	}
	if err := os.Remove(initialStateStage); err != nil {
		return err
	}
	return verifyRetainedFixture()
}

func prepareIncompleteRetention(attempt int) error {
	partial := initialStateStage + retainedPolicyStage
	if err := os.Mkdir(partial, 0700); err != nil {
		return err
	}
	if err := os.WriteFile(partial+retainedEvidence, []byte(retainedFixtureData+strconv.Itoa(attempt)), 0600); err != nil {
		return err
	}
	if err := os.WriteFile(partial+retainedPolicy, nil, 0600); err != nil {
		return err
	}
	var stamp unix.Stat_t
	if err := unix.Lstat(initialStateStage, &stamp); err != nil {
		return err
	}
	return os.WriteFile(retainedInodeProof+strconv.Itoa(attempt), strconv.AppendUint(nil, uint64(stamp.Ino), 10), 0600)
}

func rehearseUnavailableRetention(ctx context.Context) error {
	unexpected := initialRetained + "/unfamiliar"
	if err := os.WriteFile(unexpected, nil, 0600); err != nil {
		return err
	}
	if err := retainInitialStage(ctx, false); err != nil {
		return err
	}
	if err := os.Remove(unexpected); err != nil {
		return err
	}
	hole := initialRetained + "-3"
	if err := os.Mkdir(hole, 0700); err != nil {
		return err
	}
	if err := checkInitialStateReview(ctx, "review-required", "absent", "incomplete", "unavailable", 0,
		"accounts", "management-tls.pem", "nas-policy"); err != nil {
		return err
	}
	if err := retainInitialStage(ctx, false); err != nil {
		return err
	}
	return os.Remove(hole)
}

func reviewPendingInitialAccount(ctx context.Context) error {
	account, err := user.Lookup("phantowd")
	if err != nil {
		return err
	}
	uid, uidErr := strconv.Atoi(account.Uid)
	gid, gidErr := strconv.Atoi(account.Gid)
	if err := errors.Join(uidErr, gidErr); err != nil {
		return err
	}
	role := initialStateStage + "/accounts"
	if err := os.Mkdir(role, 0700); err != nil {
		return err
	}
	if err := checkInitialStateReview(ctx, "stage-incomplete", "absent", "incomplete", "", 0, "accounts", "management-tls.pem", "nas-policy"); err != nil {
		return err
	}
	pending := role + "/.accounts.pending"
	if err := os.WriteFile(pending, nil, 0600); err != nil {
		return err
	}
	if err := errors.Join(os.Chown(role, uid, gid), os.Chown(pending, uid, gid)); err != nil {
		return err
	}
	if err := checkInitialStateReview(ctx, "stage-incomplete", "absent", "incomplete", "", 0, "accounts", "management-tls.pem", "nas-policy"); err != nil {
		return err
	}
	if err := os.Remove(pending); err != nil {
		return err
	}
	return os.Remove(role)
}

func preserveCompleteInitialStage(ctx context.Context) error {
	// Leave room in the fixture's retention roster to exercise the complete-stage guard.
	last := initialRetained + "-3"
	holder := last + ".fixture"
	if err := os.Rename(last, holder); err != nil {
		return err
	}
	refusal := retainInitialStage(ctx, false)
	return errors.Join(refusal, os.Rename(holder, last))
}

func verifyRetainedFixture() error {
	for i, path := range []string{initialRetained, initialRetained + "-2", initialRetained + "-3"} {
		attempt := strconv.Itoa(i + 1)
		inode, err := os.ReadFile(retainedInodeProof + attempt)
		if err != nil {
			return err
		}
		var observed unix.Stat_t
		if unix.Lstat(path, &observed) != nil || string(inode) != strconv.FormatUint(uint64(observed.Ino), 10) ||
			observed.Mode != unix.S_IFDIR|0700 {
			return fmt.Errorf("retained initial stage %d identity changed", i+1)
		}
		evidence, err := os.ReadFile(path + retainedPolicyStage + retainedEvidence)
		if err != nil || string(evidence) != retainedFixtureData+attempt {
			return fmt.Errorf("retained partial policy %d bytes changed", i+1)
		}
		empty, err := os.ReadFile(path + retainedPolicyStage + retainedPolicy)
		if err != nil || len(empty) != 0 {
			return fmt.Errorf("retained incomplete policy %d unexpectedly changed", i+1)
		}
	}
	return nil
}
