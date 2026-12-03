// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

//go:build linux && qemu

package main

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"os/exec"

	"github.com/PhantoNull/phantowd-ex4/phantowd-api/admincredentials"
	"golang.org/x/sys/unix"
)

func reviewRC0Administrator(ctx context.Context) ([]byte, error) {
	state, err := os.Open(root)
	if err != nil {
		return nil, err
	}
	cmd := exec.CommandContext(ctx, api, "--review-rc0-administrator")
	cmd.ExtraFiles = []*os.File{state}
	data, err := cmd.Output()
	return data, errors.Join(err, state.Close())
}

func retainRC0AdministratorStage(ctx context.Context, revision string) error {
	cmd := exec.CommandContext(ctx, api, "--retain-rc0-administrator-stage", "--expected-administrator-revision", revision)
	return provision(ctx, cmd, root, nil)
}

func proveRC0AdministratorReview(ctx context.Context, credentials []byte, confirmedTLS string) error {
	const valid = "{\"schema_version\":1,\"state\":\"current-record\",\"revision\":1}\n"
	const pending = "{\"schema_version\":1,\"state\":\"pending-evidence\"}\n"
	const contents = "unpublished fixture credential stage\n"
	accounts := root + "/accounts/"
	var current, after unix.Stat_t
	if err := unix.Stat(accounts+"accounts.json", &current); err != nil {
		return err
	}
	if data, err := reviewRC0Administrator(ctx); err != nil || string(data) != valid {
		return errors.Join(errors.New("administrator review did not recognize the original record"), err)
	}
	storage, err := os.ReadFile(storageProof)
	if err != nil {
		return err
	}
	confirmedStorage := fmt.Sprintf("%x", sha256.Sum256(storage))
	publish := func() error {
		return publishProvisionedState(ctx, initialStateParent, proof, confirmedTLS, confirmedStorage)
	}
	if err := publish(); err != nil {
		return fmt.Errorf("publish with the original administrator record: %w", err)
	}
	if err := checkInitStatus(ctx, "stopped", ""); err != nil {
		return err
	}
	stage := accounts + admincredentials.PendingName
	writeStage := func(contents string) error {
		f, err := os.OpenFile(stage, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if err != nil {
			return err
		}
		_, writeErr := f.WriteString(contents)
		return errors.Join(writeErr, f.Chown(int(current.Uid), int(current.Gid)), f.Close())
	}
	if err := writeStage(contents); err != nil {
		return err
	}
	var before unix.Stat_t
	if err := unix.Stat(stage, &before); err != nil {
		return err
	}
	if data, err := reviewRC0Administrator(ctx); err != nil || string(data) != pending {
		return errors.Join(errors.New("administrator review did not distinguish pending evidence"), err)
	}
	if unix.Stat(stage, &after) != nil || before != after ||
		unix.Stat(accounts+"accounts.json", &after) != nil || current != after {
		return errors.New("administrator review altered credential metadata")
	}
	if err := checkInitStatus(ctx, "review-required", "administrator-state-unconfirmed"); err != nil {
		return err
	}
	var exit *exec.ExitError
	if err := runInitHook(ctx, "start"); !errors.As(err, &exit) || ctx.Err() != nil {
		return errors.Join(errors.New("normal init did not refuse a pending administrator stage after grant publication"), err)
	}
	if err := errors.Join(runtimeAbsent(), withdrawInitGrant(ctx)); err != nil {
		return err
	}
	if err := publish(); !errors.As(err, &exit) || ctx.Err() != nil {
		return errors.Join(errors.New("provisioned-state publication did not refuse a pending administrator stage"), err)
	}
	if err := publishInitGrant(ctx, proof, nil); !errors.As(err, &exit) || ctx.Err() != nil {
		return errors.Join(errors.New("direct boot-grant publication did not refuse a pending administrator stage"), err)
	}
	if err := checkInitStatus(ctx, "waiting-for-grant", ""); err != nil {
		return err
	}
	if err := retainRC0AdministratorStage(ctx, "2"); !errors.As(err, &exit) || ctx.Err() != nil {
		return errors.New("administrator retention accepted an unrelated revision")
	}
	if unix.Stat(stage, &after) != nil || before != after {
		return errors.New("a refused administrator recovery altered the pending stage")
	}
	if err := retainRC0AdministratorStage(ctx, "1"); err != nil {
		return fmt.Errorf("retain administrator stage: %w", err)
	}
	retained := root + "/.accounts.retained"
	if err := unix.Stat(retained, &after); err != nil {
		return err
	}
	after.Ctim = before.Ctim
	if after != before || unix.Stat(accounts+"accounts.json", &after) != nil || current != after ||
		unix.Lstat(stage, &after) != unix.ENOENT {
		return errors.New("administrator recovery replaced the current record or lost the original staged inode")
	}
	if err := retainRC0AdministratorStage(ctx, "1"); err != nil {
		return fmt.Errorf("reconcile retained administrator stage: %w", err)
	}
	const second = "separate unpublished fixture credential stage\n"
	if err := writeStage(second); err != nil {
		return err
	}
	if err := retainRC0AdministratorStage(ctx, "1"); !errors.As(err, &exit) || ctx.Err() != nil {
		return errors.New("administrator retention accepted an occupied retention slot")
	}
	for path, want := range map[string]string{retained: contents, stage: second} {
		if data, err := os.ReadFile(path); err != nil || string(data) != want {
			return errors.Join(errors.New("administrator recovery changed private staged bytes"), err)
		}
	}
	if err := os.Remove(stage); err != nil {
		return err
	}
	if data, err := reviewRC0Administrator(ctx); err != nil || string(data) != valid {
		return errors.Join(errors.New("administrator recovery hid the original valid revision"), err)
	}
	if err := publish(); err != nil {
		return fmt.Errorf("publish with the confirmed administrator after retention: %w", err)
	}
	if err := runInitHook(ctx, "start"); err != nil {
		return fmt.Errorf("start management after retaining the administrator stage: %w", err)
	}
	fingerprint, loginErr := observeHTTPS(ctx, credentials)
	if fingerprint != confirmedTLS {
		loginErr = errors.Join(loginErr, errors.New("administrator recovery did not retain the trusted HTTPS identity"))
	}
	if err := errors.Join(loginErr, runInitHook(ctx, "stop")); err != nil {
		return err
	}
	if err := withdrawInitGrant(ctx); err != nil {
		return err
	}
	fmt.Println("PHANTOWD_RC0_ADMIN_REVIEW active=refused current=verified pending=retained credential_details=omitted")
	fmt.Println("PHANTOWD_RC0_ADMIN_BOOT_GATE staged_after_grant=review start=refused publication=refused direct_publication=refused evidence=preserved")
	fmt.Println("PHANTOWD_RC0_ADMIN_STAGE_RECOVERY wrong_revision=refused current=unchanged stage_inode=retained retry=verified collision=refused publication=verified https=authenticated")
	return nil
}
