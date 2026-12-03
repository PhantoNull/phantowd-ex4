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
)

func proveSambaStateRecovery(ctx context.Context) error {
	const stage = root + "/.samba-state.provisioning"
	const private = stage + "/private"
	const missing = stage + "/state"
	const preserved = "unpublished Samba fixture evidence"
	resume := func() error {
		return provision(ctx, exec.CommandContext(ctx, api, "--resume-rc0-samba-state"), root, nil)
	}
	refused := func(operation string, err error) error {
		var exit *exec.ExitError
		if !errors.As(err, &exit) || ctx.Err() != nil {
			return fmt.Errorf("%s unexpectedly returned %v", operation, err)
		}
		for _, path := range []string{sambaRole, missing} {
			if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
				return fmt.Errorf("%s unexpectedly created %s", operation, path)
			}
		}
		return nil
	}
	if err := refused("resume without stage", resume()); err != nil {
		return err
	}
	if err := os.Mkdir(stage, 0700); err != nil {
		return err
	}
	if err := os.Mkdir(private, 0700); err != nil {
		return err
	}
	stageInfo, err := os.Stat(stage)
	if err != nil {
		return err
	}
	privateInfo, err := os.Stat(private)
	if err != nil {
		return err
	}
	if err := refused("ordinary initialization with stage", provisionSambaState(ctx)); err != nil {
		return err
	}
	for _, path := range []string{stage + "/unexpected", private + "/fixture.tdb"} {
		if err := os.WriteFile(path, []byte(preserved), 0600); err != nil {
			return err
		}
		if err := refused("resume with unexpected content", resume()); err != nil {
			return err
		}
		if data, err := os.ReadFile(path); err != nil || string(data) != preserved {
			return errors.New("Samba state recovery changed the retained content")
		}
		if err := os.Remove(path); err != nil {
			return err
		}
	}
	if err := os.Chmod(private, 0755); err != nil {
		return err
	}
	if err := refused("resume with an unsafe directory mode", resume()); err != nil {
		return err
	}
	if err := os.Chmod(private, 0700); err != nil {
		return err
	}
	if err := resume(); err != nil {
		return fmt.Errorf("resume incomplete Samba state: %w", err)
	}
	if current, err := os.Stat(sambaRole); err != nil || !os.SameFile(stageInfo, current) {
		return errors.New("Samba recovery replaced the staging directory")
	}
	if current, err := os.Stat(sambaRole + "/private"); err != nil || !os.SameFile(privateInfo, current) {
		return errors.New("Samba recovery replaced the existing private role")
	}
	if entries, err := os.ReadDir(sambaRole + "/state"); err != nil || len(entries) != 0 {
		return errors.New("Samba recovery did not create an empty state role")
	}
	if _, err := os.Lstat(stage); !errors.Is(err, os.ErrNotExist) {
		return errors.New("Samba recovery did not finish publication")
	}
	var exit *exec.ExitError
	if err := resume(); !errors.As(err, &exit) || ctx.Err() != nil {
		return fmt.Errorf("Samba recovery accepted already committed state: %v", err)
	}
	fmt.Println("PHANTOWD_RC0_SAMBA_STATE_RECOVERY ordinary=refused absent=refused unknown=retained nonempty=retained unsafe=refused published=original replay=refused")
	return nil
}
