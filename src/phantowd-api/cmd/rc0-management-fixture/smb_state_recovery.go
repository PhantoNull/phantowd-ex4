// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

//go:build linux && qemu

package main

import (
	"context"
	"encoding/json"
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
	rejected := func(operation string, err error) error {
		var exit *exec.ExitError
		if !errors.As(err, &exit) || ctx.Err() != nil {
			return fmt.Errorf("%s unexpectedly returned %v", operation, err)
		}
		return nil
	}
	refused := func(operation string, err error) error {
		if err := rejected(operation, err); err != nil {
			return err
		}
		for _, path := range []string{sambaRole, missing} {
			if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
				return fmt.Errorf("%s unexpectedly created %s", operation, path)
			}
		}
		return nil
	}
	if err := proveSambaStateReview(ctx, "unprovisioned", "absent", "absent"); err != nil {
		return err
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
	if err := proveSambaStateReview(ctx, "staged-empty", "absent", "empty", "state"); err != nil {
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
	if err := proveSambaStateReview(ctx, "review-required", "absent", "requires-review"); err != nil {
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
	if err := proveSambaStateReview(ctx, "published-empty", "empty", "absent"); err != nil {
		return err
	}
	stateInfo, err := os.Stat(sambaRole + "/state")
	if err != nil {
		return err
	}
	if err := resume(); err != nil {
		return fmt.Errorf("Samba recovery could not confirm the published empty state: %w", err)
	}
	if err := rejected("ordinary provisioning of published state", provisionSambaState(ctx)); err != nil {
		return err
	}
	for _, path := range []string{sambaRole + "/private/fixture.tdb", sambaRole + "/state/fixture.tdb"} {
		if err := os.WriteFile(path, []byte(preserved), 0600); err != nil {
			return err
		}
		if err := rejected("confirmation with committed Samba data", resume()); err != nil {
			return err
		}
		if err := proveSambaStateReview(ctx, "published-data", "contains-data", "absent"); err != nil {
			return err
		}
		if data, err := os.ReadFile(path); err != nil || string(data) != preserved {
			return errors.New("Samba recovery changed committed data")
		}
		if err := os.Remove(path); err != nil {
			return err
		}
	}
	if err := os.Mkdir(stage, 0700); err != nil {
		return err
	}
	if err := rejected("confirmation with both a stage and published state", resume()); err != nil {
		return err
	}
	if err := proveSambaStateReview(ctx, "review-required", "empty", "empty", "private", "state"); err != nil {
		return err
	}
	if err := os.Remove(stage); err != nil {
		return errors.New("Samba recovery did not retain the conflicting stage")
	}
	for path, original := range map[string]os.FileInfo{
		sambaRole: stageInfo, sambaRole + "/private": privateInfo, sambaRole + "/state": stateInfo,
	} {
		if current, err := os.Stat(path); err != nil || !os.SameFile(original, current) {
			return errors.New("Samba recovery replaced an originally published directory")
		}
	}
	fmt.Println("PHANTOWD_RC0_SAMBA_STATE_DIAGNOSTICS absent=verified partial=verified published_empty=verified published_data=verified unsafe=reported collision=reported")
	fmt.Println("PHANTOWD_RC0_SAMBA_STATE_RECOVERY ordinary=refused absent=refused unknown=retained nonempty=retained unsafe=refused published=original retry=verified used=refused collision=refused")
	return nil
}

func proveSambaStateReview(ctx context.Context, state, published, staged string, missing ...string) error {
	fd, err := os.Open(root)
	if err != nil {
		return err
	}
	cmd := exec.CommandContext(ctx, api, "--review-rc0-samba-state")
	cmd.ExtraFiles = []*os.File{fd}
	output, err := cmd.Output()
	if err := errors.Join(err, fd.Close(), ctx.Err()); err != nil {
		return fmt.Errorf("review Samba state %s: %w", state, err)
	}
	suffix := ""
	if len(missing) != 0 {
		data, err := json.Marshal(missing)
		if err != nil {
			return err
		}
		suffix = `,"missing_stage_roles":` + string(data)
	}
	expected := fmt.Sprintf(`{"schema_version":1,"state":%q,"published":%q,"staged":%q%s}`+"\n",
		state, published, staged, suffix)
	if string(output) != expected {
		return fmt.Errorf("Samba state review did not report %s", state)
	}
	return nil
}
