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
	"syscall"

	"golang.org/x/sys/unix"
)

func proveNFSStateProvision(ctx context.Context) (result error) {
	const published = "/nfs-status"
	const staging = "/.nfs-status.provisioning"
	run := func(directory, mode string) error {
		return provision(ctx, exec.CommandContext(ctx, api, "--"+mode+"-rc0-nfs-state"), directory, nil)
	}
	refuse := func(directory, mode, condition string) error {
		var exit *exec.ExitError
		if err := run(directory, mode); !errors.As(err, &exit) || ctx.Err() != nil {
			return fmt.Errorf("NFS state %s did not refuse %s: %v", mode, condition, err)
		}
		return nil
	}
	check := func(parent string) error {
		if _, err := os.Lstat(parent + staging); !errors.Is(err, os.ErrNotExist) {
			return errors.New("NFS state published with a remaining stage")
		}
		for _, path := range []string{parent + published, parent + published + "/sm", parent + published + "/sm.bak"} {
			var info unix.Stat_t
			if err := unix.Lstat(path, &info); err != nil || info.Mode != unix.S_IFDIR|0700 ||
				info.Uid != 465 || info.Gid != 465 {
				return fmt.Errorf("invalid published NFS state directory: %v", err)
			}
		}
		return nil
	}
	// A real inherited directory lock must prevent even the initial mkdir.
	locked, err := os.Open(root)
	if err != nil {
		return err
	}
	if err := unix.Flock(int(locked.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		return errors.Join(err, locked.Close())
	}
	if err := errors.Join(refuse(root, "provision", "a held state root"), locked.Close()); err != nil {
		return err
	}
	if _, err := os.Lstat(root + staging); !errors.Is(err, os.ErrNotExist) {
		return errors.New("refused NFS state provision changed the held root")
	}
	if err := run(root, "provision"); err != nil {
		return err
	}
	if err := check(root); err != nil {
		return err
	}
	if err := refuse(root, "provision", "an existing published role"); err != nil {
		return err
	}

	// Use a second directory on the same disposable ext4 mount for partial
	// staging, populated-stage refusal and explicit recovery.
	partial, err := os.MkdirTemp(root, ".nfs-provision-fixture-")
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, os.RemoveAll(partial)) }()
	if err := refuse(partial, "resume", "absent staging and final roles"); err != nil {
		return err
	}
	if err := os.Mkdir(partial+staging, 0700); err != nil {
		return err
	}
	if err := os.Symlink(root+published+"/sm", partial+staging+"/sm"); err != nil {
		return err
	}
	if err := refuse(partial, "resume", "a redirected child"); err != nil {
		return err
	}
	if target, err := os.Readlink(partial + staging + "/sm"); err != nil || target != root+published+"/sm" {
		return errors.New("NFS state recovery altered the refused symlink")
	}
	if _, err := os.Lstat(partial + staging + "/sm.bak"); !errors.Is(err, os.ErrNotExist) {
		return errors.New("NFS state recovery wrote before validating the full stage")
	}
	if err := os.Remove(partial + staging + "/sm"); err != nil {
		return err
	}
	if err := os.Mkdir(partial+staging+"/sm", 0700); err != nil {
		return err
	}
	marker := partial + staging + "/sm/existing"
	if err := os.WriteFile(marker, []byte("keep"), 0600); err != nil {
		return err
	}
	if err := refuse(partial, "resume", "a populated child"); err != nil {
		return err
	}
	if data, err := os.ReadFile(marker); err != nil || string(data) != "keep" {
		return errors.New("NFS state recovery altered staged evidence")
	}
	if err := os.Remove(marker); err != nil {
		return err
	}
	if err := os.Chown(partial+staging+"/sm", 465, 465); err != nil {
		return err
	}
	if err := run(partial, "resume"); err != nil {
		return err
	}
	if err := check(partial); err != nil {
		return err
	}
	if err := run(partial, "resume"); err != nil {
		return fmt.Errorf("confirm empty published NFS state: %w", err)
	}
	finalRecord := partial + published + "/sm/existing"
	if err := os.WriteFile(finalRecord, []byte("preserve"), 0600); err != nil {
		return err
	}
	if err := refuse(partial, "resume", "a populated published role"); err != nil {
		return err
	}
	if data, err := os.ReadFile(finalRecord); err != nil || string(data) != "preserve" {
		return errors.New("NFS state recovery altered published evidence")
	}
	reader := exec.CommandContext(ctx, "/bin/sh", "-c", `test -d "$1"`, "nsm-provision-test", root+published)
	reader.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 465, Gid: 465}}
	var exit *exec.ExitError
	if err := reader.Run(); !errors.As(err, &exit) || exit.ExitCode() != 1 || ctx.Err() != nil {
		return fmt.Errorf("NFS monitor identity unexpectedly traversed the private state root: %v", err)
	}
	fmt.Println("PHANTOWD_RC0_NFS_STATE ext4=verified fixed_owner=verified duplicate=refused root_lock=verified stage_redirect=refused staged_data=preserved resume=verified final_data=preserved private_parent=verified")
	return nil
}
