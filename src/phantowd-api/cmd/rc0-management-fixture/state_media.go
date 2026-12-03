// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

//go:build linux && qemu

package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

func proveStateMediaAllocation(ctx context.Context, credentials []byte) error {
	if err := seed(ctx, credentials, managementPolicy, false); err != nil {
		return err
	}
	if err := os.WriteFile(proof, []byte(managementPolicy), 0600); err != nil {
		return err
	}
	if err := prepareStorageApproval(0); err != nil {
		return err
	}
	if err := publishInitGrant(ctx, proof, nil); err != nil {
		return err
	}
	if err := runInitHook(ctx, "start"); err != nil {
		return err
	}
	_, probeErr := observeHTTPSWithProbe(ctx, credentials, func(client *http.Client) error {
		check := func(want string) error { return expectHTTPSStateMedia(ctx, client, want) }
		if err := check("space_available"); err != nil {
			return err
		}
		if err := withExhaustedFixtureInodes(ctx, func() error { return check("no_free_inodes") }); err != nil {
			return err
		}
		if err := check("space_available"); err != nil {
			return err
		}
		if err := withReadOnlyFixtureState(func() error { return check("read_only") }); err != nil {
			return err
		}
		return check("space_available")
	})
	if err := errors.Join(probeErr, runInitHook(ctx, "stop"), runtimeAbsent(), withdrawInitGrant(ctx)); err != nil {
		return err
	}
	if raw, err := os.ReadFile(root + "/nas-policy/nas-services.json"); err != nil || string(raw) != managementPolicy {
		return errors.New("state media test changed the confirmed NAS policy")
	}
	fmt.Println("PHANTOWD_RC0_STATE_MEDIA_ALLOCATIONS inodes=exhausted blocks=available read_only=observed writes=refused restored=available https=authenticated policy=unchanged")
	return nil
}

func withExhaustedFixtureInodes(ctx context.Context, run func() error) (result error) {
	const inodeLimit = 256
	var fs unix.Statfs_t
	if err := unix.Statfs(initialStateParent, &fs); err != nil {
		return err
	}
	if fs.Type != unix.EXT4_SUPER_MAGIC || fs.Files > inodeLimit || fs.Ffree == 0 || fs.Bavail == 0 {
		return errors.New("inode exhaustion requires a small ext4 fixture with available blocks and inodes")
	}
	directory, err := os.MkdirTemp(initialStateParent, ".rc0-fixture-inodes-")
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, os.RemoveAll(directory)) }()
	for index := 0; index < inodeLimit; index++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		path := filepath.Join(directory, fmt.Sprintf("inode-%d", index))
		file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if errors.Is(err, unix.ENOSPC) {
			if statErr := unix.Statfs(directory, &fs); statErr != nil || fs.Ffree != 0 || fs.Bavail == 0 {
				return errors.New("file creation failed without verified inode exhaustion and available blocks")
			}
			return run()
		}
		if err != nil {
			return err
		}
		if err := file.Close(); err != nil {
			return err
		}
	}
	return errors.New("bounded fixture did not exhaust its inodes")
}

func withReadOnlyFixtureState(run func() error) (result error) {
	if err := unix.Mount("", initialStateParent, "", unix.MS_REMOUNT|unix.MS_RDONLY, ""); err != nil {
		return err
	}
	defer func() { result = errors.Join(result, unix.Mount("", initialStateParent, "", unix.MS_REMOUNT, "")) }()
	path := filepath.Join(initialStateParent, ".rc0-expected-read-only")
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err == nil {
		return errors.Join(errors.New("file creation succeeded on the read-only fixture"), file.Close(), os.Remove(path))
	}
	if !errors.Is(err, unix.EROFS) {
		return fmt.Errorf("fixture write did not report read-only state: %w", err)
	}
	return run()
}
