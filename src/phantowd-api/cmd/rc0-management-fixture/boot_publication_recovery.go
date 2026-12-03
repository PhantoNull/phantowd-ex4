// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

//go:build linux && qemu

package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
)

func proveIncompleteBootPublication(ctx context.Context, credentials []byte) error {
	const publishing = "/run/.phantowd-boot.publishing"
	const stagedBoot = publishing + "/boot.json"
	const unexpected = publishing + "/unexpected"
	const stagedPolicy = publishing + "/policy.json"
	const stagedStorage = publishing + "/storage.json"

	if err := seed(ctx, credentials, managementPolicy, false); err != nil {
		return err
	}
	if err := os.WriteFile(proof, []byte(managementPolicy), 0600); err != nil {
		return err
	}
	if err := prepareStorageApproval(0); err != nil {
		return err
	}
	resume := func(confirmation string) error {
		return runInitPublication(ctx, "resume-publication", confirmation, nil)
	}
	refused := func(operation string, err error) error {
		var exit *exec.ExitError
		if !errors.As(err, &exit) || ctx.Err() != nil {
			return fmt.Errorf("%s unexpectedly returned %v", operation, err)
		}
		for _, path := range []string{bootDir, stagedPolicy, stagedStorage} {
			if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
				return fmt.Errorf("%s unexpectedly published %s", operation, path)
			}
		}
		return nil
	}
	if err := refused("resume without a stage", resume(proof)); err != nil {
		return err
	}
	if _, err := os.Lstat(publishing); !errors.Is(err, os.ErrNotExist) {
		return errors.New("resume without a stage created staging")
	}
	if err := os.Mkdir(publishing, 0700); err != nil {
		return err
	}
	if err := refused("resume without an attached clone", resume(proof)); err != nil {
		return err
	}
	if err := os.Remove(publishing); err != nil {
		return err
	}
	if err := publishInitGrant(ctx, proof, nil); err != nil {
		return err
	}
	if err := os.Rename(bootDir, publishing); err != nil {
		return err
	}
	original, err := os.ReadFile(stagedBoot)
	if err != nil {
		return err
	}
	stamp, err := os.Stat(stagedBoot)
	if err != nil {
		return err
	}
	if err := publishInitGrant(ctx, proof, nil); err != nil {
		return fmt.Errorf("resume an already complete stage: %w", err)
	}
	if err := os.Rename(bootDir, publishing); err != nil {
		return err
	}
	if err := errors.Join(os.Remove(stagedPolicy), os.Remove(stagedStorage)); err != nil {
		return err
	}
	if err := checkInitStatus(ctx, "review-required", "boot-staging-unconfirmed"); err != nil {
		return err
	}
	if err := refused("start during staging", runInitHook(ctx, "start")); err != nil {
		return err
	}
	if err := refused("ordinary publication", publishInitGrant(ctx, proof, nil)); err != nil {
		return err
	}
	if err := refused("policy as its own proof", resume(root+"/nas-policy/nas-services.json")); err != nil {
		return err
	}
	if err := os.WriteFile(unexpected, []byte("retained"), 0600); err != nil {
		return err
	}
	if err := refused("resume with unknown role", resume(proof)); err != nil {
		return err
	}
	if data, err := os.ReadFile(unexpected); err != nil || string(data) != "retained" {
		return errors.New("unexpected role was changed")
	}
	if err := os.Remove(unexpected); err != nil {
		return err
	}
	partial := original[:len(original)/2]
	if err := os.WriteFile(stagedBoot, partial, 0600); err != nil {
		return err
	}
	if err := refused("resume with partial boot record", resume(proof)); err != nil {
		return err
	}
	if data, err := os.ReadFile(stagedBoot); err != nil || !bytes.Equal(data, partial) {
		return errors.New("partial boot record was changed")
	}
	if err := os.WriteFile(stagedBoot, original, 0600); err != nil {
		return err
	}
	if err := resume(proof); err != nil {
		return fmt.Errorf("resume missing boot roles: %w", err)
	}
	currentBoot := bootDir + "/boot.json"
	if current, err := os.Stat(currentBoot); err != nil || !os.SameFile(stamp, current) {
		return errors.New("recovery replaced the original boot record")
	}
	if current, err := os.ReadFile(currentBoot); err != nil || !bytes.Equal(current, original) {
		return errors.New("recovery changed the bound state clone identity")
	}
	for _, entry := range [][2]string{{"policy.json", proof}, {"storage.json", storageProof}} {
		expected, err := os.ReadFile(entry[1])
		if err != nil {
			return err
		}
		current, err := os.ReadFile(bootDir + "/" + entry[0])
		if err != nil || !bytes.Equal(current, expected) {
			return fmt.Errorf("recovered %s differs from the independently supplied proof", entry[0])
		}
	}
	if err := runInitHook(ctx, "start"); err != nil {
		return err
	}
	_, probeErr := observeHTTPS(ctx, credentials)
	if err := errors.Join(probeErr, runInitHook(ctx, "stop"), runtimeAbsent(), withdrawInitGrant(ctx)); err != nil {
		return err
	}
	fmt.Println("PHANTOWD_RC0_BOOT_PUBLICATION_RECOVERY empty=refused ordinary=refused proof=independent unknown=retained partial=retained missing=restored clone=original https=authenticated withdrawal=verified")
	return nil
}
