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
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/naspolicy"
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
	confirmed, err := os.Stat(restoreCurrentPolicy)
	if err != nil {
		return err
	}
	previousTLS, probeErr := observeHTTPSWithProbe(ctx, credentials, func(client *http.Client) error {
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
		if err := check("space_available"); err != nil {
			return err
		}
		return refuseFixtureSaveOnFullMedia(ctx, client)
	})
	if err := errors.Join(probeErr, runInitHook(ctx, "stop"), runtimeAbsent(), withdrawInitGrant(ctx)); err != nil {
		return err
	}
	if err := recoverFixtureSaveOnFullMedia(ctx); err != nil {
		return err
	}
	if err := publishInitGrant(ctx, proof, nil); err != nil {
		return err
	}
	if err := runInitHook(ctx, "start"); err != nil {
		return err
	}
	servedTLS, probeErr := observeHTTPSWithProbe(ctx, credentials, func(client *http.Client) error {
		return expectHTTPSStateMedia(ctx, client, "space_available")
	})
	if err := errors.Join(probeErr, runInitHook(ctx, "stop"), runtimeAbsent(), withdrawInitGrant(ctx)); err != nil {
		return err
	}
	observed, statErr := os.Stat(restoreCurrentPolicy)
	raw, readErr := os.ReadFile(restoreCurrentPolicy)
	if statErr != nil || readErr != nil || !os.SameFile(observed, confirmed) || string(raw) != managementPolicy || servedTLS != previousTLS {
		return errors.New("full media recovery changed the confirmed NAS policy or the serving certificate")
	}
	fmt.Println("PHANTOWD_RC0_NAS_FULL_MEDIA save=refused reason=enospc console=review pending=retained policy=original tls=original https=restored")
	fmt.Println("PHANTOWD_RC0_STATE_MEDIA_ALLOCATIONS inodes=exhausted blocks=available read_only=observed writes=refused restored=available https=authenticated policy=unchanged")
	return nil
}

func refuseFixtureSaveOnFullMedia(ctx context.Context, client *http.Client) error {
	request := strings.NewReplacer(`"revision":1`, `"revision":2`, `"volume_revision":1`, `"volume_revision":2`,
		`"name":"iqn.2001-04.example.com:fixture-target"`, `"name":"iqn.2001-04.example.com:fixture-revised"`).Replace(managementPolicy)
	if _, err := naspolicy.Decode(strings.NewReader(request)); err != nil {
		return fmt.Errorf("full media fixture proposal is invalid: %w", err)
	}
	session, err := fixtureManagementRequest(ctx, client, http.MethodGet, "/api/v1/auth/session", nil, "", http.StatusOK)
	var auth struct {
		CSRF string `json:"csrf_token"`
	}
	if err != nil || json.Unmarshal(session, &auth) != nil || len(auth.CSRF) != 43 {
		return errors.New("full media fixture session unavailable")
	}
	if err := withFullFixtureSpace(initialStateParent, 32<<20, func() error {
		var fs unix.Statfs_t
		if err := unix.Statfs(initialStateParent, &fs); err != nil || fs.Bavail != 0 || fs.Ffree == 0 {
			return errors.New("full media save requires no available blocks and free inodes")
		}
		if err := expectHTTPSStateMedia(ctx, client, "no_available_blocks"); err != nil {
			return err
		}
		reply, err := fixtureManagementRequest(ctx, client, http.MethodPut, configurationPath, []byte(request), auth.CSRF, http.StatusServiceUnavailable)
		if err != nil {
			return err
		}
		if !bytes.Equal(bytes.TrimSpace(reply), []byte(`{"error":"nas_configuration_reconciliation_required"}`)) {
			return fmt.Errorf("full media save returned an unexpected response: %q", reply)
		}
		return nil
	}); err != nil {
		return err
	}
	if _, err := fixtureManagementRequest(ctx, client, http.MethodGet, "/api/v1/auth/session", nil, "", http.StatusOK); err != nil {
		return err
	}
	if _, err := fixtureManagementRequest(ctx, client, http.MethodGet, configurationPath, nil, "", http.StatusServiceUnavailable); err != nil {
		return err
	}
	review, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	changes := time.NewTicker(50 * time.Millisecond)
	defer changes.Stop()
	for {
		err := checkInitStatus(review, "review-required", "policy-reconciliation-required")
		if err == nil {
			return nil
		}
		select {
		case <-review.Done():
			return err
		case <-changes.C:
		}
	}
}

func recoverFixtureSaveOnFullMedia(ctx context.Context) error {
	const stage = root + "/nas-policy/.nas-services.pending"
	const retained = root + "/.nas-policy-retained-base-stage-1"
	before, err := os.Lstat(stage)
	if err != nil || before.Mode() != 0600 || before.Size() != 0 {
		return errors.New("full media save did not leave the original empty private stage for review")
	}
	if err := runFixtureNASPublicationAction(ctx, retainNASBaseStage, proof); err != nil {
		return err
	}
	after, err := os.Lstat(retained)
	if err != nil || !os.SameFile(before, after) || after.Mode() != before.Mode() || after.Size() != before.Size() {
		return errors.New("full media recovery changed the retained stage")
	}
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
