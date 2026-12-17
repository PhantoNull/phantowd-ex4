// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

//go:build linux && qemu

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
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

const stateMediaFileServicesPath = "/api/v1/file-services/configuration"
const pendingNASPolicyStage = root + "/nas-policy/.nas-services.pending"
const stoppedNASPublicationReason = "nas-policy-publication-unconfirmed"

func proveStateMediaAllocation(ctx context.Context, credentials []byte) error {
	// Keep the provisioned policy's exact bytes larger than the disposable
	// filesystem reserve so the first stage can run out of space after admission.
	base := managementPolicy + strings.Repeat(" ", 512<<10-len(managementPolicy))
	if err := seed(ctx, credentials, base, false); err != nil {
		return err
	}
	if err := os.WriteFile(proof, []byte(base), 0600); err != nil {
		return err
	}
	if err := prepareStorageApproval(0); err != nil {
		return err
	}
	confirmed, err := os.Stat(restoreCurrentPolicy)
	if err != nil {
		return err
	}
	candidate := []byte(stateMediaCandidate())
	next, err := naspolicy.Decode(bytes.NewReader(candidate))
	if err != nil {
		return err
	}
	fileServices, err := json.Marshal(next.FileServices)
	if err != nil {
		return err
	}
	approved, err := naspolicy.Decode(strings.NewReader(managementPolicy))
	if err != nil {
		return err
	}
	responsePolicy, err := json.Marshal(approved)
	if err != nil {
		return err
	}
	probeManagement := func(probe func(*http.Client) error, stoppedReason string) (string, error) {
		if err := publishInitGrant(ctx, proof, func(plan *bootPlan) {
			plan.PolicySHA256 = fmt.Sprintf("%x", sha256.Sum256([]byte(base)))
		}); err != nil {
			return "", err
		}
		if err := runInitHook(ctx, "start"); err != nil {
			return "", err
		}
		fingerprint, err := observeHTTPSWithProbe(ctx, credentials, probe)
		result := errors.Join(err, runInitHook(ctx, "stop"), runtimeAbsent())
		if result == nil {
			result = checkFixtureStoppedNASPolicy(ctx, stoppedReason)
		}
		return fingerprint, errors.Join(result, withdrawInitGrant(ctx))
	}
	first := func(client *http.Client) error {
		check := func(want string) error { return expectHTTPSStateMediaUsage(ctx, client, want) }
		if err := check("space_available"); err != nil {
			return err
		}
		if err := withExhaustedFixtureInodes(ctx, func() error {
			if err := check("no_free_inodes"); err != nil {
				return err
			}
			return refuseFixturePolicyWrites(ctx, client, candidate, fileServices, responsePolicy, "no_free_inodes")
		}); err != nil {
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
		if err := withFullFixtureSpace(initialStateParent, 16<<20, func() error {
			var fs unix.Statfs_t
			if err := unix.Statfs(initialStateParent, &fs); err != nil || fs.Bfree == 0 || fs.Ffree == 0 {
				return errors.New("block refusal requires retained reserve blocks and free inodes")
			}
			if err := check("no_available_blocks"); err != nil {
				return err
			}
			return refuseFixturePolicyWrites(ctx, client, candidate, fileServices, responsePolicy, "no_available_blocks")
		}); err != nil {
			return err
		}
		return interruptFixtureSaveOnShortMedia(ctx, client, configurationPath, candidate, len(base))
	}
	second := func(client *http.Client) error {
		if err := expectHTTPSStateMediaUsage(ctx, client, "space_available"); err != nil {
			return err
		}
		if err := checkFixtureRestoreReadback(ctx, client, responsePolicy, 1); err != nil {
			return err
		}
		return interruptFixtureSaveOnShortMedia(ctx, client, stateMediaFileServicesPath, fileServices, len(base))
	}
	const firstStage = root + "/.nas-policy-retained-base-stage-1"
	destinations := []string{firstStage, firstStage + "-2"}
	fingerprints := make([]string, len(destinations))
	stages := make([]os.FileInfo, len(destinations))
	for i, probe := range []func(*http.Client) error{first, second} {
		fingerprints[i], err = probeManagement(probe, stoppedNASPublicationReason)
		if err != nil {
			return fmt.Errorf("full media attempt %d: %w", i+1, err)
		}
		stages[i], err = recoverFixtureSaveOnFullMedia(ctx, destinations[i], []byte(base))
		if err != nil {
			return fmt.Errorf("recover full media attempt %d: %w", i+1, err)
		}
	}
	servedTLS, err := probeManagement(func(client *http.Client) error {
		return errors.Join(expectHTTPSStateMediaUsage(ctx, client, "space_available"),
			checkFixtureRestoreReadback(ctx, client, responsePolicy, 1))
	}, "")
	if err != nil {
		return err
	}
	if os.SameFile(stages[0], stages[1]) {
		return errors.New("two full media saves shared a retained stage")
	}
	for i, destination := range destinations {
		retained, err := os.Lstat(destination)
		if err != nil || !os.SameFile(retained, stages[i]) || retained.Mode() != 0600 || retained.Size() != stages[i].Size() ||
			servedTLS != fingerprints[i] {
			return errors.New("full media recovery lost an original stage or changed the serving certificate")
		}
	}
	observed, statErr := os.Stat(restoreCurrentPolicy)
	raw, readErr := os.ReadFile(restoreCurrentPolicy)
	if statErr != nil || readErr != nil || !os.SameFile(observed, confirmed) || string(raw) != base {
		return errors.New("full media recovery changed the confirmed NAS policy")
	}
	updated, err := naspolicy.ReplaceFileServices(approved, next.FileServices)
	if err != nil {
		return err
	}
	updatedJSON, err := json.Marshal(updated)
	if err != nil {
		return err
	}
	retryTLS, err := probeManagement(func(client *http.Client) error {
		csrf, err := fixtureStateMediaCSRF(ctx, client)
		if err != nil {
			return err
		}
		if _, err := fixtureManagementRequest(ctx, client, http.MethodPut, stateMediaFileServicesPath, fileServices, csrf, http.StatusOK); err != nil {
			return err
		}
		return checkFixtureRestoreReadback(ctx, client, updatedJSON, 2)
	}, "nas-policy-confirmation-unavailable")
	if err != nil {
		return fmt.Errorf("explicit file-service save after media recovery: %w", err)
	}
	if retryTLS != servedTLS {
		return errors.New("explicit file-service save did not retain the management certificate")
	}
	if err := os.WriteFile(proof, updatedJSON, 0600); err != nil {
		return err
	}
	if err := publishInitGrant(ctx, proof, func(plan *bootPlan) {
		plan.PolicySHA256 = fmt.Sprintf("%x", sha256.Sum256(updatedJSON))
	}); err != nil {
		return fmt.Errorf("publish the updated boot grant: %w", err)
	}
	if err := errors.Join(checkInitStatus(ctx, "stopped", ""), runtimeAbsent(), withdrawInitGrant(ctx)); err != nil {
		return fmt.Errorf("stopped NAS policy with the newly confirmed grant: %w", err)
	}
	fmt.Println("PHANTOWD_RC0_NAS_INODE_SAVE_REFUSAL nas=refused file_services=refused no_stage=verified policy=original explicit_retry=verified")
	fmt.Println("PHANTOWD_RC0_NAS_BLOCK_SAVE_REFUSAL nas=refused file_services=refused no_stage=verified policy=original explicit_retry=verified")
	fmt.Println("PHANTOWD_RC0_NAS_FULL_MEDIA save=refused reason=enospc console=review pending=retained policy=original tls=original https=restored")
	fmt.Println("PHANTOWD_RC0_NAS_REPEATED_FULL_MEDIA saves=2 enospc=verified originals=retained policy=original tls=original https=restored")
	fmt.Println("PHANTOWD_RC0_STOPPED_NAS_POLICY pending=review evidence=retained recovered=stopped stale_grant=review confirmed_grant=stopped")
	fmt.Println("PHANTOWD_RC0_STATE_MEDIA_ALLOCATIONS inodes=exhausted blocks=available read_only=observed writes=refused restored=available https=authenticated policy=unchanged")
	fmt.Println("PHANTOWD_RC0_STATE_MEDIA_USAGE ext4=matched reserve=excluded inodes=matched https=authenticated")
	return nil
}

func checkFixtureStoppedNASPolicy(ctx context.Context, reason string) error {
	if reason == "" {
		return checkInitStatus(ctx, "stopped", "")
	}
	if reason != stoppedNASPublicationReason {
		return checkInitStatus(ctx, "review-required", reason)
	}
	before, err := os.Lstat(pendingNASPolicyStage)
	if err != nil {
		return err
	}
	if err := checkInitStatus(ctx, "review-required", reason); err != nil {
		return err
	}
	after, err := os.Lstat(pendingNASPolicyStage)
	if err != nil || !os.SameFile(before, after) || before.Size() != after.Size() || after.Mode() != before.Mode() {
		return errors.New("stopped NAS policy review changed the retained stage")
	}
	return nil
}

func expectHTTPSStateMediaUsage(ctx context.Context, client *http.Client, want string) error {
	reply, err := readFixtureRuntimeStatus(ctx, client)
	var fs unix.Statfs_t
	if err != nil {
		return err
	}
	if err := unix.Statfs(initialStateParent, &fs); err != nil {
		return err
	}
	size := fs.Frsize
	if size == 0 {
		size = fs.Bsize
	}
	usage := reply.StateMediaUsage
	if reply.StateMedia != want || usage == nil || size <= 0 ||
		usage.AvailableBytes != fs.Bavail*uint64(size) || usage.FreeInodes != fs.Ffree {
		return fmt.Errorf("management media usage does not match the mounted filesystem for %s", want)
	}
	return nil
}

func fixtureStateMediaCSRF(ctx context.Context, client *http.Client) (string, error) {
	session, err := fixtureManagementRequest(ctx, client, http.MethodGet, "/api/v1/auth/session", nil, "", http.StatusOK)
	var auth struct {
		CSRF string `json:"csrf_token"`
	}
	if err != nil || json.Unmarshal(session, &auth) != nil || len(auth.CSRF) != 43 {
		return "", errors.New("state media fixture session unavailable")
	}
	return auth.CSRF, nil
}

func refuseFixturePolicyWrites(ctx context.Context, client *http.Client, candidate, fileServices, original []byte, reason string) error {
	csrf, err := fixtureStateMediaCSRF(ctx, client)
	if err != nil {
		return err
	}
	for _, save := range []struct {
		path string
		body []byte
	}{{configurationPath, candidate}, {stateMediaFileServicesPath, fileServices}} {
		reply, err := fixtureManagementRequest(ctx, client, http.MethodPut, save.path, save.body, csrf, http.StatusServiceUnavailable)
		if err != nil || string(bytes.TrimSpace(reply)) != fmt.Sprintf(`{"error":"nas_configuration_%s"}`, reason) {
			return fmt.Errorf("%s save did not return the %s prewrite refusal: %q: %v", save.path, reason, reply, err)
		}
	}
	if _, err := os.Lstat(pendingNASPolicyStage); !os.IsNotExist(err) {
		return fmt.Errorf("save refused for %s left a policy stage", reason)
	}
	return errors.Join(checkFixtureRestoreReadback(ctx, client, original, 1), checkInitStatus(ctx, "ready", ""))
}

func interruptFixtureSaveOnShortMedia(ctx context.Context, client *http.Client, path string, request []byte, baseBytes int) error {
	csrf, err := fixtureStateMediaCSRF(ctx, client)
	if err != nil {
		return err
	}
	var before unix.Statfs_t
	if err := unix.Statfs(initialStateParent, &before); err != nil {
		return err
	}
	if before.Bavail == 0 || before.Bfree <= before.Bavail || before.Bsize <= 0 {
		return errors.New("short-media fixture requires a filesystem with an allocation reserve")
	}
	if err := withAllocatedFixtureSpace(initialStateParent, 16<<20, func(filler *os.File) error {
		allocated, err := filler.Stat()
		if err != nil {
			return err
		}
		var exhausted unix.Statfs_t
		reserve := before.Bfree - before.Bavail
		if err := unix.Fstatfs(int(filler.Fd()), &exhausted); err != nil ||
			exhausted.Bavail != 0 || exhausted.Bfree > reserve {
			return errors.New("short-media fixture did not reach zero available blocks")
		}
		// Release enough occupied blocks to expose one beyond the reserve.
		// Some blocks counted as free may already be in the reserve.
		release := int64(reserve-exhausted.Bfree+1) * int64(before.Bsize)
		if release <= 0 || release >= allocated.Size() {
			return errors.New("invalid short-media fixture allocation")
		}
		if err := filler.Truncate(allocated.Size() - release); err != nil {
			return err
		}
		if err := filler.Sync(); err != nil {
			return err
		}
		var fs unix.Statfs_t
		if err := unix.Statfs(initialStateParent, &fs); err != nil || fs.Bavail == 0 || fs.Ffree == 0 ||
			fs.Bfree*uint64(fs.Bsize) >= uint64(baseBytes) {
			return fmt.Errorf("short-media fixture requires room to stage but too few blocks for %d bytes: available=%d free=%d block_bytes=%d: %v", baseBytes, fs.Bavail, fs.Bfree, fs.Bsize, err)
		}
		if err := expectHTTPSStateMediaUsage(ctx, client, "space_available"); err != nil {
			return err
		}
		reply, err := fixtureManagementRequest(ctx, client, http.MethodPut, path, request, csrf, http.StatusServiceUnavailable)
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

func stateMediaCandidate() string {
	return strings.NewReplacer(`"revision":1`, `"revision":2`, `"volume_revision":1`, `"volume_revision":2`,
		`"users":[]`, `"users":[{"id":"fixture-reader","name":"fixture_reader"}]`,
		`"name":"iqn.2001-04.example.com:fixture-target"`, `"name":"iqn.2001-04.example.com:fixture-revised"`).Replace(managementPolicy)
}

func proveReadOnlyStateMedia(ctx context.Context, credentials []byte) error {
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
	original, err := naspolicy.Decode(strings.NewReader(managementPolicy))
	if err != nil {
		return err
	}
	originalJSON, err := json.Marshal(original)
	if err != nil {
		return err
	}
	candidate := stateMediaCandidate()
	approved, err := naspolicy.Decode(strings.NewReader(candidate))
	if err != nil {
		return err
	}
	candidateJSON, err := json.Marshal(approved)
	if err != nil {
		return err
	}
	fileServicesJSON, err := json.Marshal(approved.FileServices)
	if err != nil {
		return err
	}
	_, probeErr := observeHTTPSWithProbe(ctx, credentials, func(client *http.Client) error {
		session, err := fixtureManagementRequest(ctx, client, http.MethodGet, "/api/v1/auth/session", nil, "", http.StatusOK)
		var auth struct {
			CSRF string `json:"csrf_token"`
		}
		if err != nil || json.Unmarshal(session, &auth) != nil || len(auth.CSRF) != 43 {
			return errors.New("read-only state fixture session unavailable")
		}
		if err := withReadOnlyFixtureState(func() error {
			if err := expectHTTPSStateMedia(ctx, client, "read_only"); err != nil {
				return err
			}
			for _, save := range []struct {
				path string
				body []byte
			}{{configurationPath, []byte(candidate)}, {"/api/v1/file-services/configuration", fileServicesJSON}} {
				reply, err := fixtureManagementRequest(ctx, client, http.MethodPut, save.path, save.body, auth.CSRF, http.StatusServiceUnavailable)
				if err != nil || !bytes.Equal(bytes.TrimSpace(reply), []byte(`{"error":"nas_configuration_read_only"}`)) {
					return fmt.Errorf("read-only save at %s returned %q: %v", save.path, reply, err)
				}
			}
			return checkFixtureRestoreReadback(ctx, client, originalJSON, 1)
		}); err != nil {
			return err
		}
		if err := expectHTTPSStateMedia(ctx, client, "space_available"); err != nil {
			return err
		}
		if _, err := os.Lstat(root + "/nas-policy/.nas-services.pending"); !os.IsNotExist(err) {
			return errors.New("read-only save left a policy stage")
		}
		if err := checkFixtureRestoreReadback(ctx, client, originalJSON, 1); err != nil {
			return err
		}
		if _, err := fixtureManagementRequest(ctx, client, http.MethodPut, configurationPath, []byte(candidate), auth.CSRF, http.StatusOK); err != nil {
			return err
		}
		return checkFixtureRestoreReadback(ctx, client, candidateJSON, 2)
	})
	if err := errors.Join(probeErr, runInitHook(ctx, "stop"), runtimeAbsent(), withdrawInitGrant(ctx)); err != nil {
		return err
	}
	fmt.Println("PHANTOWD_RC0_FILE_SERVICES_READ_ONLY_SAVE save=refused reason=read_only https=authenticated policy=original")
	fmt.Println("PHANTOWD_RC0_NAS_READ_ONLY_SAVE save=refused reason=read_only https=authenticated policy=original stage=absent explicit_retry=verified revision=2")
	return nil
}

func recoverFixtureSaveOnFullMedia(ctx context.Context, retained string, base []byte) (os.FileInfo, error) {
	before, err := os.Lstat(pendingNASPolicyStage)
	if err != nil || before.Mode() != 0600 || before.Size() == 0 || before.Size() >= int64(len(base)) {
		return nil, errors.New("short-media save did not leave an incomplete private stage for review")
	}
	staged, err := os.ReadFile(pendingNASPolicyStage)
	if err != nil || !bytes.HasPrefix(base, staged) {
		return nil, errors.New("short-media stage is not a prefix of the original policy")
	}
	if err := runFixtureNASPublicationAction(ctx, retainNASBaseStage, proof); err != nil {
		return nil, err
	}
	after, err := os.Lstat(retained)
	if err != nil || !os.SameFile(before, after) || after.Mode() != before.Mode() || after.Size() != before.Size() {
		return nil, errors.New("full media recovery changed the retained stage")
	}
	contents, err := os.ReadFile(retained)
	if err != nil || !bytes.Equal(contents, staged) {
		return nil, errors.New("short-media recovery changed the retained bytes")
	}
	return after, nil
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
