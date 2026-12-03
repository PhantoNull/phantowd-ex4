// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

//go:build linux && qemu

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"strconv"
	"syscall"

	"github.com/PhantoNull/phantowd-ex4/phantowd-api/admincredentials"
	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/bootidentity"
	"golang.org/x/sys/unix"
)

const adminConsoleRecoveryWitness = "/mnt/.rc0-console-recovery-witness"

func proveAdminConsoleRecovery(ctx context.Context, credentials, secret []byte) error {
	const accounts = root + "/accounts"
	const current = accounts + "/accounts.json"
	const stage = accounts + "/" + admincredentials.PendingName
	const retained = "unpublished fixture administrator evidence"
	const newRevision = "{\"schema_version\":1,\"state\":\"current-record\",\"revision\":2}\n"
	const refusal = "administrator password recovery refused or requires review"
	if err := seed(ctx, credentials, managementPolicy, false); err != nil {
		return err
	}
	if err := errors.Join(os.WriteFile(proof, []byte(managementPolicy), 0600), prepareStorageApproval(0)); err != nil {
		return err
	}
	tlsIdentity, err := os.ReadFile(tlsRole)
	if err != nil {
		return err
	}
	defer clear(tlsIdentity)
	policyBefore, err := os.ReadFile(root + "/nas-policy/nas-services.json")
	if err != nil {
		return err
	}
	accountBefore, err := os.ReadFile(current)
	if err != nil {
		return err
	}
	defer clear(accountBefore)
	original, err := os.Stat(current)
	if err != nil {
		return err
	}
	denied := func(revision int, want string) error {
		output, err := runFixtureAdminRecovery(ctx, revision, nil)
		var exit *exec.ExitError
		if !errors.As(err, &exit) || ctx.Err() != nil || !bytes.Contains(output, []byte(want)) {
			return fmt.Errorf("administrator recovery refusal expected %q, got %q (%v)", want, output, err)
		}
		return nil
	}
	if err := publishInitGrant(ctx, proof, nil); err != nil {
		return err
	}
	if err := denied(1, refusal); err != nil {
		return err
	}
	if err := runInitHook(ctx, "start"); err != nil {
		return err
	}
	if err := denied(1, refusal); err != nil {
		return err
	}
	var oldSession http.CookieJar
	beforeFingerprint, err := observeHTTPSWithProbe(ctx, credentials, func(client *http.Client) error {
		oldSession = client.Jar
		return nil
	})
	if err := errors.Join(err, runInitHook(ctx, "stop"), withdrawInitGrant(ctx), runtimeAbsent()); err != nil {
		return err
	}
	if err := denied(2, refusal); err != nil {
		return err
	}
	if err := denied(1, "administrator input requires a foreground console"); err != nil {
		return err
	}
	if err := os.WriteFile(stage, []byte(retained), 0600); err != nil {
		return err
	}
	var owner unix.Stat_t
	if err := unix.Stat(accounts, &owner); err != nil {
		return err
	}
	if err := os.Chown(stage, int(owner.Uid), int(owner.Gid)); err != nil {
		return err
	}
	stageBefore, err := os.Stat(stage)
	if err != nil {
		return err
	}
	if err := denied(1, refusal); err != nil {
		return err
	}
	if err := checkFixtureAdminRecoveryFile(stage, stageBefore, []byte(retained)); err != nil {
		return err
	}
	if err := os.Remove(stage); err != nil {
		return err
	}
	replacement := replacementFixturePassword(string(bytes.TrimSpace(secret)))
	newCredentials := fmt.Appendf(nil, `{"username":"rc0-admin","password":%q}`, replacement)
	defer clear(newCredentials)
	if err := refuseFixtureAdminRecoveryWorker(ctx, accounts, owner.Uid, owner.Gid, newCredentials); err != nil {
		return err
	}
	wrongIdentity := fmt.Appendf(nil, `{"username":"different-admin","password":%q}`, replacement)
	defer clear(wrongIdentity)
	for _, refused := range [][]byte{wrongIdentity, credentials} {
		_, err := runFixtureAdminRecovery(ctx, 1, refused)
		var exit *exec.ExitError
		if !errors.As(err, &exit) || ctx.Err() != nil {
			return fmt.Errorf("administrator recovery accepted the wrong identity or reused password: %v", err)
		}
	}
	const unknown = accounts + "/retained-evidence"
	if err := os.WriteFile(unknown, []byte(retained), 0600); err != nil {
		return err
	}
	unknownStamp, err := os.Stat(unknown)
	if err != nil {
		return err
	}
	_, err = runFixtureAdminRecovery(ctx, 1, newCredentials)
	var exit *exec.ExitError
	if !errors.As(err, &exit) || ctx.Err() != nil {
		return fmt.Errorf("administrator recovery accepted an unrecognized account entry: %v", err)
	}
	if err := checkFixtureAdminRecoveryFile(unknown, unknownStamp, []byte(retained)); err != nil {
		return err
	}
	if err := os.Remove(unknown); err != nil {
		return err
	}
	if err := checkFixtureAdminRecoveryFile(current, original, accountBefore); err != nil {
		return err
	}
	if _, err := runFixtureAdminRecovery(ctx, 1, newCredentials); err != nil {
		return fmt.Errorf("recover administrator password at the console: %w", err)
	}
	if err := denied(1, refusal); err != nil {
		return err
	}
	if review, err := reviewRC0Administrator(ctx); err != nil || string(review) != newRevision {
		return errors.Join(errors.New("administrator recovery did not commit exactly one revision"), err)
	}
	if err := publishInitGrant(ctx, proof, nil); err != nil {
		return err
	}
	if err := runInitHook(ctx, "start"); err != nil {
		return err
	}
	fingerprint, probeErr := observeHTTPSIdentity(ctx, newCredentials, tlsIdentity, 1, func(client *http.Client) error {
		fresh := &http.Client{Transport: client.Transport, Timeout: client.Timeout}
		if _, err := fixtureManagementRequest(ctx, fresh, http.MethodPost, "/api/v1/auth/login", credentials, "", http.StatusUnauthorized); err != nil {
			return err
		}
		fresh.Jar = oldSession
		_, err := fixtureManagementRequest(ctx, fresh, http.MethodGet, "/api/v1/nas-services/configuration", nil, "", http.StatusUnauthorized)
		return err
	})
	if err := errors.Join(probeErr, runInitHook(ctx, "stop"), withdrawInitGrant(ctx), runtimeAbsent()); err != nil {
		return err
	}
	if fingerprint != beforeFingerprint {
		return errors.New("administrator recovery did not retain the HTTPS leaf certificate")
	}
	if currentPolicy, err := os.ReadFile(root + "/nas-policy/nas-services.json"); err != nil || !bytes.Equal(currentPolicy, policyBefore) {
		return errors.New("administrator recovery changed the original policy")
	}
	boot, err := bootidentity.Read()
	if err != nil {
		return err
	}
	witness := fmt.Appendf(nil, "%s\n%s %x\n", boot, beforeFingerprint, sha256.Sum256(policyBefore))
	if err := os.WriteFile(adminConsoleRecoveryWitness, witness, 0600); err != nil {
		return err
	}
	fmt.Println("PHANTOWD_RC0_ADMIN_CONSOLE_RECOVERY console=masked granted=refused stale=refused pending=retained unknown=retained worker=refused identity=retained reused=refused old=refused old_session=refused new=authenticated revision=2 tls=retained policy=retained")
	return nil
}

func reopenAdminConsoleRecovery(ctx context.Context, credentials, secret []byte) error {
	const revision = "{\"schema_version\":1,\"state\":\"current-record\",\"revision\":2}\n"
	if observed, err := reviewRC0Administrator(ctx); err != nil || string(observed) != revision {
		return errors.Join(errors.New("administrator recovery revision did not survive reboot"), err)
	}
	if err := errors.Join(os.WriteFile(proof, []byte(managementPolicy), 0600), prepareStorageApproval(0)); err != nil {
		return err
	}
	if err := publishInitGrant(ctx, proof, nil); err != nil {
		return err
	}
	if err := runInitHook(ctx, "start"); err != nil {
		return err
	}
	replacement := replacementFixturePassword(string(bytes.TrimSpace(secret)))
	newCredentials := fmt.Appendf(nil, `{"username":"rc0-admin","password":%q}`, replacement)
	defer clear(newCredentials)
	fingerprint, probeErr := observeHTTPSWithProbe(ctx, newCredentials, func(client *http.Client) error {
		fresh := &http.Client{Transport: client.Transport, Timeout: client.Timeout}
		_, err := fixtureManagementRequest(ctx, fresh, http.MethodPost, "/api/v1/auth/login", credentials, "", http.StatusUnauthorized)
		return err
	})
	if err := errors.Join(probeErr, runInitHook(ctx, "stop"), withdrawInitGrant(ctx), runtimeAbsent()); err != nil {
		return err
	}
	policy, err := os.ReadFile(root + "/nas-policy/nas-services.json")
	if err != nil {
		return err
	}
	boot, err := bootidentity.Read()
	if err != nil {
		return err
	}
	witness, err := os.ReadFile(adminConsoleRecoveryWitness)
	if err != nil {
		return err
	}
	previousBoot, retained, valid := bytes.Cut(witness, []byte{'\n'})
	if !valid || len(previousBoot) != len(boot) || string(previousBoot) == boot ||
		string(retained) != fmt.Sprintf("%s %x\n", fingerprint, sha256.Sum256(policy)) {
		return errors.New("administrator recovery could not confirm a distinct boot with the original TLS and policy")
	}
	fmt.Println("PHANTOWD_RC0_ADMIN_CONSOLE_REOPEN boot=distinct revision=2 new=authenticated old=refused tls=retained policy=retained")
	return nil
}

func runFixtureAdminRecovery(ctx context.Context, revision int, credentials []byte) ([]byte, error) {
	state, err := os.Open(root)
	if err != nil {
		return nil, err
	}
	cmd := exec.CommandContext(ctx, api, "--recover-rc0-administrator-password",
		"--expected-administrator-revision="+strconv.Itoa(revision))
	cmd.ExtraFiles = []*os.File{state}
	if credentials != nil {
		return nil, errors.Join(runInitialStateConsole(cmd, credentials), state.Close())
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	output, err := cmd.CombinedOutput()
	return output, errors.Join(err, state.Close())
}

func refuseFixtureAdminRecoveryWorker(ctx context.Context, accounts string, uid, gid uint32, credentials []byte) error {
	directory, err := os.Open(accounts)
	if err != nil {
		return err
	}
	cmd := exec.CommandContext(ctx, api, "--write-rc0-administrator-recovery", "--expected-administrator-revision=1")
	cmd.ExtraFiles = []*os.File{directory}
	cmd.Stdin = bytes.NewReader(credentials)
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uid, Gid: gid, Groups: []uint32{}}}
	output, err := cmd.CombinedOutput()
	var exit *exec.ExitError
	if closeErr := directory.Close(); closeErr != nil {
		return closeErr
	}
	if !errors.As(err, &exit) || ctx.Err() != nil || !bytes.Contains(output, []byte("administrator password recovery refused or requires review")) {
		return fmt.Errorf("the worker accepted input without the root state grant: %v", err)
	}
	return nil
}

func checkFixtureAdminRecoveryFile(path string, before os.FileInfo, expected []byte) error {
	content, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(content, expected) {
		return fmt.Errorf("refused administrator recovery changed %s", path)
	}
	if after, err := os.Stat(path); err != nil || !os.SameFile(before, after) {
		return fmt.Errorf("refused administrator recovery replaced %s", path)
	}
	return nil
}
