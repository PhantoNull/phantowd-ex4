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
	"os"
	"os/exec"
	"reflect"
	"strings"

	"golang.org/x/sys/unix"
)

const (
	initialStateParent = "/mnt"
	initialStateStage  = initialStateParent + "/.rc0-state.provisioning"
	initialRetained    = initialStateParent + "/.rc0-state.retained"
	recoveryInputs     = "/run/rc0-recovery-confirmation/inputs"
	recoveryPolicy     = recoveryInputs + "/policy"
	recoveryTLS        = recoveryInputs + "/tls"
	recoveryReceipt    = recoveryInputs + "/receipt"
	initialConsoleEnv  = "PHANTOWD_RC0_CONSOLE_ENROLLMENT"
)

func invokeInitialState(ctx context.Context, action, publicOrigin, policyFile, tlsFile string, admin []byte, console bool) (result error) {
	cmd := exec.CommandContext(ctx, api, action, "--nas-installation-id", install)
	cmd.Env = []string{"PHANTOWD_PUBLIC_ORIGIN=" + publicOrigin}
	cmd.Stdin, cmd.Stderr = bytes.NewReader(admin), os.Stderr
	for _, path := range []string{initialStateParent, policyFile, tlsFile} {
		file, err := os.Open(path)
		if err != nil {
			return err
		}
		defer func() { result = errors.Join(result, file.Close()) }()
		cmd.ExtraFiles = append(cmd.ExtraFiles, file)
	}
	if console {
		cmd.Args = append(cmd.Args, "--rc0-console-admin")
		if err := runInitialStateConsole(cmd, admin); err != nil {
			return err
		}
		fmt.Printf("PHANTOWD_RC0_CONSOLE_ENROLLMENT action=%s echo_restored=true\n", strings.TrimPrefix(action, "--"))
		return nil
	}
	return cmd.Run()
}

type initialStateSnapshot struct {
	Inode  uint64
	Digest [4][sha256.Size]byte
}

func snapshotInitialState(directory string) (initialStateSnapshot, error) {
	var snapshot initialStateSnapshot
	var stat unix.Stat_t
	if err := unix.Lstat(directory, &stat); err != nil {
		return snapshot, err
	}
	snapshot.Inode = uint64(stat.Ino)
	for index, role := range [...]string{
		"/accounts/accounts.json", "/management-tls.pem",
		"/nas-policy/nas-evidence.json", "/nas-policy/nas-services.json",
	} {
		raw, err := os.ReadFile(directory + role)
		if err != nil {
			return snapshot, err
		}
		snapshot.Digest[index] = sha256.Sum256(raw)
		clear(raw)
	}
	return snapshot, nil
}

type initialStateReview struct {
	SchemaVersion      int      `json:"schema_version"`
	Status             string   `json:"status"`
	Published          string   `json:"published"`
	Staged             string   `json:"staged"`
	Retained           string   `json:"retained,omitempty"`
	RetainedStageCount int      `json:"retained_stage_count,omitempty"`
	MissingRoles       []string `json:"missing_stage_roles,omitempty"`
}

func checkInitialStateReview(ctx context.Context, status, published, staged, retained string, count int, missing ...string) error {
	parent, err := os.Open(initialStateParent)
	if err != nil {
		return err
	}
	cmd := exec.CommandContext(ctx, api, "--review-rc0-state")
	cmd.Env, cmd.ExtraFiles, cmd.Stderr = []string{}, []*os.File{parent}, os.Stderr
	raw, err := cmd.Output()
	if err := errors.Join(err, parent.Close()); err != nil {
		return fmt.Errorf("review initial state: %w", err)
	}
	var actual initialStateReview
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	expected := initialStateReview{1, status, published, staged, retained, count, missing}
	if decoder.Decode(&actual) != nil || !reflect.DeepEqual(actual, expected) {
		return fmt.Errorf("initial state report did not match %s/%s/%s", status, published, staged)
	}
	return nil
}

func checkBusyInitialStateReview(ctx context.Context) error {
	locked, err := os.Open(initialStateParent)
	if err != nil {
		return err
	}
	defer locked.Close()
	if err := unix.Flock(int(locked.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		return err
	}
	grant, err := os.Open(initialStateParent)
	if err != nil {
		return err
	}
	defer grant.Close()
	cmd := exec.CommandContext(ctx, api, "--review-rc0-state")
	cmd.Env, cmd.ExtraFiles = []string{}, []*os.File{grant}
	raw, err := cmd.Output()
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 1 || len(raw) != 0 || ctx.Err() != nil {
		return errors.New("initial state review did not refuse a busy parent without output")
	}
	return nil
}

func checkIncompleteInitialStateReview(ctx context.Context) error {
	if err := checkBusyInitialStateReview(ctx); err != nil {
		return err
	}
	if err := checkInitialStateReview(ctx, "not-provisioned", "absent", "absent", "", 0); err != nil {
		return err
	}
	if err := os.Mkdir(initialStateStage, 0700); err != nil {
		return err
	}
	if err := checkInitialStateReview(ctx, "stage-incomplete", "absent", "incomplete", "", 0, "accounts", "management-tls.pem", "nas-policy"); err != nil {
		return err
	}
	tlsPath := initialStateStage + "/management-tls.pem"
	if err := unix.Mkfifo(tlsPath, 0600); err != nil {
		return err
	}
	if err := checkInitialStateReview(ctx, "review-required", "absent", "requires-review", "", 0); err != nil {
		return err
	}
	if err := os.Remove(tlsPath); err != nil {
		return err
	}
	return os.Remove(initialStateStage)
}

func prepareInitialRecovery(ctx context.Context, credentials []byte) error {
	if err := os.Chmod(initialStateParent, 0700); err != nil {
		return err
	}
	if err := checkIncompleteInitialStateReview(ctx); err != nil {
		return err
	}
	if err := os.Mkdir(recoveryInputs, 0700); err != nil {
		return err
	}
	if err := rehearseIncompleteRetention(ctx); err != nil {
		return err
	}
	pair, err := generateCertificate()
	if err != nil {
		return err
	}
	defer clear(pair)
	if err := os.WriteFile(recoveryPolicy, []byte(policy), 0600); err != nil {
		return err
	}
	if err := os.WriteFile(recoveryTLS, pair, 0600); err != nil {
		return err
	}
	if err := invokeInitialState(ctx, "--provision-rc0-state", origin, recoveryPolicy, recoveryTLS, credentials,
		os.Getenv(initialConsoleEnv) == "1"); err != nil {
		return fmt.Errorf("prepare the three initial roles: %w", err)
	}
	if err := checkInitialStateReview(ctx, "published", "present", "absent", "present", 3); err != nil {
		return err
	}
	// Recreate the fully prepared boundary using the directory produced by
	// the normal command. The host cuts power to the guest after sync.
	if err := os.Rename(root, initialStateStage); err != nil {
		return err
	}
	if err := preserveCompleteInitialStage(ctx); err != nil {
		return err
	}
	snapshot, err := snapshotInitialState(initialStateStage)
	if err != nil {
		return err
	}
	receipt, err := json.Marshal(snapshot)
	if err != nil {
		return err
	}
	return os.WriteFile(recoveryReceipt, receipt, 0600)
}

func checkInitialRecovery(ctx context.Context, credentials []byte) error {
	var expected initialStateSnapshot
	receipt, err := os.ReadFile(recoveryReceipt)
	if err != nil || json.Unmarshal(receipt, &expected) != nil || expected.Inode == 0 {
		return errors.New("initial state observation is unavailable after restart")
	}
	if observed, err := snapshotInitialState(initialStateStage); err != nil || observed != expected {
		return errors.New("the original prepared roles did not survive the interruption")
	}
	if err := checkInitialStateReview(ctx, "stage-layout-present", "absent", "initial-layout", "present", 3); err != nil {
		return err
	}
	if err := verifyRetainedFixture(); err != nil {
		return err
	}
	if err := os.Mkdir(root, 0700); err != nil {
		return err
	}
	if err := checkInitialStateReview(ctx, "review-required", "present", "initial-layout", "present", 3); err != nil {
		return err
	}
	if err := os.Remove(root); err != nil {
		return err
	}
	const otherPolicy = "/run/rc0-recovery-other-policy"
	const otherTLS = "/run/rc0-recovery-other-tls"
	if err := os.WriteFile(otherPolicy, []byte(policy+"\n"), 0600); err != nil {
		return err
	}
	otherPair, err := generateCertificate()
	if err != nil {
		return err
	}
	defer clear(otherPair)
	if err := os.WriteFile(otherTLS, otherPair, 0600); err != nil {
		return err
	}
	var otherLogin map[string]string
	if err := json.Unmarshal(credentials, &otherLogin); err != nil {
		return err
	}
	otherLogin["password"] += "0"
	otherAdmin, err := json.Marshal(otherLogin)
	if err != nil {
		return err
	}
	defer clear(otherAdmin)
	unfamiliar := initialStateStage + "/unfamiliar"
	if err := os.WriteFile(unfamiliar, []byte("retain fixture"), 0600); err != nil {
		return err
	}
	resume := func(policyFile, tlsFile string, admin []byte) error {
		return invokeInitialState(ctx, "--resume-rc0-state", origin, policyFile, tlsFile, admin, false)
	}
	refuse := func(label, policyFile, tlsFile string, admin []byte) error {
		var exit *exec.ExitError
		if err := resume(policyFile, tlsFile, admin); !errors.As(err, &exit) || exit.ExitCode() != 1 || ctx.Err() != nil {
			return fmt.Errorf("initial recovery did not refuse %s", label)
		}
		if _, err := os.Lstat(root); !os.IsNotExist(err) {
			return errors.New("refused confirmation published initial state")
		}
		if observed, err := snapshotInitialState(initialStateStage); err != nil || observed != expected {
			return errors.New("refused confirmation changed the prepared roles")
		}
		return nil
	}
	if err := checkInitialStateReview(ctx, "review-required", "absent", "requires-review", "present", 3); err != nil {
		return err
	}
	if err := refuse("an unfamiliar file", recoveryPolicy, recoveryTLS, credentials); err != nil {
		return err
	}
	if content, err := os.ReadFile(unfamiliar); err != nil || string(content) != "retain fixture" {
		return errors.New("initial recovery lost the unfamiliar file")
	}
	if err := os.Remove(unfamiliar); err != nil {
		return err
	}
	for _, invalid := range []struct {
		label, policyFile, tlsFile string
		admin                      []byte
	}{
		{"different policy bytes", otherPolicy, recoveryTLS, credentials},
		{"a different certificate", recoveryPolicy, otherTLS, credentials},
		{"a different administrator password", recoveryPolicy, recoveryTLS, otherAdmin},
		{"the staged policy itself", initialStateStage + "/nas-policy/nas-services.json", recoveryTLS, credentials},
		{"the staged key itself", recoveryPolicy, initialStateStage + "/management-tls.pem", credentials},
	} {
		if err := refuse(invalid.label, invalid.policyFile, invalid.tlsFile, invalid.admin); err != nil {
			return err
		}
	}
	console := os.Getenv(initialConsoleEnv) == "1"
	for range 2 {
		if err := invokeInitialState(ctx, "--resume-rc0-state", origin, recoveryPolicy, recoveryTLS, credentials, console); err != nil {
			return fmt.Errorf("resume the independently confirmed initial state: %w", err)
		}
		if observed, err := snapshotInitialState(root); err != nil || observed != expected {
			return errors.New("initial recovery changed the original directory or roles")
		}
		if _, err := os.Lstat(initialStateStage); !os.IsNotExist(err) {
			return errors.New("completed recovery retained the staging name")
		}
	}
	if err := checkInitialStateReview(ctx, "published", "present", "absent", "present", 3); err != nil {
		return err
	}
	if err := retainInitialStage(ctx, false); err != nil {
		return err
	}
	if err := verifyRetainedFixture(); err != nil {
		return err
	}
	fmt.Println("PHANTOWD_RC0_INITIAL_RETENTION_READY original_inode=retained partial_bytes=unchanged no_replace=verified retry=verified renewed_provisioning=verified published_state=protected")
	fmt.Println("PHANTOWD_RC0_INITIAL_REPEATED_RETENTION retained=3 slots=contiguous originals=matched unavailable=refused full=refused renewed=verified")
	fmt.Println("PHANTOWD_RC0_INITIAL_REVIEW_READY busy=refused empty=verified incomplete=verified fifo=refused conflict=flagged unknown=flagged published=verified")
	return serveRecoveredInitialState(ctx, credentials)
}

func serveRecoveredInitialState(ctx context.Context, credentials []byte) error {
	bundle, err := os.ReadFile(recoveryTLS)
	if err != nil {
		return err
	}
	defer clear(bundle)
	fingerprint, err := fixtureCertificateFingerprint(bundle)
	if err != nil {
		return err
	}
	if _, err := os.Lstat(bootDir); !os.IsNotExist(err) {
		return errors.New("resume automatically published a boot grant")
	}
	if err := publishProvisionedState(ctx, initialStateParent, recoveryPolicy, fingerprint, ""); err != nil {
		return fmt.Errorf("publish a separate boot grant: %w", err)
	}
	if err := runInitHook(ctx, "start"); err != nil {
		return err
	}
	observed, loginErr := observeHTTPSIdentity(ctx, credentials, bundle, 1, nil)
	if err := errors.Join(loginErr, runInitHook(ctx, "stop")); err != nil {
		return err
	}
	if observed != fingerprint {
		return errors.New("HTTPS served a different leaf after initial recovery")
	}
	if err := errors.Join(runtimeAbsent(), withdrawInitGrant(ctx)); err != nil {
		return err
	}
	if _, err := os.Lstat(bootDir); !os.IsNotExist(err) {
		return errors.New("shutdown retained the recovery boot grant")
	}
	return nil
}
