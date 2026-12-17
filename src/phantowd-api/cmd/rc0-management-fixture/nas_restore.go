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
	"io"
	"net/http"
	"os"
	"os/exec"
	"strings"

	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/naspolicy"
	"golang.org/x/sys/unix"
)

const configurationPath = "/api/v1/nas-services/configuration"

const restoreCurrentPolicy = root + "/nas-policy/nas-services.json"
const retainNASReceiptStage = "--retain-rc0-nas-receipt-stage"
const retainNASBaseStage = "--retain-rc0-nas-base-stage"

func rehearseNASRestore(ctx context.Context, credentials []byte, phase string) error {
	firstBoot := phase == "restore-seed"
	recovery := phase == "restore-recovery"
	proposed := strings.Replace(policy, `"volumes":[]`,
		`"volumes":[{"id":"boot-data","filesystem_uuid":"`+storageUUID+`"}]`, 1)
	// Construct the expected confirmation from fixed fixture inputs on each
	// boot. The reopened policy cannot serve as its own approval.
	expected := []byte(strings.NewReplacer(`"revision":1`, `"revision":2`,
		`"volume_revision":1`, `"volume_revision":2`).Replace(proposed))
	if err := prepareStorageApproval(0); err != nil {
		return err
	}
	if firstBoot {
		if err := seed(ctx, credentials, policy, false); err != nil {
			return err
		}
		bundle, err := os.ReadFile(tlsRole)
		if err != nil {
			return err
		}
		fingerprint, err := fixtureCertificateFingerprint(bundle)
		clear(bundle)
		if err != nil {
			return err
		}
		if err := os.WriteFile(tlsProof, []byte(fingerprint), 0600); err != nil {
			return err
		}
	}
	if err := os.WriteFile(proof, []byte(policy), 0600); err != nil {
		return err
	}
	confirmedTLS, tlsErr := os.ReadFile(tlsProof)
	storage, storageErr := os.ReadFile(storageProof)
	if err := errors.Join(tlsErr, storageErr); err != nil {
		return err
	}
	storageHash := fmt.Sprintf("%x", sha256.Sum256(storage))
	publish := func() error {
		return publishProvisionedState(ctx, "/mnt", proof, string(confirmedTLS), storageHash)
	}
	revision := uint64(1)
	if !firstBoot {
		if !nasRestoreRefused(ctx, publish()) {
			return errors.New("reopen accepted the stale restore confirmation")
		}
		revision = 2
		if err := os.WriteFile(proof, expected, 0600); err != nil {
			return err
		}
	}
	if recovery {
		if err := recoverFixtureNASPublication(ctx, publish); err != nil {
			return err
		}
	}
	if firstBoot || recovery {
		approved := []byte(policy)
		if recovery {
			approved = expected
		}
		if err := retainFixtureNASBase(ctx, approved, revision, publish); err != nil {
			return err
		}
		if firstBoot {
			if err := retainFixtureNASIntentGap(ctx, approved, nil, revision, publish); err != nil {
				return err
			}
		}
	}
	if err := publish(); err != nil {
		return fmt.Errorf("publish NAS restore boot grant: %w", err)
	}
	if err := runInitHook(ctx, "start"); err != nil {
		return fmt.Errorf("start management for NAS restore: %w", err)
	}
	_, err := observeHTTPSAtRevision(ctx, credentials, revision, func(client *http.Client) error {
		if firstBoot {
			return saveFixtureRestore(ctx, client, []byte(proposed), expected)
		}
		if recovery && (!nasRestoreRefused(ctx, confirmFixtureNASPublication(ctx, proof)) ||
			!nasRestoreRefused(ctx, runFixtureNASPublicationAction(ctx, "--retain-rc0-nas-stage", proof)) ||
			!nasRestoreRefused(ctx, runFixtureNASPublicationAction(ctx, retainNASReceiptStage, proof)) ||
			!nasRestoreRefused(ctx, runFixtureNASPublicationAction(ctx, retainNASBaseStage, proof)) ||
			!nasRestoreRefused(ctx, checkFixtureNASPublicationReview(ctx, "matching-local-records", 2, true, false))) {
			return errors.New("policy publication review or recovery accepted a live boot grant")
		}
		return checkFixtureRestoreReadback(ctx, client, expected, 2)
	})
	stopErr := runInitHook(ctx, "stop")
	if err := errors.Join(err, stopErr); err != nil {
		return err
	}
	if err := errors.Join(runtimeAbsent(), checkBootStorage(false), withdrawInitGrant(ctx)); err != nil {
		return err
	}
	saved, err := os.ReadFile(restoreCurrentPolicy)
	if err != nil || !bytes.Equal(saved, expected) {
		return errors.New("saved NAS restore bytes differ after shutdown")
	}
	if recovery {
		if err := retainFixtureNASUnpublished(ctx, expected, publish, credentials); err != nil {
			return err
		}
	}
	switch phase {
	case "restore-seed":
		fmt.Println("PHANTOWD_RC0_NAS_RESTORE_SAVED https=verified preview=unchanged explicit_put=verified stale=refused revision=2")
	case "restore-reopen":
		fmt.Println("PHANTOWD_RC0_NAS_RESTORE_REOPENED https=verified stale_confirmation=refused exact_bytes=verified revision=2")
	case "restore-recovery":
		fmt.Println("PHANTOWD_RC0_NAS_PUBLICATION_REVIEW missing_receipt=observed pending=observed confirmed=observed live=refused original=retained revision=2")
		fmt.Println("PHANTOWD_RC0_NAS_RESTORE_RECOVERED stale=refused pending=retained same_file=refused incomplete_boot=refused live_recovery=refused receipt=verified inode=retained https=verified revision=2")
	}
	return nil
}

func nasRestoreRefused(ctx context.Context, err error) bool {
	var exit *exec.ExitError
	return errors.As(err, &exit) && exit.ExitCode() == 1 && ctx.Err() == nil
}

func confirmFixtureNASPublication(ctx context.Context, approval string) error {
	return runFixtureNASPublicationAction(ctx, "--confirm-rc0-nas-publication", approval)
}

func runFixtureNASPublicationAction(ctx context.Context, action, approval string, extra ...string) (result error) {
	state, err := os.Open(root)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, state.Close()) }()
	confirmation, err := os.Open(approval)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, confirmation.Close()) }()
	cmd := exec.CommandContext(ctx, api, append([]string{action, "--nas-installation-id", install}, extra...)...)
	cmd.ExtraFiles = []*os.File{state, confirmation}
	cmd.Stderr = os.Stderr
	return cmd.Run()
}

func checkFixtureNASPublicationReview(ctx context.Context, wantState string, wantRevision uint64, wantBase, wantStage bool) (result error) {
	state, err := os.Open(root)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, state.Close()) }()
	cmd := exec.CommandContext(ctx, api, "--review-rc0-nas-publication", "--nas-installation-id", install)
	cmd.ExtraFiles = []*os.File{state}
	cmd.Stderr = os.Stderr
	data, err := cmd.Output()
	if err != nil {
		return err
	}
	expected := fmt.Sprintf("{\"schema_version\":1,\"state\":%q,\"current_revision\":%d,\"base_present\":%t,\"stage_present\":%t}\n", wantState, wantRevision, wantBase, wantStage)
	if string(data) != expected {
		return errors.New("unexpected NAS policy publication observation")
	}
	return nil
}

func recoverFixtureNASPublication(ctx context.Context, tryBoot func() error) error {
	const receipt = root + "/nas-policy/.nas-services.receipt"
	const pending = root + "/nas-policy/.nas-services.pending"
	const retained = root + "/.nas-policy-retained-receipt-stage-2"
	original, err := os.Stat(restoreCurrentPolicy)
	if err != nil {
		return err
	}
	expected, err := os.ReadFile(receipt)
	if err != nil {
		return err
	}
	// Reproduce on the disposable disk the four committed roles left when
	// the policy rename has happened and the receipt has not been published.
	if err := os.Remove(receipt); err != nil {
		return err
	}
	const staleApproval = "/run/rc0-restore-prior-policy.json"
	if err := os.WriteFile(staleApproval, []byte(policy), 0600); err != nil {
		return err
	}
	if !nasRestoreRefused(ctx, tryBoot()) ||
		!nasRestoreRefused(ctx, confirmFixtureNASPublication(ctx, staleApproval)) ||
		!nasRestoreRefused(ctx, confirmFixtureNASPublication(ctx, restoreCurrentPolicy)) {
		return errors.New("incomplete policy boot, prior revision or same-file confirmation was accepted")
	}
	if err := checkFixtureNASPublicationReview(ctx, "unconfirmed-publication", 2, true, false); err != nil {
		return err
	}
	staged := expected[:len(expected)/2]
	unexpected := bytes.Clone(staged)
	unexpected[0] ^= 1
	if err := os.WriteFile(pending, unexpected, 0600); err != nil {
		return err
	}
	if !nasRestoreRefused(ctx, runFixtureNASPublicationAction(ctx, retainNASReceiptStage, proof)) {
		return errors.New("receipt retention accepted unrelated stage bytes")
	}
	if got, err := os.ReadFile(pending); err != nil || !bytes.Equal(got, unexpected) {
		return errors.New("refused receipt retention changed the stage")
	}
	if err := os.WriteFile(pending, staged, 0600); err != nil {
		return err
	}
	beforeStage, err := os.Stat(pending)
	if err != nil {
		return err
	}
	if err := checkFixtureNASPublicationReview(ctx, "inconsistent", 2, true, true); err != nil {
		return err
	}
	stage, err := os.Stat(pending)
	if err != nil || !os.SameFile(beforeStage, stage) || stage.Size() != beforeStage.Size() || !stage.ModTime().Equal(beforeStage.ModTime()) {
		return errors.New("publication review changed the pending evidence inode")
	}
	if !nasRestoreRefused(ctx, confirmFixtureNASPublication(ctx, proof)) ||
		!nasRestoreRefused(ctx, runFixtureNASPublicationAction(ctx, retainNASReceiptStage, staleApproval)) ||
		!nasRestoreRefused(ctx, runFixtureNASPublicationAction(ctx, retainNASReceiptStage, restoreCurrentPolicy)) {
		return errors.New("recovery accepted a surviving pending file, stale approval or same-file approval")
	}
	got, err := os.ReadFile(pending)
	if err != nil || !bytes.Equal(got, staged) {
		return errors.New("pending evidence was changed")
	}
	if _, err := os.Lstat(receipt); !errors.Is(err, os.ErrNotExist) {
		return errors.New("a refused recovery published a receipt")
	}
	for range 2 {
		if err := runFixtureNASPublicationAction(ctx, retainNASReceiptStage, proof); err != nil {
			return err
		}
	}
	if !nasRestoreRefused(ctx, tryBoot()) {
		return errors.New("receipt stage retention alone allowed boot before confirmation")
	}
	if err := withFullFixtureSpace(initialStateParent, 32<<20, func() error {
		var fs unix.Statfs_t
		if err := unix.Statfs(initialStateParent, &fs); err != nil || fs.Bavail != 0 || fs.Ffree == 0 {
			return errors.New("receipt confirmation requires exhausted blocks and free inodes")
		}
		if !nasRestoreRefused(ctx, confirmFixtureNASPublication(ctx, proof)) {
			return errors.New("receipt confirmation unexpectedly succeeded on full state media")
		}
		return nil
	}); err != nil {
		return err
	}
	secondStage, err := os.Lstat(pending)
	if err != nil || secondStage.Mode() != 0600 || secondStage.Size() != 0 || os.SameFile(secondStage, beforeStage) {
		return errors.New("failed confirmation did not leave a distinct empty receipt stage")
	}
	if !nasRestoreRefused(ctx, tryBoot()) {
		return errors.New("a second interrupted receipt confirmation allowed boot")
	}
	for range 2 {
		if err := runFixtureNASPublicationAction(ctx, retainNASReceiptStage, proof); err != nil {
			return err
		}
	}
	if !nasRestoreRefused(ctx, tryBoot()) {
		return errors.New("retaining the second receipt stage allowed boot before confirmation")
	}
	if err := confirmFixtureNASPublication(ctx, proof); err != nil {
		return err
	}
	if err := runFixtureNASPublicationAction(ctx, retainNASReceiptStage, proof); err != nil {
		return err
	}
	if err := checkFixtureNASPublicationReview(ctx, "matching-local-records", 2, true, false); err != nil {
		return err
	}
	got, err = os.ReadFile(receipt)
	if err != nil || !bytes.Equal(got, expected) {
		return errors.New("recovered policy receipt differs from the original completed operation")
	}
	retainedStage, err := os.Stat(retained)
	if err != nil || !os.SameFile(retainedStage, beforeStage) {
		return errors.New("receipt retention replaced the interrupted stage")
	}
	if got, err := os.ReadFile(retained); err != nil || !bytes.Equal(got, staged) {
		return errors.New("retained partial receipt differs")
	}
	another, err := os.Lstat(retained + "-2")
	if err != nil || !os.SameFile(another, secondStage) || another.Mode() != secondStage.Mode() || another.Size() != 0 {
		return errors.New("recovery changed the second retained receipt stage")
	}
	after, err := os.Stat(restoreCurrentPolicy)
	if err != nil || !os.SameFile(original, after) {
		return errors.New("policy recovery replaced the original file")
	}
	fmt.Println("PHANTOWD_RC0_NAS_RECEIPT_STAGE_RETAINED unrelated=refused approval=independent prefix=retained retry=verified boot_before_confirmation=refused receipt=verified inode=retained")
	fmt.Println("PHANTOWD_RC0_NAS_RECEIPT_CONFIRM_RETRIED full_media=verified stages=2 original_inodes=retained boot_before_confirmation=refused receipt=verified revision=2")
	return nil
}

func saveFixtureRestore(ctx context.Context, client *http.Client, proposed, expected []byte) error {
	get := func(path string) ([]byte, error) {
		return fixtureManagementRequest(ctx, client, http.MethodGet, path, nil, "", 200)
	}
	session, err := get("/api/v1/auth/session")
	var auth struct {
		CSRF string `json:"csrf_token"`
	}
	if err != nil || json.Unmarshal(session, &auth) != nil || len(auth.CSRF) != 43 {
		return errors.New("fixture restore session unavailable")
	}
	backup, err := get("/api/v1/nas-services/backup")
	baseline, decodeErr := naspolicy.DecodeBackup(backup)
	if err != nil || decodeErr != nil || baseline.Revision != 1 {
		return errors.New("fixture restore baseline backup unavailable")
	}
	archived := fmt.Appendf(nil, `{"format":%q,"schema_version":1,"configuration":%s}`, naspolicy.BackupFormat, proposed)
	preview, err := fixtureManagementRequest(ctx, client, http.MethodPost, "/api/v1/nas-services/restore-preview", archived, auth.CSRF, 200)
	var candidate struct {
		Candidate string `json:"candidate_json"`
		Saved     bool   `json:"saved"`
		Applied   bool   `json:"applied"`
	}
	if err != nil || json.Unmarshal(preview, &candidate) != nil || candidate.Saved || candidate.Applied ||
		candidate.Candidate != string(expected) {
		return errors.New("fixture restore preview differs from expected candidate")
	}
	afterPreview, err := get("/api/v1/nas-services/backup")
	if err != nil || !bytes.Equal(afterPreview, backup) {
		return errors.New("preview changed the original backup")
	}
	ack, err := fixtureManagementRequest(ctx, client, http.MethodPut, configurationPath, []byte(candidate.Candidate), auth.CSRF, 200)
	var save struct {
		Revision uint64 `json:"revision"`
		Saved    bool   `json:"saved"`
		Applied  bool   `json:"applied"`
	}
	if err != nil || json.Unmarshal(ack, &save) != nil || save.Revision != 2 || !save.Saved || save.Applied {
		return errors.New("fixture restore save acknowledgement differs")
	}
	if _, err := fixtureManagementRequest(ctx, client, http.MethodPut, configurationPath, []byte(candidate.Candidate), auth.CSRF, 409); err != nil {
		return err
	}
	if err := checkFixtureRestoreReadback(ctx, client, expected, 2); err != nil {
		return err
	}
	savedBackup, err := get("/api/v1/nas-services/backup")
	if err != nil {
		return err
	}
	return checkFixtureBackupConfirmation(ctx, savedBackup, expected)
}

func checkFixtureBackupConfirmation(ctx context.Context, backup, expected []byte) (result error) {
	file, err := os.CreateTemp("/run", "rc0-nas-backup.*")
	if err != nil {
		return err
	}
	name := file.Name()
	defer func() { result = errors.Join(result, os.Remove(name)) }()
	_, writeErr := file.Write(backup)
	if err := errors.Join(writeErr, file.Close()); err != nil {
		return err
	}
	readOnly, err := os.Open(name)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, readOnly.Close()) }()
	cmd := exec.CommandContext(ctx, api, "--extract-nas-backup-policy=2",
		"--expected-nas-backup-sha256="+fmt.Sprintf("%x", sha256.Sum256(backup)))
	cmd.ExtraFiles = []*os.File{readOnly}
	approval, err := cmd.Output()
	if err != nil || !bytes.Equal(approval, expected) {
		return errors.New("saved NAS backup did not yield the independently expected confirmation")
	}
	return nil
}

func checkFixtureRestoreReadback(ctx context.Context, client *http.Client, expected []byte, revision uint64) error {
	body, err := fixtureManagementRequest(ctx, client, http.MethodGet, configurationPath, nil, "", 200)
	var result struct {
		Revision      uint64          `json:"revision"`
		Configuration json.RawMessage `json:"configuration"`
		Applied       bool            `json:"applied"`
	}
	if err != nil || json.Unmarshal(body, &result) != nil || result.Revision != revision ||
		result.Applied || !bytes.Equal(result.Configuration, expected) {
		return errors.New("restored NAS configuration readback differs")
	}
	return nil
}

type fixtureManagementStatusError struct {
	method, path string
	got, want    int
	problem      string
}

func (e fixtureManagementStatusError) Error() string {
	status := fmt.Sprintf("management fixture %s %s returned %d, want %d", e.method, e.path, e.got, e.want)
	if e.problem != "" {
		status += " (" + e.problem + ")"
	}
	return status
}

func fixtureManagementRequest(ctx context.Context, client *http.Client, method, path string, data []byte, csrf string, status int) ([]byte, error) {
	request, err := http.NewRequestWithContext(ctx, method, origin+path, bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	if method != http.MethodGet {
		request.Header.Set("Origin", origin)
		request.Header.Set("Content-Type", "application/json")
		if csrf != "" {
			request.Header.Set("X-PhantoWD-CSRF", csrf)
		}
	}
	if path == "/api/v1/nas-services/restore-preview" {
		request.Header.Set("X-PhantoWD-Expected-Revision", "1")
	}
	response, err := client.Do(request)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	const limit = 2 * naspolicy.MaxBackupBytes
	body, err := io.ReadAll(io.LimitReader(response.Body, limit+1))
	if err != nil {
		return nil, err
	}
	if len(body) > limit {
		return nil, errors.New("management fixture response exceeds the size limit")
	}
	if response.StatusCode != status {
		mismatch := fixtureManagementStatusError{method: method, path: path, got: response.StatusCode, want: status}
		if path == "/api/v1/nas-services/samba-disable" {
			var problem struct {
				Error string `json:"error"`
			}
			if json.Unmarshal(body, &problem) == nil {
				switch problem.Error {
				case "samba_disable_unavailable", "samba_disable_review_required", "samba_disable_revision_conflict",
					"nas_configuration_busy", "samba_disable_invalid":
					mismatch.problem = problem.Error
				}
			}
		}
		return nil, mismatch
	}
	return body, nil
}
