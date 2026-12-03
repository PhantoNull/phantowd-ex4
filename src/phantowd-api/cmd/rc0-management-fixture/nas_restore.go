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
)

const configurationPath = "/api/v1/nas-services/configuration"

func rehearseNASRestore(ctx context.Context, credentials []byte, firstBoot bool) error {
	const current = root + "/nas-policy/nas-services.json"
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
		var refused *exec.ExitError
		if err := publish(); !errors.As(err, &refused) || ctx.Err() != nil {
			return errors.New("reopen accepted the stale restore confirmation")
		}
		revision = 2
		if err := os.WriteFile(proof, expected, 0600); err != nil {
			return err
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
		return checkFixtureRestoreReadback(ctx, client, expected)
	})
	stopErr := runInitHook(ctx, "stop")
	if err := errors.Join(err, stopErr); err != nil {
		return err
	}
	if err := errors.Join(runtimeAbsent(), checkBootStorage(false), withdrawInitGrant(ctx)); err != nil {
		return err
	}
	saved, err := os.ReadFile(current)
	if err != nil || !bytes.Equal(saved, expected) {
		return errors.New("saved NAS restore bytes differ after shutdown")
	}
	if firstBoot {
		fmt.Println("PHANTOWD_RC0_NAS_RESTORE_SAVED https=verified preview=unchanged explicit_put=verified stale=refused revision=2")
	} else {
		fmt.Println("PHANTOWD_RC0_NAS_RESTORE_REOPENED https=verified stale_confirmation=refused exact_bytes=verified revision=2")
	}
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
	return checkFixtureRestoreReadback(ctx, client, expected)
}

func checkFixtureRestoreReadback(ctx context.Context, client *http.Client, expected []byte) error {
	body, err := fixtureManagementRequest(ctx, client, http.MethodGet, configurationPath, nil, "", 200)
	var result struct {
		Revision      uint64          `json:"revision"`
		Configuration json.RawMessage `json:"configuration"`
		Applied       bool            `json:"applied"`
	}
	if err != nil || json.Unmarshal(body, &result) != nil || result.Revision != 2 ||
		result.Applied || !bytes.Equal(result.Configuration, expected) {
		return errors.New("restored NAS configuration readback differs")
	}
	return nil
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
	if err != nil || len(body) > limit || response.StatusCode != status {
		return nil, fmt.Errorf("management fixture %s %s returned %d, want %d", method, path, response.StatusCode, status)
	}
	return body, nil
}
