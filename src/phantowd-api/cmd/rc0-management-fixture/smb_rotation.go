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
	"io"
	"net/http"
	"os"
	"os/exec"
	"strconv"

	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/smbprovision"
)

const fixtureRotatedSMBPassword = "rc0-test-password-after-explicit-rotation"

func proveFixtureSambaAccountHTTPS(ctx context.Context, credentials []byte, revision uint64) error {
	const path = "/api/v1/nas-services/account-review"
	_, err := observeHTTPSWithProbe(ctx, credentials, func(client *http.Client) error {
		anonymous := &http.Client{Transport: client.Transport, Timeout: client.Timeout}
		if _, err := fixtureManagementRequest(ctx, anonymous, http.MethodGet, path, nil, "", http.StatusUnauthorized); err != nil {
			return err
		}
		raw, err := fixtureManagementRequest(ctx, client, http.MethodGet, path, nil, "", http.StatusOK)
		if err != nil {
			return err
		}
		want := fmt.Sprintf("{\"schema_version\":1,\"scope\":\"stored-account-journals\",\"registry_revision\":\"3\",\"accounts\":[{\"id\":%q,\"name\":%q,\"desired_state\":\"enabled\",\"native_status\":\"confirmed\",\"samba_status\":\"enabled\",\"samba_revision\":\"%d\"}]}",
			smbID, smbName, revision)
		if !bytes.Equal(bytes.TrimSpace(raw), []byte(want)) {
			return errors.New("authenticated account review differs from the fixture journal")
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("review admitted Samba account: %w", err)
	}
	fmt.Printf("PHANTOWD_RC0_SAMBA_ACCOUNT_HTTPS samba_revision=%d registry_revision=3 https=authenticated anonymous=refused fields=matched\n", revision)
	return nil
}

type sambaRotationStatus struct {
	Revision uint64 `json:"revision"`
	Phase    string `json:"phase"`
}

func runFixtureSMBRotation(ctx context.Context, action string, revision uint64, secret []byte, output io.Writer) error {
	args := []string{"--configure-rc0-samba-account=" + action}
	if action != "review-accounts" {
		args = append(args, "--rc0-samba-identity-id="+smbID)
	}
	if revision != 0 {
		args = append(args, "--expected-samba-revision="+strconv.FormatUint(revision, 10))
	}
	cmd := exec.CommandContext(ctx, api, args...)
	cmd.Stdout = output
	return provision(ctx, cmd, root, secret)
}

func expectSMBRotationStatus(ctx context.Context, revision uint64, phase string) error {
	var raw bytes.Buffer
	if err := runFixtureSMBRotation(ctx, "review-rotation", 0, nil, &raw); err != nil {
		return err
	}
	var status sambaRotationStatus
	if json.Unmarshal(raw.Bytes(), &status) != nil || status.Revision != revision || status.Phase != phase {
		return errors.New("Samba rotation status differs from the confirmed fixture revision")
	}
	return nil
}

func fixtureSMBMutationRefused(ctx context.Context, err error) bool {
	var exit *exec.ExitError
	return errors.As(err, &exit) && exit.ExitCode() == 1 && ctx.Err() == nil
}

func rotateFixtureSMBAccount(ctx context.Context) error {
	const initialRevision = 7
	if err := proveFixtureSambaJournalReview(ctx, initialRevision); err != nil {
		return err
	}
	if err := expectSMBRotationStatus(ctx, initialRevision, smbprovision.Enabled); err != nil {
		return err
	}
	password := []byte(fixtureRotatedSMBPassword)
	defer clear(password)
	if !fixtureSMBMutationRefused(ctx, runFixtureSMBRotation(ctx, "replace-password", initialRevision, password, nil)) ||
		!fixtureSMBMutationRefused(ctx, runFixtureSMBRotation(ctx, "disable-for-rotation", initialRevision-1, nil, nil)) {
		return errors.New("Samba accepted a replacement while enabled or a stale disable")
	}
	if err := runFixtureSMBRotation(ctx, "disable-for-rotation", initialRevision, nil, nil); err != nil {
		return fmt.Errorf("disable drained Samba account: %w", err)
	}
	if err := expectSMBRotationStatus(ctx, initialRevision+2, smbprovision.Disabled); err != nil {
		return err
	}
	if err := runFixtureSMBRotation(ctx, "replace-password", initialRevision+2, password, nil); err != nil {
		return fmt.Errorf("replace password on disabled Samba account: %w", err)
	}
	if err := expectSMBRotationStatus(ctx, initialRevision+4, smbprovision.CredentialSetDisabled); err != nil {
		return err
	}
	if !fixtureSMBMutationRefused(ctx, runFixtureSMBRotation(ctx, "reenable", initialRevision+2, nil, nil)) {
		return errors.New("Samba accepted a stale re-enable")
	}
	if err := runFixtureSMBRotation(ctx, "reenable", initialRevision+4, nil, nil); err != nil {
		return fmt.Errorf("re-enable rotated Samba account: %w", err)
	}
	return expectSMBRotationStatus(ctx, initialRevision+6, smbprovision.Enabled)
}

func proveFixtureSambaJournalReview(ctx context.Context, revision uint64) (result error) {
	const journal = root + "/service-identities/operations/" + smbID + "/smb/smb-operation.json"
	const stage = root + "/service-identities/operations/" + smbID + "/smb/.smb-operation.pending"
	const original = root + "/.fixture-original-smb-operation"
	check := func(state, phase string, revision uint64, staged bool) error {
		var output bytes.Buffer
		if err := runFixtureSMBRotation(ctx, "review-journal", 0, nil, &output); err != nil {
			return err
		}
		want := fmt.Sprintf("{\"schema_version\":1,\"state\":%q,\"revision\":%d,\"phase\":%q,\"stage_present\":%t}\n", state, revision, phase, staged)
		if output.String() != want {
			return errors.New("Samba journal review returned unexpected evidence")
		}
		output.Reset()
		if err := runFixtureSMBRotation(ctx, "review-accounts", 0, nil, &output); err != nil {
			return err
		}
		var inventory struct {
			SchemaVersion    int    `json:"schema_version"`
			RegistryRevision uint64 `json:"registry_revision"`
			Accounts         []struct {
				ID            string          `json:"id"`
				RegistryState string          `json:"registry_state"`
				Journal       json.RawMessage `json:"journal"`
			} `json:"accounts"`
		}
		if json.Unmarshal(output.Bytes(), &inventory) != nil || inventory.SchemaVersion != 1 || inventory.RegistryRevision == 0 {
			return errors.New("Samba account inventory returned unexpected evidence")
		}
		for _, account := range inventory.Accounts {
			if account.ID == smbID && account.RegistryState == "enabled" && string(account.Journal)+"\n" == want {
				return nil
			}
		}
		return errors.New("Samba account inventory differs from the individual journal review")
	}
	if err := check("journal-observed", smbprovision.Enabled, revision, false); err != nil {
		return err
	}
	if !fixtureSMBMutationRefused(ctx, runFixtureSMBRotation(ctx, "review-journal", revision, nil, nil)) {
		return errors.New("Samba journal review accepted a mutation revision")
	}
	data, err := os.ReadFile(journal)
	if err != nil {
		return err
	}
	interrupted, err := smbprovision.Decode(bytes.NewReader(data))
	if err != nil {
		return err
	}
	interrupted.Revision++
	interrupted.Phase = smbprovision.DisableIntent
	intent, err := json.Marshal(interrupted)
	if err != nil {
		return err
	}
	// Substitute an interrupted record only on the disposable guest state.
	// Return the original inode before continuing with actual rotation.
	if err := os.Rename(journal, original); err != nil {
		return err
	}
	defer func() { result = errors.Join(result, os.Rename(original, journal)) }()
	if err := os.WriteFile(journal, intent, 0600); err != nil {
		return err
	}
	before, err := os.Stat(journal)
	if err != nil {
		return err
	}
	if err := check("review-required", smbprovision.DisableIntent, revision+1, false); err != nil {
		return err
	}
	stageData := []byte("partial fixture stage")
	if err := os.WriteFile(stage, stageData, 0600); err != nil {
		return err
	}
	defer func() { result = errors.Join(result, os.Remove(stage)) }()
	stageBefore, err := os.Stat(stage)
	if err != nil {
		return err
	}
	if err := check("review-required", smbprovision.DisableIntent, revision+1, true); err != nil {
		return err
	}
	after, statErr := os.Stat(journal)
	seen, readErr := os.ReadFile(journal)
	staged, stageErr := os.ReadFile(stage)
	stageAfter, stageStatErr := os.Stat(stage)
	if errors.Join(statErr, readErr, stageErr, stageStatErr) != nil || !os.SameFile(before, after) || !os.SameFile(stageBefore, stageAfter) ||
		!bytes.Equal(seen, intent) || !bytes.Equal(staged, stageData) {
		return errors.New("Samba journal review changed the retained intent or stage")
	}
	fmt.Println("PHANTOWD_RC0_SAMBA_JOURNAL_REVIEW live=refused stable=observed intent=observed stage=retained bytes=unchanged")
	return nil
}

func verifyFixtureSMBRotation(ctx context.Context) error {
	remote := smbCheckpoints[0]
	old, err := fixtureSMBCommand(ctx, "-c", "get "+remote.name+" /run/rc0-smb-old-auth").CombinedOutput()
	if !fixtureSMBMutationRefused(ctx, err) || !bytes.Contains(old, []byte("NT_STATUS_LOGON_FAILURE")) {
		return errors.New("old SMB password did not receive an authentication refusal")
	}
	auth := fmt.Appendf(nil, "username = %s\npassword = %s\n", smbName, fixtureRotatedSMBPassword)
	defer clear(auth)
	if err := os.WriteFile(smbAuthPath, auth, 0600); err != nil {
		return err
	}
	const downloaded = "/run/rc0-smb-prior-content"
	if err := fixtureSMBCommand(ctx, "-c", "get "+remote.name+" "+downloaded).Run(); err != nil {
		return fmt.Errorf("new SMB password could not read the prior file: %w", err)
	}
	if err := waitSMBContents(ctx, downloaded, remote.contents); err != nil {
		return err
	}
	if err := verifySMBRestoredFileACL(ctx, smbRestored+"/readable", smbRestored+"/restricted", smbBackup); err != nil {
		return err
	}
	fmt.Println("PHANTOWD_RC0_SMB_ROTATION_CLIENT old_password=refused new_password=authenticated prior_file=verified acl=retained")
	return nil
}
