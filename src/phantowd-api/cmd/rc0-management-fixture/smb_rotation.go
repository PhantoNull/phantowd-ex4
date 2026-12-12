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
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/smbprovision"
)

const (
	fixtureRotatedSMBPassword = "rc0-test-password-after-explicit-rotation"
	fixtureReviewedPassword   = "rc0-test-password-after-stopped-review"
	fixtureReviewedPeerSecret = "rc0-test-peer-password-after-stopped-review"
	fixturePeerSMBPassword    = "rc0-test-unrelated-peer-password"
	fixturePeerSMBName        = "rc0peer"
	fixturePeerSMBID          = "fixture-peer"
	fixturePeerSMBShare       = "RCPeer"
	fixturePeerSMBDir         = "peer-data"
	fixturePeerSMBMarker      = "RC0 independent peer file\n"
)

func proveFixtureSambaAccountHTTPS(ctx context.Context, credentials []byte, status string, revision uint64) error {
	return proveFixtureSambaAccountsHTTPS(ctx, credentials, status, revision, "enabled", 7)
}

func proveFixtureSambaAccountsHTTPS(ctx context.Context, credentials []byte, status string, revision uint64, peerStatus string, peerRevision uint64) error {
	_, err := observeHTTPSWithProbe(ctx, credentials, func(client *http.Client) error {
		return inspectFixtureSambaAccountsHTTPS(ctx, client, status, revision, peerStatus, peerRevision)
	})
	if err != nil {
		return fmt.Errorf("review admitted Samba account: %w", err)
	}
	fmt.Printf("PHANTOWD_RC0_SAMBA_ACCOUNT_HTTPS samba_revision=%d registry_revision=5 https=authenticated anonymous=refused fields=matched\n", revision)
	return nil
}

func inspectFixtureSambaAccountHTTPS(ctx context.Context, client *http.Client, status string, revision uint64) error {
	return inspectFixtureSambaAccountsHTTPS(ctx, client, status, revision, "enabled", 7)
}

func inspectFixtureSambaAccountsHTTPS(ctx context.Context, client *http.Client, status string, revision uint64, peerStatus string, peerRevision uint64) error {
	const path = "/api/v1/nas-services/account-review"
	raw, err := readFixtureSambaDiagnostic(ctx, client, path)
	if err != nil {
		return err
	}
	const header = `{"schema_version":1,"scope":"stored-account-journals","registry_revision":"5","accounts":[`
	const row = `{"id":%q,"name":%q,"desired_state":"enabled","native_status":"confirmed","samba_status":%q,"samba_revision":"%d"}`
	want := header + fmt.Sprintf(row, smbID, smbName, status, revision) + "," +
		fmt.Sprintf(row, fixturePeerSMBID, fixturePeerSMBName, peerStatus, peerRevision) + "]}"
	if !bytes.Equal(bytes.TrimSpace(raw), []byte(want)) {
		return errors.New("authenticated account review differs from the fixture journal")
	}
	return nil
}

func proveFixtureSambaSessionCounts(ctx context.Context, credentials []byte, writer, peer int) error {
	_, err := observeHTTPSWithProbe(ctx, credentials, func(client *http.Client) error {
		return inspectFixtureSambaSessionCounts(ctx, client, writer, peer)
	})
	if err != nil {
		return fmt.Errorf("observe admitted Samba sessions: %w", err)
	}
	fmt.Printf("PHANTOWD_RC0_SAMBA_SESSION_COUNTS writer=%d peer=%d complete=verified https=authenticated anonymous=refused fields=matched\n", writer, peer)
	fmt.Printf("PHANTOWD_RC0_SAMBA_CONTROL_PING writer=%d peer=%d owned_pid=verified generation=qualified reply=confirmed\n", writer, peer)
	return nil
}

func inspectFixtureSambaSessionCounts(ctx context.Context, client *http.Client, writer, peer int) error {
	const path = "/api/v1/nas-services/samba-session-counts"
	raw, err := readFixtureSambaDiagnostic(ctx, client, path)
	if err != nil {
		return err
	}
	want := fmt.Sprintf(`{"schema_version":1,"scope":"recorded-samba-sessions","registry_revision":"5","accounts":[{"id":%q,"recorded_sessions":%d},{"id":%q,"recorded_sessions":%d}],"control_verified":true}`,
		smbID, writer, fixturePeerSMBID, peer)
	if !bytes.Equal(bytes.TrimSpace(raw), []byte(want)) {
		return errors.New("Samba session census differs from the original client account")
	}
	return nil
}

func readFixtureSambaDiagnostic(ctx context.Context, client *http.Client, path string) ([]byte, error) {
	anonymous := &http.Client{Transport: client.Transport, Timeout: client.Timeout}
	if _, err := fixtureManagementRequest(ctx, anonymous, http.MethodGet, path, nil, "", http.StatusUnauthorized); err != nil {
		return nil, err
	}
	return fixtureManagementRequest(ctx, client, http.MethodGet, path, nil, "", http.StatusOK)
}

type sambaRotationStatus struct {
	Revision uint64 `json:"revision"`
	Phase    string `json:"phase"`
}

func runFixtureSMBRotation(ctx context.Context, action string, revision uint64, secret []byte, output io.Writer) error {
	id := smbID
	if action == "review-accounts" {
		id = ""
	}
	return runFixtureSambaAccount(ctx, id, action, revision, secret, output)
}

func runFixtureSambaAccount(ctx context.Context, id, action string, revision uint64, secret []byte, output io.Writer) error {
	args := []string{"--configure-rc0-samba-account=" + action}
	if id != "" {
		args = append(args, "--rc0-samba-identity-id="+id)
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

func rotateFixtureSMBAccount(ctx context.Context, verifyDisabledBoot func() error) error {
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
	if err := verifyDisabledBoot(); err != nil {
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

func fixtureSMBPolicyWithRotationPeer(users, shares string) (string, string) {
	return strings.TrimSuffix(users, "]") + fmt.Sprintf(`,{"id":%q,"name":%q}]`, fixturePeerSMBID, fixturePeerSMBName),
		strings.TrimSuffix(shares, "]") + fmt.Sprintf(`,{"id":"rc0-peer","name":%q,"volume_id":"boot-data","relative_path":%q,"grants":[{"user_id":%q,"access":"ro"}]}]`,
			fixturePeerSMBShare, fixturePeerSMBDir, fixturePeerSMBID)
}

func seedFixtureSMBRotationPeer(ctx context.Context) error {
	const uid = 23001
	if err := seedSMBUnixIdentity(ctx, fixturePeerSMBID, fixturePeerSMBName, 3, uid); err != nil {
		return err
	}
	secret := []byte(fixturePeerSMBPassword)
	defer clear(secret)
	if err := configureSMBAccount(ctx, fixturePeerSMBID, "create-disabled", nil); err != nil {
		return err
	}
	if err := configureSMBAccount(ctx, fixturePeerSMBID, "set-password", secret); err != nil {
		return err
	}
	if err := configureSMBAccount(ctx, fixturePeerSMBID, "enable", nil); err != nil {
		return err
	}
	directory := filepath.Join(storageSource, fixturePeerSMBDir)
	if err := os.Mkdir(directory, 0700); err != nil {
		return err
	}
	if err := os.Chown(directory, uid, uid); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(directory, "marker"), []byte(fixturePeerSMBMarker), 0644)
}

func proveFixtureDisabledSMBBoot(ctx context.Context, peer net.Conn, credentials []byte, policy string) error {
	if err := publishInitGrant(ctx, proof, func(plan *bootPlan) {
		plan.PolicySHA256 = fmt.Sprintf("%x", sha256.Sum256([]byte(policy)))
	}); err != nil {
		return fmt.Errorf("publish grant with the replacement disabled: %w", err)
	}
	if err := runInitHook(ctx, "start"); err != nil {
		return fmt.Errorf("start SMB with the replacement disabled: %w", err)
	}
	if _, err := observeServiceStatus(ctx, credentials, "smb", "admitted"); err != nil {
		return err
	}
	if err := proveFixtureSambaAccountHTTPS(ctx, credentials, "disabled", 11); err != nil {
		return err
	}
	if _, err := io.WriteString(peer, "replacement-disabled\n"); err != nil {
		return err
	}
	if err := readNFSTestMessage(peer, "rotation-peer-held\n"); err != nil {
		return err
	}
	if err := proveFixtureSambaSessionCounts(ctx, credentials, 0, 1); err != nil {
		return err
	}
	if _, err := io.WriteString(peer, "release-rotation-peer\n"); err != nil {
		return err
	}
	if err := readNFSTestMessage(peer, "disabled-verified\n"); err != nil {
		return err
	}
	if err := runInitHook(ctx, "stop"); err != nil {
		return err
	}
	if err := errors.Join(checkBootStorage(false), checkPersistentServiceLocks(false), runtimeAbsent(), withdrawInitGrant(ctx)); err != nil {
		return err
	}
	fmt.Println("PHANTOWD_RC0_SMB_DISABLED_BOOT boot=init registry_revision=5 samba_revision=11 policy=original peer=verified drain=verified")
	return nil
}

func proveFixtureDisabledSMBClient(ctx context.Context, control net.Conn) error {
	const candidateAuth = "/run/rc0-smb-candidate-auth"
	const peerAuth = "/run/rc0-smb-peer-auth"
	const downloaded = "/run/rc0-smb-peer-original"
	defer os.Remove(candidateAuth)
	defer os.Remove(peerAuth)
	candidate := fmt.Appendf(nil, "username = %s\npassword = %s\n", smbName, fixtureRotatedSMBPassword)
	defer clear(candidate)
	if err := os.WriteFile(candidateAuth, candidate, 0600); err != nil {
		return err
	}
	for _, path := range []string{smbAuthPath, candidateAuth} {
		output, err := exec.CommandContext(ctx, "/usr/bin/smbclient", "-A", path, "-m", "SMB3",
			"//"+rc0NFSServer+"/"+smbShare, "-c", "ls").CombinedOutput()
		if !fixtureSMBMutationRefused(ctx, err) ||
			!bytes.Contains(output, []byte("NT_STATUS_ACCOUNT_DISABLED")) &&
				!bytes.Contains(output, []byte("NT_STATUS_LOGON_FAILURE")) {
			return errors.New("disabled Samba account did not receive an authentication refusal")
		}
	}
	peer := fmt.Appendf(nil, "username = %s\npassword = %s\n", fixturePeerSMBName, fixturePeerSMBPassword)
	defer clear(peer)
	if err := os.WriteFile(peerAuth, peer, 0600); err != nil {
		return err
	}
	client := exec.CommandContext(ctx, "/usr/bin/smbclient", "-A", peerAuth, "-m", "SMB3",
		"//"+rc0NFSServer+"/"+fixturePeerSMBShare)
	input, err := client.StdinPipe()
	if err != nil {
		return err
	}
	defer input.Close()
	if err := client.Start(); err != nil {
		return fmt.Errorf("independent peer lost its share while the writer was disabled: %w", err)
	}
	defer func() {
		_ = client.Process.Kill()
		_ = client.Wait()
	}()
	if _, err := fmt.Fprintf(input, "get marker %s\n", downloaded); err != nil {
		return err
	}
	if err := waitSMBContents(ctx, downloaded, fixturePeerSMBMarker); err != nil {
		return err
	}
	if _, err := io.WriteString(control, "rotation-peer-held\n"); err != nil {
		return err
	}
	if err := readNFSTestMessage(control, "release-rotation-peer\n"); err != nil {
		return err
	}
	if _, err := io.WriteString(input, "quit\n"); err != nil {
		return err
	}
	if err := errors.Join(input.Close(), client.Wait()); err != nil {
		return err
	}
	fmt.Println("PHANTOWD_RC0_SMB_DISABLED_CLIENT previous_password=refused replacement_password=refused peer=authenticated peer_file=verified")
	return nil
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

// Only the final start, verification and stop may use this 30-second
// completion reserve. The enclosing emulator pair remains bounded at 465s.
const fixtureSambaReviewCompletion = "review-completion\n"
const fixtureSambaReviewReserve = 30 * time.Second

func fixtureSambaReviewCompletionContext(ctx context.Context, peer net.Conn) (context.Context, context.CancelFunc, error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	deadline, ok := ctx.Deadline()
	if !ok {
		return nil, nil, errors.New("Samba review completion requires a bounded fixture")
	}
	deadline = deadline.Add(fixtureSambaReviewReserve)
	if err := peer.SetDeadline(deadline); err != nil {
		return nil, nil, err
	}
	finish, cancel := context.WithDeadline(context.WithoutCancel(ctx), deadline)
	return finish, cancel, nil
}

func proveFixtureSambaReviewBoot(ctx context.Context, peer net.Conn, credentials []byte, confirmed string) error {
	const journalPath = identityRole + "/operations/" + fixturePeerSMBID + "/smb/smb-operation.json"
	const passdbPath = sambaRole + "/private/passdb.tdb"
	raw, err := os.ReadFile(journalPath)
	if err != nil {
		return err
	}
	journal, err := smbprovision.Decode(bytes.NewReader(raw))
	if err != nil || journal.Phase != smbprovision.Enabled || journal.Revision != 7 {
		return errors.Join(errors.New("fixture peer is not at the expected enabled revision"), err)
	}
	passdb, err := os.ReadFile(passdbPath)
	if err != nil {
		return err
	}
	defer clear(passdb)
	// Reproduce the stopped disk state after publication of a disable intent.
	journal.Phase = smbprovision.DisableIntent
	journal.Revision++
	intent, err := json.Marshal(journal)
	if err != nil {
		return err
	}
	if err := os.WriteFile(journalPath, intent, 0600); err != nil {
		return err
	}
	if err := publishInitGrant(ctx, proof, func(plan *bootPlan) {
		plan.PolicySHA256 = fmt.Sprintf("%x", sha256.Sum256([]byte(confirmed)))
	}); err != nil {
		return err
	}
	if err := runInitHook(ctx, "start"); err != nil {
		return err
	}
	journal.Phase = smbprovision.ReviewRequired
	journal.Revision++
	_, statusErr := observeHTTPSWithProbe(ctx, credentials, func(client *http.Client) error {
		want := map[string]string{"smb": "review_required", "nfs": "inactive", "iscsi": "inactive"}
		reasons := map[string]string{"smb": "samba_journal_unresolved"}
		bounded, cancel := context.WithTimeout(ctx, fixtureRuntimeStatusTimeout)
		defer cancel()
		if err := awaitFixtureRuntimeStatus(bounded, client, want, reasons); err != nil {
			return err
		}
		return inspectFixtureSambaAccountsHTTPS(bounded, client, "disabled", 15, "review-required", journal.Revision)
	})
	if err := errors.Join(statusErr, checkBootStorage(false), runInitHook(ctx, "maintenance-stop"),
		runtimeAbsent(), checkPersistentServiceLocks(false)); err != nil {
		return err
	}
	recovered, err := os.ReadFile(journalPath)
	if err != nil {
		return err
	}
	current, err := smbprovision.Decode(bytes.NewReader(recovered))
	if err != nil || current != journal {
		return errors.Join(errors.New("startup did not preserve the interrupted Samba operation as review"), err)
	}
	currentPassdb, err := os.ReadFile(passdbPath)
	defer clear(currentPassdb)
	if err != nil || !bytes.Equal(currentPassdb, passdb) {
		return errors.Join(errors.New("management-only startup changed the Samba passdb"), err)
	}
	fmt.Println("PHANTOWD_RC0_SMB_REVIEW_BOOT boot=init https=authenticated anonymous=refused account=review-required service=withheld storage=unbound passdb=unchanged journal_revision=9")
	if err := proveFixtureStoppedPassdbReview(ctx, passdbPath, passdb, journalPath, recovered); err != nil {
		return err
	}
	if err := resetFixtureReviewedPassword(ctx, passdbPath, passdb, journalPath, recovered); err != nil {
		return err
	}
	if err := disableAndResetFixtureReviewedPeer(ctx, journalPath, journal); err != nil {
		return err
	}
	if err := expectSMBRotationStatus(ctx, 17, smbprovision.CredentialSetDisabled); err != nil {
		return err
	}
	if _, err := io.WriteString(peer, fixtureSambaReviewCompletion); err != nil {
		return err
	}
	finish, cancel, err := fixtureSambaReviewCompletionContext(ctx, peer)
	if err != nil {
		return err
	}
	defer cancel()
	ctx = finish
	if _, err := runFixtureSambaRecoveryHook(ctx, "samba-reenable", smbID, "17"); err != nil {
		return err
	}
	if err := publishInitGrant(ctx, proof, func(plan *bootPlan) {
		plan.PolicySHA256 = fmt.Sprintf("%x", sha256.Sum256([]byte(confirmed)))
	}); err != nil {
		return err
	}
	if err := runInitHook(ctx, "start"); err != nil {
		return err
	}
	if err := proveFixtureSambaAccountsHTTPS(ctx, credentials, "enabled", 19, "disabled", 13); err != nil {
		return err
	}
	if _, err := io.WriteString(peer, "review-password-enabled\n"); err != nil {
		return err
	}
	if err := readNFSTestMessage(peer, "review-password-verified\n"); err != nil {
		return err
	}
	if err := errors.Join(runInitHook(ctx, "stop"), runtimeAbsent(), checkBootStorage(false),
		checkPersistentServiceLocks(false), withdrawInitGrant(ctx)); err != nil {
		return err
	}
	fmt.Println("PHANTOWD_RC0_SMB_REVIEW_PASSWORD reset=verified enabled_peer=refused stale=refused disabled_before_enable=verified new_login=verified drain=verified")
	return nil
}

func proveFixtureStoppedPassdbReview(ctx context.Context, passdbPath string, passdb []byte, peerPath string, peerJournal []byte) error {
	const writerPath = identityRole + "/operations/" + smbID + "/smb/smb-operation.json"
	data, err := os.ReadFile(writerPath)
	if err != nil {
		return err
	}
	writer, err := smbprovision.Decode(bytes.NewReader(data))
	if err != nil || writer.Phase != smbprovision.Disabled || writer.Revision != 15 {
		return errors.Join(errors.New("fixture writer is not at the expected disabled revision"), err)
	}
	// Model an unresolved record with the same already-disabled passdb entry.
	writer.Phase = smbprovision.ReviewRequired
	writerJournal, err := json.Marshal(writer)
	if err != nil {
		return err
	}
	if err := os.WriteFile(writerPath, writerJournal, 0600); err != nil {
		return err
	}
	observe := func(id, revision string) ([]byte, error) {
		var output bytes.Buffer
		cmd := exec.CommandContext(ctx, api, "--configure-rc0-samba-account=review-passdb",
			"--rc0-samba-identity-id="+id, "--expected-samba-revision="+revision)
		cmd.Stdout = &output
		err := provision(ctx, cmd, root, nil)
		return bytes.TrimSpace(output.Bytes()), err
	}
	if raw, err := observe(smbID, "14"); len(raw) != 0 || !fixtureSMBMutationRefused(ctx, err) {
		return errors.New("passdb review accepted a stale journal revision")
	}
	for _, control := range []struct{ id, revision, state string }{
		{fixturePeerSMBID, "9", "enabled"}, {smbID, "15", "disabled"},
	} {
		raw, err := observe(control.id, control.revision)
		want := fmt.Sprintf(`{"schema_version":1,"journal_revision":%s,"observation":%q}`, control.revision, control.state)
		if err != nil || string(raw) != want {
			return errors.Join(errors.New("stopped passdb observation differs from its fixture"), err)
		}
	}
	for _, original := range []struct {
		path string
		data []byte
	}{{passdbPath, passdb}, {peerPath, peerJournal}, {writerPath, writerJournal}} {
		actual, err := os.ReadFile(original.path)
		match := bytes.Equal(actual, original.data)
		clear(actual)
		if err != nil || !match {
			return errors.Join(errors.New("stopped passdb review changed the source evidence"), err)
		}
	}
	fmt.Println("PHANTOWD_RC0_SMB_PASSDB_REVIEW boot=withdrawn enabled=observed disabled=observed stale=refused journals=unchanged passdb=unchanged")
	return checkPersistentServiceLocks(false)
}

func resetFixtureReviewedPassword(ctx context.Context, passdbPath string, passdb []byte, peerPath string, peerJournal []byte) error {
	const writerPath = identityRole + "/operations/" + smbID + "/smb/smb-operation.json"
	original, err := os.ReadFile(writerPath)
	if err != nil {
		return err
	}
	secret := []byte(fixtureReviewedPassword)
	defer clear(secret)
	reset := func(id, revision string) error {
		cmd := exec.CommandContext(ctx, api, "--configure-rc0-samba-account=reset-reviewed-password",
			"--rc0-samba-identity-id="+id, "--expected-samba-revision="+revision)
		return provision(ctx, cmd, root, secret)
	}
	if !fixtureSMBMutationRefused(ctx, reset(smbID, "14")) || !fixtureSMBMutationRefused(ctx, reset(fixturePeerSMBID, "9")) {
		return errors.Join(errors.New("review password reset did not verify both refusals"), ctx.Err())
	}
	for _, control := range []struct {
		path string
		data []byte
	}{{passdbPath, passdb}, {writerPath, original}, {peerPath, peerJournal}} {
		actual, err := os.ReadFile(control.path)
		match := bytes.Equal(actual, control.data)
		clear(actual)
		if err != nil || !match {
			return errors.Join(errors.New("refused password reset changed retained evidence"), err)
		}
	}
	if err := reset(smbID, "15"); err != nil {
		return fmt.Errorf("reset reviewed disabled account: %w", err)
	}
	updated, err := os.ReadFile(writerPath)
	if err != nil || bytes.Contains(updated, secret) {
		return errors.Join(errors.New("password reset journal is unavailable or contains secret material"), err)
	}
	want, err := smbprovision.Decode(bytes.NewReader(original))
	if err != nil {
		return err
	}
	want.Phase, want.Revision = smbprovision.CredentialSetDisabled, 17
	actual, err := smbprovision.Decode(bytes.NewReader(updated))
	if err != nil || actual != want {
		return errors.Join(errors.New("password reset did not settle the original identity as disabled"), err)
	}
	if peer, err := os.ReadFile(peerPath); err != nil || !bytes.Equal(peer, peerJournal) {
		return errors.Join(errors.New("password reset changed the peer journal"), err)
	}
	return nil
}

func disableAndResetFixtureReviewedPeer(ctx context.Context, path string, journal smbprovision.Journal) error {
	list, err := runFixtureSambaRecoveryHook(ctx, "samba-review-accounts")
	if err != nil || !bytes.Contains(list, []byte(`"id":"`+fixturePeerSMBID+`"`)) {
		return errors.Join(errors.New("maintenance hook did not list the reviewed account"), err)
	}
	raw, err := runFixtureSambaRecoveryHook(ctx, "samba-review-journal", fixturePeerSMBID)
	var summary sambaRotationStatus
	if err != nil || json.Unmarshal(raw, &summary) != nil ||
		summary.Revision != journal.Revision || summary.Phase != smbprovision.ReviewRequired {
		return errors.Join(errors.New("maintenance hook did not report the reviewed journal"), err)
	}
	disable := func(revision uint64) error {
		_, err := runFixtureSambaRecoveryHook(ctx, "samba-disable-reviewed", fixturePeerSMBID, strconv.FormatUint(revision, 10))
		return err
	}
	previous := journal.Revision
	if !fixtureSMBMutationRefused(ctx, disable(previous-1)) {
		return errors.New("reviewed Samba disable accepted a stale revision")
	}
	if err := disable(previous); err != nil {
		return fmt.Errorf("disable the reviewed enabled entry: %w", err)
	}
	journal.Revision += 2
	if !fixtureSMBMutationRefused(ctx, disable(previous)) {
		return errors.New("reviewed Samba disable accepted the old revision again")
	}
	if err := disable(journal.Revision); err != nil {
		return fmt.Errorf("recheck the already-disabled entry: %w", err)
	}
	observed, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	current, err := smbprovision.Decode(bytes.NewReader(observed))
	if err != nil || current != journal {
		return errors.Join(errors.New("reviewed disable changed more than the journal revision"), err)
	}
	revision := strconv.FormatUint(journal.Revision, 10)
	report, err := runFixtureSambaRecoveryHook(ctx, "samba-review-passdb", fixturePeerSMBID, revision)
	if err != nil {
		return err
	}
	want := fmt.Sprintf(`{"schema_version":1,"journal_revision":%d,"observation":"disabled"}`, journal.Revision)
	if string(bytes.TrimSpace(report)) != want {
		return errors.New("reviewed disable did not confirm the same disabled entry")
	}
	if err := resetFixturePeerThroughConsole(ctx, path, revision, observed); err != nil {
		return fmt.Errorf("recover the disabled peer credential: %w", err)
	}
	fmt.Println("PHANTOWD_RC0_SMB_REVIEW_DISABLE same_identity=verified disabled=verified quarantine=preserved stale=refused repeated=unchanged reset=verified")
	return nil
}

func runFixtureSambaRecoveryHook(ctx context.Context, args ...string) (_ []byte, result error) {
	state, err := os.Open(root)
	if err != nil {
		return nil, err
	}
	defer func() { result = errors.Join(result, state.Close()) }()
	cmd := exec.CommandContext(ctx, initHook, args...)
	cmd.ExtraFiles = []*os.File{state}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	return cmd.CombinedOutput()
}

func resetFixturePeerThroughConsole(ctx context.Context, journalPath, revision string, journal []byte) error {
	const passdbPath = sambaRole + "/private/passdb.tdb"
	passdb, err := os.ReadFile(passdbPath)
	if err != nil {
		return err
	}
	defer clear(passdb)
	state, err := os.Open(root)
	if err != nil {
		return err
	}
	defer state.Close()
	args := []string{"samba-reset-reviewed-password", fixturePeerSMBID, revision}
	output, err := runFixtureSambaRecoveryHook(ctx, args...)
	if !fixtureSMBMutationRefused(ctx, err) || !bytes.Contains(output, []byte("requires a foreground console")) {
		return errors.New("Samba console reset accepted an absent terminal")
	}
	reset := func(confirmation string) (bool, error) {
		var stderr bytes.Buffer
		cmd := exec.CommandContext(ctx, initHook, args...)
		cmd.ExtraFiles = []*os.File{state}
		cmd.Stderr = &stderr
		err := runFixtureSecretConsole(cmd, []consoleExchange{
			{"New Samba password: ", fixtureReviewedPeerSecret},
			{"Repeat Samba password: ", confirmation},
		}, fixtureReviewedPeerSecret, confirmation)
		defer clear(stderr.Bytes())
		if bytes.Contains(stderr.Bytes(), []byte(fixtureReviewedPeerSecret)) ||
			bytes.Contains(stderr.Bytes(), []byte(confirmation)) {
			return false, errors.New("Samba console diagnostics included input")
		}
		return bytes.Contains(stderr.Bytes(), []byte("confirmation does not match")), err
	}
	mismatch, err := reset("rc0-test-mismatched-peer-password")
	if !fixtureSMBMutationRefused(ctx, err) || !mismatch {
		return errors.Join(errors.New("Samba console did not report the expected confirmation refusal"), err)
	}
	current, journalErr := os.ReadFile(journalPath)
	database, passdbErr := os.ReadFile(passdbPath)
	defer clear(database)
	if err := errors.Join(journalErr, passdbErr); err != nil || !bytes.Equal(current, journal) || !bytes.Equal(database, passdb) {
		return errors.Join(errors.New("console input refusal changed retained Samba state"), err)
	}
	if _, err := reset(fixtureReviewedPeerSecret); err != nil {
		return err
	}
	fmt.Println("PHANTOWD_RC0_SMB_RECOVERY_CONSOLE menu=verified masked=verified terminal=restored no_terminal=refused mismatch=refused state_unchanged_on_refusal=verified")
	return nil
}

func proveFixtureReviewedPasswordClient(ctx context.Context) error {
	const destination = "/run/rc0-smb-recovered-password"
	checkpoint := smbCheckpoints[0]
	fetch := "get " + checkpoint.name + " " + destination
	output, err := fixtureSMBCommand(ctx, "-c", fetch).CombinedOutput()
	if !fixtureSMBMutationRefused(ctx, err) || !bytes.Contains(output, []byte("NT_STATUS_LOGON_FAILURE")) {
		return errors.New("the previous Samba password remained effective after recovery")
	}
	auth := fmt.Appendf(nil, "username = %s\npassword = %s\n", smbName, fixtureReviewedPassword)
	defer clear(auth)
	if err := os.WriteFile(smbAuthPath, auth, 0600); err != nil {
		return err
	}
	if err := fixtureSMBCommand(ctx, "-c", fetch).Run(); err != nil {
		return fmt.Errorf("the recovery password could not read the original SMB file: %w", err)
	}
	if err := waitSMBContents(ctx, destination, checkpoint.contents); err != nil {
		return err
	}
	const peerAuth = "/run/rc0-smb-recovered-peer-auth"
	peerSecret := fmt.Appendf(nil, "username = %s\npassword = %s\n", fixturePeerSMBName, fixtureReviewedPeerSecret)
	defer clear(peerSecret)
	if err := os.WriteFile(peerAuth, peerSecret, 0600); err != nil {
		return err
	}
	peer := exec.CommandContext(ctx, "/usr/bin/smbclient", "-A", peerAuth, "-m", "SMB3",
		"//"+rc0NFSServer+"/"+fixturePeerSMBShare, "-c", "ls")
	output, err = peer.CombinedOutput()
	if !fixtureSMBMutationRefused(ctx, err) ||
		(!bytes.Contains(output, []byte("NT_STATUS_ACCOUNT_DISABLED")) && !bytes.Contains(output, []byte("NT_STATUS_LOGON_FAILURE"))) {
		return errors.New("reviewed peer authenticated without an explicit re-enable")
	}
	fmt.Println("PHANTOWD_RC0_SMB_REVIEW_DISABLE_CLIENT recovered_peer_login=refused")
	fmt.Println("PHANTOWD_RC0_SMB_REVIEW_PASSWORD_CLIENT previous=refused replacement=authenticated original_file=verified")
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
