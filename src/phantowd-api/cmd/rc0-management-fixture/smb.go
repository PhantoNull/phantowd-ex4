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
	"io"
	"net"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/PhantoNull/phantowd-ex4/phantowd-api/identityowner"
	"github.com/PhantoNull/phantowd-ex4/phantowd-api/serviceaccounts"
	"golang.org/x/sys/unix"
)

const (
	smbID              = "fixture-writer"
	smbName            = "rc0writer"
	smbShare           = "RCDocuments"
	smbFolder          = "documents"
	smbMarker          = "RC0 original SMB share\n"
	smbPayload         = "RC0 authenticated SMB write\n"
	smbAuthPath        = "/run/rc0-smb-auth"
	smbRestored        = "restored-files"
	smbBackup          = "RC0 restored SMB file\n"
	smbInheritedFile   = "created-after-restore"
	smbInheritedData   = "RC0 file created after restore\n"
	smbUpgradeEvidence = "/mnt/smb-upgrade-fixture"
	smbUpgradeVersion  = "4.25.3"
)

type smbCheckpoint struct {
	name, contents string
}

var smbCheckpoints = [...]smbCheckpoint{
	{"written", smbPayload},
	{"written-after-upgrade", "RC0 write under the upgraded Samba package\n"},
	{"written-after-rollback", "RC0 write under the restored Samba package\n"},
}

func smbCheckpointIndex(phase string) int {
	switch phase {
	case "smb-upgrade-reopen-server", "smb-upgrade-reopen-client", "smb-upgrade-interrupt-server", "smb-upgrade-interrupt-client":
		return 1
	case "smb-upgrade-rollback-server", "smb-upgrade-rollback-client":
		return 2
	default:
		return 0
	}
}

func seedSMBUnixIdentity(ctx context.Context, id, name string, revision uint64, number uint32) (result error) {
	inventory := func(context.Context) (serviceaccounts.Reservations, error) {
		return serviceaccounts.Reservations{UIDs: []uint32{}, GIDs: []uint32{}, Names: []string{}}, nil
	}
	directory, err := os.Open(root)
	if err != nil {
		return err
	}
	defer directory.Close()
	native, err := identityowner.OpenProvisioned(directory, inventory)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, native.Close()) }()
	account, err := native.Reserve(ctx, revision, id, name)
	if err != nil {
		return err
	}
	if account.UID != number || account.GID != number {
		return errors.New("fixture Unix identity differs")
	}
	operation := native.Operation(id)
	for attempt := 0; attempt < 2; attempt++ {
		journal, err := operation.Load(ctx)
		if err != nil {
			return err
		}
		if err := operation.Step(ctx, journal.Revision); err != nil {
			return err
		}
	}
	return nil
}

func configureSMBAccount(ctx context.Context, id, action string, secret []byte) error {
	cmd := exec.CommandContext(ctx, api, "--configure-rc0-samba-account="+action, "--rc0-samba-identity-id="+id)
	return provision(ctx, cmd, root, secret)
}

func seedSMBAccount(ctx context.Context, secret []byte) error {
	if err := seedSMBUnixIdentity(ctx, smbID, smbName, 1, 23000); err != nil {
		return err
	}
	if err := configureSMBAccount(ctx, smbID, "enable", nil); err == nil || ctx.Err() != nil {
		return errors.New("Samba enabled an account before credential setup")
	}
	if err := configureSMBAccount(ctx, smbID, "create-disabled", nil); err != nil {
		return fmt.Errorf("create disabled account: %w", err)
	}
	if err := configureSMBAccount(ctx, smbID, "set-password", secret); err != nil {
		return fmt.Errorf("set initial password: %w", err)
	}
	if err := configureSMBAccount(ctx, smbID, "set-password", []byte("unexpected replacement password")); err == nil || ctx.Err() != nil {
		return errors.New("initial Samba password action accepted a replacement")
	}
	if err := configureSMBAccount(ctx, smbID, "enable", nil); err != nil {
		return fmt.Errorf("enable provisioned account: %w", err)
	}
	return nil
}

func smbServer(ctx context.Context, credentials, secret []byte, phase string) error {
	nic, err := nfsInterface("52:54:00:12:34:01")
	if err != nil {
		return err
	}
	if err := setNFSIPv4(ctx, nic, rc0NFSServer); err != nil {
		return err
	}
	volumes := fmt.Sprintf(`"volumes":[{"id":"boot-data","filesystem_uuid":%q}]`, storageUUID)
	users, shares := fixtureSMBPolicy()
	if phase == "smb-server" {
		users, shares = fixtureSMBPolicyWithRotationPeer(users, shares)
	}
	confirmed := strings.NewReplacer(`"volumes":[]`, volumes, `"users":[]`, users, `"shares":[]`, shares).Replace(policy)
	step := smbCheckpointIndex(phase)
	reopen := step > 0
	previousVersion, candidateVersion := "4.22.11", smbUpgradeVersion
	archiveVersion := os.Getenv("PHANTOWD_RC0_SAMBA_VERSION")
	if os.Getenv("PHANTOWD_RC0_SMB_ARCHIVE_ROLLBACK") == "1" {
		previousVersion = "4.25.1"
		if archiveVersion != "" {
			previousVersion, candidateVersion = archiveVersion, archiveVersion
		}
	} else if archiveVersion != "" {
		return errors.New("Samba package evidence requires an archive rehearsal")
	}
	var expectedVersion string
	switch phase {
	case "smb-upgrade-seed-server", "smb-upgrade-rollback-server":
		expectedVersion = previousVersion
	case "smb-upgrade-reopen-server", "smb-upgrade-interrupt-server":
		expectedVersion = candidateVersion
	}
	if expectedVersion != "" {
		if err := requireFixtureSambaVersion(ctx, expectedVersion); err != nil {
			return err
		}
		if archiveVersion != "" {
			fmt.Printf("PHANTOWD_RC0_SMB_PACKAGE_VERSION version=%s\n", expectedVersion)
		}
	}
	dir := storageSource + "/" + smbFolder
	if reopen {
		if err := verifySMBUpgradeCheckpoints(dir, step); err != nil {
			return err
		}
	} else {
		if err := seed(ctx, credentials, confirmed, false); err != nil {
			return fmt.Errorf("SMB state preparation: %w", err)
		}
		enrollmentStarted := time.Now()
		if err := seedSMBAccount(ctx, secret); err != nil {
			return fmt.Errorf("SMB account preparation: %w", err)
		}
		if phase == "smb-server" {
			fmt.Printf("PHANTOWD_RC0_SMB_ENROLLMENT_TIMING elapsed_us=%d\n", time.Since(enrollmentStarted).Microseconds())
		}
		if _, err := prepareFixtureSMBFolder(); err != nil {
			return err
		}
	}
	if phase == "smb-server" {
		if err := prepareSMBRestoredFiles(dir); err != nil {
			return fmt.Errorf("attach restored SMB files: %w", err)
		}
		if err := seedFixtureSMBRotationPeer(ctx); err != nil {
			return fmt.Errorf("prepare independent Samba peer: %w", err)
		}
	}
	if err := errors.Join(os.WriteFile(proof, []byte(confirmed), 0600), prepareNetworkStorageApproval("smb", nic.Index)); err != nil {
		return err
	}
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.ParseIP(rc0NFSServer), Port: 30001})
	if err != nil {
		return err
	}
	defer listener.Close()
	deadline, _ := ctx.Deadline()
	if err := listener.SetDeadline(deadline); err != nil {
		return err
	}
	if err := publishInitGrant(ctx, proof, func(plan *bootPlan) {
		plan.PolicySHA256 = fmt.Sprintf("%x", sha256.Sum256([]byte(confirmed)))
	}); err != nil {
		return fmt.Errorf("SMB grant publication: %w", err)
	}
	if err := runInitHook(ctx, "start"); err != nil {
		return fmt.Errorf("SMB normal startup: %w", err)
	}
	if err := configureSMBAccount(ctx, smbID, "enable", nil); err == nil || ctx.Err() != nil {
		return errors.New("offline Samba configuration accepted a live state mount")
	}
	if phase == "smb-server" {
		if !fixtureSMBMutationRefused(ctx, runFixtureSMBRotation(ctx, "disable-for-rotation", 7, nil, nil)) ||
			!fixtureSMBMutationRefused(ctx, runFixtureSMBRotation(ctx, "review-journal", 0, nil, nil)) {
			return errors.New("stopped Samba inspection or rotation accepted a live service lifetime")
		}
	}
	if reopen {
		fmt.Println("PHANTOWD_RC0_SMB_UPGRADE_ACCOUNT reprovisioning=skipped live_state=refused")
	} else {
		fmt.Println("PHANTOWD_RC0_SMB_ENROLLMENT cli=verified early_enable=refused replacement=refused live_state=refused")
	}
	if err := errors.Join(checkBootStorage(true), checkPersistentServiceLocks(true)); err != nil {
		return err
	}
	if phase == "smb-server" {
		fmt.Println("PHANTOWD_RC0_SMB_LISTENING scope=qemu-armv5")
	}
	peer, err := acceptNFSTestPeer(listener, rc0NFSAllowed, deadline)
	if err != nil {
		return err
	}
	defer peer.Close()
	if _, err := io.WriteString(peer, "ready\n"); err != nil {
		return err
	}
	checkpoint := smbCheckpoints[step]
	written := dir + "/" + checkpoint.name
	if err := waitSMBContents(ctx, written, checkpoint.contents); err != nil {
		return fmt.Errorf("SMB write missed original storage: %w", err)
	}
	var st unix.Stat_t
	if err := unix.Stat(written, &st); err != nil || st.Uid != 23000 || st.Gid != 23000 {
		return errors.Join(errors.New("SMB write missed its Unix identity"), err)
	}
	if _, err := io.WriteString(peer, "written\n"); err != nil {
		return err
	}
	if err := readNFSTestMessage(peer, "held\n"); err != nil {
		return err
	}
	switch phase {
	case "smb-loss-server":
		return smbLossServer(ctx, credentials, peer)
	case "smb-storage-loss-server", "smb-storage-read-only-server":
		return smbStorageLossServer(ctx, credentials, peer, phase == "smb-storage-read-only-server")
	case "smb-upgrade-interrupt-server":
		return awaitSMBUpgradeInterruption(ctx, credentials, dir, checkpoint, candidateVersion)
	}
	if err := readFixtureStopReply(ctx, 'S', 'B'); err != nil {
		return err
	}
	if _, err := observeServiceStatus(ctx, credentials, "smb", "admitted"); err != nil {
		return fmt.Errorf("HTTPS after SMB drain refusal: %w", err)
	}
	if phase == "smb-server" {
		if err := proveFixtureSambaAccountHTTPS(ctx, credentials, "enabled", 7); err != nil {
			return err
		}
		if err := proveFixtureSambaSessionCounts(ctx, credentials, 1, 0); err != nil {
			return err
		}
	}
	if _, err := io.WriteString(peer, "fenced\n"); err != nil {
		return err
	}
	if err := readNFSTestMessage(peer, "closed\n"); err != nil {
		return err
	}
	if phase == "smb-legacy-server" {
		if err := readFixtureStopReply(ctx, 'S', 'B'); err != nil {
			return err
		}
		if _, err := observeServiceStatus(ctx, credentials, "smb", "admitted"); err != nil {
			return err
		}
		fmt.Println("PHANTOWD_RC0_SMB_LEGACY_SERVER boot=init storage=approved busy_stop=refused https=preserved unqualified=refused")
	} else {
		if err := runInitHook(ctx, "stop"); err != nil {
			return err
		}
		tables, err := exec.CommandContext(ctx, "/usr/sbin/nft", "-j", "list", "tables").Output()
		if err != nil || bytes.Contains(tables, []byte(`"phantowd_smb"`)) {
			return errors.Join(errors.New("SMB table retained after clean stop"), err)
		}
		if err := errors.Join(runtimeAbsent(), checkBootStorage(false), checkPersistentServiceLocks(false)); err != nil {
			return err
		}
		if err := withdrawInitGrant(ctx); err != nil {
			return err
		}
		fmt.Println("PHANTOWD_RC0_SMB_SERVER boot=init storage=approved busy_stop=refused https=preserved drain=verified release=verified")
	}
	if phase == "smb-server" {
		rotationStarted := time.Now()
		if err := rotateFixtureSMBAccount(ctx, func() error {
			return proveFixtureDisabledSMBBoot(ctx, peer, credentials, confirmed)
		}); err != nil {
			return fmt.Errorf("offline SMB rotation: %w", err)
		}
		fmt.Printf("PHANTOWD_RC0_SMB_ROTATION_TIMING phase=offline elapsed_us=%d\n", time.Since(rotationStarted).Microseconds())
		restartStarted := time.Now()
		if err := publishInitGrant(ctx, proof, func(plan *bootPlan) {
			plan.PolicySHA256 = fmt.Sprintf("%x", sha256.Sum256([]byte(confirmed)))
		}); err != nil {
			return fmt.Errorf("publish SMB grant after rotation: %w", err)
		}
		if err := runInitHook(ctx, "start"); err != nil {
			return fmt.Errorf("restart SMB after rotation: %w", err)
		}
		if _, err := observeServiceStatus(ctx, credentials, "smb", "admitted"); err != nil {
			return fmt.Errorf("confirm SMB ready after rotation: %w", err)
		}
		if err := proveFixtureSambaAccountHTTPS(ctx, credentials, "enabled", 13); err != nil {
			return err
		}
		fmt.Printf("PHANTOWD_RC0_SMB_ROTATION_TIMING phase=restart elapsed_us=%d\n", time.Since(restartStarted).Microseconds())
		if _, err := io.WriteString(peer, "rotated\n"); err != nil {
			return err
		}
		if err := readNFSTestMessage(peer, "rotation-verified\n"); err != nil {
			return err
		}
		if err := proveFixtureSambaLogoff(ctx, peer, credentials); err != nil {
			return err
		}
		if err := runInitHook(ctx, "stop"); err != nil {
			return err
		}
		if err := errors.Join(checkBootStorage(false), checkPersistentServiceLocks(false), runtimeAbsent(), withdrawInitGrant(ctx)); err != nil {
			return err
		}
		fmt.Println("PHANTOWD_RC0_SMB_ROTATION_SERVER live=refused stale=refused disabled=verified replacement_while_disabled=verified explicitly_enabled=verified boot=init https=preserved")
		if err := proveFixtureSambaReviewBoot(ctx, peer, credentials, confirmed); err != nil {
			return fmt.Errorf("restart with an interrupted Samba operation: %w", err)
		}
	}
	if strings.HasPrefix(phase, "smb-upgrade-") {
		if err := verifySMBUpgradeCheckpoints(dir, step); err != nil {
			return err
		}
		if step < len(smbCheckpoints)-1 {
			if err := checkSMBUpgradeEvidence(dir, checkpoint, true); err != nil {
				return err
			}
		}
		switch phase {
		case "smb-upgrade-seed-server":
			fmt.Printf("PHANTOWD_RC0_SMB_UPGRADE_SEED version=%s passdb=created ownership=verified original_data=recorded\n", previousVersion)
		case "smb-upgrade-reopen-server":
			fmt.Printf("PHANTOWD_RC0_SMB_UPGRADE_REOPEN version=%s passdb=retained ownership=verified original_data=preserved\n", candidateVersion)
		case "smb-upgrade-rollback-server":
			fmt.Printf("PHANTOWD_RC0_SMB_UPGRADE_ROLLBACK version=%s passdb=retained ownership=verified both_checkpoints=preserved\n", previousVersion)
		}
	}
	_, err = io.WriteString(peer, "verified\n")
	return err
}

func awaitSMBUpgradeInterruption(ctx context.Context, credentials []byte, dir string, checkpoint smbCheckpoint, version string) error {
	if _, err := observeServiceStatus(ctx, credentials, "smb", "admitted"); err != nil {
		return fmt.Errorf("SMB management before guest interruption: %w", err)
	}
	if err := verifySMBUpgradeCheckpoints(dir, 1); err != nil {
		return err
	}
	if err := checkSMBUpgradeEvidence(dir, checkpoint, true); err != nil {
		return err
	}
	if err := syncFixtureFilesystems(dir, root); err != nil {
		return err
	}
	fmt.Printf("PHANTOWD_RC0_SMB_INTERRUPT_SERVER version=%s auth=verified data=synced state=synced session=held\n", version)
	<-ctx.Done()
	return errors.New("fixture controller did not interrupt the guest")
}

func syncFixtureFilesystems(paths ...string) error {
	for _, path := range paths {
		file, err := os.Open(path)
		if err != nil {
			return err
		}
		if err := errors.Join(unix.Syncfs(int(file.Fd())), file.Close()); err != nil {
			return fmt.Errorf("sync disposable fixture filesystem: %w", err)
		}
	}
	return nil
}

func requireFixtureSambaVersion(ctx context.Context, version string) error {
	output, err := exec.CommandContext(ctx, "/usr/sbin/smbd", "--version").Output()
	if err != nil || strings.TrimSpace(string(output)) != "Version "+version {
		return fmt.Errorf("expected packaged Samba %s, observed %q: %v", version, bytes.TrimSpace(output), err)
	}
	return nil
}

func verifySMBUpgradeCheckpoints(dir string, count int) error {
	for _, checkpoint := range smbCheckpoints[:count] {
		if err := checkSMBUpgradeEvidence(dir, checkpoint, false); err != nil {
			return err
		}
	}
	return nil
}

func checkSMBUpgradeEvidence(dir string, checkpoint smbCheckpoint, record bool) error {
	var database, original unix.Stat_t
	if err := unix.Lstat(sambaRole+"/private/passdb.tdb", &database); err != nil ||
		database.Mode&unix.S_IFMT != unix.S_IFREG || database.Size <= 0 {
		return errors.Join(errors.New("upgrade fixture passdb unavailable"), err)
	}
	path := dir + "/" + checkpoint.name
	if err := unix.Lstat(path, &original); err != nil || original.Mode&unix.S_IFMT != unix.S_IFREG ||
		original.Uid != 23000 || original.Gid != 23000 {
		return errors.Join(errors.New("upgrade fixture original write lost its ownership"), err)
	}
	data, err := os.ReadFile(path)
	if err != nil || string(data) != checkpoint.contents {
		return errors.Join(errors.New("upgrade fixture original write does not match"), err)
	}
	evidence := fmt.Appendf(nil, "%d %d\n", database.Ino, original.Ino)
	evidencePath := smbUpgradeEvidence + "-" + checkpoint.name
	if record {
		return os.WriteFile(evidencePath, evidence, 0600)
	}
	previous, err := os.ReadFile(evidencePath)
	if err != nil || !bytes.Equal(previous, evidence) {
		return errors.Join(errors.New("upgrade fixture passdb or original file was replaced"), err)
	}
	return nil
}

func fixtureSMBPolicy() (users, shares string) {
	users = fmt.Sprintf(`"users":[{"id":%q,"name":%q}]`, smbID, smbName)
	shares = fmt.Sprintf(`"shares":[{"id":"rc0-documents","name":%q,"volume_id":"boot-data","relative_path":%q,"grants":[{"user_id":%q,"access":"rw"}]}]`,
		smbShare, smbFolder, smbID)
	return users, shares
}

func prepareFixtureSMBFolder() (string, error) {
	dir := storageSource + "/" + smbFolder
	if err := os.Mkdir(dir, 0700); err != nil {
		return "", err
	}
	if err := os.Chown(dir, 23000, 23000); err != nil {
		return "", err
	}
	if err := os.WriteFile(dir+"/marker", []byte(smbMarker), 0644); err != nil {
		return "", err
	}
	return dir, nil
}

func prepareSMBRestoredFiles(share string) error {
	restored := share + "/" + smbRestored
	if err := os.Rename(storageSource+"/"+smbRestored, restored); err != nil {
		return err
	}
	return createRestoredDefaultACLFiles(restored, smbInheritedFile, smbInheritedData)
}

func createRestoredDefaultACLFiles(restored, filename, content string) error {
	for _, directory := range []string{"inherit-readable", "inherit-restricted"} {
		path := restored + "/" + directory + "/" + filename
		file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0640)
		if err != nil {
			return err
		}
		_, writeErr := file.WriteString(content)
		if err := errors.Join(writeErr, file.Close()); err != nil {
			return err
		}
		var metadata unix.Stat_t
		if err := unix.Stat(path, &metadata); err != nil {
			return err
		}
		if metadata.Uid != 0 || metadata.Gid != 0 || metadata.Mode&0777 != 0640 {
			return errors.New("files created after restore must have the same root ownership and mode")
		}
	}
	return nil
}

func readFixtureStopReply(ctx context.Context, request, expected byte) error {
	dialer := net.Dialer{}
	conn, err := dialer.DialContext(ctx, "unix", control+"/stop")
	if err != nil {
		return err
	}
	defer conn.Close()
	deadline, _ := ctx.Deadline()
	if err := conn.SetDeadline(deadline); err != nil {
		return err
	}
	if _, err := conn.Write([]byte{request}); err != nil {
		return err
	}
	var reply [1]byte
	if _, err := io.ReadFull(conn, reply[:]); err != nil {
		return err
	}
	if reply[0] != expected {
		return fmt.Errorf("service stop returned %q, expected %q", reply[0], expected)
	}
	return nil
}

func smbClient(ctx context.Context, phase string) error {
	nic, err := nfsInterface("52:54:00:12:34:02")
	if err != nil {
		return err
	}
	if err := setNFSIPv4(ctx, nic, rc0NFSAllowed); err != nil {
		return err
	}
	peer, err := dialNFSTestPeer(ctx)
	if err != nil {
		return err
	}
	defer peer.Close()
	if err := readNFSTestMessage(peer, "ready\n"); err != nil {
		return err
	}
	defer os.Remove(smbAuthPath)
	step := smbCheckpointIndex(phase)
	checkpoint := smbCheckpoints[step]
	client, input, err := startFixtureSMB(ctx, checkpoint.contents)
	if err != nil {
		return err
	}
	defer func() {
		_ = input.Close()
		_ = client.Process.Kill()
		_ = client.Wait()
	}()
	for _, previous := range smbCheckpoints[:step] {
		if err := fetchSMBCheckpoint(ctx, input, previous); err != nil {
			return err
		}
	}
	switch step {
	case 1:
		fmt.Println("PHANTOWD_RC0_SMB_UPGRADE_CLIENT pre_upgrade_file=verified")
	case 2:
		fmt.Println("PHANTOWD_RC0_SMB_ROLLBACK_CLIENT pre_upgrade_file=verified upgraded_file=verified")
	}
	if _, err := fmt.Fprintf(input, "put /run/rc0-smb-payload %s\n", checkpoint.name); err != nil {
		return err
	}
	if err := readNFSTestMessage(peer, "written\n"); err != nil {
		return err
	}
	if _, err := io.WriteString(input, "get marker /run/rc0-smb-original\n"); err != nil {
		return err
	}
	if err := waitSMBContents(ctx, "/run/rc0-smb-original", smbMarker); err != nil {
		return err
	}
	interrupt := phase == "smb-upgrade-interrupt-client"
	if interrupt {
		if err := fetchSMBCheckpoint(ctx, input, checkpoint); err != nil {
			return err
		}
	}
	if phase == "smb-client" {
		if err := verifySMBRestoredACL(ctx); err != nil {
			return err
		}
	}
	if _, err := io.WriteString(peer, "held\n"); err != nil {
		return err
	}
	if interrupt {
		fmt.Println("PHANTOWD_RC0_SMB_INTERRUPT_CLIENT authenticated=verified both_checkpoints=read session=held")
		<-ctx.Done()
		return errors.New("fixture controller did not interrupt the client guest")
	}
	switch phase {
	case "smb-loss-client", "smb-storage-loss-client", "smb-storage-read-only-client":
		return smbLossClient(ctx, peer)
	}
	if err := readNFSTestMessage(peer, "fenced\n"); err != nil {
		return err
	}
	if err := requireSMBConnectionDrop(ctx); err != nil {
		return err
	}
	if _, err := io.WriteString(input, "get marker /run/rc0-smb-fenced\n"); err != nil {
		return err
	}
	if err := waitSMBContents(ctx, "/run/rc0-smb-fenced", smbMarker); err != nil {
		return err
	}
	if _, err := io.WriteString(input, "quit\n"); err != nil {
		return err
	}
	if err := errors.Join(input.Close(), client.Wait()); err != nil {
		return err
	}
	if _, err := io.WriteString(peer, "closed\n"); err != nil {
		return err
	}
	if phase == "smb-client" {
		if err := readNFSTestMessage(peer, "replacement-disabled\n"); err != nil {
			return err
		}
		if err := proveFixtureDisabledSMBClient(ctx, peer); err != nil {
			return err
		}
		if _, err := io.WriteString(peer, "disabled-verified\n"); err != nil {
			return err
		}
		if err := readNFSTestMessage(peer, "rotated\n"); err != nil {
			return err
		}
		if err := verifyFixtureSMBRotation(ctx); err != nil {
			return err
		}
		if _, err := io.WriteString(peer, "rotation-verified\n"); err != nil {
			return err
		}
		if err := proveFixtureSambaLogoffClient(ctx, peer); err != nil {
			return err
		}
		if err := readNFSTestMessage(peer, fixtureSambaReviewCompletion); err != nil {
			return err
		}
		finish, cancel, err := fixtureSambaReviewCompletionContext(ctx, peer)
		if err != nil {
			return err
		}
		defer cancel()
		ctx = finish
		if err := readNFSTestMessage(peer, "review-password-enabled\n"); err != nil {
			return err
		}
		if err := proveFixtureReviewedPasswordClient(ctx); err != nil {
			return err
		}
		if _, err := io.WriteString(peer, "review-password-verified\n"); err != nil {
			return err
		}
	}
	if err := readNFSTestMessage(peer, "verified\n"); err != nil {
		return err
	}
	fmt.Println("PHANTOWD_RC0_SMB_CLIENT read=verified write=verified authenticated=verified new_connection=dropped fenced_read=verified")
	return nil
}

func fetchSMBCheckpoint(ctx context.Context, input io.Writer, checkpoint smbCheckpoint) error {
	local := "/run/rc0-smb-" + checkpoint.name
	if _, err := fmt.Fprintf(input, "get %s %s\n", checkpoint.name, local); err != nil {
		return err
	}
	return waitSMBContents(ctx, local, checkpoint.contents)
}

func startFixtureSMB(ctx context.Context, contents string) (*exec.Cmd, io.WriteCloser, error) {
	secret, err := os.ReadFile(fixtureFile("password"))
	if err != nil {
		return nil, nil, err
	}
	auth := fmt.Appendf(nil, "username = %s\npassword = %s\n", smbName, bytes.TrimSpace(secret))
	defer clear(auth)
	if err := os.WriteFile(smbAuthPath, auth, 0600); err != nil {
		return nil, nil, err
	}
	if err := os.WriteFile("/run/rc0-smb-payload", []byte(contents), 0600); err != nil {
		return nil, nil, err
	}
	client := fixtureSMBCommand(ctx)
	client.Stdout, client.Stderr = os.Stdout, os.Stderr
	input, err := client.StdinPipe()
	if err != nil {
		return nil, nil, err
	}
	if err := client.Start(); err != nil {
		return nil, nil, err
	}
	return client, input, nil
}

func fixtureSMBCommand(ctx context.Context, options ...string) *exec.Cmd {
	args := []string{"-A", smbAuthPath, "-m", "SMB3", "//" + rc0NFSServer + "/" + smbShare}
	return exec.CommandContext(ctx, "/usr/bin/smbclient", append(args, options...)...)
}

func verifySMBRestoredACL(ctx context.Context) error {
	if err := verifySMBRestoredFileACL(ctx, smbRestored+"/readable", smbRestored+"/restricted", smbBackup); err != nil {
		return err
	}
	fmt.Println("PHANTOWD_RC0_SMB_RESTORED_ACL read=verified denied=verified")
	if err := verifySMBRestoredFileACL(ctx, smbRestored+"/inherit-readable/"+smbInheritedFile,
		smbRestored+"/inherit-restricted/"+smbInheritedFile, smbInheritedData); err != nil {
		return fmt.Errorf("inherited default ACL: %w", err)
	}
	fmt.Println("PHANTOWD_RC0_SMB_RESTORED_DEFAULT_ACL new_file=verified read=verified denied=verified")
	return nil
}

func verifySMBRestoredFileACL(ctx context.Context, allowed, denied, expected string) error {
	readable := "/run/rc0-smb-" + strings.ReplaceAll(allowed, "/", "-")
	restricted := "/run/rc0-smb-" + strings.ReplaceAll(denied, "/", "-")
	output, err := fixtureSMBCommand(ctx, "-c", "get "+allowed+" "+readable).CombinedOutput()
	if err != nil {
		return fmt.Errorf("read restored SMB file: %w: %s", err, output)
	}
	data, err := os.ReadFile(readable)
	if err != nil || string(data) != expected {
		return errors.Join(errors.New("restored SMB file content differs"), err)
	}
	output, err = fixtureSMBCommand(ctx, "-c", "get "+denied+" "+restricted).CombinedOutput()
	var status *exec.ExitError
	denial := "NT_STATUS_ACCESS_DENIED opening remote file \\" + strings.ReplaceAll(denied, "/", "\\")
	if !errors.As(err, &status) || !bytes.Contains(output, []byte(denial)) {
		return fmt.Errorf("restored SMB ACL did not deny the file read: %q (%v)", output, err)
	}
	if _, err := os.Lstat(restricted); !errors.Is(err, os.ErrNotExist) {
		return errors.Join(errors.New("denied SMB read produced a local file"), err)
	}
	return nil
}

func requireSMBConnectionDrop(ctx context.Context) error {
	dialer := net.Dialer{Timeout: 800 * time.Millisecond}
	peer, err := dialer.DialContext(ctx, "tcp4", rc0NFSServer+":445")
	if err == nil {
		peer.Close()
		return errors.New("new SMB connection reached a blocked service")
	}
	var timeout net.Error
	if ctx.Err() != nil || !errors.As(err, &timeout) || !timeout.Timeout() {
		return fmt.Errorf("blocked SMB connection was not dropped: %w", err)
	}
	return nil
}

func waitSMBContents(ctx context.Context, path, contents string) error {
	tick := time.NewTicker(100 * time.Millisecond)
	defer tick.Stop()
	for {
		data, err := os.ReadFile(path)
		if err == nil && string(data) == contents {
			return nil
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("SMB did not reach the expected file contents: %w", ctx.Err())
		case <-tick.C:
		}
	}
}
