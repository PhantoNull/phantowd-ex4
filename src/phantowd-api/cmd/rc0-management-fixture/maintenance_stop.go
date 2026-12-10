// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

//go:build linux && qemu

package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"strings"
)

func proveMaintenanceStop(ctx context.Context, credentials []byte) error {
	nic, err := nfsInterface("52:54:00:12:34:01")
	if err != nil {
		return err
	}
	if err := setNFSIPv4(ctx, nic, rc0NFSServer); err != nil {
		return err
	}
	uid, gid, err := nfsAnonymousIdentity()
	if err != nil {
		return err
	}
	volume := fmt.Sprintf(`"volumes":[{"id":"boot-data","filesystem_uuid":%q}]`, storageUUID)
	confirmed := strings.NewReplacer(`"volumes":[]`, volume, `"exports":[]`, fixtureNFSExport(uid, gid)).Replace(policy)
	if err := seed(ctx, credentials, confirmed, false); err != nil {
		return err
	}
	if _, err := prepareFixtureNFSFolder(uid, gid, false); err != nil {
		return err
	}
	if err := os.WriteFile(proof, []byte(confirmed), 0600); err != nil {
		return err
	}
	if err := prepareStorageApproval(nic.Index); err != nil {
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
	before, err := os.Lstat(bootDir)
	if err != nil {
		return err
	}
	var exit *exec.ExitError
	if err := runInitHook(ctx, "maintenance-stop"); !errors.As(err, &exit) || ctx.Err() != nil {
		return errors.New("maintenance stop accepted NFS without a drain confirmation")
	}
	after, err := os.Lstat(bootDir)
	if err != nil || !os.SameFile(before, after) {
		return errors.New("refused maintenance stop changed the original boot grant")
	}
	if _, err := observeHTTPSWithProbe(ctx, credentials, func(client *http.Client) error {
		observed, err := readFixtureSystemObservation(ctx, client)
		if err != nil {
			return err
		}
		if observed.TLSCertificate == nil || observed.TLSCertificate.Status != "valid" {
			return errors.New("HTTPS management certificate validity is missing or unexpected")
		}
		fmt.Println("PHANTOWD_RC0_TLS_VALIDITY https=authenticated certificate=matched dates=verified status=valid")
		digest, err := hex.DecodeString(observed.ManagementSHA256)
		if err != nil || len(digest) != sha256.Size || hex.EncodeToString(digest) != observed.ManagementSHA256 {
			return errors.New("management executable observation is missing or invalid")
		}
		fmt.Printf("PHANTOWD_RC0_MANAGEMENT_EXECUTABLE https=authenticated sha256=%s\n", observed.ManagementSHA256)
		status, cancel := context.WithTimeout(ctx, fixtureRuntimeStatusTimeout)
		defer cancel()
		return awaitFixtureRuntimeStatus(status, client, map[string]string{"smb": "inactive", "nfs": "admitted", "iscsi": "inactive"}, nil)
	}); err != nil {
		return err
	}
	if err := checkBootStorage(true); err != nil {
		return err
	}
	fallback, err := stageFixtureFallbackConfirmation()
	if err != nil {
		return err
	}
	if err := fallback.refuse(ctx, fallback.proof, fallback.digest); err != nil {
		return err
	}
	if err := fallback.check(false); err != nil {
		return err
	}
	if err := runInitHook(ctx, "maintenance-stop-nfs-drained"); err != nil {
		return err
	}
	if err := errors.Join(verifyNFSRelease(ctx), checkBootStorage(false), checkPersistentServiceLocks(false)); err != nil {
		return err
	}
	if err := runInitHook(ctx, "maintenance-stop-nfs-drained"); err != nil {
		return err
	}
	if err := runInitHook(ctx, "start"); err != nil {
		return err
	}
	if err := errors.Join(checkInitStatus(ctx, "waiting-for-grant", ""), runtimeAbsent()); err != nil {
		return err
	}
	if err := fallback.retain(ctx); err != nil {
		return err
	}
	if err := fallback.restoreReview(ctx); err != nil {
		return err
	}
	fmt.Println("PHANTOWD_RC0_MAINTENANCE_STOP nfs_unconfirmed=refused grant=retained https=authenticated drained=verified withdrawn=verified retry=verified stale_restart=withheld")
	return nil
}
