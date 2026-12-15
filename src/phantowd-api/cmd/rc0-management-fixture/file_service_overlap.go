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
	"strings"

	"github.com/PhantoNull/phantowd-ex4/phantowd-api/fileservice"
	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/naspolicy"
)

const fileServicePolicy = root + "/nas-policy/nas-services.json"

func proveFileServiceOverlap(ctx context.Context, credentials, secret []byte) error {
	uid, gid, err := nfsAnonymousIdentity()
	if err != nil {
		return err
	}
	users, shares := fixtureSMBPolicy()
	separated := strings.NewReplacer(`"users":[]`, users, `"shares":[]`, shares,
		`"exports":[]`, fixtureNFSExport(uid, gid)).Replace(managementPolicy)
	if err := seed(ctx, credentials, separated, false); err != nil {
		return err
	}
	if err := seedSMBAccount(ctx, secret); err != nil {
		return err
	}
	if _, err := prepareFixtureSMBFolder(); err != nil {
		return err
	}
	if _, err := prepareFixtureNFSFolder(uid, gid, false); err != nil {
		return err
	}
	legacy, err := naspolicy.Decode(strings.NewReader(separated))
	if err != nil {
		return err
	}
	legacy.FileServices.Shares.Shares[0].RelativePath = legacy.FileServices.NFS.Exports[0].RelativePath
	if legacy.Validate() != nil || legacy.FileServices.ValidateSeparateRoots() != fileservice.ErrOverlappingProtocolShare {
		return errors.New("legacy fixture does not contain a valid overlapping policy")
	}
	legacyBytes, err := json.Marshal(legacy)
	if err != nil {
		return err
	}
	// Simulate retained revision one on disposable fixture media before boot.
	if err := os.WriteFile(fileServicePolicy, legacyBytes, 0600); err != nil {
		return err
	}
	if err := os.WriteFile(proof, legacyBytes, 0600); err != nil {
		return err
	}
	if err := prepareStorageApprovalWithEndpoints(1, "smb", "nfs"); err != nil {
		return err
	}
	if err := publishInitGrant(ctx, proof, func(plan *bootPlan) {
		plan.PolicySHA256 = fmt.Sprintf("%x", sha256.Sum256(legacyBytes))
	}); err != nil {
		return err
	}
	if err := checkCoolingListeners(false); err != nil {
		return err
	}
	if err := runInitHook(ctx, "start"); err != nil {
		return err
	}
	want := map[string]string{"smb": "review_required", "nfs": "review_required", "iscsi": "inactive"}
	reasons := map[string]string{"smb": "smb_nfs_paths_overlap", "nfs": "smb_nfs_paths_overlap"}
	var repairedBytes []byte
	_, statusErr := observeHTTPSWithProbe(ctx, credentials, func(client *http.Client) error {
		if err := awaitFixtureRuntimeStatus(ctx, client, want, reasons); err != nil {
			return err
		}
		if err := checkFixtureRestoreReadback(ctx, client, legacyBytes, 1); err != nil {
			return err
		}
		repair, err := naspolicy.Decode(strings.NewReader(separated))
		if err != nil {
			return err
		}
		next := repair.FileServices
		next.Revision, next.Shares.Revision, next.NFS.Revision, next.NFS.VolumeRevision = 2, 2, 2, 2
		repaired, err := naspolicy.ReplaceFileServices(legacy, next)
		if err != nil {
			return err
		}
		repairedBytes, err = json.Marshal(repaired)
		if err != nil {
			return err
		}
		if err := saveFixturePolicyAfterRecovery(ctx, client, repairedBytes, 2); err != nil {
			return err
		}
		return errors.Join(checkFixtureRestoreReadback(ctx, client, repairedBytes, 2), awaitFixtureRuntimeStatus(ctx, client, want, reasons),
			checkCoolingListeners(true), checkBootStorage(true))
	})
	if err := errors.Join(statusErr, runInitHook(ctx, "stop"), runtimeAbsent(), checkCoolingListeners(false),
		checkBootStorage(false), withdrawInitGrant(ctx)); err != nil {
		return err
	}
	if saved, err := os.ReadFile(fileServicePolicy); err != nil || !bytes.Equal(saved, repairedBytes) {
		return errors.Join(errors.New("file service repair was not retained"), err)
	}
	fmt.Println("PHANTOWD_RC0_FILE_SERVICE_OVERLAP_READY smb=held nfs=held https=authenticated repair=retained scope=qemu-armv5")
	return nil
}

func verifySeparatedFileServicesAfterReboot(ctx context.Context, credentials []byte) error {
	saved, err := os.ReadFile(fileServicePolicy)
	if err != nil {
		return err
	}
	config, err := naspolicy.Decode(bytes.NewReader(saved))
	if err != nil || config.Revision != 2 || config.FileServices.ValidateSeparateRoots() != nil ||
		len(config.FileServices.Shares.Shares) != 1 || len(config.FileServices.NFS.Exports) != 1 ||
		config.FileServices.Shares.Shares[0].RelativePath != smbFolder || config.FileServices.NFS.Exports[0].RelativePath != rc0NFSExport {
		return errors.Join(errors.New("startup did not retain the repaired file service policy"), err)
	}
	nic, err := nfsInterface("52:54:00:12:34:01")
	if err != nil {
		return err
	}
	if err := setNFSIPv4(ctx, nic, rc0NFSServer); err != nil {
		return err
	}
	if err := os.WriteFile(proof, saved, 0600); err != nil {
		return err
	}
	if err := prepareStorageApprovalWithEndpoints(nic.Index, "smb", "nfs"); err != nil {
		return err
	}
	if err := publishInitGrant(ctx, proof, func(plan *bootPlan) {
		plan.PolicySHA256 = fmt.Sprintf("%x", sha256.Sum256(saved))
	}); err != nil {
		return err
	}
	if err := runInitHook(ctx, "start"); err != nil {
		return err
	}
	want := map[string]string{"smb": "admitted", "nfs": "admitted", "iscsi": "inactive"}
	_, statusErr := observeHTTPSAtRevision(ctx, credentials, 2, func(client *http.Client) error {
		return errors.Join(awaitFixtureRuntimeStatus(ctx, client, want, nil),
			checkFixtureRestoreReadback(ctx, client, saved, 2), checkBootStorage(true), checkPersistentServiceLocks(true))
	})
	if err := errors.Join(statusErr, nfsCommand(ctx, api, "--rc0-boot-service=stop-nfs-drained"),
		verifyNFSRelease(ctx), checkPersistentServiceLocks(false), checkBootStorage(false), withdrawInitGrant(ctx)); err != nil {
		return err
	}
	fmt.Println("PHANTOWD_RC0_FILE_SERVICE_REPAIRED_READY smb=admitted nfs=admitted revision=2 https=authenticated drained=verified scope=qemu-armv5")
	return nil
}
