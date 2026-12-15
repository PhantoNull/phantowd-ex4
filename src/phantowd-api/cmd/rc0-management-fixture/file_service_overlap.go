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

func proveFileServiceOverlap(ctx context.Context, credentials []byte) error {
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
	if err := os.WriteFile(root+"/nas-policy/nas-services.json", legacyBytes, 0600); err != nil {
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
		data, err := json.Marshal(repaired)
		if err != nil {
			return err
		}
		if err := saveFixturePolicyAfterRecovery(ctx, client, data, 2); err != nil {
			return err
		}
		return errors.Join(checkFixtureRestoreReadback(ctx, client, data, 2), awaitFixtureRuntimeStatus(ctx, client, want, reasons),
			checkCoolingListeners(true), checkBootStorage(true))
	})
	if err := errors.Join(statusErr, runInitHook(ctx, "stop"), runtimeAbsent(), checkCoolingListeners(false),
		checkBootStorage(false), withdrawInitGrant(ctx)); err != nil {
		return err
	}
	if saved, err := os.ReadFile(root + "/nas-policy/nas-services.json"); err != nil || bytes.Equal(saved, legacyBytes) {
		return errors.Join(errors.New("file service repair was not retained"), err)
	}
	fmt.Println("PHANTOWD_RC0_FILE_SERVICE_OVERLAP_READY smb=held nfs=held https=authenticated repair=retained scope=qemu-armv5")
	return nil
}
