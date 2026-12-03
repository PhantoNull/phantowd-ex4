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
	"net/http"
	"os"
	"strings"

	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/naspolicyevidence"
)

func retainFixtureNASUnpublished(ctx context.Context, expected []byte, publish func() error, credentials []byte) error {
	const policyDir = root + "/nas-policy/"
	const stage = policyDir + ".nas-services.pending"
	const base = policyDir + ".nas-services.base"
	const intent = policyDir + ".nas-services.intent"
	const receipt = policyDir + ".nas-services.receipt"
	const retain = "--retain-rc0-nas-stage"
	next := []byte(strings.NewReplacer(`"revision":2`, `"revision":3`,
		`"volume_revision":2`, `"volume_revision":3`).Replace(string(expected)))
	intentBytes, _, err := naspolicyevidence.EncodeOperation(install, "fa000000000000000000000000000000", expected, next)
	if err != nil {
		return err
	}
	stageBytes := []byte("{")
	if err := errors.Join(os.WriteFile(base, expected, 0600), os.WriteFile(intent, intentBytes, 0600),
		os.Remove(receipt), os.WriteFile(stage, stageBytes, 0600)); err != nil {
		return err
	}
	checks := []struct {
		original, retained string
		contents           []byte
		stamp              os.FileInfo
	}{
		{stage, root + "/.nas-policy-retained-stage-2", stageBytes, nil},
		{base, root + "/.nas-policy-retained-base-2", expected, nil},
		{intent, root + "/.nas-policy-retained-intent-2", intentBytes, nil},
		{restoreCurrentPolicy, restoreCurrentPolicy, expected, nil},
	}
	for i := range checks {
		info, err := os.Stat(checks[i].original)
		if err != nil {
			return err
		}
		checks[i].stamp = info
	}
	if !nasRestoreRefused(ctx, publish()) || !nasRestoreRefused(ctx, runFixtureNASPublicationAction(ctx, retain, base)) ||
		!nasRestoreRefused(ctx, runFixtureNASPublicationAction(ctx, retain, "/run/rc0-restore-prior-policy.json")) ||
		!nasRestoreRefused(ctx, confirmFixtureNASPublication(ctx, proof)) {
		return errors.New("unpublished NAS policy admitted a boot, self-approval, stale approval or confirmation")
	}
	// Simulate a restart after preserving the pending inode but before
	// retiring the two journal records. The remaining intent still blocks boot.
	if err := os.Rename(stage, checks[0].retained); err != nil {
		return err
	}
	if !nasRestoreRefused(ctx, publish()) {
		return errors.New("partial NAS retention allowed boot before the intent was retired")
	}
	for range 2 {
		if err := runFixtureNASPublicationAction(ctx, retain, proof); err != nil {
			return err
		}
	}
	for _, check := range checks {
		info, err := os.Stat(check.retained)
		if err != nil || !os.SameFile(info, check.stamp) {
			return fmt.Errorf("NAS evidence changed identity at %s", check.retained)
		}
		contents, err := os.ReadFile(check.retained)
		if err != nil || !bytes.Equal(contents, check.contents) {
			return fmt.Errorf("NAS evidence changed bytes at %s", check.retained)
		}
	}
	if err := checkFixtureNASPublicationReview(ctx, "no-recorded-operation", 2, false, false); err != nil {
		return err
	}
	if err := publish(); err != nil {
		return err
	}
	if err := runInitHook(ctx, "start"); err != nil {
		return err
	}
	saved := []byte(strings.NewReplacer(`"revision":1`, `"revision":3`,
		`"volume_revision":1`, `"volume_revision":3`).Replace(policy))
	_, err = observeHTTPSAtRevision(ctx, credentials, 2, func(client *http.Client) error {
		if err := checkFixtureRestoreReadback(ctx, client, expected, 2); err != nil {
			return err
		}
		return saveFixturePolicyAfterRecovery(ctx, client, saved, 3)
	})
	if err := errors.Join(err, runInitHook(ctx, "stop"), runtimeAbsent(), checkBootStorage(false), withdrawInitGrant(ctx)); err != nil {
		return err
	}
	fmt.Println("PHANTOWD_RC0_NAS_UNPUBLISHED_RETAINED prior=verified stage=retained interrupted_move=resumed original_inode=retained candidate=withheld https=verified revision=2")
	if !nasRestoreRefused(ctx, publish()) {
		return errors.New("boot after another save accepted the previous approval")
	}
	if err := os.WriteFile(proof, saved, 0600); err != nil {
		return err
	}
	if err := retainFixtureNASIntentGap(ctx, saved, nil, 3, publish); err != nil {
		return err
	}
	if err := publish(); err != nil {
		return err
	}
	if err := runInitHook(ctx, "start"); err != nil {
		return err
	}
	fourth := []byte(strings.NewReplacer(`"revision":2`, `"revision":4`,
		`"volume_revision":2`, `"volume_revision":4`).Replace(string(expected)))
	_, err = observeHTTPSAtRevision(ctx, credentials, 3, func(client *http.Client) error {
		if err := checkFixtureRestoreReadback(ctx, client, saved, 3); err != nil {
			return err
		}
		return saveFixturePolicyAfterRecovery(ctx, client, fourth, 4)
	})
	if err := errors.Join(err, runInitHook(ctx, "stop"), runtimeAbsent(), checkBootStorage(false), withdrawInitGrant(ctx)); err != nil {
		return err
	}
	fmt.Println("PHANTOWD_RC0_NAS_SAVE_AFTER_RECOVERY https=verified saved=verified stale_approval=refused reopened=verified revision=3")
	if !nasRestoreRefused(ctx, publish()) {
		return errors.New("boot after saving revision 4 accepted the revision 3 approval")
	}
	if err := os.WriteFile(proof, fourth, 0600); err != nil {
		return err
	}
	fifth := []byte(strings.NewReplacer(`"revision":1`, `"revision":5`,
		`"volume_revision":1`, `"volume_revision":5`).Replace(policy))
	if err := retainFixtureNASIntentGap(ctx, fourth, fifth, 4, publish); err != nil {
		return err
	}
	if err := publish(); err != nil {
		return err
	}
	if err := runInitHook(ctx, "start"); err != nil {
		return err
	}
	_, err = observeHTTPSAtRevision(ctx, credentials, 4, func(client *http.Client) error {
		return checkFixtureRestoreReadback(ctx, client, fourth, 4)
	})
	if err := errors.Join(err, runInitHook(ctx, "stop"), runtimeAbsent(), checkBootStorage(false), withdrawInitGrant(ctx)); err != nil {
		return err
	}
	fmt.Println("PHANTOWD_RC0_NAS_OLD_RECEIPT_RETAINED review=observed boot_before_recovery=refused original=retained retry=verified https=verified revision=4")
	return nil
}

func saveFixturePolicyAfterRecovery(ctx context.Context, client *http.Client, data []byte, revision uint64) error {
	session, err := fixtureManagementRequest(ctx, client, http.MethodGet, "/api/v1/auth/session", nil, "", http.StatusOK)
	var auth struct {
		CSRF string `json:"csrf_token"`
	}
	if err != nil || json.Unmarshal(session, &auth) != nil || len(auth.CSRF) != 43 {
		return errors.New("session unavailable for the save after recovery")
	}
	reply, err := fixtureManagementRequest(ctx, client, http.MethodPut, configurationPath, data, auth.CSRF, http.StatusOK)
	var confirmed struct {
		Revision uint64 `json:"revision"`
		Saved    bool   `json:"saved"`
		Applied  bool   `json:"applied"`
	}
	if err != nil || json.Unmarshal(reply, &confirmed) != nil || confirmed.Revision != revision || !confirmed.Saved || confirmed.Applied {
		return fmt.Errorf("save after recovery did not commit desired policy revision %d: %v", revision, err)
	}
	return nil
}
