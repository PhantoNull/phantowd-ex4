// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

//go:build linux && qemu

package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"

	"golang.org/x/sys/unix"
)

func proveCoolingHold(ctx context.Context, credentials []byte) (result error) {
	if err := seed(ctx, credentials, managementPolicy, false); err != nil {
		return err
	}
	if err := os.WriteFile(proof, []byte(managementPolicy), 0600); err != nil {
		return err
	}
	if err := prepareStorageApprovalWithEndpoints(1, "smb", "nfs", "iscsi"); err != nil {
		return err
	}
	if err := publishInitGrant(ctx, proof, nil); err != nil {
		return err
	}
	const alternateModel = "/run/cooling-fixture-model"
	const model = "/sys/firmware/devicetree/base/model"
	if err := os.WriteFile(alternateModel, []byte("Unverified board fixture\x00"), 0600); err != nil {
		return err
	}
	if err := unix.Mount(alternateModel, model, "", unix.MS_BIND, ""); err != nil {
		return err
	}
	defer func() { result = errors.Join(result, unix.Unmount(model, 0), os.Remove(alternateModel)) }()
	if err := checkCoolingListeners(false); err != nil {
		return fmt.Errorf("before cooling hold startup: %w", err)
	}
	if err := runInitHook(ctx, "start"); err != nil {
		return err
	}
	want := map[string]string{"smb": "review_required", "nfs": "review_required", "iscsi": "review_required"}
	reasons := map[string]string{"smb": "cooling_unverified", "nfs": "cooling_unverified", "iscsi": "cooling_unverified"}
	_, statusErr := observeHTTPSWithProbe(ctx, credentials, func(client *http.Client) error {
		budget, cancel := context.WithTimeout(ctx, fixtureRuntimeStatusTimeout)
		defer cancel()
		if err := awaitFixtureRuntimeStatus(budget, client, want, reasons); err != nil {
			return err
		}
		return proveUpdateTrialObservation(budget, client)
	})
	if err := errors.Join(statusErr, checkBootStorage(false), checkCoolingListeners(true),
		runInitHook(ctx, "stop"), runtimeAbsent(), checkCoolingListeners(false), withdrawInitGrant(ctx)); err != nil {
		return err
	}
	if raw, err := os.ReadFile(root + "/nas-policy/nas-services.json"); err != nil || string(raw) != managementPolicy {
		return errors.New("the cooling hold changed the desired configuration")
	}
	fmt.Println("PHANTOWD_RC0_COOLING_HOLD smb=held nfs=held iscsi=held storage=unbound https=authenticated policy=unchanged")
	fmt.Println("PHANTOWD_RC0_COOLING_LISTENERS before=none tcp4=https-loopback-only tcp6=none udp4=none udp6=none after=none")
	return nil
}

func proveUpdateTrialObservation(ctx context.Context, client *http.Client) (result error) {
	check := func(want string) error {
		got, err := readFixtureRuntimeStatus(ctx, client)
		if err != nil {
			return err
		}
		if got.UpdateTrial != want {
			return fmt.Errorf("update trial observation did not report %s", want)
		}
		return nil
	}
	if err := check("unavailable"); err != nil {
		return err
	}
	const role = root + "/update-trial"
	if err := os.Mkdir(role, 0700); err != nil {
		return err
	}
	defer func() { result = errors.Join(result, os.Remove(role)) }()
	if err := check("no_trial"); err != nil {
		return err
	}
	const intent = role + "/trial.intent"
	if err := os.WriteFile(intent, nil, 0600); err != nil {
		return err
	}
	defer func() { result = errors.Join(result, os.Remove(intent)) }()
	before, err := os.Lstat(intent)
	if err != nil {
		return err
	}
	if err := check("publication_interrupted"); err != nil {
		return err
	}
	after, err := os.Lstat(intent)
	if err != nil || !os.SameFile(before, after) || before.Mode() != after.Mode() || after.Size() != 0 || !before.ModTime().Equal(after.ModTime()) {
		return errors.New("supervisor update trial observation changed its intent marker")
	}
	fmt.Println("PHANTOWD_RC0_UPDATE_TRIAL_STATUS absent=unavailable empty=no_trial retained_intent=review_required https=authenticated")
	return nil
}
