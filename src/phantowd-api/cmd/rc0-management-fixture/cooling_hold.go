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
		return awaitFixtureRuntimeStatus(budget, client, want, reasons)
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
