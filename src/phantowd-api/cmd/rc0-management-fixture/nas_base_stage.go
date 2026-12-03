// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

//go:build linux && qemu

package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"

	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/naspolicyevidence"
)

func retainFixtureNASBase(ctx context.Context, approved []byte, revision uint64, publish func() error) error {
	const journal = root + "/nas-policy/"
	const stage = journal + ".nas-services.pending"
	retained := fmt.Sprintf("%s/.nas-policy-retained-base-stage-%d", root, revision)
	current, err := os.Stat(restoreCurrentPolicy)
	if err != nil {
		return err
	}
	// Revision two already has a completed transaction. Preserve its exact
	// base, intent and receipt in their original places after retaining a stage.
	previous := make(map[string][]byte)
	for _, name := range []string{".nas-services.base", ".nas-services.intent", ".nas-services.receipt"} {
		data, err := os.ReadFile(journal + name)
		if err != nil && (revision != 1 || !errors.Is(err, os.ErrNotExist)) {
			return err
		}
		previous[name] = data
	}
	prefix := approved[:len(approved)/2]
	unrelated := bytes.Clone(prefix)
	unrelated[0] ^= 1
	if err := os.WriteFile(stage, unrelated, 0600); err != nil {
		return err
	}
	if !nasRestoreRefused(ctx, runFixtureNASPublicationAction(ctx, retainNASBaseStage, proof)) {
		return errors.New("base-stage retention accepted unrelated bytes")
	}
	if data, err := os.ReadFile(stage); err != nil || !bytes.Equal(data, unrelated) {
		return errors.New("base-stage refusal changed the pending bytes")
	}
	type retainedCapture struct {
		path   string
		prefix []byte
		source os.FileInfo
	}
	captures := []retainedCapture{{path: retained, prefix: prefix}}
	if revision == 2 {
		captures = append(captures, retainedCapture{path: retained + "-2", prefix: prefix[:1]})
	}
	for i := range captures {
		capture := &captures[i]
		if err := os.WriteFile(stage, capture.prefix, 0600); err != nil {
			return err
		}
		capture.source, err = os.Stat(stage)
		if err != nil {
			return err
		}
		if !nasRestoreRefused(ctx, publish()) ||
			!nasRestoreRefused(ctx, runFixtureNASPublicationAction(ctx, retainNASBaseStage, restoreCurrentPolicy)) ||
			!nasRestoreRefused(ctx, runFixtureNASPublicationAction(ctx, retainNASReceiptStage, proof)) {
			return errors.New("a pending base admitted boot, self-approval or receipt-stage retention")
		}
		for range 2 {
			if err := runFixtureNASPublicationAction(ctx, retainNASBaseStage, proof); err != nil {
				return err
			}
		}
	}
	for _, capture := range captures {
		if info, err := os.Stat(capture.path); err != nil || !os.SameFile(info, capture.source) {
			return errors.New("base-stage retention replaced the pending inode")
		}
		if data, err := os.ReadFile(capture.path); err != nil || !bytes.Equal(data, capture.prefix) {
			return errors.New("retained base stage differs")
		}
	}
	if info, err := os.Stat(restoreCurrentPolicy); err != nil || !os.SameFile(info, current) {
		return errors.New("base-stage retention replaced the current policy")
	}
	for name, expected := range previous {
		data, err := os.ReadFile(journal + name)
		if expected == nil && !errors.Is(err, os.ErrNotExist) || expected != nil && (err != nil || !bytes.Equal(data, expected)) {
			return fmt.Errorf("base-stage retention changed the previous transaction role %s", name)
		}
	}
	fmt.Printf("PHANTOWD_RC0_NAS_BASE_STAGE_RETAINED unrelated=refused approval=independent prefix=retained retry=verified previous_roles=preserved revision=%d\n", revision)
	if len(captures) > 1 {
		fmt.Println("PHANTOWD_RC0_NAS_REPEATED_BASE_STAGE_RETAINED attempts=2 originals=retained retry=verified revision=2")
	}
	return nil
}

func retainFixtureNASIntentGap(ctx context.Context, approved, candidate []byte, revision uint64, publish func() error) error {
	const journal = root + "/nas-policy/"
	const pending = journal + ".nas-services.pending"
	const retain = "--retain-rc0-nas-stage"
	current, err := os.Stat(restoreCurrentPolicy)
	if err != nil {
		return err
	}
	if err := os.WriteFile(pending, approved, 0600); err != nil {
		return err
	}
	if err := os.Rename(pending, journal+".nas-services.base"); err != nil {
		return err
	}
	roles := []string{"base"}
	if candidate == nil {
		if err := os.WriteFile(pending, []byte(`{"format":"phantowd-nas-policy-intent"`), 0600); err != nil {
			return err
		}
		roles = append(roles, "pending")
	} else {
		intent, _, err := naspolicyevidence.EncodeOperation(install, "fe000000000000000000000000000000", approved, candidate)
		if err != nil {
			return err
		}
		if err := os.WriteFile(pending, intent, 0600); err != nil {
			return err
		}
		if err := os.Rename(pending, journal+".nas-services.intent"); err != nil {
			return err
		}
		if err := checkFixtureNASPublicationReview(ctx, "unconfirmed-base-with-previous-receipt", revision, true, false); err != nil {
			return err
		}
	}
	if revision > 1 {
		roles = append(roles, "intent", "receipt")
	}
	type evidence struct {
		name string
		info os.FileInfo
		data []byte
	}
	retained := make([]evidence, 0, len(roles))
	for _, role := range roles {
		name := journal + ".nas-services." + role
		info, statErr := os.Stat(name)
		data, readErr := os.ReadFile(name)
		if err := errors.Join(statErr, readErr); err != nil {
			return err
		}
		if role == "pending" {
			role = "stage"
		}
		retained = append(retained, evidence{fmt.Sprintf("%s/.nas-policy-retained-%s-%d", root, role, revision), info, data})
	}
	if !nasRestoreRefused(ctx, publish()) || !nasRestoreRefused(ctx, runFixtureNASPublicationAction(ctx, retain, restoreCurrentPolicy)) {
		return errors.New("the interrupted base write admitted boot or accepted self-approval")
	}
	for range 2 {
		if err := runFixtureNASPublicationAction(ctx, retain, proof); err != nil {
			return err
		}
	}
	for _, file := range retained {
		info, statErr := os.Stat(file.name)
		data, readErr := os.ReadFile(file.name)
		if statErr != nil || readErr != nil || !os.SameFile(info, file.info) || !bytes.Equal(data, file.data) {
			return errors.New("recovery changed retained NAS transaction evidence")
		}
	}
	info, statErr := os.Stat(restoreCurrentPolicy)
	data, readErr := os.ReadFile(restoreCurrentPolicy)
	if statErr != nil || readErr != nil || !os.SameFile(info, current) || !bytes.Equal(data, approved) {
		return errors.New("recovery changed the approved NAS policy")
	}
	if candidate == nil {
		fmt.Printf("PHANTOWD_RC0_NAS_INTENT_GAP_RETAINED prior_receipt=%t boot_before_recovery=refused original=retained retry=verified revision=%d\n", revision > 1, revision)
	}
	return nil
}
