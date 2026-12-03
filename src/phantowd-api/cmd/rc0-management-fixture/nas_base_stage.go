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
	if err := os.WriteFile(stage, prefix, 0600); err != nil {
		return err
	}
	before, err := os.Stat(stage)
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
	if info, err := os.Stat(retained); err != nil || !os.SameFile(info, before) {
		return errors.New("base-stage retention replaced the pending inode")
	}
	if data, err := os.ReadFile(retained); err != nil || !bytes.Equal(data, prefix) {
		return errors.New("retained base stage differs")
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
	return nil
}
