// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"

	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/networkpolicy"
	"golang.org/x/sys/unix"
)

func recoverInheritedRC0NetworkPublication(ctx context.Context, action string, output io.Writer) error {
	if action != "retain" && action != "confirm" && (action != "review" || output == nil) {
		return errRC0Review
	}
	report := rc0PublicationReview{SchemaVersion: 1}
	err := withWithdrawnRC0Boot(ctx, func() (result error) {
		root, err := lockInheritedRC0StateRoot()
		if err != nil {
			return err
		}
		defer func() { result = errors.Join(result, root.Close()) }()
		role, err := openRC0Role(root, rc0NetworkTrialRole, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOATIME)
		if action == "review" && errors.Is(err, unix.ENOENT) {
			report.State = "missing-directory"
			return nil
		}
		if err != nil {
			return err
		}
		defer func() { result = errors.Join(result, role.Close()) }()
		identity, err := observeRC0PrivateStateDirectory(role)
		if err != nil || !sameRC0PrivateStateRole(root, rc0NetworkTrialRole, identity) {
			return errRC0Review
		}
		if action == "review" {
			observed, err := networkpolicy.ReviewTrialPublication(ctx, role)
			if err != nil {
				return err
			}
			report.observe(observed)
		} else if err := recoverRC0NetworkPublication(ctx, action, root, role); err != nil {
			return err
		}
		if !sameRC0PrivateStateRole(root, rc0NetworkTrialRole, identity) {
			return errRC0Review
		}
		return nil
	})
	if err != nil || action != "review" {
		return err
	}
	return json.NewEncoder(output).Encode(report)
}

func recoverRC0NetworkPublication(ctx context.Context, action string, root, role *os.File) (result error) {
	proof, err := takeStartupFile(4, unix.S_IFREG)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, proof.Close()) }()
	approved, proofInfo, err := readPrivateStartupFile(proof, 0, networkpolicy.TrialMaxBytes)
	if err != nil {
		return err
	}
	var current unix.Stat_t
	if unix.Fstatat(int(role.Fd()), networkpolicy.TrialCurrentName, &current, unix.AT_SYMLINK_NOFOLLOW|unix.AT_NO_AUTOMOUNT) != nil ||
		current.Dev == proofInfo.Dev && current.Ino == proofInfo.Ino {
		return errRC0Review
	}
	if action == "retain" {
		return networkpolicy.RetainTrialStage(ctx, role, root, approved)
	}
	return networkpolicy.ConfirmTrialPublication(ctx, role, approved)
}
