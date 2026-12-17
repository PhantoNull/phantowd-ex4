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
	var report rc0PublicationReview
	err := withWithdrawnRC0Boot(ctx, func() (result error) {
		root, err := lockInheritedRC0StateRoot()
		if err != nil {
			return err
		}
		defer func() { result = errors.Join(result, root.Close()) }()
		if action == "review" {
			report, err = reviewRC0NetworkState(ctx, root)
			return err
		}
		role, err := openRC0Role(root, rc0NetworkTrialRole, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOATIME)
		if err != nil {
			return err
		}
		defer func() { result = errors.Join(result, role.Close()) }()
		identity, err := observeRC0PrivateStateDirectory(role)
		if err != nil || !sameRC0PrivateStateRole(root, rc0NetworkTrialRole, identity) {
			return errRC0Review
		}
		if err := recoverRC0NetworkPublication(ctx, action, root, role); err != nil {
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

// Review the protected journal under the caller's state lock, without
// opening the network owner or inspecting or changing the live address table.
func reviewRC0NetworkState(ctx context.Context, root *os.File) (_ rc0PublicationReview, result error) {
	report := rc0PublicationReview{SchemaVersion: 1}
	role, err := openRC0Role(root, rc0NetworkTrialRole, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOATIME)
	if errors.Is(err, unix.ENOENT) {
		report.State = "missing-directory"
		return report, nil
	}
	if err != nil {
		return rc0PublicationReview{}, err
	}
	defer func() { result = errors.Join(result, role.Close()) }()
	identity, err := observeRC0PrivateStateDirectory(role)
	if err != nil || !sameRC0PrivateStateRole(root, rc0NetworkTrialRole, identity) {
		return rc0PublicationReview{}, errRC0Review
	}
	observed, err := networkpolicy.ReviewTrialPublication(ctx, role)
	if err != nil {
		return rc0PublicationReview{}, err
	}
	if !sameRC0PrivateStateRole(root, rc0NetworkTrialRole, identity) {
		return rc0PublicationReview{}, errRC0Review
	}
	report.observe(observed)
	return report, nil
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
