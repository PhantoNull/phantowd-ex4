// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package main

import (
	"context"
	"errors"
	"os"

	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/volumeregistry"
	"golang.org/x/sys/unix"
)

func confirmInheritedRC0VolumePublication(ctx context.Context) error {
	return withInheritedRC0VolumePublication(ctx, func(role, _ *os.File, approved []byte) error {
		return volumeregistry.ConfirmPublished(ctx, role, approved)
	})
}

func retainInheritedRC0VolumeStage(ctx context.Context) error {
	return withInheritedRC0VolumePublication(ctx, func(role, root *os.File, approved []byte) error {
		return volumeregistry.RetainStage(ctx, role, root, approved)
	})
}

func withInheritedRC0VolumePublication(ctx context.Context, operation func(role, root *os.File, approved []byte) error) error {
	return withWithdrawnRC0Boot(ctx, func() (result error) {
		state, err := takeStartupFile(3, unix.S_IFDIR)
		if err != nil {
			return err
		}
		defer func() { result = errors.Join(result, state.Close()) }()
		proof, err := takeStartupFile(4, unix.S_IFREG)
		if err != nil {
			return err
		}
		defer func() { result = errors.Join(result, proof.Close()) }()
		approved, proofInfo, err := readPrivateStartupFile(proof, 0, volumeregistry.MaxInputBytes)
		if err != nil {
			return err
		}
		root, err := lockRC0StateRoot(state)
		if err != nil {
			return err
		}
		defer func() { result = errors.Join(result, root.Close()) }()
		role, err := openRC0Role(root, rc0VolumeRegistryRole, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOATIME)
		if err != nil {
			return err
		}
		defer func() { result = errors.Join(result, role.Close()) }()
		identity, err := observeRC0PrivateStateDirectory(role)
		var current unix.Stat_t
		if err != nil || !sameRC0PrivateStateRole(root, rc0VolumeRegistryRole, identity) ||
			unix.Fstatat(int(role.Fd()), "volumes.json", &current, unix.AT_SYMLINK_NOFOLLOW|unix.AT_NO_AUTOMOUNT) != nil ||
			(current.Dev == proofInfo.Dev && current.Ino == proofInfo.Ino) {
			return errRC0Review
		}
		if err := operation(role, root, approved); err != nil {
			return err
		}
		if !sameRC0PrivateStateRole(root, rc0VolumeRegistryRole, identity) {
			return errRC0Review
		}
		return nil
	})
}
