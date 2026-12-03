// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package main

import (
	"context"
	"errors"

	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/naspolicystore"
	"golang.org/x/sys/unix"
)

func confirmInheritedRC0NASPublication(ctx context.Context, installation string) error {
	if installation == "" {
		return errRC0Review
	}
	return withWithdrawnRC0Boot(ctx, func() (result error) {
		state, err := takeStartupFile(3, unix.S_IFDIR)
		if err != nil {
			return err
		}
		defer func() { result = errors.Join(result, state.Close()) }()
		approved, proofInfo, err := readRC0PolicyGrant(4)
		if err != nil {
			return err
		}
		root, err := lockRC0StateRoot(state)
		if err != nil {
			return err
		}
		defer func() { result = errors.Join(result, root.Close()) }()
		if _, err := observeRC0PrivateStateDirectory(root); err != nil {
			return err
		}
		const role = "nas-policy"
		policy, err := openRC0Role(root, role, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOATIME)
		if err != nil {
			return err
		}
		defer func() { result = errors.Join(result, policy.Close()) }()
		original, err := observeRC0PrivateStateDirectory(policy)
		if err != nil || !sameRC0PrivateStateRole(root, role, original) || !independentRC0PolicyProof(policy, proofInfo) {
			return errRC0Review
		}
		if err := naspolicystore.ConfirmPublished(ctx, policy, installation, approved); err != nil {
			return err
		}
		if !sameRC0PrivateStateRole(root, role, original) {
			return errRC0Review
		}
		return nil
	})
}
