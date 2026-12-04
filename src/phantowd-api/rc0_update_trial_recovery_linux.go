// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package main

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"os"

	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/updatetrial"
	"golang.org/x/sys/unix"
)

func recoverInheritedRC0FallbackPublication(ctx context.Context, expected string, restoreReview bool) error {
	if !validRC0SHA256(expected) {
		return errRC0Review
	}
	return withWithdrawnRC0Boot(ctx, func() (result error) {
		root, err := lockInheritedRC0StateRoot()
		if err != nil {
			return err
		}
		defer func() { result = errors.Join(result, root.Close()) }()
		proof, err := takeStartupFile(4, unix.S_IFREG)
		if err != nil {
			return err
		}
		defer func() { result = errors.Join(result, proof.Close()) }()
		input, proofInfo, err := readPrivateStartupFile(proof, 0, updatetrial.MaxRecordBytes)
		defer clear(input)
		digest := sha256.Sum256(input)
		if err != nil || hex.EncodeToString(digest[:]) != expected {
			return errRC0Review
		}
		approved, err := updatetrial.Decode(input)
		if err != nil || approved.Phase() != updatetrial.FallbackConfirmed {
			return errRC0Review
		}
		role, err := openRC0UpdateTrialDirectory(root)
		if err != nil {
			return err
		}
		defer func() { result = errors.Join(result, role.Close()) }()
		identity, err := observeRC0PrivateStateDirectory(role)
		if err != nil || !sameRC0PrivateStateRole(root, rc0UpdateTrialStatusRole, identity) {
			return errRC0Review
		}
		prefix := ".update-trial-" + base64.RawURLEncoding.EncodeToString(digest[:])
		stage, intent := prefix+"-stage", prefix+"-intent"
		for _, entry := range []struct {
			parent *os.File
			name   string
		}{
			{role, "trial.json"}, {role, "trial.pending"}, {root, stage},
		} {
			var st unix.Stat_t
			err := unix.Fstatat(int(entry.parent.Fd()), entry.name, &st, unix.AT_SYMLINK_NOFOLLOW|unix.AT_NO_AUTOMOUNT)
			if err == nil && st.Dev == proofInfo.Dev && st.Ino == proofInfo.Ino || err != nil && !errors.Is(err, unix.ENOENT) {
				return errRC0Review
			}
		}
		if restoreReview {
			err = updatetrial.RestoreUnconfirmedFallbackReview(ctx, role, root, approved, approved.Binding(), prefix+"-r")
		} else {
			err = updatetrial.RetainUnpublishedFallback(ctx, role, root, approved, approved.Binding(), stage, intent)
		}
		if err != nil {
			return err
		}
		if !sameRC0PrivateStateRole(root, rc0UpdateTrialStatusRole, identity) {
			return errRC0Review
		}
		return nil
	})
}
