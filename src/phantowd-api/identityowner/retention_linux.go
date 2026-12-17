// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package identityowner

import (
	"context"
	"errors"
	"os"

	"github.com/PhantoNull/phantowd-ex4/phantowd-api/serviceaccounts"
	"golang.org/x/sys/unix"
)

const retainedIdentityStage = ".service-identities.retained"

// RetainIncompleteInitial keeps a known unfinished initial stage under the
// fixed review role. The caller must fence boot and lock the parent.
func RetainIncompleteInitial(ctx context.Context, parent *os.File, first, last uint32) (result error) {
	if ctx == nil || ctx.Err() != nil || parent == nil || os.Getuid() != 0 || os.Geteuid() != 0 {
		return ErrInvalid
	}
	if _, err := serviceaccounts.New(first, last); err != nil {
		return ErrInvalid
	}
	root, err := borrowPrivateDirectory(parent)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, unix.Close(root)) }()

	if !identityStateAbsent(root, stateDirectory) {
		return ErrConflict
	}
	name := stateStage
	if identityStateAbsent(root, name) {
		name = retainedIdentityStage
	} else if !identityStateAbsent(root, retainedIdentityStage) {
		return ErrConflict
	}
	stage, original, err := lockInitialIdentityRole(root, name)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, unix.Close(stage)) }()
	if err := syncIncompleteIdentityStage(stage, first, last); err != nil {
		return ErrReview
	}
	if ctx.Err() != nil || !identityStateAbsent(root, stateDirectory) {
		return ErrReview
	}
	if name == stateStage {
		return renameInitialIdentityStage(ctx, root, original, retainedIdentityStage)
	}
	if !identityStateAbsent(root, stateStage) || !sameInitialIdentityRole(root, name, original) || unix.Fsync(root) != nil {
		return ErrReview
	}
	return nil
}

func syncIncompleteIdentityStage(stage int, first, last uint32) error {
	// The native completion marker is written last. Once present, the
	// stage must go through complete publication review.
	roles, err := initialIdentityRoleNames(stage, "registry", "operations", nativeIdentityDirectory)
	if err != nil {
		return err
	}
	for _, name := range roles {
		dir, original, err := openPrivateDirectoryAt(stage, name)
		if err != nil {
			return err
		}
		err = errors.Join(syncIncompleteIdentityRole(dir, name, first, last), unix.Close(dir))
		if err != nil || !sameInitialIdentityRole(stage, name, original) {
			return ErrReview
		}
	}
	return unix.Fsync(stage)
}

func syncIncompleteIdentityRole(dir int, role string, first, last uint32) (result error) {
	if role == "operations" {
		if !exactIdentityRoles(dir) {
			return ErrReview
		}
		return unix.Fsync(dir)
	}
	current, pending, limit := nativeIdentityFile, ".identities.pending", int64(nativeIdentityLimit)
	if role == "registry" {
		current, pending, limit = "service-accounts.json", ".service-accounts.pending", serviceaccounts.MaxInputBytes
	}
	names, err := initialIdentityRoleNames(dir, current, pending)
	if err != nil || len(names) > 1 {
		return ErrReview
	}
	if len(names) == 1 {
		document, err := openInitialIdentityDocument(dir, names[0])
		if err != nil {
			return err
		}
		defer func() { result = errors.Join(result, document.Close()) }()
		info, err := document.Stat()
		if err != nil || info.Size() > limit {
			return ErrReview
		}
		if names[0] == current {
			if role == "registry" {
				registry, err := serviceaccounts.Decode(document)
				if err != nil || registry.Revision != 1 || registry.FirstID != first ||
					registry.LastID != last || len(registry.Accounts) != 0 {
					return ErrReview
				}
			} else {
				native, err := nativeIdentityCodec().Decode(document)
				if err != nil || native.Revision != 1 || len(native.Records) != 0 {
					return ErrReview
				}
			}
		}
		if err := document.Sync(); err != nil {
			return err
		}
	}
	return unix.Fsync(dir)
}
