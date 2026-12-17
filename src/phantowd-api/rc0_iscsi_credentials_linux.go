// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"

	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/iscsicredentials"
	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/naspolicystore"
	"golang.org/x/sys/unix"
)

func writeInheritedRC0ISCSIRotationReview(ctx context.Context, output io.Writer) error {
	report := rc0PublicationReview{SchemaVersion: 1}
	if err := withWithdrawnRC0Boot(ctx, func() (result error) {
		root, err := lockInheritedRC0StateRoot()
		if err != nil {
			return err
		}
		defer func() { result = errors.Join(result, root.Close()) }()
		stage, status := openRC0ReviewDirectory(root, iscsicredentials.InitialStage, 0)
		if status != "absent" {
			if stage == nil {
				return errRC0Review
			}
			defer func() { result = errors.Join(result, stage.Close()) }()
			if !rc0AbsentRole(root, iscsicredentials.InitialRole) {
				return errRC0Review
			}
			report.State = "initial-stage-present"
			return nil
		}
		report, err = reviewPublishedRC0ISCSIState(ctx, root)
		return err
	}); err != nil {
		return err
	}
	return json.NewEncoder(output).Encode(report)
}

// The caller holds the state lock and keeps the supervisor stopped. The
// publication review does not acquire a store writer or sync the vault.
func reviewPublishedRC0ISCSIState(ctx context.Context, root *os.File) (_ rc0PublicationReview, result error) {
	report := rc0PublicationReview{SchemaVersion: 1}
	dir, err := openRC0Role(root, iscsicredentials.InitialRole, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOATIME)
	if errors.Is(err, unix.ENOENT) && rc0AbsentRole(root, iscsicredentials.InitialStage) {
		report.State = "missing-directory"
		return report, nil
	}
	if err != nil {
		return rc0PublicationReview{}, err
	}
	defer func() { result = errors.Join(result, dir.Close()) }()
	if err := checkRC0ISCSICredentialDirectory(root, dir); err != nil {
		return rc0PublicationReview{}, err
	}
	observed, err := iscsicredentials.ReviewOfflineRotation(ctx, dir)
	if err != nil {
		return rc0PublicationReview{}, err
	}
	report.observe(observed)
	return report, checkRC0ISCSICredentialDirectory(root, dir)
}

func provisionInheritedRC0ISCSICredentials(ctx context.Context, installation string, input io.Reader) error {
	return withInheritedRC0ISCSICredentialState(ctx, installation, func(root *os.File, claim *naspolicystore.Lease) error {
		return iscsicredentials.ProvisionInitial(ctx, root, claim, input)
	})
}

func resumeInheritedRC0ISCSIProvisioning(ctx context.Context, installation string, input io.Reader) error {
	return withStoppedRC0ISCSICredentialState(ctx, installation, func(root *os.File, claim *naspolicystore.Lease) error {
		return iscsicredentials.ResumeInitial(ctx, root, claim, input)
	})
}

func rotateInheritedRC0ISCSICredentials(ctx context.Context, installation string, expected uint64, input io.Reader) error {
	return withStoppedRC0ISCSICredentialState(ctx, installation, func(root *os.File, claim *naspolicystore.Lease) (result error) {
		vault, err := openRC0ISCSICredentials(ctx, root)
		if err != nil || vault == nil {
			return errors.Join(errRC0Review, err)
		}
		defer func() { result = errors.Join(result, vault.close()) }()
		if err := vault.owner.RotateOffline(ctx, claim, expected, input); err != nil {
			return err
		}
		return vault.check(ctx, root)
	})
}

func resumeInheritedRC0ISCSIRotation(ctx context.Context, installation string, expected uint64, input io.Reader) error {
	return withStoppedRC0ISCSIVault(ctx, installation, func(dir *os.File, claim *naspolicystore.Lease) error {
		return iscsicredentials.CompleteOfflineRotation(ctx, dir, claim, expected, input)
	})
}

func publishInheritedRC0ISCSIRotationStage(ctx context.Context, installation string, expected uint64) error {
	return withStoppedRC0ISCSIVault(ctx, installation, func(dir *os.File, claim *naspolicystore.Lease) (result error) {
		base, err := takeStartupFile(5, unix.S_IFREG)
		if err != nil {
			return err
		}
		defer func() { result = errors.Join(result, base.Close()) }()
		next, err := takeStartupFile(6, unix.S_IFREG)
		if err != nil {
			return err
		}
		defer func() { result = errors.Join(result, next.Close()) }()
		if !independentRC0CHAPApproval(dir, base) || !independentRC0CHAPApproval(dir, next) {
			return errRC0Review
		}
		oldBytes, oldProof, err := readPrivateStartupFile(base, 0, iscsicredentials.MaxInputBytes)
		defer clear(oldBytes)
		if err != nil {
			return err
		}
		newBytes, newProof, err := readPrivateStartupFile(next, 0, iscsicredentials.MaxInputBytes)
		defer clear(newBytes)
		if err != nil {
			return err
		}
		return iscsicredentials.PublishOfflineRotationStage(ctx, dir, claim, expected, oldBytes, newBytes, oldProof, newProof)
	})
}

// Refuse a vault object before a read through an inherited descriptor can
// change its access time. The publication transaction checks aliases again.
func independentRC0CHAPApproval(directory, proof *os.File) bool {
	var proofStamp unix.Stat_t
	if unix.Fstat(int(proof.Fd()), &proofStamp) != nil {
		return false
	}
	for _, name := range []string{iscsicredentials.CurrentFile, iscsicredentials.PendingFile} {
		var role unix.Stat_t
		err := unix.Fstatat(int(directory.Fd()), name, &role, unix.AT_SYMLINK_NOFOLLOW|unix.AT_NO_AUTOMOUNT)
		if errors.Is(err, unix.ENOENT) && name == iscsicredentials.PendingFile {
			continue
		}
		if err != nil || role.Dev == proofStamp.Dev && role.Ino == proofStamp.Ino {
			return false
		}
	}
	return true
}

func withStoppedRC0ISCSIVault(ctx context.Context, installation string, operation func(*os.File, *naspolicystore.Lease) error) error {
	return withStoppedRC0ISCSICredentialState(ctx, installation, func(root *os.File, claim *naspolicystore.Lease) (result error) {
		dir, err := openRC0Role(root, iscsicredentials.InitialRole, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOATIME)
		if err != nil {
			return err
		}
		defer func() { result = errors.Join(result, dir.Close()) }()
		if err := checkRC0ISCSICredentialDirectory(root, dir); err != nil {
			return err
		}
		if err := operation(dir, claim); err != nil {
			return err
		}
		return checkRC0ISCSICredentialDirectory(root, dir)
	})
}

func withStoppedRC0ISCSICredentialState(ctx context.Context, installation string,
	operation func(*os.File, *naspolicystore.Lease) error) error {
	return withWithdrawnRC0Boot(ctx, func() error {
		return withInheritedRC0ISCSICredentialState(ctx, installation, operation)
	})
}

func withInheritedRC0ISCSICredentialState(ctx context.Context, installation string,
	operation func(*os.File, *naspolicystore.Lease) error) (result error) {
	if developmentBrowserEnrollment || ctx == nil || ctx.Err() != nil || installation == "" ||
		os.Getuid() != 0 || os.Geteuid() != 0 {
		return errRC0Review
	}
	state, err := takeStartupFile(3, unix.S_IFDIR)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, state.Close()) }()
	known, proofInfo, err := readRC0PolicyGrant(4)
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
	policy, err := openRC0Role(root, "nas-policy", unix.O_PATH|unix.O_DIRECTORY)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, policy.Close()) }()
	owner, err := admitRC0Policy(ctx, policy, installation, known, proofInfo)
	if owner != nil {
		defer func() { result = errors.Join(result, owner.Close()) }()
	}
	if err != nil {
		return err
	}
	document, err := owner.Snapshot(ctx)
	if err != nil {
		return err
	}
	claim, err := owner.Acquire(ctx, document.Revision)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, claim.Release()) }()
	return operation(root, claim)
}

type rc0ISCSICredentials struct {
	directory *os.File
	owner     *iscsicredentials.Owner
}

func openRC0ISCSICredentials(ctx context.Context, root *os.File) (_ *rc0ISCSICredentials, result error) {
	if !rc0AbsentRole(root, iscsicredentials.InitialStage) {
		return nil, errRC0Review
	}
	dir, err := openRC0Role(root, iscsicredentials.InitialRole, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOATIME)
	if errors.Is(err, unix.ENOENT) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	vault := &rc0ISCSICredentials{directory: dir}
	defer func() {
		if result != nil {
			result = errors.Join(result, vault.close())
		}
	}()
	if err := checkRC0ISCSICredentialDirectory(root, dir); err != nil {
		return nil, err
	}
	vault.owner, err = iscsicredentials.OpenDirectory(dir)
	if err != nil {
		return nil, err
	}
	if err := vault.check(ctx, root); err != nil {
		return nil, err
	}
	return vault, nil
}

func checkRC0ISCSICredentialDirectory(root, dir *os.File) error {
	info, err := observeRC0PrivateStateDirectory(dir)
	if err != nil || !sameRC0PrivateStateRole(root, iscsicredentials.InitialRole, info) ||
		!rc0AbsentRole(root, iscsicredentials.InitialStage) {
		return errRC0Review
	}
	return nil
}

func (v *rc0ISCSICredentials) check(ctx context.Context, root *os.File) error {
	if err := checkRC0ISCSICredentialDirectory(root, v.directory); err != nil {
		return err
	}
	directory, err := openRC0Role(v.directory, ".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOATIME)
	if err != nil {
		return err
	}
	names, readErr := directory.Readdirnames(2)
	closeErr := directory.Close()
	if readErr != nil && !errors.Is(readErr, io.EOF) || closeErr != nil || len(names) != 1 ||
		names[0] != iscsicredentials.CurrentFile {
		return errRC0Review
	}
	return v.owner.Verify(ctx)
}

func (v *rc0ISCSICredentials) close() error {
	var err error
	if v.owner != nil {
		err = v.owner.Close()
	}
	return errors.Join(err, v.directory.Close())
}
