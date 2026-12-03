// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package main

import (
	"bytes"
	"errors"
	"os"

	"github.com/PhantoNull/phantowd-ex4/phantowd-api/admincredentials"
	"golang.org/x/sys/unix"
)

const rc0RetainedAdministratorStage = ".accounts.retained"

func retainInheritedRC0AdministratorStage(expected uint64) (result error) {
	root, err := lockInheritedRC0StateRoot()
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, root.Close()) }()
	uid, gid, err := managementAPIIdentity()
	if err != nil {
		return err
	}
	return retainRC0AdministratorStage(root, uid, gid, expected)
}

func confirmRC0AdministratorRevision(accounts *os.File, uid, gid uint32, expected uint64) (unix.Stat_t, error) {
	file, err := openRC0OwnedFile(accounts, "accounts.json", uid, admincredentials.MaxBytes)
	if err != nil {
		return unix.Stat_t{}, err
	}
	data, stamp, err := readPrivateStartupFile(file, uid, admincredentials.MaxBytes)
	defer clear(data)
	if err := errors.Join(err, file.Close()); err != nil {
		return unix.Stat_t{}, err
	}
	account, err := admincredentials.Decode(bytes.NewReader(data))
	if err != nil || expected == 0 || account.Revision != expected || stamp.Gid != gid ||
		stamp.Mode != unix.S_IFREG|0600 {
		return unix.Stat_t{}, errRC0Review
	}
	return stamp, nil
}

// Keep one opaque staged inode in the protected state root. Neither this path
// nor state publication may interpret it as the current administrator.
func retainRC0AdministratorStage(root *os.File, uid, gid uint32, expected uint64) (result error) {
	accounts, err := lockRC0Accounts(root, uid, gid)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, accounts.Close()) }()
	current, err := confirmRC0AdministratorRevision(accounts, uid, gid, expected)
	if err != nil {
		return err
	}
	validStage := func(st unix.Stat_t) bool {
		return st.Uid == uid && st.Gid == gid && st.Mode == unix.S_IFREG|0600 &&
			st.Nlink == 1 && st.Size >= 0 && st.Size <= admincredentials.MaxBytes
	}
	dir, name := accounts, admincredentials.PendingName
	stage, err := openRC0ValidatedFile(dir, name, validStage)
	moving := !errors.Is(err, unix.ENOENT)
	if !moving {
		dir, name = root, rc0RetainedAdministratorStage
		stage, err = openRC0ValidatedFile(dir, name, validStage)
	}
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, stage.Close()) }()
	if moving && !rc0AbsentRole(root, rc0RetainedAdministratorStage) {
		return errRC0Review
	}
	var before, accountsBefore unix.Stat_t
	if unix.Fstat(int(stage.Fd()), &before) != nil || !validStage(before) ||
		unix.Fstat(int(accounts.Fd()), &accountsBefore) != nil {
		return errRC0Review
	}
	if err := stage.Sync(); err != nil {
		return err
	}
	if !matchesRC0InitialStamp(root, "accounts", accountsBefore) ||
		!matchesRC0InitialStamp(accounts, "accounts.json", current) ||
		!matchesRC0InitialStamp(dir, name, before) {
		return errRC0Review
	}
	if moving {
		if err := unix.Renameat2(int(accounts.Fd()), name, int(root.Fd()), rc0RetainedAdministratorStage, unix.RENAME_NOREPLACE); err != nil {
			return err
		}
	}
	// Both directory entries must be durable. A retry can sync the same
	// retained inode after a failure here without replacing either record.
	if err := errors.Join(accounts.Sync(), root.Sync()); err != nil {
		return err
	}
	var retained, namedAccounts unix.Stat_t
	if !rc0AbsentRole(accounts, admincredentials.PendingName) ||
		!matchesRC0InitialStamp(accounts, "accounts.json", current) ||
		unix.Fstatat(int(root.Fd()), "accounts", &namedAccounts, unix.AT_SYMLINK_NOFOLLOW) != nil ||
		namedAccounts.Dev != accountsBefore.Dev || namedAccounts.Ino != accountsBefore.Ino ||
		unix.Fstatat(int(root.Fd()), rc0RetainedAdministratorStage, &retained, unix.AT_SYMLINK_NOFOLLOW) != nil {
		return errRC0Review
	}
	if moving {
		retained.Ctim = before.Ctim // Rename changes ctime while preserving the inode.
	}
	if retained != before {
		return errRC0Review
	}
	return nil
}
