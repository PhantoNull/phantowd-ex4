// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"math"
	"os"
	"os/exec"
	"strconv"
	"syscall"

	"github.com/PhantoNull/phantowd-ex4/phantowd-api/admincredentials"
	"github.com/PhantoNull/phantowd-ex4/phantowd-api/passwordhash"
	"golang.org/x/sys/unix"
)

func recoverInheritedRC0AdministratorPassword(ctx context.Context, expected uint64) error {
	if expected == 0 || expected == math.MaxUint64 {
		return errRC0Review
	}
	return withWithdrawnRC0Boot(ctx, func() (result error) {
		root, err := lockInheritedRC0StateRoot()
		if err != nil {
			return err
		}
		defer func() { result = errors.Join(result, root.Close()) }()
		uid, gid, err := managementAPIIdentity()
		if err != nil {
			return err
		}
		accounts, status := openRC0ReviewDirectory(root, "accounts", uid)
		if status != "present" {
			return errRC0Review
		}
		defer func() { result = errors.Join(result, accounts.Close()) }()
		var directory unix.Stat_t
		if unix.Fstat(int(accounts.Fd()), &directory) != nil || directory.Gid != gid ||
			!rc0AbsentRole(accounts, admincredentials.PendingName) {
			return errRC0Review
		}
		current, err := confirmRC0AdministratorRevision(accounts, uid, gid, expected)
		if err != nil {
			return err
		}
		credentials, err := readRC0ConsoleAdministrator(ctx)
		defer clear(credentials)
		if err != nil {
			return err
		}
		if !matchesRC0InitialStamp(root, "accounts", directory) ||
			!matchesRC0InitialStamp(accounts, "accounts.json", current) || ctx.Err() != nil {
			return errRC0Review
		}
		cmd := exec.CommandContext(ctx, "/proc/self/exe", "--write-rc0-administrator-recovery",
			"--expected-administrator-revision="+strconv.FormatUint(expected, 10))
		cmd.Dir = "/"
		cmd.Env = []string{"LC_ALL=C"}
		cmd.ExtraFiles = []*os.File{accounts, root}
		cmd.Stdin = bytes.NewReader(credentials)
		cmd.SysProcAttr = &syscall.SysProcAttr{
			Credential: &syscall.Credential{Uid: uid, Gid: gid, Groups: []uint32{}},
			Pdeathsig:  syscall.SIGKILL,
		}
		return cmd.Run()
	})
}

func writeInheritedRC0AdministratorRecovery(ctx context.Context, expected uint64, input io.Reader) (result error) {
	uid, gid, err := managementAPIIdentity()
	if err != nil || developmentBrowserEnrollment || os.Getuid() == 0 ||
		uint32(os.Getuid()) != uid || uint32(os.Geteuid()) != uid ||
		uint32(os.Getgid()) != gid || uint32(os.Getegid()) != gid ||
		expected == 0 || expected == math.MaxUint64 {
		return errRC0Review
	}
	// FD 4 is the launcher's readable root-owned state directory. Keep its
	// open description alive so the original root lock survives until exit.
	root, err := takeStartupFile(4, unix.S_IFDIR)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, root.Close()) }()
	flags, err := unix.FcntlInt(root.Fd(), unix.F_GETFL, 0)
	var info, accounts, parent unix.Stat_t
	var fs unix.Statfs_t
	if err != nil || flags&(unix.O_ACCMODE|unix.O_PATH) != unix.O_RDONLY ||
		unix.Fstat(int(root.Fd()), &info) != nil || info.Mode != unix.S_IFDIR|0700 || info.Uid != 0 || info.Gid != 0 ||
		unix.Fstatfs(int(root.Fd()), &fs) != nil || fs.Type != unix.EXT4_SUPER_MAGIC || fs.Flags&unix.ST_RDONLY != 0 ||
		unix.Fstat(3, &accounts) != nil || accounts.Mode != unix.S_IFDIR|0700 || accounts.Uid != uid || accounts.Gid != gid ||
		unix.Fstatat(3, "..", &parent, unix.AT_SYMLINK_NOFOLLOW|unix.AT_NO_AUTOMOUNT) != nil ||
		parent.Dev != info.Dev || parent.Ino != info.Ino ||
		unix.Flock(int(root.Fd()), unix.LOCK_EX|unix.LOCK_NB) != nil {
		return errRC0Review
	}
	store, err := openInheritedAdministratorCredentials(admincredentials.OpenRecoveryDirectory)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, store.Close()) }()
	current, err := store.Load()
	if err != nil || current.Revision != expected {
		return errRC0Review
	}
	credentials, err := decodeAdministratorProvisioning(input)
	if err != nil || credentials.Username != current.Admin.Username {
		return errRC0Review
	}
	password := []byte(credentials.Password)
	defer clear(password)
	reused, err := passwordhash.Verify(ctx, password, current.Admin.PasswordHash)
	if err != nil || reused || ctx.Err() != nil {
		return errRC0Review
	}
	verifier, err := passwordhash.Hash(ctx, password)
	if err != nil || ctx.Err() != nil {
		return errRC0Review
	}
	return store.Replace(expected, verifier)
}
