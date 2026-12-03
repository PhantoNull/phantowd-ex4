// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"syscall"

	"github.com/PhantoNull/phantowd-ex4/phantowd-api/admincredentials"
	"golang.org/x/sys/unix"
)

func writeInheritedRC0AdministratorReview(ctx context.Context, output io.Writer) (result error) {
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
	switch status {
	case "absent":
		return json.NewEncoder(output).Encode(admincredentials.Review{SchemaVersion: 1, State: "missing-directory"})
	case "present":
		defer func() { result = errors.Join(result, accounts.Close()) }()
	default:
		return errRC0Review
	}
	cmd := exec.CommandContext(ctx, "/proc/self/exe", "--review-administrator")
	cmd.Dir = "/"
	cmd.Env = []string{"LC_ALL=C"}
	cmd.ExtraFiles = []*os.File{accounts}
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uid, Gid: gid, Groups: []uint32{}}}
	cmd.Stdout = output
	return cmd.Run()
}

func writeInheritedAdministratorReview(ctx context.Context, output io.Writer) error {
	if os.Geteuid() == 0 || os.Getuid() != os.Geteuid() || os.Getgid() != os.Getegid() {
		return errRC0Review
	}
	accounts, err := takeStartupFile(3, unix.S_IFDIR)
	if err != nil {
		return err
	}
	var info unix.Stat_t
	if unix.Fstat(int(accounts.Fd()), &info) != nil || info.Gid != uint32(os.Getegid()) {
		return errors.Join(errRC0Review, accounts.Close())
	}
	report, err := admincredentials.ReviewDirectory(ctx, accounts)
	if err := errors.Join(err, accounts.Close()); err != nil {
		return err
	}
	return json.NewEncoder(output).Encode(report)
}
