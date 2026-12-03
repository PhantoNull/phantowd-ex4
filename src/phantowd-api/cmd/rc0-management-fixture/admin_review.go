// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

//go:build linux && qemu

package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"

	"github.com/PhantoNull/phantowd-ex4/phantowd-api/admincredentials"
	"golang.org/x/sys/unix"
)

func reviewRC0Administrator(ctx context.Context) ([]byte, error) {
	state, err := os.Open(root)
	if err != nil {
		return nil, err
	}
	cmd := exec.CommandContext(ctx, api, "--review-rc0-administrator")
	cmd.ExtraFiles = []*os.File{state}
	data, err := cmd.Output()
	return data, errors.Join(err, state.Close())
}

func proveRC0AdministratorReview(ctx context.Context) (result error) {
	const valid = "{\"schema_version\":1,\"state\":\"current-record\",\"revision\":1}\n"
	const pending = "{\"schema_version\":1,\"state\":\"pending-evidence\"}\n"
	const contents = "unpublished fixture credential stage\n"
	accounts := root + "/accounts/"
	var current, after unix.Stat_t
	if err := unix.Stat(accounts+"accounts.json", &current); err != nil {
		return err
	}
	if data, err := reviewRC0Administrator(ctx); err != nil || string(data) != valid {
		return errors.Join(errors.New("administrator review did not recognize the original record"), err)
	}
	stage := accounts + admincredentials.PendingName
	f, err := os.OpenFile(stage, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, os.Remove(stage)) }()
	_, writeErr := f.WriteString(contents)
	if err := errors.Join(writeErr, f.Chown(int(current.Uid), int(current.Gid)), f.Close()); err != nil {
		return err
	}
	var before unix.Stat_t
	if err := unix.Stat(stage, &before); err != nil {
		return err
	}
	if data, err := reviewRC0Administrator(ctx); err != nil || string(data) != pending {
		return errors.Join(errors.New("administrator review did not distinguish pending evidence"), err)
	}
	if unix.Stat(stage, &after) != nil || before != after ||
		unix.Stat(accounts+"accounts.json", &after) != nil || current != after {
		return errors.New("administrator review altered credential metadata")
	}
	if data, err := os.ReadFile(stage); err != nil || string(data) != contents {
		return errors.Join(errors.New("administrator review altered pending evidence"), err)
	}
	fmt.Println("PHANTOWD_RC0_ADMIN_REVIEW active=refused current=verified pending=retained credential_details=omitted")
	return nil
}
