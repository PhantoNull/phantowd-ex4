// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

//go:build linux && qemu

package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"time"
)

func iscsiLossServer(ctx context.Context, peer net.Conn, backing string) error {
	if err := checkISCSIBackings(backing, [2]byte{'X', 'Y'}); err != nil {
		return err
	}
	file, err := storageMount(storageTarget)
	if err != nil {
		return err
	}
	config, err := storageMount("/sys/kernel/config")
	if err != nil {
		return err
	}
	approved, err := os.ReadFile(bootDir + "/storage.json")
	if err != nil {
		return err
	}
	if err := terminateInitSupervisor(ctx); err != nil {
		return err
	}
	if err := waitForISCSIQuarantine(ctx); err != nil {
		return err
	}
	if err := proveISCSIPeerQuarantine(peer, backing); err != nil {
		return err
	}
	for path, original := range map[string][2]uint64{
		storageTarget:        {file.Mnt_id, file.Ino},
		"/sys/kernel/config": {config.Mnt_id, config.Ino},
	} {
		current, err := storageMount(path)
		if err != nil || [2]uint64{current.Mnt_id, current.Ino} != original {
			return errors.New("interruption changed the original iSCSI mount")
		}
	}
	if current, err := os.ReadFile(bootDir + "/storage.json"); err != nil || !bytes.Equal(current, approved) {
		return errors.New("interrupted iSCSI lifetime lost its storage grant")
	}
	if info, err := os.Lstat(control); err != nil || info.Mode() != os.ModeDir|0700 {
		return errors.New("interrupted iSCSI lifetime lost its review directory")
	}
	if _, err := os.Lstat(control + "/stop"); !os.IsNotExist(err) {
		return errors.New("interrupted iSCSI supervisor kept its stop socket")
	}
	if conn, err := net.DialTimeout("tcp", address, time.Second); err == nil {
		conn.Close()
		return errors.New("interrupted iSCSI supervisor kept its HTTPS listener")
	}
	var exit *exec.ExitError
	for _, action := range []string{"start", "stop"} {
		if err := runInitHook(ctx, action); !errors.As(err, &exit) || ctx.Err() != nil {
			return fmt.Errorf("init accepted %s after interrupted iSCSI", action)
		}
	}
	if err := withdrawInitGrant(ctx); !errors.As(err, &exit) || ctx.Err() != nil {
		return errors.New("withdraw accepted after interrupted iSCSI")
	}
	fmt.Println("PHANTOWD_RC0_ISCSI_LOSS_SERVER boot=init supervisor=terminated ingress=quarantined data=preserved mounts=retained grant=retained")
	return nil
}

func proveISCSIPeerQuarantine(peer net.Conn, backing string) error {
	if _, err := peer.Write([]byte{'Q'}); err != nil {
		return err
	}
	if err := readISCSISignal(peer, 'D'); err != nil {
		return err
	}
	return checkISCSIBackings(backing, [2]byte{'X', 'Y'})
}

func waitForISCSIQuarantine(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	tick := time.NewTicker(150 * time.Millisecond)
	defer tick.Stop()
	for {
		out, err := exec.CommandContext(ctx, "/usr/sbin/nft", "-n", "list", "table", "inet", "phantowd_iscsi").Output()
		if err == nil && bytes.Contains(out, []byte("tcp dport 3260 drop")) &&
			!bytes.Contains(out, []byte("tcp dport 3260 accept")) && !bytes.Contains(out, []byte("tcp flags")) {
			return nil
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("iSCSI ingress did not enter quarantine: %w", ctx.Err())
		case <-tick.C:
		}
	}
}
