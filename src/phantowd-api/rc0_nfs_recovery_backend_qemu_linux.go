// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

//go:build linux && rc0_nfs_recovery_fixture

package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strings"

	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/nfsowner"
)

const rc0RecoveryFixtureServer = "192.0.2.1"
const rc0RecoveryFixturePeer = "192.0.2.2"

func checkRC0NFSRecoveryBackend(endpoint *rc0NFSApproval, intent nfsowner.RecoveryIntent) error {
	if !rc0KernelVersatileResearchMachine() || endpoint == nil || endpoint.Address.String() != rc0RecoveryFixtureServer ||
		len(intent.Peers) != 1 || intent.Peers[0].Address.String() != rc0RecoveryFixturePeer {
		return errRC0Review
	}
	nic, err := net.InterfaceByIndex(endpoint.IngressIndex)
	if err != nil || nic.Name != "eth0" || nic.HardwareAddr.String() != "52:54:00:12:34:01" {
		return errRC0Review
	}
	addrs, err := nic.Addrs()
	if err != nil {
		return err
	}
	matched := 0
	for _, addr := range addrs {
		prefix, err := netip.ParsePrefix(addr.String())
		if err != nil {
			return errRC0Review
		}
		if prefix.Addr().Is4() {
			if prefix.String() != rc0RecoveryFixtureServer+"/29" {
				return errRC0Review
			}
			matched++
		}
	}
	cmdline, err := os.ReadFile("/proc/cmdline")
	if err != nil || matched != 1 {
		return errRC0Review
	}
	phase := 0
	for _, field := range strings.Fields(string(cmdline)) {
		if !strings.HasPrefix(field, "phantowd.state=") {
			continue
		}
		if field != "phantowd.state=nfs-lock-boot-recovery-server" &&
			field != "phantowd.state=nfs-lock-boot-recovery-unreachable-server" {
			return errRC0Review
		}
		phase++
	}
	if phase != 1 {
		return errRC0Review
	}
	for _, required := range []struct{ key, value string }{

		{"lockd.nlm_grace_period=", "45"},
		{"lockd.nlm_timeout=", "3"},
	} {
		count := 0
		for _, field := range strings.Fields(string(cmdline)) {
			if strings.HasPrefix(field, required.key) {
				if field != required.key+required.value {
					return errRC0Review
				}
				count++
			}
		}
		if count != 1 {
			return errRC0Review
		}
	}
	return nil
}

func runRC0NFSRecoveryBackend(ctx context.Context, endpoint *rc0NFSApproval, intent nfsowner.RecoveryIntent,
	journal *nfsowner.RecoveryDelivery) (result error) {
	if err := checkRC0NFSRecoveryBackend(endpoint, intent); err != nil {
		return err
	}
	peer := intent.Peers[0]
	scratch, err := os.MkdirTemp("/run", ".phantowd-qemu-nfs-recovery.")
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, os.RemoveAll(scratch)) }()
	for _, path := range []string{scratch, scratch + "/sm", scratch + "/sm.bak"} {
		if path != scratch {
			if err := os.Mkdir(path, 0700); err != nil {
				return err
			}
		}
		if err := os.Chown(path, rc0NFSMonitorOwner, rc0NFSMonitorOwner); err != nil {
			return err
		}
	}
	record := scratch + "/sm/" + peer.Address.String()
	if err := os.WriteFile(record, peer.Record, 0600); err != nil {
		return err
	}
	if err := os.Chown(record, rc0NFSMonitorOwner, rc0NFSMonitorOwner); err != nil {
		return err
	}
	var next [4]byte
	binary.NativeEndian.PutUint32(next[:], intent.NextCounter)
	if err := os.WriteFile(scratch+"/state", next[:], 0600); err != nil {
		return err
	}
	attempt, err := journal.Begin(ctx, peer.Address)
	if err != nil {
		return err
	}
	cmd := exec.CommandContext(ctx, "/usr/sbin/sm-notify", "-d", "-n", "-m", "1", "-P", scratch)
	output, err := cmd.CombinedOutput()
	if err != nil || bytes.Count(output, []byte("Host "+rc0RecoveryFixturePeer+" notified successfully")) != 1 {
		return errRC0Review
	}
	if _, err := os.Lstat(scratch + "/sm.bak/" + peer.Address.String()); !errors.Is(err, os.ErrNotExist) {
		return errRC0Review
	}
	counter, err := os.ReadFile(scratch + "/state")
	if err != nil || !bytes.Equal(counter, next[:]) {
		return errRC0Review
	}
	return journal.Acknowledge(ctx, attempt)
}
