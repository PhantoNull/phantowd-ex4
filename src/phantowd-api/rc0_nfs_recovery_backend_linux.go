// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package main

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"os"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/nfsowner"
	"golang.org/x/sys/unix"
)

const rc0NFSRecoveryStartupBudget = 15 * time.Second

type rc0NFSRecoveryBackend struct {
	endpoint rc0NFSApproval
	prefix   netip.Prefix
	name     string
	hardware string
	hostname string
	grace    uint64
	timeout  uint64
}

func observeRC0NFSRecoveryBackend(endpoint *rc0NFSApproval) (rc0NFSRecoveryBackend, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if err := checkRC0NFSRecoveryNamespace(); err != nil {
		return rc0NFSRecoveryBackend{}, err
	}
	if endpoint == nil || !endpoint.valid() {
		return rc0NFSRecoveryBackend{}, errRC0Review
	}
	nic, err := net.InterfaceByIndex(endpoint.IngressIndex)
	if err != nil || nic.Flags&net.FlagUp == 0 || nic.Flags&(net.FlagLoopback|net.FlagPointToPoint) != 0 ||
		len(nic.HardwareAddr) != 6 {
		return rc0NFSRecoveryBackend{}, errRC0Review
	}
	addrs, err := nic.Addrs()
	if err != nil {
		return rc0NFSRecoveryBackend{}, err
	}
	var prefix netip.Prefix
	for _, addr := range addrs {
		p, err := netip.ParsePrefix(addr.String())
		if err != nil {
			return rc0NFSRecoveryBackend{}, errRC0Review
		}
		if p.Addr() == endpoint.Address {
			if prefix.IsValid() || !p.Addr().Is4() || p.Bits() < 1 || p.Bits() == 32 {
				return rc0NFSRecoveryBackend{}, errRC0Review
			}
			prefix = p
		}
	}
	hostname, err := os.Hostname()
	if err != nil || !prefix.IsValid() || !validRC0NFSRecoveryHostname(hostname) {
		return rc0NFSRecoveryBackend{}, errRC0Review
	}
	grace, timeout, err := rc0NFSRecoveryGrace()
	if err != nil {
		return rc0NFSRecoveryBackend{}, err
	}
	return rc0NFSRecoveryBackend{
		endpoint: *endpoint, prefix: prefix, name: nic.Name, hardware: nic.HardwareAddr.String(),
		hostname: hostname, grace: grace, timeout: timeout,
	}, nil
}

// The NFS owner runs in the boot service's original network namespace.
func checkRC0NFSRecoveryNamespace() error {
	const current = "/proc/thread-self/ns/net"
	var fs unix.Statfs_t
	var thread, boot unix.Stat_t
	if unix.Statfs(current, &fs) != nil || fs.Type != unix.NSFS_MAGIC ||
		unix.Stat(current, &thread) != nil || unix.Stat("/proc/1/ns/net", &boot) != nil ||
		thread.Dev != boot.Dev || thread.Ino != boot.Ino {
		return errRC0Review
	}
	return nil
}

// Lockd uses a configured grace rounded to its timeout, or five timeouts
// when the configured grace is zero. Use the lower bound here because a
// per-namespace grace may be set directly in the initial network namespace.
func rc0NFSRecoveryGrace() (grace, timeout uint64, err error) {
	sys, ok := openThermalSysFS()
	if !ok {
		return 0, 0, errRC0Review
	}
	defer sys.Close()
	read := func(name string) (uint64, error) {
		raw, err := readThermalAttribute(sys, "module/lockd/parameters/"+name)
		value, newline := strings.CutSuffix(string(raw), "\n")
		n, parseErr := strconv.ParseUint(value, 10, 8)
		if err != nil || parseErr != nil || !newline || strconv.FormatUint(n, 10) != value {
			return 0, errRC0Review
		}
		return n, nil
	}
	grace, gErr := read("nlm_grace_period")
	timeout, tErr := read("nlm_timeout")
	if gErr != nil || tErr != nil || grace > 240 || timeout < 3 || timeout > 20 {
		return 0, 0, errRC0Review
	}
	minimum := grace
	if grace == 0 {
		minimum = 5 * timeout
	}
	if time.Duration(minimum)*time.Second < rc0NFSRecoveryStartupBudget+5*time.Second {
		return 0, 0, errRC0Review
	}
	return grace, timeout, nil
}

func validRC0NFSRecoveryHostname(hostname string) bool {
	if len(hostname) == 0 || len(hostname) > 64 {
		return false
	}
	if _, err := netip.ParseAddr(hostname); err == nil {
		return false
	}
	for label := range strings.SplitSeq(hostname, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	return true
}

func (b rc0NFSRecoveryBackend) admits(peer netip.Addr) bool {
	if !peer.Is4() || !peer.IsGlobalUnicast() || peer == b.endpoint.Address || !b.prefix.Contains(peer) {
		return false
	}
	if b.prefix.Bits() == 31 {
		return true
	}
	address := peer.As4()
	network := b.prefix.Masked().Addr().As4()
	addressNumber, networkNumber := binary.BigEndian.Uint32(address[:]), binary.BigEndian.Uint32(network[:])
	hostMask := uint32(1)<<(32-b.prefix.Bits()) - 1
	return addressNumber != networkNumber && addressNumber != networkNumber|hostMask
}

func admitRC0NFSRecoveryBackend(endpoint *rc0NFSApproval, intent nfsowner.RecoveryIntent) (rc0NFSRecoveryBackend, error) {
	backend, err := observeRC0NFSRecoveryBackend(endpoint)
	if err != nil {
		return rc0NFSRecoveryBackend{}, err
	}
	for _, peer := range intent.Peers {
		if !backend.admits(peer.Address) || !validRC0NFSRecoveryPeer(peer.Record, peer.Address.String(), backend.hostname) {
			return rc0NFSRecoveryBackend{}, errRC0Review
		}
	}
	return backend, nil
}

func (b rc0NFSRecoveryBackend) check() error {
	current, err := observeRC0NFSRecoveryBackend(&b.endpoint)
	if err != nil || current != b {
		return errors.Join(errRC0Review, err)
	}
	return nil
}

func (b rc0NFSRecoveryBackend) notify(ctx context.Context, intent nfsowner.RecoveryIntent, journal *nfsowner.RecoveryDelivery) error {
	for _, peer := range intent.Peers {
		if err := b.check(); err != nil {
			return err
		}
		attempt, err := journal.Begin(ctx, peer.Address)
		if err != nil {
			return err
		}
		delivery, cancel := context.WithTimeout(ctx, 3*time.Second)
		err = b.send(delivery, peer.Address, intent.NextCounter)
		cancel()
		if err != nil {
			return err
		}
		if err := b.check(); err != nil {
			return err
		}
		if err := journal.Acknowledge(ctx, attempt); err != nil {
			return err
		}
	}
	return nil
}
