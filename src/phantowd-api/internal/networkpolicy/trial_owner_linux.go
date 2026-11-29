// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package networkpolicy

import (
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"runtime"
	"time"

	"golang.org/x/sys/unix"
)

// IPv4TrialPort is the trusted owner's slot-to-interface binding in the current
// network namespace. It must come from the appliance's port configuration.
type IPv4TrialPort struct {
	Slot    string
	IfIndex uint32
	MAC     [6]byte
}

const maxIPv4TrialLease = 5 * time.Minute

// StageIPv4Alias durably records an additive trial before installing a
// secondary address with a finite kernel lifetime. Only call this from the
// exclusive owner of the bound link after independently allocating the address.
// The operation grants no authority to select the alias after the trial.
func (j *TrialJournal) StageIPv4Alias(previous, candidate Policy, port IPv4TrialPort, window time.Duration) (Trial, error) {
	if window < 2*time.Second || window > maxIPv4TrialLease {
		return Trial{}, ErrTrial
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	now, err := ReadTrialClock()
	if err != nil {
		return Trial{}, err
	}
	trial, err := NewTrial(previous, candidate, now, window)
	if err != nil {
		return Trial{}, err
	}
	alias, err := trial.AdditiveIPv4Alias()
	if err != nil || port.Slot != alias.Slot {
		return Trial{}, ErrTrial
	}
	if err := observeIPv4Alias(port, alias, false); err != nil {
		return Trial{}, err
	}
	if err := j.Begin(trial); err != nil {
		return Trial{}, fmt.Errorf("record IPv4 trial: %w", err)
	}
	if err := observeIPv4Alias(port, alias, false); err != nil {
		return Trial{}, err
	}
	if err := updateIPv4Alias(trial, port.IfIndex, alias.Added); err != nil {
		return Trial{}, fmt.Errorf("apply IPv4 trial lease: %w", err)
	}
	if err := observeIPv4Alias(port, alias, true); err != nil {
		return Trial{}, err
	}
	_, digest, err := trial.Candidate()
	if err != nil {
		return Trial{}, err
	}
	now, err = ReadTrialClock()
	if err != nil {
		return Trial{}, err
	}
	applied, err := trial.ObserveApplied(now, digest)
	if err != nil {
		return Trial{}, err
	}
	if err := j.Advance(trial.Revision(), applied); err != nil {
		return Trial{}, fmt.Errorf("record observed IPv4 trial: %w", err)
	}
	return applied, nil
}

// ConfirmIPv4Alias consumes the authenticated management connection's local
// address and the exact candidate digest. The caller must obtain the address
// from the accepted TLS connection. This owner has exclusive control of the
// lease until it records the confirmation and promotes the address.
//
// After a durable confirmation, a failed kernel update returns the confirmed
// record with the error so the caller can request reconciliation.
func (j *TrialJournal) ConfirmIPv4Alias(port IPv4TrialPort, local netip.Addr, digest [32]byte) (Trial, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	trial, err := j.Load()
	if err != nil {
		return Trial{}, err
	}
	if trial.Phase() != TrialApplied {
		return Trial{}, ErrTrial
	}
	alias, err := trial.AdditiveIPv4Alias()
	if err != nil || alias.Slot != port.Slot || alias.Added.Addr() != local {
		return Trial{}, ErrTrial
	}
	if err := observeIPv4Alias(port, alias, true); err != nil {
		return Trial{}, err
	}
	now, err := ReadTrialClock()
	if err != nil {
		return Trial{}, err
	}
	confirmed, err := trial.Confirm(now, digest)
	if err != nil {
		return Trial{}, err
	}
	if err := j.Advance(trial.Revision(), confirmed); err != nil {
		return Trial{}, fmt.Errorf("record IPv4 trial confirmation: %w", err)
	}
	if err := observeIPv4Alias(port, alias, true); err != nil {
		return confirmed, err
	}
	if err := updateIPv4Alias(confirmed, port.IfIndex, alias.Added); err != nil {
		return confirmed, fmt.Errorf("promote confirmed IPv4 trial: %w", err)
	}
	return confirmed, observeIPv4Alias(port, alias, true)
}

func observeIPv4Alias(port IPv4TrialPort, alias IPv4Alias, applied bool) error {
	links, err := net.Interfaces()
	if err != nil {
		return err
	}
	var original, previousCount, addedCount int
	for _, link := range links {
		selected := uint32(link.Index) == port.IfIndex
		if selected && (port.MAC == [6]byte{} || !portMACMatches(link, port.MAC) ||
			link.Flags&(net.FlagUp|net.FlagRunning|net.FlagBroadcast|net.FlagLoopback|net.FlagPointToPoint) !=
				net.FlagUp|net.FlagRunning|net.FlagBroadcast) {
			return ErrTrial
		}
		addresses, err := link.Addrs()
		if err != nil {
			return err
		}
		for _, address := range addresses {
			ip, ok := address.(*net.IPNet)
			if !ok {
				return ErrTrial
			}
			local, ok := netip.AddrFromSlice(ip.IP)
			if !ok {
				return ErrTrial
			}
			local = local.Unmap()
			bits, _ := ip.Mask.Size()
			switch local {
			case alias.Previous.Addr():
				previousCount++
				if selected && bits == alias.Previous.Bits() {
					original++
				}
			case alias.Added.Addr():
				if !applied || !selected || bits != alias.Added.Bits() {
					return ErrTrial
				}
				addedCount++
			}
		}
	}
	if original != 1 || previousCount != 1 || applied != (addedCount == 1) {
		return ErrTrial
	}
	return nil
}

func portMACMatches(link net.Interface, expected [6]byte) bool {
	return len(link.HardwareAddr) == len(expected) && [6]byte(link.HardwareAddr) == expected
}

func updateIPv4Alias(trial Trial, index uint32, prefix netip.Prefix) error {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_ROUTE)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	budget := unix.NsecToTimeval(int64(time.Second))
	if err := unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &budget); err != nil {
		return err
	}
	if err := unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_SNDTIMEO, &budget); err != nil {
		return err
	}
	if err := unix.Bind(fd, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return err
	}
	bound, err := unix.Getsockname(fd)
	local, ok := bound.(*unix.SockaddrNetlink)
	if err != nil || !ok || local.Pid == 0 || local.Groups != 0 {
		return ErrTrial
	}
	requestFlags, lifetime := uint16(unix.NLM_F_REPLACE), ^uint32(0)
	if trial.Phase() == TrialPending {
		now, err := ReadTrialClock()
		if err != nil || now.BootID != trial.doc.BootID || now.Elapsed < trial.doc.Started {
			return ErrTrial
		}
		seconds := (trial.doc.Deadline - now.Elapsed) / time.Second
		if seconds < 1 || seconds > maxIPv4TrialLease/time.Second {
			return ErrTrial
		}
		requestFlags, lifetime = unix.NLM_F_CREATE|unix.NLM_F_EXCL, uint32(seconds)
	} else if trial.Phase() != TrialConfirmed {
		return ErrTrial
	}
	request := ipv4LeaseRequest(index, local.Pid, prefix, requestFlags, lifetime)
	if err := unix.Sendto(fd, request, 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return err
	}
	var response [128]byte
	n, _, flags, from, err := unix.Recvmsg(fd, response[:], nil, 0)
	if err != nil {
		return err
	}
	kernel, ok := from.(*unix.SockaddrNetlink)
	if !ok || kernel.Pid != 0 || kernel.Groups != 0 || flags&unix.MSG_TRUNC != 0 {
		return ErrTrial
	}
	return checkIPv4LeaseACK(response[:n], request)
}

func ipv4LeaseRequest(index, port uint32, prefix netip.Prefix, flags uint16, seconds uint32) []byte {
	const base = unix.NLMSG_HDRLEN + unix.SizeofIfAddrmsg
	wire := binary.NativeEndian
	request := make([]byte, base)
	wire.PutUint16(request[4:6], unix.RTM_NEWADDR)
	wire.PutUint16(request[6:8], unix.NLM_F_REQUEST|unix.NLM_F_ACK|flags)
	wire.PutUint32(request[8:12], 1)
	wire.PutUint32(request[12:16], port)
	request[16], request[17] = unix.AF_INET, uint8(prefix.Bits())
	wire.PutUint32(request[20:24], index)
	attr := func(kind uint16, data []byte) {
		request = append(wire.AppendUint16(wire.AppendUint16(request, uint16(len(data)+4)), kind), data...)
	}
	address := prefix.Addr().As4()
	attr(unix.IFA_LOCAL, address[:])
	attr(unix.IFA_ADDRESS, address[:])
	attr(unix.IFA_FLAGS, wire.AppendUint32(nil, unix.IFA_F_NOPREFIXROUTE))
	var lifetime [16]byte
	wire.PutUint32(lifetime[:4], seconds)  // preferred lifetime
	wire.PutUint32(lifetime[4:8], seconds) // valid lifetime
	attr(unix.IFA_CACHEINFO, lifetime[:])
	wire.PutUint32(request[:4], uint32(len(request)))
	return request
}

func checkIPv4LeaseACK(response, request []byte) error {
	const ackSize = unix.NLMSG_HDRLEN + 4 + unix.NLMSG_HDRLEN
	wire := binary.NativeEndian
	if len(response) < ackSize || wire.Uint32(response[:4]) != uint32(len(response)) ||
		wire.Uint16(response[4:6]) != unix.NLMSG_ERROR ||
		wire.Uint32(response[8:12]) != wire.Uint32(request[8:12]) ||
		wire.Uint32(response[12:16]) != wire.Uint32(request[12:16]) ||
		string(response[20:ackSize]) != string(request[:unix.NLMSG_HDRLEN]) {
		return ErrTrial
	}
	if code := int32(wire.Uint32(response[16:20])); code < 0 && code >= -4095 {
		return unix.Errno(-code)
	} else if code != 0 || len(response) != ackSize {
		return ErrTrial
	}
	return nil
}
