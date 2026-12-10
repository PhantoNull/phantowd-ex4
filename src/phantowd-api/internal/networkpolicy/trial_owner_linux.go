// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package networkpolicy

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"reflect"
	"runtime"
	"syscall"
	"time"

	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/revisionstore"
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
const permanentIPv4Lifetime = ^uint32(0)

var errPreviousIPv4Unconfirmed = errors.New("previous IPv4 state could not be verified")

func (j *TrialJournal) loadProposal(p IPv4TrialProposal, port IPv4TrialPort) (Trial, IPv4Alias, error) {
	offer := p.Offer()
	if !offer.Valid() || port.Slot != offer.Slot {
		return Trial{}, IPv4Alias{}, ErrTrial
	}
	trial, err := j.Load()
	if err != nil {
		return Trial{}, IPv4Alias{}, err
	}
	window := time.Duration(offer.WindowSeconds) * time.Second
	if trial.doc.Deadline-trial.doc.Started != window ||
		!reflect.DeepEqual(trial.doc.Previous, p.previous) || !reflect.DeepEqual(trial.doc.Candidate, p.candidate) {
		return Trial{}, IPv4Alias{}, ErrTrial
	}
	alias, err := trial.boundIPv4Alias(port)
	return trial, alias, err
}

// ValidateProposal checks the journal binding before startup recovery has
// reconciled the live address table.
func (j *TrialJournal) ValidateProposal(p IPv4TrialProposal, port IPv4TrialPort) error {
	_, _, err := j.loadProposal(p, port)
	if errors.Is(err, revisionstore.ErrNotInitialized) {
		return nil
	}
	return err
}

// ProposalStatus observes the approved candidate without changing the journal
// or renewing its kernel lifetime.
func (j *TrialJournal) ProposalStatus(p IPv4TrialProposal, port IPv4TrialPort) (IPv4TrialOffer, error) {
	offer := p.Offer()
	trial, alias, err := j.loadProposal(p, port)
	if errors.Is(err, revisionstore.ErrNotInitialized) {
		alias := IPv4Alias{Slot: offer.Slot, Previous: offer.Previous, Added: offer.Candidate}
		if err := observePreviousIPv4State(port, alias); err != nil {
			return IPv4TrialOffer{}, errors.Join(ErrIPv4TrialReconciliation, err)
		}
		return offer, nil
	}
	if errors.Is(err, revisionstore.ErrReview) {
		return IPv4TrialOffer{}, errors.Join(ErrIPv4TrialReconciliation, err)
	}
	if err != nil {
		return IPv4TrialOffer{}, err
	}
	if trial.Phase() == TrialPending || trial.Phase() == TrialApplied {
		now, err := ReadTrialClock()
		if err != nil {
			return IPv4TrialOffer{}, err
		}
		trial, err = trial.CheckRecovery(now)
		if err != nil {
			return IPv4TrialOffer{}, err
		}
	}
	switch trial.Phase() {
	case TrialUsePrevious:
		if err := observePreviousIPv4State(port, alias); err != nil {
			return IPv4TrialOffer{}, errors.Join(ErrIPv4TrialReconciliation, err)
		}
	case TrialApplied, TrialConfirmed:
		remaining, err := trial.observeIPv4Lease(port, alias)
		if err != nil {
			return IPv4TrialOffer{}, ErrIPv4TrialReconciliation
		}
		if trial.Phase() == TrialApplied {
			offer.RemainingSeconds = &remaining
		}
	}
	offer.Phase = trial.Phase()
	return offer, nil
}

func (j *TrialJournal) StartProposal(ctx context.Context, p IPv4TrialProposal, port IPv4TrialPort, local netip.Addr, digest [32]byte) (IPv4TrialOffer, error) {
	offer := p.Offer()
	if !offer.Valid() || port.Slot != offer.Slot || local != offer.Previous.Addr() || digest != p.digest {
		return IPv4TrialOffer{}, ErrTrial
	}
	status, err := j.ProposalStatus(p, port)
	if err != nil {
		return IPv4TrialOffer{}, err
	}
	if status.Phase != TrialAvailable {
		return IPv4TrialOffer{}, ErrTrial
	}
	trial, err := j.StageIPv4Alias(ctx, p.previous, p.candidate, port, time.Duration(offer.WindowSeconds)*time.Second)
	if err != nil {
		return IPv4TrialOffer{}, err
	}
	offer.Phase = trial.Phase()
	return offer, nil
}

// StageIPv4Alias durably records an additive trial before installing a
// secondary address with a finite kernel lifetime. Only call this from the
// exclusive owner of the bound link after independently allocating the address.
// The operation grants no authority to select the alias after the trial.
func (j *TrialJournal) StageIPv4Alias(ctx context.Context, previous, candidate Policy, port IPv4TrialPort, window time.Duration) (Trial, error) {
	if ctx == nil || window < 2*time.Second || window > maxIPv4TrialLease {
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
	trial.doc.PortMAC = net.HardwareAddr(port.MAC[:]).String()
	alias, err := trial.AdditiveIPv4Alias()
	if err != nil || port.Slot != alias.Slot {
		return Trial{}, ErrTrial
	}
	if err := observeIPv4Alias(port, alias, false); err != nil {
		return Trial{}, err
	}
	if err := probeTrialAddress(ctx, port, alias.Added.Addr()); err != nil {
		return Trial{}, err
	}
	if err := ctx.Err(); err != nil {
		return Trial{}, err
	}
	now, err = ReadTrialClock()
	if err != nil {
		return Trial{}, err
	}
	trial, err = NewTrial(trial.doc.Previous, trial.doc.Candidate, now, window)
	if err != nil {
		return Trial{}, err
	}
	trial.doc.PortMAC = net.HardwareAddr(port.MAC[:]).String()
	if err := j.Begin(trial); err != nil {
		return Trial{}, fmt.Errorf("record IPv4 trial: %w", err)
	}
	if err := observeIPv4Alias(port, alias, false); err != nil {
		return Trial{}, err
	}
	if err := ctx.Err(); err != nil {
		return Trial{}, err
	}
	if err := updateIPv4Alias(trial, port.IfIndex, alias.Added, true); err != nil {
		return Trial{}, fmt.Errorf("apply IPv4 trial lease: %w", err)
	}
	if _, err := trial.observeIPv4Lease(port, alias); err != nil {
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
	if err != nil || alias.Slot != port.Slot || alias.Added.Addr() != local ||
		trial.doc.PortMAC != net.HardwareAddr(port.MAC[:]).String() {
		return Trial{}, ErrTrial
	}
	if _, err := trial.observeIPv4Lease(port, alias); err != nil {
		return Trial{}, err
	}
	confirmed, err := j.publishIPv4Confirmation(trial, digest, ReadTrialClock)
	if err != nil {
		return confirmed, err
	}
	if _, err := trial.observeIPv4Lease(port, alias); err != nil {
		return confirmed, err
	}
	if err := updateIPv4Alias(confirmed, port.IfIndex, alias.Added, false); err != nil {
		return confirmed, fmt.Errorf("promote confirmed IPv4 trial: %w", err)
	}
	_, err = confirmed.observeIPv4Lease(port, alias)
	return confirmed, err
}

// RecoverIPv4Alias reconciles a trusted startup binding with the durable trial.
// On a new boot the confirmed alias can be absent. Only the exact confirmed
// alias may be installed, and the original address must already be present.
// A caller must hold the original link's exclusive configuration authority
// and refresh ownership of the address on the LAN before replay.
func (j *TrialJournal) RecoverIPv4Alias(ctx context.Context, port IPv4TrialPort) error {
	if ctx == nil {
		return ErrTrial
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	trial, err := j.Load()
	if errors.Is(err, revisionstore.ErrNotInitialized) {
		return nil
	}
	if err != nil {
		return err
	}
	alias, err := trial.boundIPv4Alias(port)
	if err != nil {
		return err
	}
	switch trial.Phase() {
	case TrialPending, TrialApplied:
		now, err := ReadTrialClock()
		if err != nil {
			return err
		}
		next, err := trial.CheckRecovery(now)
		if err != nil {
			return err
		}
		if next.Phase() != TrialUsePrevious {
			return nil
		}
		if err := observePreviousIPv4State(port, alias); err != nil {
			return err
		}
		return j.Advance(trial.Revision(), next)
	case TrialUsePrevious:
		return observePreviousIPv4State(port, alias)
	case TrialConfirmed:
		present, err := ipv4AliasPresence(port, alias)
		if err != nil {
			return err
		}
		if present {
			lifetime, err := ipv4AliasLifetime(port.IfIndex, alias.Added)
			if err != nil || lifetime == 0 {
				return ErrIPv4TrialReconciliation
			}
			if lifetime == permanentIPv4Lifetime {
				return ctx.Err()
			}
		} else {
			if err := probeTrialAddress(ctx, port, alias.Added.Addr()); err != nil {
				return err
			}
			if err := observeIPv4Alias(port, alias, false); err != nil {
				return err
			}
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := updateIPv4Alias(trial, port.IfIndex, alias.Added, !present); err != nil {
			return fmt.Errorf("replay confirmed IPv4 trial: %w", err)
		}
		_, err = trial.observeIPv4Lease(port, alias)
		return err
	default:
		return ErrTrial
	}
}

func (t Trial) boundIPv4Alias(port IPv4TrialPort) (IPv4Alias, error) {
	alias, err := t.additiveIPv4Alias()
	if err != nil || alias.Slot != port.Slot || t.doc.PortMAC != net.HardwareAddr(port.MAC[:]).String() {
		return IPv4Alias{}, ErrTrial
	}
	return alias, nil
}

func observePreviousIPv4State(port IPv4TrialPort, alias IPv4Alias) error {
	if err := observeIPv4Alias(port, alias, false); err != nil {
		return errPreviousIPv4Unconfirmed
	}
	return nil
}

func observeIPv4Alias(port IPv4TrialPort, alias IPv4Alias, applied bool) error {
	present, err := ipv4AliasPresence(port, alias)
	if err != nil {
		return err
	}
	if present != applied {
		return ErrTrial
	}
	return nil
}

func ipv4AliasPresence(port IPv4TrialPort, alias IPv4Alias) (bool, error) {
	links, err := net.Interfaces()
	if err != nil {
		return false, err
	}
	var original, previousCount, addedCount int
	for _, link := range links {
		selected := uint32(link.Index) == port.IfIndex
		if selected && (port.MAC == [6]byte{} || !portMACMatches(link, port.MAC) ||
			link.Flags&(net.FlagUp|net.FlagRunning|net.FlagBroadcast|net.FlagLoopback|net.FlagPointToPoint) !=
				net.FlagUp|net.FlagRunning|net.FlagBroadcast) {
			return false, ErrTrial
		}
		addresses, err := link.Addrs()
		if err != nil {
			return false, err
		}
		for _, address := range addresses {
			ip, ok := address.(*net.IPNet)
			if !ok {
				return false, ErrTrial
			}
			local, ok := netip.AddrFromSlice(ip.IP)
			if !ok {
				return false, ErrTrial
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
				if !selected || bits != alias.Added.Bits() {
					return false, ErrTrial
				}
				addedCount++
			}
		}
	}
	if original != 1 || previousCount != 1 || addedCount > 1 {
		return false, ErrTrial
	}
	return addedCount == 1, nil
}

func portMACMatches(link net.Interface, expected [6]byte) bool {
	return len(link.HardwareAddr) == len(expected) && [6]byte(link.HardwareAddr) == expected
}

func (t Trial) observeIPv4Lease(port IPv4TrialPort, alias IPv4Alias) (uint16, error) {
	var remaining time.Duration
	if t.Phase() != TrialConfirmed {
		now, err := ReadTrialClock()
		if err != nil || now.BootID != t.doc.BootID || now.Elapsed < max(t.doc.Started, t.doc.Applied) || now.Elapsed >= t.doc.Deadline {
			return 0, ErrTrial
		}
		remaining = t.doc.Deadline - now.Elapsed
	}
	if err := observeIPv4Alias(port, alias, true); err != nil {
		return 0, err
	}
	lifetime, err := ipv4AliasLifetime(port.IfIndex, alias.Added)
	if err != nil {
		return 0, err
	}
	if t.Phase() == TrialConfirmed {
		if lifetime != permanentIPv4Lifetime {
			return 0, ErrTrial
		}
		return 0, nil
	}
	kernelRemaining := time.Duration(lifetime) * time.Second
	if lifetime == 0 || kernelRemaining > remaining+time.Second {
		// Netlink reports whole seconds while the journal uses an elapsed clock.
		return 0, ErrTrial
	}
	return uint16(min(remaining, kernelRemaining) / time.Second), nil
}

func ipv4AliasLifetime(index uint32, prefix netip.Prefix) (uint32, error) {
	// Use a read-only address dump for the same prefix observed by net.Interface.
	// Its ordinary address list omits the lease and route-creation flags.
	data, err := syscall.NetlinkRIB(unix.RTM_GETADDR, unix.AF_INET)
	if err != nil {
		return 0, err
	}
	messages, err := syscall.ParseNetlinkMessage(data)
	if err != nil {
		return 0, err
	}
	var lifetime uint32
	var found bool
	for _, message := range messages {
		if message.Header.Flags&unix.NLM_F_DUMP_INTR != 0 {
			return 0, ErrTrial
		}
		if message.Header.Type != unix.RTM_NEWADDR {
			continue
		}
		addr := message.Data
		if len(addr) < unix.SizeofIfAddrmsg {
			return 0, ErrTrial
		}
		if addr[0] != unix.AF_INET || int(addr[1]) != prefix.Bits() || binary.NativeEndian.Uint32(addr[4:8]) != index {
			continue
		}
		attrs, err := syscall.ParseNetlinkRouteAttr(&message)
		if err != nil {
			return 0, err
		}
		var local, endpoint, cache, flags []byte
		for _, attr := range attrs {
			switch attr.Attr.Type {
			case unix.IFA_LOCAL:
				if local != nil || len(attr.Value) != 4 {
					return 0, ErrTrial
				}
				local = attr.Value
			case unix.IFA_ADDRESS:
				if endpoint != nil || len(attr.Value) != 4 {
					return 0, ErrTrial
				}
				endpoint = attr.Value
			case unix.IFA_FLAGS:
				if flags != nil || len(attr.Value) != 4 {
					return 0, ErrTrial
				}
				flags = attr.Value
			case unix.IFA_CACHEINFO:
				if cache != nil || len(attr.Value) != 16 {
					return 0, ErrTrial
				}
				cache = attr.Value
			}
		}
		address, ok := netip.AddrFromSlice(local)
		if !ok || address != prefix.Addr() {
			continue
		}
		const aliasFlags = unix.IFA_F_SECONDARY | unix.IFA_F_NOPREFIXROUTE
		peer, _ := netip.AddrFromSlice(endpoint)
		if found || cache == nil || flags == nil || peer != address || addr[3] != unix.RT_SCOPE_UNIVERSE ||
			binary.NativeEndian.Uint32(flags)&aliasFlags != aliasFlags {
			return 0, ErrTrial
		}
		lifetime = binary.NativeEndian.Uint32(cache[4:8])
		if binary.NativeEndian.Uint32(cache[:4]) != lifetime {
			return 0, ErrTrial
		}
		found = true
	}
	if !found {
		return 0, ErrTrial
	}
	return lifetime, nil
}

func updateIPv4Alias(trial Trial, index uint32, prefix netip.Prefix, create bool) error {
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
	requestFlags, lifetime := uint16(unix.NLM_F_REPLACE), permanentIPv4Lifetime
	if create {
		requestFlags = unix.NLM_F_CREATE | unix.NLM_F_EXCL
	}
	if trial.Phase() == TrialPending {
		now, err := ReadTrialClock()
		if err != nil || now.BootID != trial.doc.BootID || now.Elapsed < trial.doc.Started {
			return ErrTrial
		}
		seconds := (trial.doc.Deadline - now.Elapsed) / time.Second
		if seconds < 1 || seconds > maxIPv4TrialLease/time.Second {
			return ErrTrial
		}
		lifetime = uint32(seconds)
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
