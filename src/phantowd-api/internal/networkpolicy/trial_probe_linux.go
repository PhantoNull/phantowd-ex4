// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package networkpolicy

import (
	"context"
	"encoding/binary"
	"errors"
	"math/rand/v2"
	"net"
	"net/netip"
	"time"

	"golang.org/x/sys/unix"
)

const arpSize = 28

// probeTrialAddress observes the RFC 5227 initial probing intervals on one
// already qualified Ethernet link. LAN allocation remains with the platform.
func probeTrialAddress(parent context.Context, port IPv4TrialPort, address netip.Addr) error {
	ctx, cancel := context.WithTimeout(parent, 8*time.Second)
	defer cancel()
	protocol := binary.NativeEndian.Uint16([]byte{0x08, 0x06})
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_DGRAM|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, int(protocol))
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	index := int(port.IfIndex)
	if err := unix.Bind(fd, &unix.SockaddrLinklayer{Protocol: protocol, Ifindex: index}); err != nil {
		return err
	}
	links, err := net.Interfaces()
	if err != nil {
		return err
	}
	localMACs := make(map[[6]byte]bool)
	for _, link := range links {
		if len(link.HardwareAddr) == 6 {
			localMACs[[6]byte(link.HardwareAddr)] = true
		}
	}
	if !localMACs[port.MAC] {
		return ErrTrial
	}
	target := address.As4()
	packet := arpProbe(port.MAC, target)
	destination := &unix.SockaddrLinklayer{
		Protocol: protocol, Ifindex: index, Halen: 6,
		Addr: [8]byte{255, 255, 255, 255, 255, 255},
	}
	randomDelay := func() time.Duration { return time.Duration(rand.Int64N(int64(time.Second))) }
	wait := randomDelay()
	for attempt := 0; attempt < 3; attempt++ {
		if err := listenForAddressConflict(ctx, fd, index, localMACs, target, wait); err != nil {
			return err
		}
		if err := unix.Sendto(fd, packet[:], 0, destination); err != nil {
			return err
		}
		wait = time.Second + randomDelay()
	}
	if err := listenForAddressConflict(ctx, fd, index, localMACs, target, 2*time.Second); err != nil {
		return err
	}
	stats, err := unix.GetsockoptTpacketStats(fd, unix.SOL_PACKET, unix.PACKET_STATISTICS)
	if err != nil {
		return err
	}
	if stats.Drops != 0 {
		return ErrTrial
	}
	return nil
}

func listenForAddressConflict(ctx context.Context, fd, index int, localMACs map[[6]byte]bool, target [4]byte, duration time.Duration) error {
	end := time.Now().Add(duration)
	poll := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
	var packet [64]byte
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		remaining := time.Until(end)
		ms := int((max(0, min(100*time.Millisecond, remaining)) + time.Millisecond - 1) / time.Millisecond)
		ready, err := unix.Poll(poll, ms)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return err
		}
		if ready == 0 {
			if remaining <= 0 {
				return nil
			}
			continue
		}
		if poll[0].Revents != unix.POLLIN {
			return ErrTrial
		}
		n, source, err := unix.Recvfrom(fd, packet[:], 0)
		if errors.Is(err, unix.EINTR) || errors.Is(err, unix.EAGAIN) {
			continue
		}
		if err != nil {
			return err
		}
		link, ok := source.(*unix.SockaddrLinklayer)
		if ok && link.Ifindex == index && link.Pkttype != unix.PACKET_OUTGOING &&
			arpConflicts(packet[:n], localMACs, target) {
			return ErrIPv4AddressConflict
		}
	}
}

func arpProbe(mac [6]byte, target [4]byte) [arpSize]byte {
	packet := [arpSize]byte{0, 1, 8, 0, 6, 4, 0, 1}
	copy(packet[8:14], mac[:])
	copy(packet[24:28], target[:])
	return packet
}

func arpConflicts(packet []byte, localMACs map[[6]byte]bool, target [4]byte) bool {
	if len(packet) < arpSize || [6]byte(packet[:6]) != [6]byte{0, 1, 8, 0, 6, 4} {
		return false
	}
	operation := binary.BigEndian.Uint16(packet[6:8])
	if operation != 1 && operation != 2 {
		return false
	}
	sender := [4]byte(packet[14:18])
	return sender == target || (operation == 1 && sender == [4]byte{} &&
		[4]byte(packet[24:28]) == target && !localMACs[[6]byte(packet[8:14])])
}
