// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package main

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"runtime"
	"syscall"

	"golang.org/x/sys/unix"
)

const (
	rc0PortMapperProgram = 100000
	rc0PortMapperPort    = 111
	rc0PortMapperGetPort = 3
	rc0NSMProgram        = 100024
	rc0NSMVersion        = 1
	rc0NSMNotify         = 6
)

func (b rc0NFSRecoveryBackend) send(ctx context.Context, peer netip.Addr, counter uint32) error {
	if !b.admits(peer) {
		return errRC0Review
	}
	var mapping []byte
	for _, word := range []uint32{rc0NSMProgram, rc0NSMVersion, unix.IPPROTO_UDP, 0} {
		mapping = binary.BigEndian.AppendUint32(mapping, word)
	}
	port, err := b.exchange(ctx, netip.AddrPortFrom(peer, rc0PortMapperPort),
		rc0PortMapperProgram, 2, rc0PortMapperGetPort, mapping, true)
	if err != nil {
		return err
	}
	if port < 1024 || port > 65535 {
		return errRC0Review
	}
	if err := b.check(); err != nil {
		return err
	}
	name := []byte(b.hostname)
	argument := binary.BigEndian.AppendUint32(nil, uint32(len(name)))
	argument = append(argument, name...)
	argument = append(argument, make([]byte, (4-len(name)%4)%4)...)
	argument = binary.BigEndian.AppendUint32(argument, counter)
	_, err = b.exchange(ctx, netip.AddrPortFrom(peer, uint16(port)), rc0NSMProgram, rc0NSMVersion, rc0NSMNotify, argument, false)
	return err
}

func (b rc0NFSRecoveryBackend) exchange(ctx context.Context, remote netip.AddrPort,
	program, version, procedure uint32, argument []byte, returnsPort bool) (uint32, error) {
	deadline, timed := ctx.Deadline()
	if !timed || ctx.Err() != nil {
		return 0, errRC0Review
	}
	socket, err := b.dial(ctx, remote)
	if err != nil {
		return 0, err
	}
	defer socket.Close()
	stop := context.AfterFunc(ctx, func() { _ = socket.Close() })
	defer stop()
	if err := socket.SetDeadline(deadline); err != nil {
		return 0, err
	}
	var random [4]byte
	if _, err := rand.Read(random[:]); err != nil {
		return 0, err
	}
	xid := binary.BigEndian.Uint32(random[:])
	var request []byte
	for _, word := range []uint32{xid, 0, 2, program, version, procedure, 0, 0, 0, 0} {
		request = binary.BigEndian.AppendUint32(request, word)
	}
	request = append(request, argument...)
	if n, err := socket.Write(request); err != nil || n != len(request) {
		return 0, errors.Join(errRC0Review, err)
	}

	var reply [28]byte
	for i := 0; i < 4; i++ {
		n, _, flags, _, err := socket.ReadMsgUDP(reply[:], nil)
		if err != nil {
			return 0, err
		}
		if n < 4 || binary.BigEndian.Uint32(reply[:4]) != xid {
			continue
		}
		if flags&unix.MSG_TRUNC != 0 || ctx.Err() != nil {
			return 0, errRC0Review
		}
		return decodeRC0NFSRecoveryReply(reply[:n], returnsPort)
	}
	return 0, errRC0Review
}

// The connected socket filters replies by peer address and port. The
// kernel also enforces the chosen interface and delivery without a gateway.
func (b rc0NFSRecoveryBackend) dial(ctx context.Context, remote netip.AddrPort) (*net.UDPConn, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if err := checkRC0NFSRecoveryNamespace(); err != nil {
		return nil, err
	}
	dialer := net.Dialer{
		Control: func(_, _ string, raw syscall.RawConn) error {
			var setErr error
			err := raw.Control(func(fd uintptr) {
				if setErr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_BINDTOIFINDEX, b.endpoint.IngressIndex); setErr == nil {
					setErr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_DONTROUTE, 1)
				}
			})
			return errors.Join(err, setErr)
		},
	}
	var random [2]byte
	if _, err := rand.Read(random[:]); err != nil {
		return nil, err
	}
	const low, count = 600, 424
	start := int(binary.BigEndian.Uint16(random[:])) % count
	for offset := 0; offset < 8; offset++ {
		dialer.LocalAddr = net.UDPAddrFromAddrPort(netip.AddrPortFrom(b.endpoint.Address, uint16(low+(start+offset)%count)))
		conn, err := dialer.DialContext(ctx, "udp4", remote.String())
		if err == nil {
			return conn.(*net.UDPConn), nil
		}
		if !errors.Is(err, unix.EADDRINUSE) {
			return nil, err
		}
	}
	return nil, errRC0Review
}

// An accepted AUTH_NONE reply has exactly six words before its result.
// PMAP GETPORT returns one uint32; NSM NOTIFY returns void.
func decodeRC0NFSRecoveryReply(reply []byte, returnsPort bool) (uint32, error) {
	size := 24
	if returnsPort {
		size += 4
	}
	if len(reply) != size || binary.BigEndian.Uint32(reply[4:8]) != 1 {
		return 0, errRC0Review
	}
	for offset := 8; offset < 24; offset += 4 {
		if binary.BigEndian.Uint32(reply[offset:offset+4]) != 0 {
			return 0, errRC0Review
		}
	}
	if returnsPort {
		return binary.BigEndian.Uint32(reply[24:28]), nil
	}
	return 0, nil
}
