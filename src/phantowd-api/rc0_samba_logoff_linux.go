// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package main

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"strconv"
	"time"

	"github.com/PhantoNull/phantowd-ex4/phantowd-api/shareconfig"
	"golang.org/x/sys/unix"
)

const rc0SambaLogoffRequest = 'L'

// The root operation covers the initial census, one delivery and two
// confirming censuses. All workers share this deadline.
const rc0SambaLogoffBudget = 12 * time.Second

var errRC0LogoffRefused = errors.New("Samba session logoff refused")
var errRC0LogoffReview = errors.New("Samba session logoff requires review")

func receiveRC0SambaLogoff(ctx context.Context, conn *net.UnixConn, control *rc0BootStopAuthority) {
	var header [9]byte
	if _, err := io.ReadFull(conn, header[:]); err != nil {
		return
	}
	revision := binary.BigEndian.Uint64(header[:8])
	length := int(header[8])
	if length == 0 || length > 64 {
		replyRC0SambaLogoff(conn, 'B')
		return
	}
	// The initiator half-closes after the exact request. Refuse trailing data
	// before inspecting live state or delivering any command.
	var name [65]byte
	n, err := io.ReadFull(conn, name[:length+1])
	if n != length || !errors.Is(err, io.ErrUnexpectedEOF) {
		return
	}
	id := string(name[:length])
	if revision == 0 || !shareconfig.ValidUserID(id) || !control.ready.Load() || control.stopping.Load() || control.logoffSamba == nil {
		replyRC0SambaLogoff(conn, 'B')
		return
	}
	run, cancel := context.WithTimeout(ctx, rc0SambaLogoffBudget)
	defer cancel()
	switch err := control.logoffSamba(run, revision, id); {
	case err == nil:
		replyRC0SambaLogoff(conn, 'L')
	case errors.Is(err, errRC0LogoffRefused):
		replyRC0SambaLogoff(conn, 'B')
	default:
		replyRC0SambaLogoff(conn, 'R')
	}
}

func replyRC0SambaLogoff(conn *net.UnixConn, status byte) {
	if conn.SetWriteDeadline(time.Now().Add(time.Second)) == nil {
		_, _ = conn.Write([]byte{status})
	}
}

func logoffRC0SambaAccount(ctx context.Context, id, revision string) error {
	if developmentBrowserEnrollment || os.Getuid() != 0 || os.Geteuid() != 0 ||
		!safeRC0RunDirectory() || !shareconfig.ValidUserID(id) {
		return errRC0LogoffRefused
	}
	expected, err := strconv.ParseUint(revision, 10, 64)
	var directory unix.Stat_t
	if err != nil || expected == 0 || strconv.FormatUint(expected, 10) != revision ||
		unix.Lstat(rc0BootControlDir, &directory) != nil ||
		directory.Mode != unix.S_IFDIR|0700 || directory.Uid != 0 {
		return errRC0LogoffRefused
	}
	ctx, cancel := context.WithTimeout(ctx, rc0SambaLogoffBudget+2*time.Second)
	defer cancel()
	dialer := net.Dialer{}
	socket, err := dialer.DialContext(ctx, "unix", rc0BootControlSocket)
	if err != nil {
		return errRC0LogoffRefused
	}
	defer socket.Close()
	conn := socket.(*net.UnixConn)
	deadline, _ := ctx.Deadline()
	if !rootRC0BootPeer(conn) || conn.SetDeadline(deadline) != nil {
		return errRC0LogoffRefused
	}
	packet := binary.BigEndian.AppendUint64([]byte{rc0SambaLogoffRequest}, expected)
	packet = append(append(packet, byte(len(id))), id...)
	if _, err := conn.Write(packet); err != nil {
		return errRC0LogoffReview
	}
	if err := conn.CloseWrite(); err != nil {
		return errRC0LogoffReview
	}
	var reply [1]byte
	if _, err := io.ReadFull(conn, reply[:]); err != nil {
		return errRC0LogoffReview
	}
	switch reply[0] {
	case 'L':
		return nil
	case 'B':
		return errRC0LogoffRefused
	default:
		return errRC0LogoffReview
	}
}
