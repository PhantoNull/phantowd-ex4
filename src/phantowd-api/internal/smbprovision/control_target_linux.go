// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package smbprovision

import (
	"io"
	"os"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

// ControlTarget binds the local Samba message destination to the original
// owner of the rendezvous lock and the socket under the admitted root.
type ControlTarget struct {
	pid        int
	generation uint64
	lock       [2]uint64
	socket     [2]uint64
}

func (t ControlTarget) Destination() string {
	return strconv.Itoa(t.pid) + "/" + strconv.FormatUint(t.generation, 10)
}

func (t ControlTarget) AcceptsPingReply(reply string) bool {
	return t.pid > 1 && reply == "PONG from pid "+strconv.Itoa(t.pid)+"\n"
}

func ReadControlTarget(root *os.File, pid int) (ControlTarget, error) {
	if root == nil || pid <= 1 || uint64(pid) > 2147483647 {
		return ControlTarget{}, ErrInvalid
	}
	name := strconv.Itoa(pid)
	lock, lockStat, err := openControlObject(root, "state/lock/msg.lock/"+name, unix.O_RDONLY|unix.O_NONBLOCK, unix.S_IFREG)
	if err != nil {
		return ControlTarget{}, err
	}
	defer lock.Close()
	if lockStat.Size < 2 || lockStat.Size > 21 || lockStat.Mode&0022 != 0 {
		return ControlTarget{}, ErrObservation
	}
	raw, err := io.ReadAll(io.LimitReader(lock, 22))
	if err != nil || len(raw) != int(lockStat.Size) {
		return ControlTarget{}, ErrObservation
	}
	generation := canonicalSessionNumber(strings.TrimSuffix(string(raw), "\n"), 64)
	if raw[len(raw)-1] != '\n' || generation == 0 || generation == ^uint64(0) {
		return ControlTarget{}, ErrObservation
	}
	query := unix.Flock_t{Type: unix.F_WRLCK, Whence: io.SeekStart}
	if err := unix.FcntlFlock(lock.Fd(), unix.F_GETLK, &query); err != nil ||
		query.Type != unix.F_WRLCK || int(query.Pid) != pid || query.Start != 0 || query.Len != 0 {
		return ControlTarget{}, ErrObservation
	}
	socket, socketStat, err := openControlObject(root, "state/private/msg.sock/"+name, unix.O_PATH, unix.S_IFSOCK)
	if err != nil {
		return ControlTarget{}, err
	}
	if err := socket.Close(); err != nil {
		return ControlTarget{}, ErrObservation
	}
	return ControlTarget{pid: pid, generation: generation,
		lock:   [2]uint64{uint64(lockStat.Dev), lockStat.Ino},
		socket: [2]uint64{uint64(socketStat.Dev), socketStat.Ino}}, nil
}

// VerifyControlDestination admits only an exact, generation-qualified target
// from the actual message directories supplied to the isolated worker.
func VerifyControlDestination(root *os.File, expected string) error {
	pid, _, qualified := strings.Cut(expected, "/")
	if !qualified || len(expected) > 31 {
		return ErrInvalid
	}
	target, err := ReadControlTarget(root, int(canonicalSessionNumber(pid, 31)))
	if err != nil || target.Destination() != expected {
		return ErrObservation
	}
	return nil
}

func openControlObject(root *os.File, path string, flags, kind uint32) (*os.File, unix.Stat_t, error) {
	var stat unix.Stat_t
	fd, err := unix.Openat2(int(root.Fd()), path, &unix.OpenHow{
		Flags:   uint64(flags | unix.O_CLOEXEC),
		Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_MAGICLINKS | unix.RESOLVE_NO_SYMLINKS,
	})
	if err != nil {
		return nil, stat, ErrObservation
	}
	file := os.NewFile(uintptr(fd), "owned-samba-control-object")
	if unix.Fstat(fd, &stat) != nil || stat.Mode&unix.S_IFMT != kind || stat.Uid != 0 || stat.Gid != 0 || stat.Nlink != 1 {
		file.Close()
		return nil, stat, ErrObservation
	}
	return file, stat, nil
}
