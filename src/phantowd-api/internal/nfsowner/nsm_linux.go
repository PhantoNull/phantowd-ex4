// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package nfsowner

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/processowner"
	"golang.org/x/sys/unix"
)

const monitorPIDName = "rpc.statd.pid"

// LinuxMonitorGrants is supplied by the admitted platform state owner. That
// owner retains CheckState and its directory authorities through RPC.Close.
type LinuxMonitorGrants struct {
	Executable, Directory *os.File
	Identity              uint32
	CheckState            func(context.Context) error
}

type nsmMonitor struct {
	state      *runtimeState
	pid        *os.File
	process    *processowner.PinnedSet
	identity   uint32
	checkState func(context.Context) error
	attempted  bool
}

func newNSMMonitor(state *runtimeState, grants LinuxMonitorGrants, ready processowner.ReadinessProbe) (*nsmMonitor, error) {
	if state == nil || grants.Identity == 0 || grants.Identity > 60000 || grants.CheckState == nil {
		return nil, ErrInvalid
	}
	member := processowner.MemberSpec{Name: "statd", Process: processowner.Spec{
		Executable: "/usr/sbin/rpc.statd",
		Args:       []string{"-F", "-L", "-P", "/proc/self/fd/4", "-p", strconv.Itoa(statdPort)},
		Ready:      ready, ReadyTimeout: 3 * time.Second, ProbeInterval: 50 * time.Millisecond, StopTimeout: time.Second,
	}}
	set, err := processowner.NewPinnedDirectoryProcess(member, grants.Executable, grants.Directory)
	if err != nil {
		return nil, err
	}
	return &nsmMonitor{state: state, process: set, identity: grants.Identity, checkState: grants.CheckState}, nil
}

func (m *nsmMonitor) checkAbsent() error {
	if err := m.state.checkRun(); err != nil {
		return err
	}
	var st unix.Stat_t
	if err := unix.Fstatat(int(m.state.run.Fd()), monitorPIDName, &st, unix.AT_SYMLINK_NOFOLLOW); !errors.Is(err, unix.ENOENT) {
		return errors.Join(ErrState, err)
	}
	return nil
}

func (m *nsmMonitor) pinPID(pid int) error {
	if err := m.state.checkRun(); err != nil {
		return err
	}
	fd, err := unix.Openat2(int(m.state.run.Fd()), monitorPIDName, &unix.OpenHow{
		Flags:   unix.O_RDONLY | unix.O_NONBLOCK | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_XDEV | unix.RESOLVE_NO_SYMLINKS,
	})
	if err != nil {
		return err
	}
	m.pid = os.NewFile(uintptr(fd), "original-statd-pid")
	if err := m.checkPIDFile(int64(len(strconv.Itoa(pid)) + 1)); err != nil {
		return err
	}
	var data [32]byte
	count, err := m.pid.ReadAt(data[:], 0)
	if !errors.Is(err, io.EOF) || string(data[:count]) != strconv.Itoa(pid)+"\n" {
		return ErrState
	}
	return nil
}

func (m *nsmMonitor) checkPIDFile(size int64) error {
	if m.pid == nil {
		return ErrState
	}
	if err := m.state.checkRun(); err != nil {
		return err
	}
	var held, name unix.Stat_t
	if unix.Fstat(int(m.pid.Fd()), &held) != nil ||
		unix.Fstatat(int(m.state.run.Fd()), monitorPIDName, &name, unix.AT_SYMLINK_NOFOLLOW) != nil ||
		held != name || held.Mode&unix.S_IFMT != unix.S_IFREG || held.Mode&07022 != 0 ||
		held.Uid != m.identity || held.Gid != m.identity || held.Nlink != 1 || held.Size != size {
		return ErrState
	}
	return nil
}

func (m *nsmMonitor) closePID() error {
	if m.pid == nil {
		return m.checkAbsent()
	}
	if err := m.checkPIDFile(0); err != nil {
		return err
	}
	if err := unix.Unlinkat(int(m.state.run.Fd()), monitorPIDName, 0); err != nil {
		return err
	}
	if err := m.pid.Close(); err != nil {
		return err
	}
	m.pid = nil
	return m.checkAbsent()
}

func readyMonitorPID(snapshot processowner.SetSnapshot) (int, error) {
	if snapshot.State != processowner.StateReady || len(snapshot.Members) != 1 || snapshot.Members[0].Process.PID <= 0 {
		return 0, ErrState
	}
	return snapshot.Members[0].Process.PID, nil
}

func (m *nsmMonitor) verify(ctx context.Context, complete bool) error {
	if err := m.checkState(ctx); err != nil {
		return err
	}
	original, err := m.process.Observe(ctx)
	if err != nil {
		return err
	}
	pid, err := readyMonitorPID(original)
	if err != nil {
		return err
	}
	if err := m.checkPIDFile(int64(len(strconv.Itoa(pid)) + 1)); err != nil {
		return err
	}
	if complete {
		if err := verifyNSMCredentials(pid, m.identity); err != nil {
			return err
		}
		if err := checkMonitorTransport(ctx, pid); err != nil {
			return err
		}
	}
	current, err := m.process.Observe(ctx)
	currentPID, check := readyMonitorPID(current)
	if err != nil || check != nil || currentPID != pid || current.Generation != original.Generation {
		return errors.Join(ErrState, err, check)
	}
	return m.checkState(ctx)
}

func verifyNSMCredentials(pid int, identity uint32) (result error) {
	status, err := os.Open("/proc/" + strconv.Itoa(pid) + "/status")
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, status.Close()) }()
	return checkNSMCredentials(status, identity)
}

func checkNSMCredentials(status io.Reader, identity uint32) error {
	id := strconv.FormatUint(uint64(identity), 10)
	allIDs := strings.Join([]string{id, id, id, id}, " ")
	caps := fmt.Sprintf("%016x", 1<<unix.CAP_NET_BIND_SERVICE)
	expected := map[string]string{
		"Uid:": allIDs, "Gid:": allIDs, "Groups:": "",
		"CapEff:": caps, "CapPrm:": caps, "CapBnd:": "0000000000000000",
		"CapInh:": "0000000000000000", "CapAmb:": "0000000000000000",
	}
	scanner := bufio.NewScanner(io.LimitReader(status, 16<<10))
	seen := make(map[string]bool, len(expected))
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) == 0 {
			continue
		}
		if want, ok := expected[fields[0]]; ok {
			if seen[fields[0]] || strings.Join(fields[1:], " ") != want {
				return ErrState
			}
			seen[fields[0]] = true
		}
	}
	if err := scanner.Err(); err != nil || len(seen) != len(expected) {
		return errors.Join(ErrState, err)
	}
	return nil
}
