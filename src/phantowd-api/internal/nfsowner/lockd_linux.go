// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package nfsowner

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
)

const lockdPort = 20049

func (f *nfsFirewall) checkLockdProfile(ctx context.Context) error {
	if f == nil || !f.rules.guardLockd {
		return nil
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if err := f.domain(ctx); err != nil {
		return err
	}
	for _, transport := range []string{"tcp", "udp"} {
		value, err := os.ReadFile("/proc/sys/fs/nfs/nlm_" + transport + "port")
		if err != nil || strings.TrimSpace(string(value)) != strconv.Itoa(lockdPort) {
			return fmt.Errorf("NFS lock manager %s port is not pinned: %w", transport, ErrState)
		}
	}
	return f.domain(ctx)
}

func (f *nfsFirewall) checkLockdRunning(ctx context.Context) error {
	if f == nil || !f.rules.guardLockd {
		return nil
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if err := f.domain(ctx); err != nil {
		return err
	}
	for _, table := range []struct {
		name        string
		addressSize int
		udp         bool
	}{
		{"tcp", 8, false}, {"tcp6", 32, false},
		{"udp", 8, true}, {"udp6", 32, true},
	} {
		file, err := os.Open("/proc/thread-self/net/" + table.name)
		if err != nil {
			return err
		}
		checked := scanLockdSocket(ctx, file, table.addressSize, table.udp)
		if err := errors.Join(checked, file.Close()); err != nil {
			return fmt.Errorf("check NFS lock manager %s socket: %w", table.name, err)
		}
	}
	return f.domain(ctx)
}

func scanLockdSocket(ctx context.Context, input io.Reader, addressSize int, udp bool) error {
	scan := bufio.NewScanner(input)
	scan.Buffer(make([]byte, 1024), 4096)
	if !scan.Scan() {
		return errors.Join(ErrState, scan.Err())
	}
	header := strings.Fields(scan.Text())
	if len(header) < 4 || header[0] != "sl" || header[1] != "local_address" || header[3] != "st" {
		return ErrState
	}
	port := fmt.Sprintf("%04X", lockdPort)
	found := false
	for row := 0; scan.Scan(); row++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		fields := strings.Fields(scan.Text())
		if row >= 8192 || len(fields) < 4 {
			return ErrState
		}
		if !udp && fields[3] != "0A" {
			continue
		}
		local, observedPort, ok := strings.Cut(fields[1], ":")
		if !ok {
			return ErrState
		}
		if observedPort != port {
			continue
		}
		if found || local != strings.Repeat("0", addressSize) || (udp && fields[3] != "07") {
			return ErrState
		}
		found = true
	}
	if !found {
		return errors.Join(ErrState, scan.Err())
	}
	return errors.Join(scan.Err(), ctx.Err())
}

// Verify that the retained binder registers NLM on the guarded port. The
// socket census alone does not establish which RPC program owns the port.
func (r *RPC) verifyLockdRegistration(ctx context.Context) error {
	if err := r.enter(); err != nil {
		return err
	}
	defer r.leave()
	if r.started == 0 || r.stopped || r.review {
		return ErrState
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if err := r.kernel.CheckDomain(ctx, r.address); err != nil {
		return err
	}
	command := exec.CommandContext(ctx, "/proc/self/fd/3", "-p", r.address.String())
	command.Args[0] = "/usr/bin/rpcinfo"
	command.Dir = "/"
	command.Env = []string{"LC_ALL=C"}
	command.ExtraFiles = []*os.File{r.probe}
	output := &exportOutput{limit: 64 << 10}
	command.Stdout = output
	if err := command.Run(); err != nil {
		return errors.Join(ErrState, ctx.Err(), err)
	}
	if err := checkLockdRegistration(bytes.NewReader(output.data.Bytes())); err != nil {
		return err
	}
	return r.kernel.CheckDomain(ctx, r.address)
}

func checkLockdRegistration(input io.Reader) error {
	scan := bufio.NewScanner(input)
	if !scan.Scan() || !strings.HasPrefix(strings.Join(strings.Fields(scan.Text()), " "), "program vers proto port") {
		return errors.Join(ErrState, scan.Err())
	}
	var tcp, udp bool
	wantPort := strconv.Itoa(lockdPort)
	for scan.Scan() {
		fields := strings.Fields(scan.Text())
		if len(fields) == 0 || fields[0] != "100021" {
			continue
		}
		if len(fields) < 4 || fields[3] != wantPort {
			return ErrState
		}
		switch fields[2] {
		case "tcp":
			tcp = true
		case "udp":
			udp = true
		default:
			return ErrState
		}
	}
	if !tcp || !udp {
		return errors.Join(ErrState, scan.Err())
	}
	return scan.Err()
}
