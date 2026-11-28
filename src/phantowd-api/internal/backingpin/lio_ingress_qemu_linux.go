//go:build qemu && linux

// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package backingpin

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"time"

	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/mountowner"
)

const lioFixtureControl = "192.0.2.1:16511"
const lioFixturePortal = "192.0.2.1:3260"

func qemuLIONetworkServer() error {
	if err := mountowner.WithQEMUMountedSet("/srv/phantowd/volumes/qemu-only", func(set *mountowner.MountedVolumeSet) error {
		workspace, err := os.MkdirTemp("/srv/phantowd/volumes/qemu-plan", "lio-network-")
		if err != nil {
			return err
		}
		defer os.RemoveAll(workspace) // Synthetic fixture data after the target owner returns.
		return runQEMULIOTargetCase(set, workspace, "network")
	}); err != nil {
		return err
	}
	fmt.Println("PHANTOWD_LIO_NETWORK_SERVER portal=verified busy_transport=observed fence=verified data=verified teardown=verified")
	return nil
}

func qemuLIONetworkExchange(ctx context.Context, ingress *lioIngress) error {
	addr, err := net.ResolveTCPAddr("tcp4", lioFixtureControl)
	if err != nil {
		return err
	}
	listener, err := net.ListenTCP("tcp4", addr)
	if err != nil {
		return err
	}
	defer listener.Close()
	deadline, _ := ctx.Deadline()
	if err := listener.SetDeadline(deadline); err != nil {
		return err
	}
	control, err := listener.AcceptTCP()
	if err != nil {
		return err
	}
	defer control.Close()
	if control.RemoteAddr().(*net.TCPAddr).IP.String() != "192.0.2.2" ||
		control.SetDeadline(deadline) != nil || !readLIOFixtureSignal(control, 'A') {
		return ErrReview
	}
	if ingress.beginDrain(ctx) != nil || !errors.Is(ingress.expectTransport(ctx, ingress.listener, true), ErrBusy) {
		return ErrReview
	}
	if _, err := control.Write([]byte{'F'}); err != nil || !readLIOFixtureSignal(control, 'D') {
		return ErrReview
	}
	for attempt := 0; attempt < 30; attempt++ {
		err := ingress.expectTransport(ctx, ingress.listener, true)
		if !errors.Is(err, ErrBusy) {
			return err
		}
		time.Sleep(100 * time.Millisecond)
	}
	return ErrReview
}

func qemuLIONetworkClient() error {
	ctx, cancel := context.WithTimeout(context.Background(), 75*time.Second)
	defer cancel()
	var control net.Conn
	for ctx.Err() == nil {
		dialer := net.Dialer{Timeout: 500 * time.Millisecond}
		conn, err := dialer.DialContext(ctx, "tcp4", lioFixtureControl)
		if err == nil {
			control = conn
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if control == nil {
		return ErrUnavailable
	}
	defer control.Close()
	deadline, _ := ctx.Deadline()
	if control.SetDeadline(deadline) != nil || !qemuLIOConnectionDropped(ctx, "192.0.2.3") {
		return ErrReview
	}
	cmd := exec.CommandContext(ctx, "/usr/libexec/phantowd-iscsi-fixture-client", "network-owned-hold")
	cmd.Env, cmd.Dir = []string{"PATH=/usr/bin:/bin"}, "/run/phantowd-lio"
	in, err := cmd.StdinPipe()
	if err != nil {
		return err
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		_ = in.Close()
		return err
	}
	defer in.Close()
	defer out.Close()
	cmd.Stderr = os.Stderr // The fixed fixture emits redacted phase labels only.
	if err := cmd.Start(); err != nil {
		return err
	}
	defer func() {
		if cmd.ProcessState == nil {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}
	}()
	lines := bufio.NewScanner(io.LimitReader(out, 1024))
	if !lines.Scan() || lines.Text() != "PHANTOWD_LIO_HELD_READY" {
		return ErrReview
	}
	if _, err := control.Write([]byte{'A'}); err != nil || !readLIOFixtureSignal(control, 'F') ||
		!qemuLIOConnectionDropped(ctx, "192.0.2.2") {
		return ErrReview
	}
	if _, err := io.WriteString(in, "C\n"); err != nil || !lines.Scan() || lines.Text() != "PHANTOWD_LIO_HELD_IO_READY" {
		return ErrReview
	}
	if _, err := io.WriteString(in, "L\n"); err != nil || !lines.Scan() || lines.Text() != "PHANTOWD_LIO_CLIENT_READY case=network-owned-hold" ||
		lines.Scan() || lines.Err() != nil || cmd.Wait() != nil {
		return ErrReview
	}
	if _, err := control.Write([]byte{'D'}); err != nil {
		return err
	}
	fmt.Println("PHANTOWD_LIO_NETWORK_CLIENT unlisted=dropped chap=verified new_fenced=dropped original_io=verified logout=verified")
	return nil
}

func readLIOFixtureSignal(conn net.Conn, want byte) bool {
	var actual [1]byte
	_, err := io.ReadFull(conn, actual[:])
	return err == nil && actual[0] == want
}

func qemuLIOConnectionDropped(ctx context.Context, address string) bool {
	dialer := net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP(address)}, Timeout: 350 * time.Millisecond}
	conn, err := dialer.DialContext(ctx, "tcp4", lioFixturePortal)
	if err == nil {
		_ = conn.Close()
		return false
	}
	var networkError net.Error
	return ctx.Err() == nil && errors.As(err, &networkError) && networkError.Timeout()
}
