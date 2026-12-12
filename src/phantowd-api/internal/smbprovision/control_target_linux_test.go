// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package smbprovision

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"

	"golang.org/x/sys/unix"
)

func TestControlTargetRequiresOriginalKernelLock(t *testing.T) {
	const rootEnv = "PHANTOWD_TEST_CONTROL_TARGET_ROOT"
	if root := os.Getenv(rootEnv); root != "" {
		pid := strconv.Itoa(os.Getpid())
		lock, err := os.OpenFile(filepath.Join(root, "state/lock/msg.lock", pid), os.O_CREATE|os.O_RDWR, 0600)
		if err != nil {
			t.Fatal(err)
		}
		defer lock.Close()
		if _, err := lock.WriteString("71\n"); err != nil {
			t.Fatal(err)
		}
		region := unix.Flock_t{Type: unix.F_WRLCK, Whence: io.SeekStart}
		if err := unix.FcntlFlock(lock.Fd(), unix.F_SETLK, &region); err != nil {
			t.Fatal(err)
		}
		address := &net.UnixAddr{Name: filepath.Join(root, "state/private/msg.sock", pid), Net: "unixgram"}
		socket, err := net.ListenUnixgram("unixgram", address)
		if err != nil {
			t.Fatal(err)
		}
		defer socket.Close()
		fmt.Println("ready")
		if _, err := io.Copy(io.Discard, os.Stdin); err != nil {
			t.Fatal(err)
		}
		return
	}
	if os.Geteuid() != 0 {
		t.Skip("requires root ownership in the disposable test namespace")
	}
	path, err := os.MkdirTemp("", "smb-control.")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(path) })
	for _, directory := range []string{"state/lock/msg.lock", "state/private/msg.sock"} {
		if err := os.MkdirAll(filepath.Join(path, directory), 0700); err != nil {
			t.Fatal(err)
		}
	}
	root, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	child := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestControlTargetRequiresOriginalKernelLock$")
	child.Env = append(os.Environ(), rootEnv+"="+path)
	input, err := child.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	output, err := child.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	child.Stderr = os.Stderr
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if child.ProcessState == nil {
			_ = input.Close()
			_ = child.Wait()
		}
	}()
	if line, err := bufio.NewReader(output).ReadString('\n'); err != nil || line != "ready\n" {
		t.Fatalf("fixture lock process failed: %q, %v", line, err)
	}
	pid := child.Process.Pid
	target, err := ReadControlTarget(root, pid)
	expected := strconv.Itoa(pid) + "/71"
	if err != nil || target.Destination() != expected || VerifyControlDestination(root, expected) != nil ||
		!target.AcceptsPingReply("PONG from pid "+strconv.Itoa(pid)+"\n") {
		t.Fatalf("expected a qualified control target: %v", err)
	}
	if err := VerifyControlDestination(root, strconv.Itoa(pid)+"/72"); !errors.Is(err, ErrObservation) {
		t.Fatalf("unexpected result for a stale generation: %v", err)
	}
	if err := input.Close(); err != nil {
		t.Fatal(err)
	}
	if err := child.Wait(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(filepath.Join(path, "state/lock/msg.lock", strconv.Itoa(pid))); err != nil {
		t.Fatal("fixture did not retain the old lockfile", err)
	}
	if _, err := ReadControlTarget(root, pid); !errors.Is(err, ErrObservation) {
		t.Fatalf("accepted surviving paths without the kernel lock: %v", err)
	}
}
