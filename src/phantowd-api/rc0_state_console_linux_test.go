// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/PhantoNull/phantowd-ex4/phantowd-api/passwordhash"
	"golang.org/x/sys/unix"
)

const consoleTestEnv = "PHANTOWD_TEST_RC0_ADMIN_CONSOLE"
const consoleFixturePassword = "  virtual \"test\" café  "

func TestRC0ConsoleAdministrator(t *testing.T) {
	tests := []struct {
		name         string
		password     string
		confirmation string
	}{
		{name: "accepted", password: consoleFixturePassword, confirmation: consoleFixturePassword},
		{name: "mismatch", password: consoleFixturePassword, confirmation: "a different test password"},
		{name: "oversized", password: strings.Repeat("x", passwordhash.MaxPasswordLength+1)},
		{name: "interrupted"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			master, slave := openRC0ConsoleTestPair(t)
			before, err := unix.IoctlGetTermios(int(slave.Fd()), unix.TCGETS)
			if err != nil || before.Lflag&unix.ECHO == 0 {
				t.Fatal("test terminal echo unavailable", err)
			}
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestRC0ConsoleAdministratorChild$")
			cmd.Env = append(os.Environ(), consoleTestEnv+"="+test.name)
			cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true}
			cmd.Stdin, cmd.Stdout, cmd.Stderr = slave, slave, slave
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if cmd.ProcessState == nil {
					_ = cmd.Process.Kill()
					_ = cmd.Wait()
				}
			})
			if err := master.SetReadDeadline(time.Now().Add(4 * time.Second)); err != nil {
				t.Fatal(err)
			}
			reader := bufio.NewReader(master)
			var transcript bytes.Buffer
			waitFor := func(prompt string) {
				t.Helper()
				suffix := []byte(prompt)
				for !bytes.HasSuffix(transcript.Bytes(), suffix) {
					b, err := reader.ReadByte()
					if err != nil {
						t.Fatalf("waiting for %q: %v", prompt, err)
					}
					transcript.WriteByte(b)
				}
			}
			send := func(input string) {
				t.Helper()
				if _, err := master.WriteString(input + "\n"); err != nil {
					t.Fatal(err)
				}
			}
			waitFor("Administrator username: ")
			hidden, err := unix.IoctlGetTermios(int(slave.Fd()), unix.TCGETS)
			if err != nil || hidden.Lflag&(unix.ECHO|unix.ECHONL) != 0 {
				t.Fatal("administrator terminal is echoing", err)
			}
			send("console-admin")
			waitFor("Administrator password: ")
			if test.name == "interrupted" {
				if err := cmd.Process.Signal(os.Interrupt); err != nil {
					t.Fatal(err)
				}
			} else {
				send(test.password)
				if test.confirmation != "" {
					waitFor("Repeat administrator password: ")
					send(test.confirmation)
				}
			}
			waitFor("console input checked")
			if err := cmd.Wait(); err != nil {
				t.Fatal(err)
			}
			for _, secret := range []string{test.password, test.confirmation} {
				if secret != "" && strings.Contains(transcript.String(), secret) {
					t.Fatal("terminal echoed administrator credentials")
				}
			}
			after, err := unix.IoctlGetTermios(int(slave.Fd()), unix.TCGETS)
			if err != nil || *after != *before {
				t.Fatal("terminal settings were not restored", err)
			}
		})
	}

	t.Run("no controlling console", func(t *testing.T) {
		cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestRC0ConsoleAdministratorChild$")
		cmd.Env = append(os.Environ(), consoleTestEnv+"=unavailable")
		cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
		if output, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("absent console check failed: %v: %s", err, output)
		}
	})
}

func openRC0ConsoleTestPair(t *testing.T) (*os.File, *os.File) {
	t.Helper()
	fd, err := unix.Open("/dev/ptmx", unix.O_RDWR|unix.O_NONBLOCK|unix.O_CLOEXEC|unix.O_NOCTTY, 0)
	if err != nil {
		t.Fatal(err)
	}
	master := os.NewFile(uintptr(fd), "rc0-test-console-master")
	t.Cleanup(func() { _ = master.Close() })
	if err := unix.IoctlSetPointerInt(fd, unix.TIOCSPTLCK, 0); err != nil {
		t.Fatal(err)
	}
	n, err := unix.IoctlGetInt(fd, unix.TIOCGPTN)
	if err != nil {
		t.Fatal(err)
	}
	slave, err := os.OpenFile(fmt.Sprintf("/dev/pts/%d", n), os.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = slave.Close() })
	return master, slave
}

func TestRC0ConsoleAdministratorChild(t *testing.T) {
	scenario := os.Getenv(consoleTestEnv)
	if scenario == "" {
		t.Skip("dedicated console subprocess")
	}
	ctx, stop := signal.NotifyContext(t.Context(), os.Interrupt)
	defer stop()
	credentials, err := readRC0ConsoleAdministrator(ctx)
	defer clear(credentials)
	if scenario == "accepted" {
		if err != nil {
			t.Fatal(err)
		}
		request, err := decodeAdministratorProvisioning(bytes.NewReader(credentials))
		if err != nil || request.Username != "console-admin" || request.Password != consoleFixturePassword {
			t.Fatal("console inputs did not reach the existing provisioning decoder")
		}
	} else {
		expected := errRC0ConsoleInput
		switch scenario {
		case "interrupted":
			expected = context.Canceled
		case "unavailable":
			expected = errRC0ConsoleUnavailable
		}
		if len(credentials) != 0 || !errors.Is(err, expected) {
			t.Fatalf("unexpected console input result: %v", err)
		}
	}
	fmt.Println("console input checked")
}
