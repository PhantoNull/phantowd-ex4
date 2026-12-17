// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

//go:build linux && qemu

package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

func runInitialStateConsole(cmd *exec.Cmd, admin []byte) error {
	var input struct{ Username, Password string }
	if err := json.Unmarshal(admin, &input); err != nil {
		return errors.New("invalid console fixture input")
	}
	return runFixtureSecretConsole(cmd, []consoleExchange{
		{"Administrator username: ", input.Username},
		{"Administrator password: ", input.Password},
		{"Repeat administrator password: ", input.Password},
	}, input.Password)
}

type consoleExchange struct {
	prompt string
	line   string
}

func runFixtureSecretConsole(cmd *exec.Cmd, exchanges []consoleExchange, secrets ...string) error {
	fd, err := unix.Open("/dev/ptmx", unix.O_RDWR|unix.O_NONBLOCK|unix.O_CLOEXEC|unix.O_NOCTTY, 0)
	if err != nil {
		return err
	}
	master := os.NewFile(uintptr(fd), "console master")
	defer master.Close()
	if err := unix.IoctlSetPointerInt(fd, unix.TIOCSPTLCK, 0); err != nil {
		return err
	}
	index, err := unix.IoctlGetInt(fd, unix.TIOCGPTN)
	if err != nil {
		return err
	}
	slave, err := os.OpenFile(fmt.Sprintf("/dev/pts/%d", index), os.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		return err
	}
	defer slave.Close()
	before, err := unix.IoctlGetTermios(int(slave.Fd()), unix.TCGETS)
	if err != nil || before.Lflag&unix.ECHO == 0 {
		return errors.New("cannot establish the guest console settings")
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true}
	cmd.Stdin, cmd.Stdout = slave, slave
	if cmd.Stderr == nil {
		cmd.Stderr = slave
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	defer func() {
		if cmd.ProcessState == nil {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}
	}()
	deadline := time.Now().Add(10 * time.Second)
	if err := errors.Join(master.SetReadDeadline(deadline), master.SetWriteDeadline(deadline)); err != nil {
		return err
	}
	reader := bufio.NewReader(master)
	var transcript bytes.Buffer
	for _, exchange := range exchanges {
		suffix := []byte(exchange.prompt)
		for !bytes.HasSuffix(transcript.Bytes(), suffix) {
			b, err := reader.ReadByte()
			if err != nil || transcript.Len() >= 2048 {
				clear(transcript.Bytes())
				return fmt.Errorf("guest console did not prompt for %q", exchange.prompt)
			}
			transcript.WriteByte(b)
		}
		masked, err := unix.IoctlGetTermios(int(slave.Fd()), unix.TCGETS)
		if err != nil || masked.Lflag&(unix.ECHO|unix.ECHONL) != 0 {
			clear(transcript.Bytes())
			return errors.New("guest console input was not masked")
		}
		for _, secret := range secrets {
			if bytes.Contains(transcript.Bytes(), []byte(secret)) {
				clear(transcript.Bytes())
				return errors.New("guest console input was not masked")
			}
		}
		clear(transcript.Bytes())
		transcript.Reset()
		if _, err := master.WriteString(exchange.line + "\n"); err != nil {
			return err
		}
	}
	waitErr := cmd.Wait()
	after, err := unix.IoctlGetTermios(int(slave.Fd()), unix.TCGETS)
	if err != nil || *after != *before {
		return errors.New("guest console settings were not restored")
	}
	return waitErr
}
