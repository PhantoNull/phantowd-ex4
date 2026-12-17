// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"syscall"

	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/smbprovision"
	"github.com/PhantoNull/phantowd-ex4/phantowd-api/passwordhash"
	"golang.org/x/sys/unix"
)

func readRC0HiddenConsole(read func(int) ([]byte, error)) (input []byte, result error) {
	fd, err := unix.Open("/dev/tty", unix.O_RDWR|unix.O_NONBLOCK|unix.O_CLOEXEC|unix.O_NOCTTY, 0)
	if err != nil {
		return nil, errRC0ConsoleUnavailable
	}
	defer unix.Close(fd)
	foreground, err := unix.IoctlGetInt(fd, unix.TIOCGPGRP)
	if err != nil || foreground != syscall.Getpgrp() {
		return nil, errRC0ConsoleUnavailable
	}
	original, err := unix.IoctlGetTermios(fd, unix.TCGETS)
	if err != nil || original.Lflag&unix.ICANON == 0 {
		return nil, errRC0ConsoleUnavailable
	}
	hidden := *original
	hidden.Lflag &^= unix.ECHO | unix.ECHONL | unix.ECHOE | unix.ECHOK | unix.ECHOCTL | unix.ECHOPRT | unix.ECHOKE
	hidden.Cc[unix.VSUSP] = 0
	if err := unix.IoctlSetTermios(fd, unix.TCSETSF, &hidden); err != nil {
		return nil, errRC0ConsoleUnavailable
	}
	defer func() {
		if err := unix.IoctlSetTermios(fd, unix.TCSETSF, original); err != nil {
			clear(input)
			input = nil
			result = errors.Join(result, errRC0ConsoleUnavailable)
		}
	}()
	return read(fd)
}

func readRC0ConsoleAdministrator(ctx context.Context) ([]byte, error) {
	return readRC0HiddenConsole(func(fd int) ([]byte, error) {
		var password, confirmation [passwordhash.MaxPasswordLength + 2]byte
		defer clear(password[:])
		defer clear(confirmation[:])
		var usernameBuffer [34]byte
		username, err := readRC0ConsoleLine(ctx, fd, "Administrator username: ", usernameBuffer[:])
		if err != nil {
			return nil, err
		}
		if !validUsername(string(username)) {
			return nil, errRC0ConsoleInput
		}
		first, err := readRC0ConsoleLine(ctx, fd, "\nAdministrator password: ", password[:])
		if err != nil {
			return nil, err
		}
		second, err := readRC0ConsoleLine(ctx, fd, "\nRepeat administrator password: ", confirmation[:])
		if err != nil {
			return nil, err
		}
		if err := writeRC0ConsolePrompt(fd, "\n"); err != nil {
			return nil, err
		}
		if !bytes.Equal(first, second) || !validSetupPassword(string(first)) {
			return nil, errRC0ConsoleInput
		}
		return json.Marshal(setupRequest{Username: string(username), Password: string(first)})
	})
}

func readRC0ConsoleSambaPassword(ctx context.Context) ([]byte, error) {
	return readRC0HiddenConsole(func(fd int) ([]byte, error) {
		var password, confirmation [smbprovision.MaxPasswordBytes + 2]byte
		defer clear(password[:])
		defer clear(confirmation[:])
		first, err := readRC0ConsoleLine(ctx, fd, "New Samba password: ", password[:])
		if err != nil {
			return nil, err
		}
		if !smbprovision.ValidPassword(first) {
			return nil, errRC0ConsoleInput
		}
		second, err := readRC0ConsoleLine(ctx, fd, "\nRepeat Samba password: ", confirmation[:])
		if err != nil {
			return nil, err
		}
		if err := writeRC0ConsolePrompt(fd, "\n"); err != nil {
			return nil, err
		}
		if !bytes.Equal(first, second) {
			return nil, errRC0ConsoleInput
		}
		return bytes.Clone(first), nil
	})
}

func readRC0ConsoleLine(ctx context.Context, fd int, prompt string, buffer []byte) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := writeRC0ConsolePrompt(fd, prompt); err != nil {
		return nil, err
	}
	poll := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
	for ctx.Err() == nil {
		count, err := unix.Poll(poll, 100)
		if err == unix.EINTR || count == 0 && err == nil {
			continue
		}
		if err != nil || poll[0].Revents&(unix.POLLERR|unix.POLLHUP|unix.POLLNVAL) != 0 {
			return nil, errRC0ConsoleUnavailable
		}
		n, err := unix.Read(fd, buffer)
		if err == unix.EAGAIN || err == unix.EINTR {
			continue
		}
		if err != nil || n == 0 {
			return nil, errRC0ConsoleUnavailable
		}
		if n == len(buffer) || buffer[n-1] != '\n' {
			return nil, errRC0ConsoleInput
		}
		return buffer[:n-1], ctx.Err()
	}
	return nil, ctx.Err()
}

func writeRC0ConsolePrompt(fd int, prompt string) error {
	n, err := unix.Write(fd, []byte(prompt))
	if err == nil && n != len(prompt) {
		err = io.ErrShortWrite
	}
	return err
}
