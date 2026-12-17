// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"syscall"

	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/naspolicyrpc"
	"golang.org/x/sys/unix"
)

const (
	rc0SeedDirectory = "seedrng"
	rc0SeedCredit    = "seed.credit"
	rc0SeedNoCredit  = "seed.no-credit"
)

func requireRC0KernelEntropy() error {
	var probe [1]byte
	if n, err := unix.Getrandom(probe[:], unix.GRND_NONBLOCK); err != nil || n != len(probe) {
		return errors.Join(errRC0Review, err)
	}
	return nil
}

// The caller holds the lock on the admitted state root. BusyBox retains its
// algorithm and file format. An existing seed is only mixed into an already
// initialized kernel RNG and is never credited toward readiness.
func prepareRC0Entropy(ctx context.Context, state *os.File) error {
	if err := requireRC0KernelEntropy(); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	switch media := observeRC0StateMedia(ctx, state); media {
	case naspolicyrpc.StateMediaSpaceAvailable:
	case naspolicyrpc.StateMediaReadOnly, naspolicyrpc.StateMediaNoFreeInodes, naspolicyrpc.StateMediaNoAvailableBlocks:
		fmt.Println("PhantoWD random seed refresh deferred state_media=" + media.Label())
		return nil
	default:
		return errors.Join(errRC0Review, ctx.Err())
	}
	if err := refreshRC0Seed(ctx, state); err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		fmt.Println("PhantoWD random seed refresh requires review")
		return nil
	}
	fmt.Println("PhantoWD random seed refreshed on admitted state")
	return nil
}

func refreshRC0Seed(ctx context.Context, state *os.File) (result error) {
	if err := unix.Mkdirat(int(state.Fd()), rc0SeedDirectory, 0700); err == nil {
		if err := state.Sync(); err != nil {
			return err
		}
	} else if !errors.Is(err, unix.EEXIST) {
		return err
	}
	directory, err := openRC0BootDirectory(state, rc0SeedDirectory)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, directory.Close()) }()
	names, err := directory.Readdirnames(3)
	if err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	for _, name := range names {
		if err := checkRC0SeedFile(directory, name); err != nil {
			return err
		}
	}

	cmd := exec.CommandContext(ctx, "/bin/busybox", "seedrng", "-n", "-d", "/proc/self/fd/3")
	cmd.Dir = "/"
	cmd.Env = []string{"LC_ALL=C"}
	cmd.ExtraFiles = []*os.File{directory}
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: unix.SIGKILL}
	if err := cmd.Run(); err != nil {
		return errors.Join(err, ctx.Err())
	}
	if !rc0AbsentRole(directory, rc0SeedNoCredit) {
		return errRC0Review
	}
	if err := checkRC0SeedFile(directory, rc0SeedCredit); err != nil {
		return err
	}
	return directory.Sync()
}

func checkRC0SeedFile(directory *os.File, name string) (result error) {
	if name != rc0SeedCredit && name != rc0SeedNoCredit {
		return errRC0Review
	}
	file, err := openRC0Role(directory, name, unix.O_PATH)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, file.Close()) }()
	var st unix.Stat_t
	if err := unix.Fstat(int(file.Fd()), &st); err != nil {
		return err
	}
	if st.Mode != unix.S_IFREG|0400 || st.Uid != 0 || st.Nlink != 1 || st.Size < 32 || st.Size > 256 {
		return errRC0Review
	}
	return nil
}
