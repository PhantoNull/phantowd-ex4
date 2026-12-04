// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

//go:build linux && qemu

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"time"

	"golang.org/x/sys/unix"
)

const fixtureLockFile = "byte-range-lock"

func proveDirtyMonitorStateRefusal(ctx context.Context) error {
	const record = root + "/nfs-status/sm/192.0.2.2"
	if err := os.WriteFile(record, []byte("retained peer fixture"), 0600); err != nil {
		return err
	}
	var exit *exec.ExitError
	if err := runInitHook(ctx, "start"); !errors.As(err, &exit) || ctx.Err() != nil {
		return fmt.Errorf("NFS started with unreconciled monitor state: %v", err)
	}
	if data, err := os.ReadFile(record); err != nil || string(data) != "retained peer fixture" {
		return errors.New("NFS startup did not preserve the retained peer record")
	}
	if _, err := os.Lstat("/run/rpc.statd.pid"); !errors.Is(err, os.ErrNotExist) {
		return errors.New("NFS startup opened the monitor during dirty-state refusal")
	}
	if err := withdrawInitGrant(ctx); err != nil {
		return err
	}
	if err := os.Remove(record); err != nil {
		return err
	}
	fmt.Println("PHANTOWD_RC0_NSM_DIRTY_STATE start=refused peer=preserved monitor=absent")
	return nil
}

func startFixtureClientNSM(ctx context.Context, peerNotify bool) (stop func(), result error) {
	const state = "/run/nfs-client-monitor"
	for _, directory := range []string{state, state + "/sm", state + "/sm.bak"} {
		if err := os.Mkdir(directory, 0700); err != nil {
			return nil, err
		}
	}
	var children []*exec.Cmd
	closeChildren := func() {
		for i := len(children) - 1; i >= 0; i-- {
			_ = children[i].Process.Kill()
			_ = children[i].Wait()
		}
	}
	defer func() {
		if result != nil {
			closeChildren()
		}
	}()
	start := func(path string, args ...string) error {
		child := exec.CommandContext(ctx, path, args...)
		child.Stderr = os.Stderr
		if err := child.Start(); err != nil {
			return err
		}
		children = append(children, child)
		return nil
	}
	binder := []string{"-f", "-h", "127.0.0.1"}
	if peerNotify {
		binder = append(binder, "-h", rc0NFSAllowed)
	}
	if err := start("/usr/sbin/rpcbind", binder...); err != nil {
		return nil, err
	}
	if err := waitFixtureLocalRPC(ctx, "100000", "4"); err != nil {
		return nil, err
	}
	args := []string{"-F", "-L", "-P", state, "-p", "20050"}
	if peerNotify {
		args = append(args, "-d")
	}
	if err := start("/usr/sbin/rpc.statd", args...); err != nil {
		return nil, err
	}
	if err := waitFixtureLocalRPC(ctx, "100024", "1"); err != nil {
		return nil, err
	}
	return closeChildren, nil
}

func waitFixtureLocalRPC(ctx context.Context, program, version string) error {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	tick := time.NewTicker(100 * time.Millisecond)
	defer tick.Stop()
	for {
		attempt, stop := context.WithTimeout(ctx, 500*time.Millisecond)
		err := nfsCommand(attempt, "/usr/bin/rpcinfo", "-T", "tcp", "127.0.0.1", program, version)
		stop()
		if err == nil {
			return nil
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("local RPC program %s unavailable: %w", program, ctx.Err())
		case <-tick.C:
		}
	}
}

func proveServerNFSLock(ctx context.Context, conn net.Conn, directory string, uid, gid int, interrupt bool) error {
	f, err := os.OpenFile(directory+"/"+fixtureLockFile, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
	if err != nil {
		return err
	}
	defer f.Close()
	if err := f.Chown(uid, gid); err != nil {
		return err
	}
	if err := fixtureWriteLock(f); err != nil {
		return err
	}
	if err := exchangeNFSLockProof(conn, "server-holds\n", "client-conflict\n"); err != nil {
		return err
	}
	if err := fixtureUnlock(f); err != nil {
		return err
	}
	if err := exchangeNFSLockProof(conn, "server-released\n", "client-holds\n"); err != nil {
		return err
	}
	if err := expectNFSLockConflict(f); err != nil {
		return err
	}
	if interrupt {
		return checkpointNFSLock(ctx, conn, directory, uid, gid)
	}
	if err := exchangeNFSLockProof(conn, "client-release\n", "client-released\n"); err != nil {
		return err
	}
	if err := fixtureWriteLock(f); err != nil {
		return err
	}
	return fixtureUnlock(f)
}

func proveClientNFSLock(ctx context.Context, conn net.Conn, interrupt, reclaim bool) error {
	if err := readNFSTestMessage(conn, "server-holds\n"); err != nil {
		return err
	}
	f, err := os.OpenFile(rc0NFSClientDir+"/"+fixtureLockFile, os.O_RDWR, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	if err := expectNFSLockConflict(f); err != nil {
		return err
	}
	if err := exchangeNFSLockProof(conn, "client-conflict\n", "server-released\n"); err != nil {
		return err
	}
	if err := fixtureWriteLock(f); err != nil {
		return err
	}
	if reclaim {
		return surviveNFSLockInterruption(ctx, conn, f)
	}
	if interrupt {
		return holdInterruptedNFSLock(ctx, conn)
	}
	if err := exchangeNFSLockProof(conn, "client-holds\n", "client-release\n"); err != nil {
		return err
	}
	if err := fixtureUnlock(f); err != nil {
		return err
	}
	_, err = io.WriteString(conn, "client-released\n")
	return err
}

func exchangeNFSLockProof(conn net.Conn, send, receive string) error {
	if _, err := io.WriteString(conn, send); err != nil {
		return err
	}
	return readNFSTestMessage(conn, receive)
}

func fixtureWriteLock(file *os.File) error {
	return unix.FcntlFlock(file.Fd(), unix.F_SETLK, &unix.Flock_t{Type: unix.F_WRLCK, Whence: io.SeekStart, Len: 1})
}

func fixtureUnlock(file *os.File) error {
	return unix.FcntlFlock(file.Fd(), unix.F_SETLK, &unix.Flock_t{Type: unix.F_UNLCK, Whence: io.SeekStart, Len: 1})
}

func expectNFSLockConflict(file *os.File) error {
	err := fixtureWriteLock(file)
	if errors.Is(err, unix.EACCES) || errors.Is(err, unix.EAGAIN) {
		return nil
	}
	return fmt.Errorf("expected competing NFS byte-range lock: %v", err)
}
