// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

//go:build linux && qemu

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"strconv"
	"time"

	"golang.org/x/sys/unix"
)

const (
	nfsReclaimPort     = 30002
	nfsReclaimOriginal = initialStateParent + "/nfs-lock-original"
	nfsReclaimCopy     = "/run/nfs-lock-copy"
)

func surviveNFSLockInterruption(ctx context.Context, original net.Conn, lock *os.File) error {
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.ParseIP(rc0NFSAllowed), Port: nfsReclaimPort})
	if err != nil {
		return err
	}
	defer listener.Close()
	deadline, _ := ctx.Deadline()
	if err := listener.SetDeadline(deadline); err != nil {
		return err
	}
	if err := writeFixtureNFSFile(nfsLockCheckpoint, nfsLockPayload); err != nil {
		return err
	}
	if err := exchangeNFSLockProof(original, "client-holds\n", "checkpoint\n"); err != nil {
		return err
	}
	fmt.Println("PHANTOWD_RC0_NFS_LOCK_INTERRUPT_CLIENT lock=held data=fsynced")
	fmt.Println("PHANTOWD_RC0_NFS_LOCK_LIVE_CLIENT release=waiting")

	control, err := acceptNFSTestPeer(listener, rc0NFSServer, deadline)
	if err != nil {
		return err
	}
	defer control.Close()
	if err := readNFSTestMessage(control, "release\n"); err != nil {
		return err
	}
	if err := fixtureUnlock(lock); err != nil {
		return fmt.Errorf("unlock the original mounted file: %w", err)
	}
	if err := lock.Close(); err != nil {
		return err
	}
	if err := unix.Unmount(rc0NFSClientDir, 0); err != nil {
		return err
	}
	if _, err := io.WriteString(control, "released\n"); err != nil {
		return err
	}
	if err := readNFSTestMessage(control, "verified\n"); err != nil {
		return err
	}
	fmt.Println("PHANTOWD_RC0_NFS_LOCK_RECLAIM_CLIENT original_descriptor=released mount=unmounted")
	return nil
}

func stageNFSReclaimFixture(ctx context.Context) ([]byte, error) {
	const original = root + "/nfs-status"
	entries, err := os.ReadDir(original + "/sm")
	if err != nil || len(entries) != 1 || entries[0].Name() != rc0NFSAllowed || !entries[0].Type().IsRegular() {
		return nil, errors.Join(errors.New("reclaim fixture requires one original numeric peer"), err)
	}
	retired, err := os.ReadDir(original + "/sm.bak")
	if err != nil || len(retired) != 0 {
		return nil, errors.Join(errors.New("reclaim fixture requires an empty retirement queue"), err)
	}
	info, err := entries[0].Info()
	if err != nil || info.Size() < 1 || info.Size() > 4096 {
		return nil, errors.Join(errors.New("invalid NFS test peer record length"), err)
	}
	record, err := os.ReadFile(original + "/sm/" + rc0NFSAllowed)
	if err != nil {
		return nil, err
	}
	fields := bytes.Fields(record)
	if len(fields) != 7 || !bytes.Equal(fields[5], []byte(rc0NFSAllowed)) {
		return nil, errors.New("NFS test record does not name the only admitted peer")
	}
	state, err := os.ReadFile(original + "/state")
	if err != nil {
		return nil, err
	}
	if len(state) != 4 {
		return nil, errors.New("invalid NFS test state counter length")
	}
	previous := binary.NativeEndian.Uint32(state)
	if previous&1 == 0 || previous > 0x7ffffffb {
		return nil, errors.New("NFS test counter cannot be advanced")
	}
	if err := os.Rename(original, nfsReclaimOriginal); err != nil {
		return nil, err
	}
	if err := provision(ctx, exec.CommandContext(ctx, api, "--provision-rc0-nfs-state"), root, nil); err != nil {
		return nil, err
	}
	for _, path := range []string{nfsReclaimCopy, nfsReclaimCopy + "/sm", nfsReclaimCopy + "/sm.bak"} {
		if err := os.Mkdir(path, 0700); err != nil {
			return nil, err
		}
		if err := os.Chown(path, 465, 465); err != nil {
			return nil, err
		}
	}
	if err := os.WriteFile(nfsReclaimCopy+"/sm/"+rc0NFSAllowed, record, 0600); err != nil {
		return nil, err
	}
	if err := os.Chown(nfsReclaimCopy+"/sm/"+rc0NFSAllowed, 465, 465); err != nil {
		return nil, err
	}
	if err := os.WriteFile(nfsReclaimCopy+"/state", state, 0600); err != nil {
		return nil, err
	}
	oldDigest := sha256.Sum256(state)
	binary.NativeEndian.PutUint32(state, previous+2)
	if err := os.WriteFile(original+"/state", state, 0600); err != nil {
		return nil, err
	}
	fmt.Printf("PHANTOWD_RC0_NFS_LOCK_RECLAIM_INPUT peer=%x state=%x old_state=%d new_state=%d\n",
		sha256.Sum256(record), oldDigest, previous, previous+2)
	return state, nil
}

func rehearseNFSLockReclaim(ctx context.Context, policy, directory string, uid, gid int) error {
	if err := verifyNFSWritePayload(directory+"/"+nfsLockCheckpoint, nfsLockPayload, uid, gid); err != nil {
		return err
	}
	intent, err := prepareFixtureNFSDelivery(ctx, policy)
	if err != nil {
		return err
	}
	next, err := stageNFSReclaimFixture(ctx)
	if err != nil {
		return err
	}
	if err := publishInitGrant(ctx, proof, func(plan *bootPlan) {
		plan.PolicySHA256 = fmt.Sprintf("%x", sha256.Sum256([]byte(policy)))
	}); err != nil {
		return err
	}
	if err := runInitHook(ctx, "start"); err != nil {
		return err
	}
	fmt.Println("PHANTOWD_RC0_NFS_LOCK_RECLAIM_BOOT runtime=admitted")
	lock, err := os.OpenFile(directory+"/"+fixtureLockFile, os.O_RDWR, 0)
	if err != nil {
		return err
	}
	defer lock.Close()
	if err := fixtureWriteLock(lock); err != nil {
		return fmt.Errorf("byte range already held before notification: %w", err)
	}
	if err := fixtureUnlock(lock); err != nil {
		return err
	}

	notifyCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	if err := notifyFixtureNFSRecovery(notifyCtx, intent, next); err != nil {
		return err
	}
	if err := waitFixtureNFSReclaim(notifyCtx, lock); err != nil {
		return err
	}
	fmt.Println("PHANTOWD_RC0_NFS_LOCK_RECLAIM_SERVER before=free notification=acknowledged after=conflict")
	return finishFixtureNFSReclaim(ctx, lock, root+"/nfs-status/state", next)
}

func waitFixtureNFSReclaim(ctx context.Context, lock *os.File) error {
	tick := time.NewTicker(100 * time.Millisecond)
	defer tick.Stop()
	for {
		observed := unix.Flock_t{Type: unix.F_WRLCK, Whence: io.SeekStart, Len: 1}
		if err := unix.FcntlFlock(lock.Fd(), unix.F_GETLK, &observed); err != nil {
			return err
		}
		if observed.Type == unix.F_WRLCK && observed.Start == 0 && observed.Len == 1 {
			if err := expectNFSLockConflict(lock); err != nil {
				return err
			}
			return nil
		}
		select {
		case <-ctx.Done():
			return errors.New("surviving client did not reclaim the original byte range")
		case <-tick.C:
		}
	}
}

func finishFixtureNFSReclaim(ctx context.Context, lock *os.File, statePath string, next []byte) error {
	dialer := net.Dialer{Timeout: 5 * time.Second, LocalAddr: &net.TCPAddr{IP: net.ParseIP(rc0NFSServer)}}
	control, err := dialer.DialContext(ctx, "tcp4", net.JoinHostPort(rc0NFSAllowed, strconv.Itoa(nfsReclaimPort)))
	if err != nil {
		return err
	}
	defer control.Close()
	deadline, _ := ctx.Deadline()
	if err := control.SetDeadline(deadline); err != nil {
		return err
	}
	if err := exchangeNFSLockProof(control, "release\n", "released\n"); err != nil {
		return err
	}
	if err := fixtureWriteLock(lock); err != nil {
		return fmt.Errorf("reacquire after the original client released: %w", err)
	}
	if err := fixtureUnlock(lock); err != nil {
		return err
	}
	if err := nfsCommand(ctx, api, "--rc0-boot-service=stop-nfs-drained"); err != nil {
		return err
	}
	if err := errors.Join(verifyNFSRelease(ctx), checkBootStorage(false), checkPersistentServiceLocks(false)); err != nil {
		return err
	}
	if err := withdrawInitGrant(ctx); err != nil {
		return err
	}
	persisted, err := os.ReadFile(statePath)
	if err != nil || !bytes.Equal(next, persisted) {
		return errors.Join(errors.New("fresh monitor did not persist the new counter"), err)
	}
	if _, err := os.Lstat("/run/rpc.statd.pid"); !errors.Is(err, os.ErrNotExist) {
		return errors.New("managed monitor PID file remained after drain")
	}
	if _, err := io.WriteString(control, "verified\n"); err != nil {
		return err
	}
	fmt.Println("PHANTOWD_RC0_NFS_LOCK_RECLAIM_DRAIN release=verified reacquire=verified drain=verified")
	return nil
}
