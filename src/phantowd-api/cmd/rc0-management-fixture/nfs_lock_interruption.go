// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

//go:build linux && qemu

package main

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
)

const (
	nfsLockCheckpoint = "lock-checkpoint"
	nfsLockPayload    = "RC0 data synced while the client held the NFS lock\n"
)

func holdInterruptedNFSLock(ctx context.Context, conn net.Conn) error {
	if err := writeFixtureNFSFile(nfsLockCheckpoint, nfsLockPayload); err != nil {
		return err
	}
	if err := exchangeNFSLockProof(conn, "client-holds\n", "checkpoint\n"); err != nil {
		return err
	}
	fmt.Println("PHANTOWD_RC0_NFS_LOCK_INTERRUPT_CLIENT lock=held data=fsynced")
	<-ctx.Done()
	return errors.New("fixture controller did not interrupt the locked NFS client")
}

func checkpointNFSLock(ctx context.Context, conn net.Conn, directory string, uid, gid int) error {
	if err := verifyNFSWritePayload(directory+"/"+nfsLockCheckpoint, nfsLockPayload, uid, gid); err != nil {
		return err
	}
	if err := syncFixtureFilesystems(directory, root); err != nil {
		return err
	}
	fingerprint, err := interruptedNFSLockFingerprint()
	if err != nil {
		return err
	}
	if _, err := io.WriteString(conn, "checkpoint\n"); err != nil {
		return err
	}
	fmt.Printf("PHANTOWD_RC0_NFS_LOCK_FINGERPRINT %s\n", fingerprint)
	fmt.Println("PHANTOWD_RC0_NFS_LOCK_INTERRUPT_SERVER lock=conflict state=fsynced data=verified")
	<-ctx.Done()
	return errors.New("fixture controller did not interrupt the locked NFS server")
}

func interruptedNFSLockFingerprint() (string, error) {
	return nfsLockFingerprint(root)
}

func nfsLockFingerprint(parent string) (string, error) {
	record, err := os.ReadFile(parent + "/nfs-status/sm/" + rc0NFSAllowed)
	if err != nil {
		return "", err
	}
	if len(record) == 0 {
		return "", errors.New("expected retained NFS peer record")
	}
	state, err := os.ReadFile(parent + "/nfs-status/state")
	if err != nil {
		return "", err
	}
	if len(state) != 4 || binary.NativeEndian.Uint32(state)&1 == 0 {
		return "", errors.New("expected retained odd NFS state number")
	}
	return fmt.Sprintf("peer=%x state=%x", sha256.Sum256(record), sha256.Sum256(state)), nil
}

func verifyInterruptedNFSLockState(ctx context.Context, directory string, uid, gid int) error {
	if err := verifyNFSWritePayload(directory+"/"+nfsLockCheckpoint, nfsLockPayload, uid, gid); err != nil {
		return err
	}
	before, err := interruptedNFSLockFingerprint()
	if err != nil {
		return err
	}
	var exit *exec.ExitError
	if err := runInitHook(ctx, "start"); !errors.As(err, &exit) || ctx.Err() != nil {
		return fmt.Errorf("NFS started with an actual peer record retained: %v", err)
	}
	after, err := interruptedNFSLockFingerprint()
	if err != nil || after != before {
		return errors.Join(errors.New("NFS startup changed retained monitor state"), err)
	}
	if _, err := os.Lstat("/run/rpc.statd.pid"); !errors.Is(err, os.ErrNotExist) {
		return errors.New("NFS startup opened the monitor during retained-state refusal")
	}
	if err := errors.Join(verifyNFSRelease(ctx), checkBootStorage(false), checkPersistentServiceLocks(false)); err != nil {
		return err
	}
	if err := withdrawInitGrant(ctx); err != nil {
		return err
	}
	fmt.Printf("PHANTOWD_RC0_NFS_LOCK_FINGERPRINT %s\n", after)
	fmt.Println("PHANTOWD_RC0_NFS_LOCK_REOPEN_SERVER start=refused runtime=absent state=preserved data=verified")
	return nil
}
