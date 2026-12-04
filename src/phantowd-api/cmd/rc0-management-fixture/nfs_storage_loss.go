// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

//go:build linux && qemu

package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

const retainedNFSFile = "fresh-after-quarantine"

func nfsStorageLossServer(ctx context.Context, credentials []byte, peer net.Conn, dir string, uid, gid int) error {
	if _, err := io.WriteString(peer, "write\n"); err != nil {
		return err
	}
	if err := readNFSTestMessage(peer, "written\n"); err != nil {
		return err
	}
	if err := os.WriteFile(dir+"/"+retainedNFSFile, []byte(rc0NFSGreeting), 0644); err != nil {
		return err
	}
	const threads = "/proc/fs/nfsd/threads"
	active, err := os.ReadFile(threads)
	if err != nil || len(bytes.TrimSpace(active)) == 0 || bytes.Equal(bytes.TrimSpace(active), []byte("0")) {
		return errors.Join(errors.New("fixture has no active NFSD"), err)
	}
	if err := withReplacedFixtureSource(func() error { return waitForNFSQuarantine(ctx) }); err != nil {
		return err
	}
	if _, err := io.WriteString(peer, "quarantined\n"); err != nil {
		return err
	}
	if err := readNFSTestMessage(peer, "blocked\n"); err != nil {
		return err
	}
	if err := readFixtureStopReply(ctx, 'D', 'R'); err != nil {
		return err
	}
	if _, err := observeServiceStatusWithReason(ctx, credentials, "nfs", "review_required", storageReviewReason); err != nil {
		return fmt.Errorf("HTTPS after NFS volume loss: %w", err)
	}
	if err := errors.Join(verifyNFSWrite(dir+"/reply", uid, gid),
		checkBootStorage(true), checkPersistentServiceLocks(true)); err != nil {
		return err
	}
	current, err := os.ReadFile(threads)
	if err != nil || !bytes.Equal(active, current) {
		return errors.Join(errors.New("NFSD changed without verified drain"), err)
	}
	if err := runInitHook(ctx, "start"); err == nil || ctx.Err() != nil {
		return errors.New("init accepted a replacement after NFS volume loss")
	}
	if err := withdrawInitGrant(ctx); err == nil || ctx.Err() != nil {
		return errors.New("withdraw accepted after NFS volume loss")
	}
	fmt.Println("PHANTOWD_RC0_NFS_STORAGE_LOSS_SERVER approved_source=replaced original_bind=retained nfsd=retained ingress=quarantined source_restored=review data=preserved https=preserved")
	_, err = io.WriteString(peer, "verified\n")
	return err
}

func nfsStorageLossClient(ctx context.Context, peer net.Conn) error {
	if _, err := io.WriteString(peer, "written\n"); err != nil {
		return err
	}
	if err := readNFSTestMessage(peer, "quarantined\n"); err != nil {
		return err
	}
	dialer := net.Dialer{Timeout: 800 * time.Millisecond}
	for _, port := range fixtureNFSPorts() {
		conn, err := dialer.DialContext(ctx, "tcp4", net.JoinHostPort(rc0NFSServer, port))
		if err == nil {
			conn.Close()
			return fmt.Errorf("formerly approved TCP port %s remained available", port)
		}
		var timeout net.Error
		if !errors.As(err, &timeout) || !timeout.Timeout() || ctx.Err() != nil {
			return fmt.Errorf("formerly approved TCP port %s did not drop traffic: %w", port, err)
		}
	}
	// The fresh path forces a server lookup on the existing NFS mount.
	if _, err := os.ReadFile(rc0NFSClientDir + "/" + retainedNFSFile); !errors.Is(err, unix.EIO) && !errors.Is(err, unix.ETIMEDOUT) {
		return fmt.Errorf("mounted NFS lookup did not fail closed: %v", err)
	}
	if _, err := io.WriteString(peer, "blocked\n"); err != nil {
		return err
	}
	if err := readNFSTestMessage(peer, "verified\n"); err != nil {
		return err
	}
	fmt.Println("PHANTOWD_RC0_NFS_STORAGE_LOSS_CLIENT write=verified new=dropped mounted_io=blocked")
	return nil
}

func waitForNFSQuarantine(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	tick := time.NewTicker(150 * time.Millisecond)
	defer tick.Stop()
	ports := strings.Join(fixtureNFSPorts(), ", ")
	for {
		out, err := exec.CommandContext(ctx, "/usr/sbin/nft", "-n", "list", "table", "inet", "phantowd_nfs").Output()
		if err == nil && bytes.Contains(out, []byte("tcp dport { "+ports+" } drop")) &&
			bytes.Contains(out, []byte("udp dport { "+ports+" } drop")) &&
			!bytes.Contains(out, []byte("} accept")) {
			return nil
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("NFS ingress did not enter quarantine: %w", ctx.Err())
		case <-tick.C:
		}
	}
}
