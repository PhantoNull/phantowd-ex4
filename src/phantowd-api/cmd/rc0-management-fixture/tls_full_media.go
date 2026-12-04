// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

//go:build linux && qemu

package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"

	"golang.org/x/sys/unix"
)

func proveTLSFullMedia(ctx context.Context, credentials []byte, previous string, replacement []byte) error {
	original, err := os.Stat(tlsRole)
	if err != nil {
		return err
	}
	before, err := os.ReadFile(tlsRole)
	defer clear(before)
	if err != nil {
		return err
	}
	retentionPaths := [...]string{tlsRetained, tlsRetained + ".2"}
	var stages [len(retentionPaths)]os.FileInfo
	for index := range retentionPaths {
		if err := refuseTLSReplaceOnFullMedia(ctx, previous, replacement); err != nil {
			return err
		}
		stage, err := os.Stat(tlsStage)
		if err != nil || stage.Size() != 0 || stage.Mode() != 0600 {
			return errors.New("failed TLS replacement did not leave an empty private stage for review")
		}
		stages[index] = stage
		wanted := tlsPublicationReview{SchemaVersion: 1, Status: "review-required",
			Current: tlsPublicationRole{"valid", previous}, Staged: tlsPublicationRole{Status: "empty"},
			RetainedStagePresent: index > 0, RetainedStageCount: index}
		if err := checkTLSFixtureReview(ctx, wanted); err != nil {
			return err
		}
		if err := expectRefusal(ctx, proof, nil); err != nil {
			return err
		}
		if err := runTLSFixtureRecovery(ctx, "--retain-incomplete-rc0-tls", previous, ""); err != nil {
			return err
		}
	}
	if err := runTLSFixtureRecovery(ctx, "--retain-incomplete-rc0-tls", previous, ""); err != nil {
		return err
	}
	for index, path := range retentionPaths {
		retained, err := os.Stat(path)
		stage := stages[index]
		if err != nil || !os.SameFile(stage, retained) || retained.Size() != 0 || retained.Mode() != stage.Mode() {
			return errors.New("TLS retention changed one of the original empty stages")
		}
	}
	current, err := os.Stat(tlsRole)
	if err != nil || !os.SameFile(original, current) || original.Mode() != current.Mode() {
		return errors.New("full TLS state volume changed the original identity inode or mode")
	}
	after, err := os.ReadFile(tlsRole)
	defer clear(after)
	if err != nil || !bytes.Equal(before, after) {
		return errors.New("full TLS state volume changed the original identity bytes")
	}
	want := tlsPublicationReview{SchemaVersion: 1, Status: "current-valid",
		Current: tlsPublicationRole{"valid", previous}, Staged: tlsPublicationRole{Status: "absent"},
		RetainedStagePresent: true, RetainedStageCount: len(stages)}
	if err := checkTLSFixtureReview(ctx, want); err != nil {
		return err
	}
	if err := serve(ctx, "full-media-recovery", credentials, func(fingerprint string) error {
		if fingerprint != previous {
			return errors.New("TLS recovery after full state media changed the HTTPS certificate")
		}
		return nil
	}); err != nil {
		return err
	}
	fmt.Println("PHANTOWD_RC0_TLS_FULL_MEDIA replace=refused reason=enospc original=unchanged stage=retained https=restored")
	fmt.Println("PHANTOWD_RC0_TLS_FULL_MEDIA_REPEATED failures=2 original_inodes=retained retention_retry=verified https=restored")
	return nil
}

func proveStateMediaHTTPS(ctx context.Context, credentials []byte) error {
	_, err := observeHTTPSWithProbe(ctx, credentials, func(client *http.Client) error {
		if err := expectHTTPSStateMedia(ctx, client, "space_available"); err != nil {
			return err
		}
		if err := withFullTLSFixtureSpace(func() error { return expectHTTPSStateMedia(ctx, client, "no_available_blocks") }); err != nil {
			return err
		}
		return expectHTTPSStateMedia(ctx, client, "space_available")
	})
	if err != nil {
		return err
	}
	fmt.Println("PHANTOWD_RC0_STATE_MEDIA before=space_available full=no_available_blocks restored=space_available https=authenticated")
	return nil
}

func expectHTTPSStateMedia(ctx context.Context, client *http.Client, want string) error {
	status, err := readFixtureRuntimeStatus(ctx, client)
	if err != nil {
		return err
	}
	if status.StateMedia != want {
		return fmt.Errorf("management media status is %q, want %q", status.StateMedia, want)
	}
	return nil
}

func expectInitStateMedia(ctx context.Context, want string) error {
	output, err := exec.CommandContext(ctx, initHook, "state-media").Output()
	if err != nil || string(output) != "state_media="+want+"\n" {
		return fmt.Errorf("init state media expected %s, got %q (%v)", want, output, err)
	}
	return nil
}

func proveOfflineStateMedia(ctx context.Context, slot string) error {
	if os.Getenv("PHANTOWD_RC0_INIT_STATUS_FIXTURE") != "1" {
		return nil
	}
	if err := expectInitStateMedia(ctx, "space_available"); err != nil {
		return err
	}
	// A second view of the same ext4 directory has a different mount ID.
	if err := unix.Mount(root, slot, "", unix.MS_BIND, ""); err != nil {
		return err
	}
	mismatched := errors.Join(expectInitStateMedia(ctx, "unavailable"),
		refuseConsoleUpdateTrial(exec.CommandContext(ctx, initHook, "update-trial")))
	if err := errors.Join(mismatched, unix.Unmount(slot, 0)); err != nil {
		return err
	}
	if err := withFullTLSFixtureSpace(func() error { return expectInitStateMedia(ctx, "no_available_blocks") }); err != nil {
		return err
	}
	return expectInitStateMedia(ctx, "space_available")
}

func withFullTLSFixtureSpace(run func() error) error {
	return withFullFixtureSpace(initialStateParent, 32<<20, run)
}

func withFullFixtureSpace(directory string, capacity int64, run func() error) error {
	return withAllocatedFixtureSpace(directory, capacity, func(*os.File) error { return run() })
}

func withAllocatedFixtureSpace(directory string, capacity int64, run func(*os.File) error) (result error) {
	filler, err := os.OpenFile(directory+"/.rc0-fixture-full", os.O_RDWR|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, filler.Close(), os.Remove(filler.Name())) }()
	if err := exhaustFixtureSpace(filler, capacity); err != nil {
		return err
	}
	return run(filler)
}

func refuseTLSReplaceOnFullMedia(ctx context.Context, previous string, replacement []byte) error {
	return withFullTLSFixtureSpace(func() error { return attemptTLSReplaceOnFullMedia(ctx, previous, replacement) })
}

func attemptTLSReplaceOnFullMedia(ctx context.Context, previous string, replacement []byte) (result error) {
	state, err := os.Open(root)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, state.Close()) }()
	cmd := exec.CommandContext(ctx, api, "--replace-rc0-tls", "--expected-tls-certificate", previous)
	cmd.Env = []string{"PHANTOWD_PUBLIC_ORIGIN=" + origin}
	cmd.ExtraFiles = []*os.File{state}
	cmd.Stdin = bytes.NewReader(replacement)
	output, err := cmd.CombinedOutput()
	if !tlsFixtureRecoveryRefused(ctx, err) ||
		!bytes.Contains(output, []byte("RC0 TLS state filesystem is full. Review the TLS roles before retrying.")) {
		return fmt.Errorf("TLS replacement did not report real state exhaustion: %q", output)
	}
	return nil
}

func exhaustFixtureSpace(filler *os.File, capacity int64) error {
	fd := int(filler.Fd())
	var fs unix.Statfs_t
	if err := unix.Fstatfs(fd, &fs); err != nil {
		return err
	}
	if fs.Type != unix.EXT4_SUPER_MAGIC || fs.Bsize < 1024 || fs.Bsize > 4096 ||
		fs.Blocks > uint64(capacity)/uint64(fs.Bsize) {
		return errors.New("space exhaustion requires a bounded fixture ext4 disk")
	}
	var offset int64
	for _, step := range []int64{1 << 20, int64(fs.Bsize)} {
		for offset+step <= capacity {
			err := unix.Fallocate(fd, 0, offset, step)
			if errors.Is(err, unix.ENOSPC) {
				if step == int64(fs.Bsize) {
					return filler.Sync()
				}
				break
			}
			if err != nil {
				return err
			}
			offset += step
		}
	}
	return errors.New("bounded fixture did not reach ENOSPC")
}
