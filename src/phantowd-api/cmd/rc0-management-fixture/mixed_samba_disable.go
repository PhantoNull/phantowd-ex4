// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

//go:build linux && qemu

package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"time"

	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/naspolicyrpc"
	"golang.org/x/sys/unix"
)

const mixedDisableNFSFile = "after-samba-disable"
const mixedDisableNFSPayload = "RC0 NFS write after Samba account disable\n"

func proveMixedSambaDisable(ctx context.Context, peer net.Conn, client *http.Client, smbDir, nfsDir, backing string, uid, gid int) error {
	// Give the read-only census room to settle while SMB, NFS and iSCSI are active.
	observer := *client
	observer.Timeout = naspolicyrpc.SambaCountsResponseTimeout + 2*time.Second
	observeSessions := func(count int) error {
		return awaitFixtureSambaDiagnostic(ctx, 25*time.Second, func(sample context.Context) error {
			body, err := readFixtureSambaDiagnostic(sample, &observer, "/api/v1/nas-services/samba-session-counts")
			if err != nil {
				return err
			}
			want := fmt.Sprintf(`{"schema_version":1,"scope":"recorded-samba-sessions","registry_revision":"3","accounts":[{"id":%q,"recorded_sessions":%d}]}`, smbID, count)
			err = checkFixtureSambaCensus(body, want)
			if errors.Is(err, errFixtureSambaControlUnverified) {
				// The disable verifies the actual logoff. This read observes the census.
				fmt.Printf("PHANTOWD_RC0_MIXED_SAMBA_CENSUS count=%d control_ping=unavailable\n", count)
				return nil
			}
			return err
		})
	}
	if err := observeSessions(1); err != nil {
		return fmt.Errorf("mixed sessions before disable: %w", err)
	}
	mutation, csrf, err := fixtureSambaDisableClient(ctx, client)
	if err != nil {
		return err
	}
	started := time.Now()
	response, err := fixtureManagementRequest(ctx, mutation, http.MethodPost, fixtureSambaDisablePath,
		fixtureSambaDisableBody(smbID, "3", "7"), csrf, http.StatusOK)
	elapsed := time.Since(started)
	if err != nil {
		journal, observeErr := fixtureManagementRequest(ctx, client, http.MethodGet,
			"/api/v1/nas-services/account-review", nil, "", http.StatusOK)
		return fmt.Errorf("mixed Samba disable after %s: %w (account review %s, error %v)",
			elapsed.Round(time.Millisecond), err, journal, observeErr)
	}
	if want := fmt.Appendf(nil, `{"account_id":%q,"registry_revision":"3","journal_revision":"9","status":"disabled"}`, smbID); !bytes.Equal(bytes.TrimSpace(response), want) {
		return errors.New("mixed Samba disable did not confirm journal revision 9")
	}
	fmt.Printf("PHANTOWD_RC0_MIXED_SAMBA_DISABLE_TIMING elapsed_us=%d\n", elapsed.Microseconds())
	if err := observeSessions(0); err != nil {
		return fmt.Errorf("mixed sessions after disable: %w", err)
	}
	if _, err := io.WriteString(peer, "samba-disabled\n"); err != nil {
		return err
	}
	if err := readNFSTestMessage(peer, "other-io-after-disable\n"); err != nil {
		return err
	}
	round, payload := mixedRoundFile(1)
	if err := errors.Join(waitSMBContents(ctx, smbDir+"/"+round, payload),
		verifyNFSWritePayload(nfsDir+"/"+mixedDisableNFSFile, mixedDisableNFSPayload, uid, gid),
		checkISCSIBackings(backing, [2]byte{'J', 'K'})); err != nil {
		return fmt.Errorf("check original backings after Samba disable: %w", err)
	}
	want := map[string]string{"smb": "admitted", "nfs": "admitted", "iscsi": "admitted"}
	status, cancel := context.WithTimeout(ctx, fixtureRuntimeStatusTimeout)
	defer cancel()
	if err := awaitFixtureRuntimeStatus(status, client, want, nil); err != nil {
		return fmt.Errorf("mixed service status after Samba disable: %w", err)
	}
	fmt.Println("PHANTOWD_RC0_MIXED_SAMBA_DISABLE_SERVER target_before=1 target_after=0 journal=9 smb_data=retained nfs_backing=verified iscsi_luns=2 https=admitted")
	return nil
}

func proveMixedSambaDisableClient(ctx context.Context, peer net.Conn, iscsiInput io.Writer, reader *bufio.Scanner) error {
	mount, err := storageMount(rc0NFSClientDir)
	if err != nil || mount.Attributes&unix.STATX_ATTR_MOUNT_ROOT == 0 {
		return errors.Join(errors.New("original NFS mount not observed"), err)
	}
	if err := readNFSTestMessage(peer, "samba-disabled\n"); err != nil {
		return err
	}
	output, err := fixtureSMBCommand(ctx, "-c", "ls").CombinedOutput()
	if !fixtureSMBMutationRefused(ctx, err) ||
		!bytes.Contains(output, []byte("NT_STATUS_ACCOUNT_DISABLED")) &&
			!bytes.Contains(output, []byte("NT_STATUS_LOGON_FAILURE")) {
		return errors.New("mixed Samba disable did not refuse a fresh target login")
	}
	if err := writeFixtureNFSFile(mixedDisableNFSFile, mixedDisableNFSPayload); err != nil {
		return fmt.Errorf("write through retained NFS mount after Samba disable: %w", err)
	}
	data, err := os.ReadFile(rc0NFSClientDir + "/" + mixedDisableNFSFile)
	current, mountErr := storageMount(rc0NFSClientDir)
	if err != nil || mountErr != nil || string(data) != mixedDisableNFSPayload ||
		current.Mnt_id != mount.Mnt_id || current.Ino != mount.Ino {
		return errors.Join(errors.New("NFS readback did not use the original mount"), err, mountErr)
	}
	if _, err := io.WriteString(iscsiInput, "U\n"); err != nil || !reader.Scan() || reader.Text() != "PHANTOWD_LIO_HELD_AFTER_SAMBA_DISABLE_FLUSHED" {
		return errors.Join(errors.New("original iSCSI socket failed to flush and read both LUNs after Samba disable"), err, reader.Err())
	}
	fmt.Println("PHANTOWD_RC0_MIXED_SAMBA_DISABLE_CLIENT smb_fresh=refused original_nfs_mount=fsynced original_iscsi_socket=flushed luns=2")
	_, err = io.WriteString(peer, "other-io-after-disable\n")
	return err
}
