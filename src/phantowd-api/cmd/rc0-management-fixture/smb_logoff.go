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
	"net/http"
	"os"
	"os/exec"
	"time"
)

func proveFixtureSambaLogoff(ctx context.Context, conn net.Conn, credentials []byte) error {
	if err := readNFSTestMessage(conn, "logoff-clients-held\n"); err != nil {
		return err
	}
	_, err := observeHTTPSWithProbe(ctx, credentials, func(client *http.Client) error {
		if err := awaitFixtureLogoffSessionCounts(ctx, client, 2, 1); err != nil {
			return fmt.Errorf("read sessions before logoff: %w", err)
		}
		call := func(id, revision string) ([]byte, error) {
			return exec.CommandContext(ctx, api,
				"--logoff-rc0-samba-account="+id, "--expected-samba-registry-revision="+revision).CombinedOutput()
		}
		for _, invalid := range [][2]string{{smbID, "4"}, {"unknown-account", "5"}} {
			output, err := call(invalid[0], invalid[1])
			if !fixtureSMBMutationRefused(ctx, err) || !bytes.Contains(output, []byte("Samba session logoff refused")) {
				return errors.New("Samba session logoff accepted a stale revision or unknown ID")
			}
		}
		if err := awaitFixtureLogoffSessionCounts(ctx, client, 2, 1); err != nil {
			return fmt.Errorf("read sessions after refused logoffs: %w", err)
		}
		if output, err := call(smbID, "5"); err != nil {
			return fmt.Errorf("root Samba logoff failed: %s: %w", bytes.TrimSpace(output), err)
		}
		if err := awaitFixtureLogoffSessionCounts(ctx, client, 0, 1); err != nil {
			return fmt.Errorf("read sessions after successful logoff: %w", err)
		}
		if err := inspectFixtureSambaAccountHTTPS(ctx, client, "enabled", 13); err != nil {
			return err
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("verify live Samba logoff: %w", err)
	}
	if _, err := io.WriteString(conn, "logoff-confirmed\n"); err != nil {
		return err
	}
	if err := readNFSTestMessage(conn, "logoff-client-verified\n"); err != nil {
		return err
	}
	fmt.Println("PHANTOWD_RC0_SAMBA_OWNED_LOGOFF target_before=2 target_after=0 peer_before=1 peer_after=1 stale=refused unknown=refused journal=unchanged")
	return nil
}

// Admission checks can hold the supervisor lock briefly. Allow the diagnostic
// read to recover from 503 while requiring the first complete result to match.
func awaitFixtureLogoffSessionCounts(ctx context.Context, client *http.Client, writer, peer int) error {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	retry := time.NewTicker(250 * time.Millisecond)
	defer retry.Stop()
	for {
		err := inspectFixtureSambaSessionCounts(ctx, client, writer, peer)
		var status fixtureManagementStatusError
		if !errors.As(err, &status) || status.got != http.StatusServiceUnavailable || status.want != http.StatusOK {
			return err
		}
		select {
		case <-ctx.Done():
			return errors.Join(ctx.Err(), err)
		case <-retry.C:
		}
	}
}

func proveFixtureSambaLogoffClient(ctx context.Context, conn net.Conn) error {
	const peerAuth = "/run/rc0-logoff-peer-auth"
	const peerBefore = "/run/rc0-logoff-peer-before"
	const peerAfter = "/run/rc0-logoff-peer-after"
	const fresh = "/run/rc0-logoff-fresh"
	auth := fmt.Appendf(nil, "username = %s\npassword = %s\n", fixturePeerSMBName, fixturePeerSMBPassword)
	defer clear(auth)
	if err := os.WriteFile(peerAuth, auth, 0600); err != nil {
		return err
	}
	defer os.Remove(peerAuth)
	hold := func(command *exec.Cmd, output, expected string) (io.WriteCloser, error) {
		input, err := command.StdinPipe()
		if err != nil {
			return nil, err
		}
		if err := command.Start(); err != nil {
			input.Close()
			return nil, err
		}
		if _, err = fmt.Fprintf(input, "get marker %s\n", output); err == nil {
			err = waitSMBContents(ctx, output, expected)
		}
		if err != nil {
			_ = input.Close()
			_ = command.Process.Kill()
			_ = command.Wait()
			return nil, err
		}
		return input, nil
	}
	var writers []*exec.Cmd
	closeWriters := func() {
		for _, command := range writers {
			_ = command.Process.Kill()
			_ = command.Wait()
		}
		writers = nil
	}
	defer closeWriters()
	for i := 1; i <= 2; i++ {
		writer := fixtureSMBCommand(ctx)
		input, err := hold(writer, fmt.Sprintf("/run/rc0-logoff-writer-%d", i), smbMarker)
		if err != nil {
			return err
		}
		defer input.Close()
		writers = append(writers, writer)
	}
	peer := exec.CommandContext(ctx, "/usr/bin/smbclient", "-A", peerAuth, "-m", "SMB3",
		"//"+rc0NFSServer+"/"+fixturePeerSMBShare)
	peerInput, err := hold(peer, peerBefore, fixturePeerSMBMarker)
	if err != nil {
		return err
	}
	defer func() {
		_ = peerInput.Close()
		if peer.ProcessState == nil {
			_ = peer.Process.Kill()
			_ = peer.Wait()
		}
	}()
	if _, err := io.WriteString(conn, "logoff-clients-held\n"); err != nil {
		return err
	}
	if err := readNFSTestMessage(conn, "logoff-confirmed\n"); err != nil {
		return err
	}
	closeWriters()
	if _, err := fmt.Fprintf(peerInput, "get marker %s\n", peerAfter); err != nil {
		return err
	}
	if err := waitSMBContents(ctx, peerAfter, fixturePeerSMBMarker); err != nil {
		return err
	}
	if _, err := io.WriteString(peerInput, "quit\n"); err != nil {
		return err
	}
	if err := errors.Join(peerInput.Close(), peer.Wait()); err != nil {
		return err
	}
	if err := fixtureSMBCommand(ctx, "-c", "get marker "+fresh).Run(); err != nil {
		return fmt.Errorf("session logoff affected fresh authentication: %w", err)
	}
	if err := waitSMBContents(ctx, fresh, smbMarker); err != nil {
		return err
	}
	fmt.Println("PHANTOWD_RC0_SAMBA_OWNED_LOGOFF_CLIENT original_peer_read=verified fresh_writer_login=verified")
	_, err = io.WriteString(conn, "logoff-client-verified\n")
	return err
}
