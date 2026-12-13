// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

//go:build linux && qemu

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/naspolicyrpc"
)

func proveFixtureSambaLogoff(ctx context.Context, conn net.Conn, credentials []byte) error {
	if err := readNFSTestMessage(conn, "logoff-clients-held\n"); err != nil {
		return err
	}
	_, err := observeHTTPSWithProbe(ctx, credentials, func(client *http.Client) error {
		if err := awaitFixtureSambaSessionCounts(ctx, client, 2, 1); err != nil {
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
		if err := awaitFixtureSambaSessionCounts(ctx, client, 2, 1); err != nil {
			return fmt.Errorf("read sessions after refused logoffs: %w", err)
		}
		if output, err := call(smbID, "5"); err != nil {
			return fmt.Errorf("root Samba logoff failed: %s: %w", bytes.TrimSpace(output), err)
		}
		if err := awaitFixtureSambaSessionCounts(ctx, client, 0, 1); err != nil {
			return fmt.Errorf("read sessions after successful logoff: %w", err)
		}
		if err := inspectFixtureSambaAccountHTTPS(ctx, client, "enabled", 13); err != nil {
			return err
		}
		if _, err := io.WriteString(conn, "logoff-confirmed\n"); err != nil {
			return err
		}
		if err := readNFSTestMessage(conn, "logoff-client-verified\n"); err != nil {
			return err
		}
		fmt.Println("PHANTOWD_RC0_SAMBA_OWNED_LOGOFF target_before=2 target_after=0 peer_before=1 peer_after=1 stale=refused unknown=refused journal=unchanged")
		return proveFixtureManagedSambaDisable(ctx, conn, client)
	})
	if err != nil {
		return fmt.Errorf("verify live Samba account controls: %w", err)
	}
	return nil
}

const fixtureSambaDisablePath = "/api/v1/nas-services/samba-disable"

func fixtureSambaDisableBody(id, registry, journal string) []byte {
	return fmt.Appendf(nil, `{"account_id":%q,"registry_revision":%q,"journal_revision":%q}`, id, registry, journal)
}

func fixtureSambaDisableClient(ctx context.Context, client *http.Client) (*http.Client, string, error) {
	session, err := fixtureManagementRequest(ctx, client, http.MethodGet, "/api/v1/auth/session", nil, "", http.StatusOK)
	var auth struct {
		CSRF string `json:"csrf_token"`
	}
	if err != nil || json.Unmarshal(session, &auth) != nil || len(auth.CSRF) != 43 {
		return nil, "", errors.New("fixture disable session unavailable")
	}
	mutation := *client
	mutation.Timeout = naspolicyrpc.SambaDisableResponseTimeout + time.Second
	return &mutation, auth.CSRF, nil
}

func proveFixtureManagedSambaDisable(ctx context.Context, conn net.Conn, client *http.Client) error {
	if err := readNFSTestMessage(conn, "disable-clients-held\n"); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, naspolicyrpc.SambaDisableResponseTimeout+17*time.Second)
	defer cancel()
	if err := awaitFixtureSambaSessionCounts(ctx, client, 2, 1); err != nil {
		return fmt.Errorf("read sessions before managed disable: %w", err)
	}
	mutation, csrf, err := fixtureSambaDisableClient(ctx, client)
	if err != nil {
		return err
	}
	path := fixtureSambaDisablePath
	confirmed := fixtureSambaDisableBody(smbID, "5", "13")
	anonymous := &http.Client{Transport: client.Transport, Timeout: client.Timeout}
	if _, err := fixtureManagementRequest(ctx, anonymous, http.MethodPost, path, confirmed, "", http.StatusUnauthorized); err != nil {
		return err
	}
	if _, err := fixtureManagementRequest(ctx, client, http.MethodPost, path, confirmed, "", http.StatusForbidden); err != nil {
		return err
	}
	refused := []struct{ id, registry, journal, reason string }{
		{smbID, "4", "13", "stale registry"}, {smbID, "5", "12", "stale journal"},
		{"unknown-account", "5", "13", "unknown account"},
	}
	for _, request := range refused {
		if _, err := fixtureManagementRequest(ctx, mutation, http.MethodPost, path,
			fixtureSambaDisableBody(request.id, request.registry, request.journal), csrf, http.StatusConflict); err != nil {
			return fmt.Errorf("managed disable did not refuse %s: %w", request.reason, err)
		}
	}
	if err := awaitFixtureSambaSessionCounts(ctx, client, 2, 1); err != nil {
		return fmt.Errorf("read sessions after refused managed disables: %w", err)
	}
	reply, err := fixtureManagementRequest(ctx, mutation, http.MethodPost, path, confirmed, csrf, http.StatusOK)
	if err != nil || !bytes.Equal(bytes.TrimSpace(reply), fmt.Appendf(nil, `{"account_id":%q,"registry_revision":"5","journal_revision":"15","status":"disabled"}`, smbID)) {
		return fmt.Errorf("managed disable outcome did not confirm revision 15: %q: %w", reply, err)
	}
	if err := awaitFixtureSambaSessionCounts(ctx, client, 0, 1); err != nil {
		return fmt.Errorf("read sessions after managed disable: %w", err)
	}
	if err := inspectFixtureSambaAccountHTTPS(ctx, client, "disabled", 15); err != nil {
		return err
	}
	if _, err := fixtureManagementRequest(ctx, mutation, http.MethodPost, path, confirmed, csrf, http.StatusConflict); err != nil {
		return fmt.Errorf("original disable request was not refused after confirmation: %w", err)
	}
	if _, err := io.WriteString(conn, "disable-confirmed\n"); err != nil {
		return err
	}
	if err := readNFSTestMessage(conn, "disable-client-verified\n"); err != nil {
		return err
	}
	fmt.Println("PHANTOWD_RC0_SAMBA_MANAGED_DISABLE target_before=2 target_after=0 peer_before=1 peer_after=1 anonymous=refused csrf=refused stale=refused unknown=refused journal=15 replay=refused")
	return nil
}

func awaitFixtureSambaSessionCounts(ctx context.Context, client *http.Client, writer, peer int) error {
	return awaitFixtureSambaDiagnostic(ctx, 10*time.Second, func(ctx context.Context) error {
		return inspectFixtureSambaSessionCounts(ctx, client, writer, peer)
	})
}

var errFixtureSambaControlUnverified = errors.New("Samba session census matched without confirmation from the control probe")

func checkFixtureSambaCensus(body []byte, expected string) error {
	got := strings.TrimSpace(string(body))
	if got == expected {
		return errFixtureSambaControlUnverified
	}
	if got != strings.TrimSuffix(expected, "}")+`,"control_verified":true}` {
		return fmt.Errorf("Samba session census differs: want %s and control confirmation, got %s", expected, got)
	}
	return nil
}

// Retry a temporarily unavailable read or an exact census awaiting control confirmation.
func awaitFixtureSambaDiagnostic(ctx context.Context, timeout time.Duration, observe func(context.Context) error) error {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	retry := time.NewTicker(250 * time.Millisecond)
	defer retry.Stop()
	for {
		err := observe(ctx)
		var status fixtureManagementStatusError
		unavailable := errors.As(err, &status) && status.got == http.StatusServiceUnavailable && status.want == http.StatusOK
		readTimedOut := errors.Is(err, context.DeadlineExceeded) && ctx.Err() == nil
		if !unavailable && !readTimedOut && !errors.Is(err, errFixtureSambaControlUnverified) {
			return err
		}
		if errors.Is(err, errFixtureSambaControlUnverified) {
			fmt.Println("PHANTOWD_RC0_SAMBA_CONTROL_PING_RETRY census=matched confirmation=unavailable")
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
	holdWriters := func(phase string) error {
		for i := 1; i <= 2; i++ {
			writer := fixtureSMBCommand(ctx)
			if _, err := hold(writer, fmt.Sprintf("/run/rc0-%s-writer-%d", phase, i), smbMarker); err != nil {
				return err
			}
			writers = append(writers, writer)
		}
		return nil
	}
	if err := holdWriters("logoff"); err != nil {
		return err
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
	if err := fixtureSMBCommand(ctx, "-c", "get marker "+fresh).Run(); err != nil {
		return fmt.Errorf("session logoff affected fresh authentication: %w", err)
	}
	if err := waitSMBContents(ctx, fresh, smbMarker); err != nil {
		return err
	}
	fmt.Println("PHANTOWD_RC0_SAMBA_OWNED_LOGOFF_CLIENT original_peer_read=verified fresh_writer_login=verified")
	if _, err := io.WriteString(conn, "logoff-client-verified\n"); err != nil {
		return err
	}
	if err := holdWriters("disable"); err != nil {
		return err
	}
	if _, err := io.WriteString(conn, "disable-clients-held\n"); err != nil {
		return err
	}
	if err := readNFSTestMessage(conn, "disable-confirmed\n"); err != nil {
		return err
	}
	closeWriters()
	output, err := fixtureSMBCommand(ctx, "-c", "ls").CombinedOutput()
	if !fixtureSMBMutationRefused(ctx, err) ||
		!bytes.Contains(output, []byte("NT_STATUS_ACCOUNT_DISABLED")) &&
			!bytes.Contains(output, []byte("NT_STATUS_LOGON_FAILURE")) {
		return errors.New("managed disable did not refuse a fresh target login")
	}
	const peerDisabled = "/run/rc0-disable-peer-after"
	if _, err := fmt.Fprintf(peerInput, "get marker %s\nquit\n", peerDisabled); err != nil {
		return err
	}
	if err := errors.Join(peerInput.Close(), peer.Wait()); err != nil {
		return err
	}
	if err := waitSMBContents(ctx, peerDisabled, fixturePeerSMBMarker); err != nil {
		return err
	}
	fmt.Println("PHANTOWD_RC0_SAMBA_MANAGED_DISABLE_CLIENT original_peer_read=verified fresh_writer_login=refused")
	_, err = io.WriteString(conn, "disable-client-verified\n")
	return err
}
