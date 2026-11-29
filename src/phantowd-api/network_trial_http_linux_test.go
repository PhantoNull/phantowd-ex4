// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/networkpolicy"
)

func TestIPv4TrialConfirmationHTTPS(t *testing.T) {
	outside := os.Getenv("PHANTOWD_NETWORK_TRIAL_OUTSIDE")
	if outside == "" {
		t.Skip("dedicated private link fixture")
	}
	ns, err := os.Readlink("/proc/self/ns/net")
	links, linkErr := net.Interfaces()
	if err != nil || ns == outside || linkErr != nil || len(links) != 2 {
		t.Fatal("refusing to run outside the private link fixture")
	}
	link, err := net.InterfaceByName("trial-server")
	if err != nil || len(link.HardwareAddr) != 6 {
		t.Fatal("private link identity unavailable", err)
	}
	binding := networkpolicy.IPv4TrialPort{Slot: "lan-1", IfIndex: uint32(link.Index), MAC: [6]byte(link.HardwareAddr)}
	routes := func() []byte {
		t.Helper()
		result, err := exec.Command("ip", "-j", "-4", "route", "show", "table", "main").Output()
		if err != nil {
			t.Fatal(err)
		}
		return result
	}
	originalRoutes := routes()
	statePath := t.TempDir()
	state, err := os.Open(statePath)
	if err != nil {
		t.Fatal(err)
	}
	defer state.Close()
	path := filepath.Join(statePath, rc0NetworkTrialRole)
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	directory, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer directory.Close()
	journal, err := networkpolicy.OpenTrialJournal(directory)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { journal.Close() })
	const oldIP, newIP = "192.0.2.10", "192.0.2.11"
	disabled := networkpolicy.Family{Mode: "disabled", Addresses: []string{}}
	policy := func(revision uint64, addresses ...string) networkpolicy.Policy {
		return networkpolicy.Policy{Format: networkpolicy.Format, SchemaVersion: 1, Revision: revision, Hostname: "trial-fixture",
			Interfaces: []networkpolicy.Interface{
				{Slot: "lan-1", IPv4: networkpolicy.Family{Mode: "static", Addresses: addresses}, IPv6: disabled},
				{Slot: "lan-2", IPv4: disabled, IPv6: disabled},
			}, Routes: []networkpolicy.Route{}, DNS: networkpolicy.DNS{Mode: "manual", Servers: []string{"192.0.2.53"}, SearchDomains: []string{}}}
	}
	auth, accounts := newEmptyTestAuth(t)
	if err := accounts.setup(t.Context(), "nas-admin", testAdminPassword); err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp4", "0.0.0.0:0")
	if err != nil {
		t.Fatal(err)
	}
	port := strconv.Itoa(listener.Addr().(*net.TCPAddr).Port)
	auth.allowedOrigin = "https://example.com:" + port
	server := httptest.NewUnstartedServer(newHandlerWithNetworkTrial(nil, nil, nil, nil, auth, nil, nil, nil, nil,
		func(_ context.Context, local netip.Addr, digest [32]byte) (bool, error) {
			record, err := journal.ConfirmIPv4Alias(binding, local, digest)
			return record.Phase() == networkpolicy.TrialConfirmed, err
		}))
	server.Listener.Close()
	server.Listener = listener
	server.StartTLS()
	defer server.Close()

	clientAt := func(ip string) *http.Client {
		transport := server.Client().Transport.(*http.Transport).Clone()
		transport.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, net.JoinHostPort(ip, port))
		}
		t.Cleanup(transport.CloseIdleConnections)
		return &http.Client{Transport: transport, Timeout: 2 * time.Second}
	}
	oldClient, newClient := clientAt(oldIP), clientAt(newIP)
	var cookie *http.Cookie
	type response struct {
		CSRF      string `json:"csrf_token"`
		Error     string `json:"error"`
		Confirmed bool   `json:"confirmed"`
	}
	request := func(client *http.Client, method, path, origin, body, csrf string, want int) response {
		t.Helper()
		req, err := http.NewRequestWithContext(t.Context(), method, auth.allowedOrigin+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Origin", origin)
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		if csrf != "" {
			req.Header.Set("X-PhantoWD-CSRF", csrf)
		}
		// The request cannot replace the actual connection's destination.
		req.Header.Set("X-Forwarded-Host", newIP)
		req.Header.Set("Forwarded", "host="+newIP)
		if cookie != nil {
			req.AddCookie(cookie)
		}
		result, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer result.Body.Close()
		var data response
		if err := json.NewDecoder(result.Body).Decode(&data); err != nil || result.StatusCode != want {
			t.Fatalf("%s %s returned status %d, error=%q, want %d: %v", method, path, result.StatusCode, data.Error, want, err)
		}
		if path == authLoginPath {
			cookies := result.Cookies()
			if len(cookies) != 1 || !cookies[0].Secure || !cookies[0].HttpOnly {
				t.Fatal("HTTPS login did not issue a secure session cookie")
			}
			cookie = cookies[0]
		}
		return data
	}

	const window = 5 * time.Second
	applied, err := journal.StageIPv4Alias(policy(1, oldIP+"/24"), policy(2, oldIP+"/24", newIP+"/24"), binding, window)
	if err != nil {
		t.Fatal(err)
	}
	_, digest, err := applied.Candidate()
	if err != nil {
		t.Fatal(err)
	}
	body := `{"candidate_sha256":"` + hex.EncodeToString(digest[:]) + `"}`
	request(newClient, http.MethodPost, networkTrialConfirmationPath, auth.allowedOrigin, body, "", http.StatusUnauthorized)
	login, err := json.Marshal(loginRequest{Username: "nas-admin", Password: testAdminPassword})
	if err != nil {
		t.Fatal(err)
	}
	request(oldClient, http.MethodPost, authLoginPath, auth.allowedOrigin, string(login), "", http.StatusOK)
	csrf := request(oldClient, http.MethodGet, authSessionPath, auth.allowedOrigin, "", "", http.StatusOK).CSRF
	if csrf == "" {
		t.Fatal("management session did not issue a CSRF token")
	}
	request(newClient, http.MethodPost, networkTrialConfirmationPath, auth.allowedOrigin, body, "", http.StatusForbidden)
	request(newClient, http.MethodPost, networkTrialConfirmationPath, "https://other.example.com", body, csrf, http.StatusForbidden)
	request(oldClient, http.MethodPost, networkTrialConfirmationPath, auth.allowedOrigin, body, csrf, http.StatusConflict)
	wrong := digest
	wrong[0] ^= 0xff
	wrongBody := `{"candidate_sha256":"` + hex.EncodeToString(wrong[:]) + `"}`
	request(newClient, http.MethodPost, networkTrialConfirmationPath, auth.allowedOrigin, wrongBody, csrf, http.StatusConflict)
	if stored, err := journal.Load(); err != nil || stored.Phase() != networkpolicy.TrialApplied {
		t.Fatal("rejected requests advanced the journal", err)
	}
	if !request(newClient, http.MethodPost, networkTrialConfirmationPath, auth.allowedOrigin, body, csrf, http.StatusOK).Confirmed {
		t.Fatal("candidate HTTPS connection did not receive confirmation")
	}
	selected, err := journal.Load()
	if err != nil || selected.Phase() != networkpolicy.TrialConfirmed {
		t.Fatal("confirmation did not select a durable policy", err)
	}
	if selectedPolicy, err := selected.BootPolicy(); err != nil || selectedPolicy.Revision != 2 {
		t.Fatal("confirmed policy was not selected on restart", err)
	}
	time.Sleep(window + time.Second)
	newClient.CloseIdleConnections()
	request(newClient, http.MethodGet, authSessionPath, auth.allowedOrigin, "", "", http.StatusOK)
	oldClient.CloseIdleConnections()
	request(oldClient, http.MethodGet, authSessionPath, auth.allowedOrigin, "", "", http.StatusOK)
	if !bytes.Equal(routes(), originalRoutes) {
		t.Fatal("confirmation changed the original main routes")
	}
	if err := journal.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := networkpolicy.OpenTrialJournal(directory)
	if err != nil {
		t.Fatal(err)
	}
	persisted, err := reopened.Load()
	if closeErr := reopened.Close(); err != nil || closeErr != nil || persisted.Phase() != networkpolicy.TrialConfirmed {
		t.Fatalf("confirmation did not survive journal reopen: %v %v", err, closeErr)
	}

	// Model the new boot's address table by removing the trial alias from
	// this private link. The independently configured original address
	// remains present for the startup owner.
	configure := func(action, address string) {
		t.Helper()
		args := []string{"addr", action, address, "dev", link.Name}
		if out, err := exec.Command("ip", args...).CombinedOutput(); err != nil {
			t.Fatalf("fixture link configuration failed: %s %v", out, err)
		}
	}
	configure("del", newIP+"/24")
	plan := rc0BootPlan{Address: "0.0.0.0:" + port, NetworkTrialSlot: "lan-1", NetworkTrialMAC: link.HardwareAddr.String()}
	recoverTrial := func(plan rc0BootPlan) error {
		owner, err := openRC0IPv4Trial(state, plan)
		if err != nil {
			return err
		}
		return errors.Join(owner.journal.RecoverIPv4Alias(owner.port), owner.journal.Close())
	}
	wrongPlan := plan
	wrongPlan.NetworkTrialSlot = "lan-2"
	if err := recoverTrial(wrongPlan); err == nil {
		t.Fatal("a mismatched boot slot was admitted")
	}
	configure("add", newIP+"/32")
	if err := recoverTrial(plan); err == nil {
		t.Fatal("a conflicting prefix was replaced")
	}
	configure("del", newIP+"/32")
	oldClient.CloseIdleConnections()
	request(oldClient, http.MethodGet, authSessionPath, auth.allowedOrigin, "", "", http.StatusOK)
	for attempt := 0; attempt < 2; attempt++ {
		if err := recoverTrial(plan); err != nil {
			t.Fatal("trusted startup replay failed", err)
		}
	}
	newClient.CloseIdleConnections()
	request(newClient, http.MethodGet, authSessionPath, auth.allowedOrigin, "", "", http.StatusOK)
	if !bytes.Equal(routes(), originalRoutes) {
		t.Fatal("startup replay changed the original main routes")
	}
}
