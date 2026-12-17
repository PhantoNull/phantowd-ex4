// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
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
	const window = 15 * time.Second
	encodeProposal := func(duration time.Duration) []byte {
		t.Helper()
		data, err := json.Marshal(map[string]any{
			"format": "phantowd-ipv4-trial-proposal-v1", "window_seconds": int(duration / time.Second),
			"previous": policy(1, oldIP+"/24"), "candidate": policy(2, oldIP+"/24", newIP+"/24"),
		})
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	proposalJSON := encodeProposal(window)
	now, err := networkpolicy.ReadTrialClock()
	if err != nil {
		t.Fatal(err)
	}
	proposal, err := networkpolicy.DecodeIPv4TrialProposal(bytes.NewReader(proposalJSON), now)
	if err != nil {
		t.Fatal(err)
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
	server := httptest.NewUnstartedServer(newHandlerWithNetworkTrial(nil, nil, nil, nil, auth, nil, nil, nil, nil, &networkTrialHTTP{
		offer: func(context.Context) (networkpolicy.IPv4TrialOffer, error) {
			return journal.ProposalStatus(proposal, binding)
		},
		start: func(ctx context.Context, local netip.Addr, digest [32]byte) (networkpolicy.IPv4TrialOffer, error) {
			return journal.StartProposal(ctx, proposal, binding, local, digest)
		},
		confirm: func(_ context.Context, local netip.Addr, digest [32]byte) (bool, error) {
			record, err := journal.ConfirmIPv4Alias(binding, local, digest)
			return record.Phase() == networkpolicy.TrialConfirmed, err
		},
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
		return &http.Client{Transport: transport, Timeout: 14 * time.Second}
	}
	oldClient, newClient := clientAt(oldIP), clientAt(newIP)
	var cookie *http.Cookie
	type response struct {
		networkpolicy.IPv4TrialOffer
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

	request(oldClient, http.MethodGet, networkTrialPath, auth.allowedOrigin, "", "", http.StatusUnauthorized)
	login, err := json.Marshal(loginRequest{Username: "nas-admin", Password: testAdminPassword})
	if err != nil {
		t.Fatal(err)
	}
	request(oldClient, http.MethodPost, authLoginPath, auth.allowedOrigin, string(login), "", http.StatusOK)
	csrf := request(oldClient, http.MethodGet, authSessionPath, auth.allowedOrigin, "", "", http.StatusOK).CSRF
	if csrf == "" {
		t.Fatal("management session did not issue a CSRF token")
	}
	offer := request(oldClient, http.MethodGet, networkTrialPath, auth.allowedOrigin, "", "", http.StatusOK).IPv4TrialOffer
	if offer != proposal.Offer() || offer.Phase != networkpolicy.TrialAvailable {
		t.Fatal("administrator did not receive the exact approved offer")
	}
	digest, _ := networkpolicy.ParseTrialDigest(offer.CandidateSHA256)
	body := `{"candidate_sha256":"` + offer.CandidateSHA256 + `"}`
	wrong := digest
	wrong[0] ^= 0xff
	wrongBody := `{"candidate_sha256":"` + hex.EncodeToString(wrong[:]) + `"}`
	request(oldClient, http.MethodPost, networkTrialPath, auth.allowedOrigin, body, "", http.StatusForbidden)
	request(oldClient, http.MethodPost, networkTrialPath, auth.allowedOrigin, wrongBody, csrf, http.StatusConflict)
	peer := os.Getenv("PHANTOWD_NETWORK_TRIAL_PEER")
	peerID, peerErr := strconv.Atoi(peer)
	peerNS, nsErr := os.Readlink("/proc/" + peer + "/ns/net")
	if peerErr != nil || peerID <= 0 || nsErr != nil || peerNS == ns || peerNS == outside {
		t.Fatal("isolated client link unavailable")
	}
	configurePeer := func(action string) {
		t.Helper()
		if out, err := exec.Command("nsenter", "-t", peer, "-n", "ip", "addr", action, newIP+"/24", "dev", "trial-client").CombinedOutput(); err != nil {
			t.Fatalf("fixture peer address failed: %s %v", out, err)
		}
	}
	configurePeer("add")
	conflict := request(oldClient, http.MethodPost, networkTrialPath, auth.allowedOrigin, body, csrf, http.StatusConflict)
	if conflict.Error != "network_trial_address_in_use" {
		t.Fatal("ARP conflict was not reported", conflict.Error)
	}
	if after := request(oldClient, http.MethodGet, networkTrialPath, auth.allowedOrigin, "", "", http.StatusOK).IPv4TrialOffer; after != offer {
		t.Fatal("ARP conflict consumed the proposal")
	}
	configurePeer("del")
	configureCandidate := func(action string, lifetime ...string) {
		t.Helper()
		args := []string{"addr", action, newIP + "/24", "dev", link.Name}
		if out, err := exec.Command("ip", append(args, lifetime...)...).CombinedOutput(); err != nil {
			t.Fatalf("fixture candidate configuration failed: %s %v", out, err)
		}
	}
	requireLiveReview := func() {
		t.Helper()
		got := request(oldClient, http.MethodGet, networkTrialPath, auth.allowedOrigin, "", "", http.StatusServiceUnavailable)
		if got.Error != "network_trial_reconciliation_required" || got.IPv4TrialOffer.Valid() {
			t.Fatal("address drift did not request live network trial review", got.Error)
		}
	}
	started := request(oldClient, http.MethodPost, networkTrialPath, auth.allowedOrigin, body, csrf, http.StatusAccepted).IPv4TrialOffer
	if started.Phase != networkpolicy.TrialApplied || started.CandidateSHA256 != offer.CandidateSHA256 {
		t.Fatal("approved HTTPS request did not start the exact offer")
	}
	request(oldClient, http.MethodPost, networkTrialPath, auth.allowedOrigin, body, csrf, http.StatusConflict)
	request(newClient, http.MethodPost, networkTrialConfirmationPath, auth.allowedOrigin, body, "", http.StatusForbidden)
	request(newClient, http.MethodPost, networkTrialConfirmationPath, "https://other.example.com", body, csrf, http.StatusForbidden)
	request(oldClient, http.MethodPost, networkTrialConfirmationPath, auth.allowedOrigin, body, csrf, http.StatusConflict)
	request(newClient, http.MethodPost, networkTrialConfirmationPath, auth.allowedOrigin, wrongBody, csrf, http.StatusConflict)
	if live := request(oldClient, http.MethodGet, networkTrialPath, auth.allowedOrigin, "", "", http.StatusOK); live.Phase != networkpolicy.TrialApplied ||
		live.RemainingSeconds == nil || *live.RemainingSeconds == 0 || *live.RemainingSeconds > offer.WindowSeconds {
		t.Fatal("live finite lease did not report the remaining time for the applied trial")
	}
	configureCandidate("change", "valid_lft", "forever", "preferred_lft", "forever", "noprefixroute")
	requireLiveReview()
	request(newClient, http.MethodPost, networkTrialConfirmationPath, auth.allowedOrigin, body, csrf, http.StatusConflict)
	configureCandidate("change", "valid_lft", "60", "preferred_lft", "60", "noprefixroute")
	requireLiveReview()
	request(newClient, http.MethodPost, networkTrialConfirmationPath, auth.allowedOrigin, body, csrf, http.StatusConflict)
	configureCandidate("change", "valid_lft", "8", "preferred_lft", "8", "noprefixroute")
	if live := request(oldClient, http.MethodGet, networkTrialPath, auth.allowedOrigin, "", "", http.StatusOK); live.RemainingSeconds == nil || *live.RemainingSeconds > 8 {
		t.Fatal("live status did not account for the shorter kernel lease")
	}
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
	if live := request(oldClient, http.MethodGet, networkTrialPath, auth.allowedOrigin, "", "", http.StatusOK); live.Phase != networkpolicy.TrialConfirmed || live.RemainingSeconds != nil {
		t.Fatal("permanent address did not match the confirmed trial")
	}
	configureCandidate("change", "valid_lft", "5", "preferred_lft", "5", "noprefixroute")
	requireLiveReview()
	configureCandidate("change", "valid_lft", "forever", "preferred_lft", "forever", "noprefixroute")
	time.Sleep(window + time.Second)
	newClient.CloseIdleConnections()
	request(newClient, http.MethodGet, authSessionPath, auth.allowedOrigin, "", "", http.StatusOK)
	oldClient.CloseIdleConnections()
	request(oldClient, http.MethodGet, authSessionPath, auth.allowedOrigin, "", "", http.StatusOK)
	if !bytes.Equal(routes(), originalRoutes) {
		t.Fatal("confirmation changed the original main routes")
	}
	configureCandidate("del")
	requireLiveReview()
	unchanged, err := journal.Load()
	if err != nil || unchanged.Revision() != selected.Revision() || unchanged.Phase() != selected.Phase() {
		t.Fatal("live review changed the confirmed journal", err)
	}
	t.Log("IPV4_TRIAL_LIVE_STATUS finite=verified permanent=verified drift=reviewed original_https=preserved")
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
	plan := rc0BootPlan{Address: "0.0.0.0:" + port, NetworkTrialSlot: "lan-1", NetworkTrialMAC: link.HardwareAddr.String()}
	recoverTrial := func(plan rc0BootPlan) error {
		owner, err := openRC0IPv4Trial(state, plan)
		if err != nil {
			return err
		}
		return errors.Join(owner.journal.RecoverIPv4Alias(t.Context(), owner.port), owner.journal.Close())
	}
	rootRecovery := os.Geteuid() == 0
	if rootRecovery {
		pinProposal := func(data []byte) rc0BootPlan {
			t.Helper()
			if err := os.WriteFile(filepath.Join(statePath, rc0NetworkTrialProposalRole), data, 0600); err != nil {
				t.Fatal(err)
			}
			digest := sha256.Sum256(data)
			bound := plan
			bound.NetworkTrialProposalSHA256 = hex.EncodeToString(digest[:])
			return bound
		}
		if err := recoverTrial(pinProposal(encodeProposal(window + time.Second))); !errors.Is(err, networkpolicy.ErrTrial) {
			t.Fatal("startup accepted a changed window for the confirmed trial", err)
		}
		addresses, err := link.Addrs()
		if err != nil {
			t.Fatal(err)
		}
		for _, address := range addresses {
			if address.String() == newIP+"/24" {
				t.Fatal("refused proposal changed the live link")
			}
		}
		oldClient.CloseIdleConnections()
		request(oldClient, http.MethodGet, authSessionPath, auth.allowedOrigin, "", "", http.StatusOK)
		plan = pinProposal(proposalJSON)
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
	configurePeer("add")
	if err := recoverTrial(plan); !errors.Is(err, networkpolicy.ErrIPv4AddressConflict) {
		t.Fatal("startup did not detect the address already used by the peer", err)
	}
	configurePeer("del")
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
	if rootRecovery {
		t.Log("IPV4_TRIAL_PROPOSAL_WINDOW changed=refused original=replayed https=preserved routes=preserved")
	}
}
