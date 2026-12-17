// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

//go:build linux && qemu

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"strings"
)

func proveNetworkBootReview(ctx context.Context, credentials []byte) error {
	const journal = root + "/network-ipv4-trial"
	const stage = journal + "/network-trial.pending"
	const intent = journal + "/network-trial.intent"
	const retained = `{"fixture":"interrupted-network-publication"}`
	if err := seed(ctx, credentials, managementPolicy, false); err != nil {
		return err
	}
	link, err := net.InterfaceByName("eth0")
	if err != nil || link.HardwareAddr.String() != "52:54:00:12:34:01" {
		return errors.New("the private network review fixture link is unavailable")
	}
	if output, err := exec.CommandContext(ctx, "ip", "addr", "add", "198.18.0.1/32", "dev", "lo").CombinedOutput(); err != nil {
		return fmt.Errorf("configure the private HTTPS fixture destination: %w: %s", err, output)
	}
	if err := os.WriteFile(proof, []byte(managementPolicy), 0600); err != nil {
		return err
	}
	if err := prepareStorageApproval(0); err != nil {
		return err
	}
	if err := publishInitGrant(ctx, proof, func(plan *bootPlan) {
		plan.Address = "0.0.0.0:18443"
		plan.NetworkTrialSlot = "lan-1"
		plan.NetworkTrialMAC = link.HardwareAddr.String()
	}); err != nil {
		return err
	}
	if err := checkInitStatus(ctx, "review-required", "network-trial-state-unconfirmed"); err != nil {
		return err
	}
	if err := os.Mkdir(journal, 0700); err != nil {
		return err
	}
	if err := checkInitStatus(ctx, "stopped", ""); err != nil {
		return err
	}
	if err := os.WriteFile(intent, nil, 0600); err != nil {
		return err
	}
	if err := checkInitStatus(ctx, "review-required", "network-trial-publication-unconfirmed"); err != nil {
		return err
	}
	if err := os.Remove(intent); err != nil {
		return err
	}
	if err := os.WriteFile(stage, []byte(retained), 0600); err != nil {
		return err
	}
	before, err := os.Stat(stage)
	if err != nil {
		return err
	}
	if err := checkInitStatus(ctx, "review-required", "network-trial-publication-unconfirmed"); err != nil {
		return err
	}
	if err := runInitHook(ctx, "start"); err != nil {
		return err
	}
	_, probeErr := observeHTTPSWithProbe(ctx, credentials, func(client *http.Client) error {
		return checkNetworkBootReviewHTTPS(ctx, client)
	})
	if err := errors.Join(probeErr, runInitHook(ctx, "stop"), runtimeAbsent(), withdrawInitGrant(ctx)); err != nil {
		return err
	}
	after, statErr := os.Stat(stage)
	data, readErr := os.ReadFile(stage)
	if statErr != nil || readErr != nil || !os.SameFile(before, after) || string(data) != retained {
		return errors.New("network trial review changed the retained journal stage")
	}
	if _, err := os.Lstat(journal + "/network-trial.json"); !errors.Is(err, os.ErrNotExist) {
		return errors.New("network trial review unexpectedly published a journal record")
	}
	fmt.Println("PHANTOWD_RC0_STOPPED_NETWORK_REVIEW missing=review empty=stopped intent=review stage=review evidence=retained")
	fmt.Println("PHANTOWD_RC0_NETWORK_BOOT_REVIEW https=authenticated policy=preserved status=review-required start=refused confirm=refused stage=retained")
	return nil
}

func checkNetworkBootReviewHTTPS(ctx context.Context, client *http.Client) error {
	const path = "/api/v1/network/trial"
	request := func(client *http.Client, method, path string, body []byte, csrf string, status int, code string) error {
		data, err := fixtureManagementRequest(ctx, client, method, path, body, csrf, status)
		if err != nil {
			return err
		}
		var response map[string]string
		if json.Unmarshal(data, &response) != nil || len(response) != 1 || response["error"] != code {
			return fmt.Errorf("unexpected network trial response for %s %s", method, path)
		}
		return nil
	}
	unauthenticated := *client
	unauthenticated.Jar = nil
	if err := request(&unauthenticated, http.MethodGet, path, nil, "", 401, "authentication_required"); err != nil {
		return err
	}
	if err := request(client, http.MethodGet, path, nil, "", 503, "network_trial_reconciliation_required"); err != nil {
		return err
	}
	session, err := fixtureManagementRequest(ctx, client, http.MethodGet, "/api/v1/auth/session", nil, "", 200)
	var auth struct {
		CSRF string `json:"csrf_token"`
	}
	if err != nil || json.Unmarshal(session, &auth) != nil || auth.CSRF == "" {
		return errors.New("network review fixture has no authenticated CSRF token")
	}
	// Use a non-loopback local destination so the private RPC reaches the
	// missing mutation callbacks instead of refusing the loopback address.
	transport := client.Transport.(*http.Transport).Clone()
	defer transport.CloseIdleConnections()
	transport.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, "198.18.0.1:18443")
	}
	mutation := *client
	mutation.Transport = transport
	body := []byte(fmt.Sprintf(`{"candidate_sha256":"%s"}`, strings.Repeat("a", 64)))
	for _, target := range []string{path, path + "/confirmation"} {
		if err := request(&mutation, http.MethodPost, target, body, auth.CSRF, 503, "network_trial_unavailable"); err != nil {
			return err
		}
	}
	return nil
}
