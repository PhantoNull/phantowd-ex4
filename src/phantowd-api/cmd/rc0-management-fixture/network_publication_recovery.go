// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

//go:build linux && qemu

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"time"

	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/networkpolicy"
)

func proveNetworkPublicationRecovery(ctx context.Context, credentials []byte) error {
	const directory = root + "/network-ipv4-trial"
	const current = directory + "/" + networkpolicy.TrialCurrentName
	const pending = directory + "/network-trial.pending"
	const intent = directory + "/network-trial.intent"
	const approved = "/run/rc0-fixture-network-current.json"
	const different = "/run/rc0-fixture-network-candidate.json"
	const previousAddr = "198.18.0.10/24"
	const candidateAddr = "198.18.0.11/24"
	const mac = "52:54:00:12:34:01"
	const window = 15 * time.Second
	if err := seed(ctx, credentials, managementPolicy, false); err != nil {
		return err
	}
	if err := os.Mkdir(directory, 0700); err != nil {
		return err
	}
	nic, err := nfsInterface(mac)
	if err != nil {
		return err
	}
	if err := nfsCommand(ctx, "ip", "link", "set", "dev", nic.Name, "up"); err != nil {
		return err
	}
	if err := nfsCommand(ctx, "ip", "addr", "add", previousAddr, "dev", nic.Name); err != nil {
		return err
	}
	previous, candidate := fixtureRecoveryNetworkPolicies(previousAddr, candidateAddr)
	port := networkpolicy.IPv4TrialPort{Slot: "lan-1", IfIndex: uint32(nic.Index), MAC: [6]byte(nic.HardwareAddr)}
	applied, err := stageFixtureNetworkPublication(ctx, directory, previous, candidate, port, window)
	if err != nil {
		return err
	}
	prior, err := json.Marshal(applied)
	if err != nil {
		return err
	}
	_, digest, err := applied.Candidate()
	if err != nil {
		return err
	}
	now, err := networkpolicy.ReadTrialClock()
	if err != nil {
		return err
	}
	candidateRecord, err := applied.Confirm(now, digest)
	if err != nil {
		return err
	}
	staged, err := json.Marshal(candidateRecord)
	if err != nil {
		return err
	}
	for path, data := range map[string][]byte{approved: prior, different: staged, pending: staged, intent: nil} {
		if err := os.WriteFile(path, data, 0600); err != nil {
			return err
		}
	}
	original, err := os.Stat(current)
	if err != nil {
		return err
	}
	stamp, err := os.Stat(pending)
	if err != nil {
		return err
	}
	marker, err := os.Stat(intent)
	if err != nil {
		return err
	}
	review, err := runFixtureNetworkPublication(ctx, "review", "")
	if err != nil || string(review) != "{\"schema_version\":1,\"state\":\"stage-present\",\"current_revision\":2,\"stage_present\":true,\"intent_present\":true}\n" {
		return fmt.Errorf("unexpected network stage review: %q (%v)", review, err)
	}
	refused := func(action, input string) bool {
		_, err := runFixtureNetworkPublication(ctx, action, input)
		var exit *exec.ExitError
		return errors.As(err, &exit) && ctx.Err() == nil
	}
	if !refused("confirm", approved) || !refused("retain", different) || !refused("retain", current) {
		return errors.New("network recovery accepted a staged confirmation or an unapproved current record")
	}
	proposal, err := json.Marshal(struct {
		Format        string               `json:"format"`
		Previous      networkpolicy.Policy `json:"previous"`
		Candidate     networkpolicy.Policy `json:"candidate"`
		WindowSeconds int                  `json:"window_seconds"`
	}{"phantowd-ipv4-trial-proposal-v1", previous, candidate, int(window / time.Second)})
	if err != nil {
		return err
	}
	if err := errors.Join(
		os.WriteFile(root+"/network-ipv4-proposal.json", proposal, 0600),
		os.WriteFile(proof, []byte(managementPolicy), 0600),
		prepareStorageApproval(0),
	); err != nil {
		return err
	}
	publish := func() error {
		return publishInitGrant(ctx, proof, func(plan *bootPlan) {
			plan.Address = "0.0.0.0:18443"
			plan.NetworkTrialSlot = port.Slot
			plan.NetworkTrialMAC = mac
			plan.NetworkTrialProposalSHA256 = fmt.Sprintf("%x", sha256.Sum256(proposal))
		})
	}
	if err := publish(); err != nil {
		return err
	}
	if !refused("retain", approved) {
		return errors.New("network recovery accepted a published boot grant")
	}
	if err := withdrawInitGrant(ctx); err != nil {
		return err
	}
	for range 2 {
		if _, err := runFixtureNetworkPublication(ctx, "retain", approved); err != nil {
			return fmt.Errorf("preserve unpublished network confirmation: %w", err)
		}
	}
	const retained = root + "/.network-trial-retained-2"
	const retainedIntent = root + "/.network-trial-retained-intent-2"
	if err := checkFixtureNetworkEvidence(retained, stamp, staged); err != nil {
		return err
	}
	if err := checkFixtureNetworkEvidence(retainedIntent, marker, nil); err != nil {
		return err
	}
	// Recreate the distinct boundary after the current file was named but
	// before clearing the empty intent. The current applied record is retained.
	if err := os.WriteFile(intent, nil, 0600); err != nil {
		return err
	}
	for range 2 {
		if _, err := runFixtureNetworkPublication(ctx, "confirm", approved); err != nil {
			return fmt.Errorf("confirm already published network record: %w", err)
		}
	}
	if err := checkFixtureNetworkEvidence(current, original, prior); err != nil {
		return err
	}
	for _, path := range []string{pending, intent} {
		if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("recovered IPv4 journal retains active role %s", path)
		}
	}
	if err := waitFixtureNetworkLeaseExpiry(ctx, nic, previousAddr, candidateAddr); err != nil {
		return err
	}
	if err := publish(); err != nil {
		return err
	}
	if err := runInitHook(ctx, "start"); err != nil {
		return err
	}
	_, probeErr := observeHTTPSWithProbe(ctx, credentials, func(client *http.Client) error {
		data, err := fixtureManagementRequest(ctx, client, http.MethodGet, "/api/v1/network/trial", nil, "", http.StatusOK)
		var offer networkpolicy.IPv4TrialOffer
		if err != nil || json.Unmarshal(data, &offer) != nil || !offer.Valid() ||
			offer.Phase != networkpolicy.TrialUsePrevious || offer.Previous.String() != previousAddr ||
			offer.Candidate.String() != candidateAddr || offer.CandidateSHA256 != fmt.Sprintf("%x", digest) {
			return fmt.Errorf("network startup did not select the original address: %q (%v)", data, err)
		}
		return nil
	})
	if err := errors.Join(probeErr, runInitHook(ctx, "stop"), withdrawInitGrant(ctx), runtimeAbsent()); err != nil {
		return err
	}
	if err := errors.Join(checkFixtureNetworkEvidence(retained, stamp, staged), checkFixtureNetworkEvidence(retainedIntent, marker, nil)); err != nil {
		return err
	}
	fmt.Println("PHANTOWD_RC0_NETWORK_PUBLICATION_RECOVERY review=observed proof=independent boot_grant=refused stage=retained intent=confirmed current=unchanged prior_address=selected candidate=absent https=authenticated")
	return nil
}

func runFixtureNetworkPublication(ctx context.Context, action, confirmation string) ([]byte, error) {
	state, err := os.Open(root)
	if err != nil {
		return nil, err
	}
	cmd := exec.CommandContext(ctx, api, "--recover-rc0-network-publication="+action)
	cmd.ExtraFiles = []*os.File{state}
	if confirmation != "" {
		proof, err := os.Open(confirmation)
		if err != nil {
			return nil, errors.Join(err, state.Close())
		}
		cmd.ExtraFiles = append(cmd.ExtraFiles, proof)
	}
	output, err := cmd.CombinedOutput()
	return output, errors.Join(err, closeBootGrants(cmd))
}

func fixtureRecoveryNetworkPolicies(previous, candidate string) (networkpolicy.Policy, networkpolicy.Policy) {
	disabled := networkpolicy.Family{Mode: "disabled", Addresses: []string{}}
	policy := networkpolicy.Policy{
		Format: networkpolicy.Format, SchemaVersion: 1, Revision: 1, Hostname: "rc0-fixture",
		Interfaces: []networkpolicy.Interface{
			{Slot: "lan-1", IPv4: networkpolicy.Family{Mode: "static", Addresses: []string{previous}}, IPv6: disabled},
			{Slot: "lan-2", IPv4: disabled, IPv6: disabled},
		},
		Routes: []networkpolicy.Route{},
		DNS:    networkpolicy.DNS{Mode: "manual", Servers: []string{"198.18.0.53"}, SearchDomains: []string{}},
	}
	next := policy
	next.Revision++
	next.Interfaces = append([]networkpolicy.Interface(nil), policy.Interfaces...)
	next.Interfaces[0].IPv4.Addresses = []string{previous, candidate}
	return policy, next
}

func stageFixtureNetworkPublication(ctx context.Context, directory string, previous, candidate networkpolicy.Policy,
	port networkpolicy.IPv4TrialPort, window time.Duration) (networkpolicy.Trial, error) {
	role, err := os.Open(directory)
	if err != nil {
		return networkpolicy.Trial{}, err
	}
	journal, err := networkpolicy.OpenTrialJournal(role)
	if err != nil {
		return networkpolicy.Trial{}, errors.Join(err, role.Close())
	}
	applied, err := journal.StageIPv4Alias(ctx, previous, candidate, port, window)
	return applied, errors.Join(err, journal.Close(), role.Close())
}

func checkFixtureNetworkEvidence(path string, stamp os.FileInfo, expected []byte) error {
	info, err := os.Stat(path)
	if err != nil || !os.SameFile(info, stamp) {
		return fmt.Errorf("IPv4 publication evidence changed identity at %s", path)
	}
	body, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(body, expected) {
		return fmt.Errorf("IPv4 publication evidence changed bytes at %s", path)
	}
	return nil
}

func waitFixtureNetworkLeaseExpiry(ctx context.Context, nic net.Interface, previous, candidate string) error {
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	for {
		addresses, err := nic.Addrs()
		if err != nil {
			return err
		}
		var original, leased bool
		for _, address := range addresses {
			switch address.String() {
			case previous:
				original = true
			case candidate:
				leased = true
			}
		}
		if !original {
			return errors.New("the originally admitted IPv4 address disappeared")
		}
		if !leased {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
}
