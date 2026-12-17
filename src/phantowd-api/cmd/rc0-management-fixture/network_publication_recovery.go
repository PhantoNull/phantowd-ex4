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
	const proposalFile = root + "/network-ipv4-proposal.json"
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
	proposal, err := json.Marshal(struct {
		Format        string               `json:"format"`
		Previous      networkpolicy.Policy `json:"previous"`
		Candidate     networkpolicy.Policy `json:"candidate"`
		WindowSeconds int                  `json:"window_seconds"`
	}{"phantowd-ipv4-trial-proposal-v1", previous, candidate, int(window / time.Second)})
	if err != nil {
		return err
	}
	if err := checkFixtureFirstNetworkOffer(ctx, directory, proposal, port, candidateAddr, nic.Name); err != nil {
		return err
	}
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
	if err := errors.Join(
		os.WriteFile(proposalFile, proposal, 0600),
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
	if err := proveNetworkInterruptedConfirmation(ctx, directory, different, staged); err != nil {
		return err
	}
	if err := waitFixtureNetworkLeaseExpiry(ctx, nic, previousAddr, candidateAddr); err != nil {
		return err
	}
	if err := publish(); err != nil {
		return err
	}
	if err := checkStoppedNetworkProposal(ctx, proposalFile, proposal); err != nil {
		return err
	}
	if err := runInitHook(ctx, "start"); err != nil {
		return err
	}
	const trialPath = "/api/v1/network/trial"
	_, probeErr := observeHTTPSWithProbe(ctx, credentials, func(client *http.Client) error {
		data, err := fixtureManagementRequest(ctx, client, http.MethodGet, trialPath, nil, "", http.StatusOK)
		var offer networkpolicy.IPv4TrialOffer
		if err != nil || json.Unmarshal(data, &offer) != nil || !offer.Valid() ||
			offer.Phase != networkpolicy.TrialUsePrevious || offer.Previous.String() != previousAddr ||
			offer.Candidate.String() != candidateAddr || offer.CandidateSHA256 != fmt.Sprintf("%x", digest) {
			return fmt.Errorf("network startup did not select the original address: %q (%v)", data, err)
		}
		reviewed, err := os.ReadFile(current)
		if err != nil {
			return err
		}
		stamp, err := os.Stat(current)
		if err != nil {
			return err
		}
		if err := nfsCommand(ctx, "ip", "addr", "add", candidateAddr, "dev", nic.Name); err != nil {
			return err
		}
		review, reviewErr := fixtureManagementRequest(ctx, client, http.MethodGet, trialPath, nil, "", http.StatusServiceUnavailable)
		clearErr := nfsCommand(ctx, "ip", "addr", "del", candidateAddr, "dev", nic.Name)
		if err := errors.Join(reviewErr, clearErr); err != nil || string(review) != "{\"error\":\"network_trial_reconciliation_required\"}\n" {
			return fmt.Errorf("restored IPv4 address drift was not reported for review: %q (%v)", review, err)
		}
		rechecked, err := fixtureManagementRequest(ctx, client, http.MethodGet, trialPath, nil, "", http.StatusOK)
		if err != nil || !bytes.Equal(data, rechecked) {
			return fmt.Errorf("the original IPv4 observation did not return after clearing drift: %q (%v)", rechecked, err)
		}
		return checkFixtureNetworkEvidence(current, stamp, reviewed)
	})
	if err := errors.Join(probeErr, runInitHook(ctx, "stop"), withdrawInitGrant(ctx), runtimeAbsent()); err != nil {
		return err
	}
	if err := errors.Join(checkFixtureNetworkEvidence(retained, stamp, staged), checkFixtureNetworkEvidence(retainedIntent, marker, nil)); err != nil {
		return err
	}
	fmt.Println("PHANTOWD_RC0_NETWORK_OFFER_REVIEW first_offer=verified existing_alias=refused runtime_drift=review-required original_restored=verified journal=unchanged")
	fmt.Println("PHANTOWD_RC0_NETWORK_PUBLICATION_RECOVERY review=observed proof=independent boot_grant=refused stage=retained intent=confirmed current=unchanged prior_address=selected candidate=absent https=authenticated")
	return nil
}

func checkStoppedNetworkProposal(ctx context.Context, path string, approved []byte) error {
	if err := checkInitStatus(ctx, "stopped", ""); err != nil {
		return err
	}
	original, err := os.Stat(path)
	if err != nil {
		return err
	}
	// Retain the original inode alongside the fixture's altered copy.
	retained := path + ".fixture-retained"
	if err := os.Rename(path, retained); err != nil {
		return err
	}
	const reason = "network-trial-proposal-unconfirmed"
	if err := checkInitStatus(ctx, "review-required", reason); err != nil {
		return fmt.Errorf("missing network proposal: %w", err)
	}
	altered := append(bytes.Clone(approved), '\n')
	if err := os.WriteFile(path, altered, 0600); err != nil {
		return err
	}
	before, err := os.Stat(path)
	if err != nil {
		return err
	}
	if err := checkInitStatus(ctx, "review-required", reason); err != nil {
		return fmt.Errorf("changed network proposal: %w", err)
	}
	if err := checkFixtureNetworkEvidence(path, before, altered); err != nil {
		return err
	}
	if err := os.Rename(retained, path); err != nil {
		return err
	}
	if err := errors.Join(checkFixtureNetworkEvidence(path, original, approved), checkInitStatus(ctx, "stopped", ""), runtimeAbsent()); err != nil {
		return err
	}
	fmt.Println("PHANTOWD_RC0_STOPPED_NETWORK_PROPOSAL exact=stopped missing=review changed=review restored=stopped evidence=retained")
	return nil
}

func proveNetworkInterruptedConfirmation(ctx context.Context, directory, approved string, confirmation []byte) error {
	current := directory + "/" + networkpolicy.TrialCurrentName
	intent := directory + "/network-trial.intent"
	pending := directory + "/network-trial.pending"
	const partial = "interrupted fallback stage"
	// Reproduce a named confirmation whose writer stopped before retiring its
	// intent, followed by a failed write of the recovery outcome.
	for path, data := range map[string][]byte{current: confirmation, intent: nil, pending: []byte(partial)} {
		if err := os.WriteFile(path, data, 0600); err != nil {
			return err
		}
	}
	for range 2 {
		if _, err := runFixtureNetworkPublication(ctx, "retain", approved); err != nil {
			return fmt.Errorf("retain the interrupted IPv4 recovery stage: %w", err)
		}
	}
	if _, err := os.Stat(intent); err != nil {
		return fmt.Errorf("the incomplete outcome became usable before recovery: %w", err)
	}
	saved, err := os.ReadFile(root + "/.network-trial-retained-3")
	if err != nil || string(saved) != partial {
		return fmt.Errorf("the interrupted IPv4 recovery stage was not preserved: %w", err)
	}
	for range 2 {
		if _, err := runFixtureNetworkPublication(ctx, "confirm", approved); err != nil {
			return fmt.Errorf("recover the original IPv4 policy after the interrupted confirmation: %w", err)
		}
	}
	for _, path := range []string{pending, intent} {
		if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("the recovered IPv4 journal retains an active role: %s", path)
		}
	}
	fmt.Println("PHANTOWD_RC0_NETWORK_INTERRUPTED_CONFIRMATION stage=preserved intent=held outcome=original retry=verified")
	return nil
}

func checkFixtureFirstNetworkOffer(ctx context.Context, directory string, raw []byte, port networkpolicy.IPv4TrialPort,
	candidate, device string) (result error) {
	now, err := networkpolicy.ReadTrialClock()
	if err != nil {
		return err
	}
	proposal, err := networkpolicy.DecodeIPv4TrialProposal(bytes.NewReader(raw), now)
	if err != nil {
		return err
	}
	role, err := os.Open(directory)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, role.Close()) }()
	journal, err := networkpolicy.OpenTrialJournal(role)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, journal.Close()) }()
	if offer, err := journal.ProposalStatus(proposal, port); err != nil || offer.Phase != networkpolicy.TrialAvailable {
		return fmt.Errorf("the verified original IPv4 address did not support a first offer: %v", err)
	}
	if err := nfsCommand(ctx, "ip", "addr", "add", candidate, "dev", device); err != nil {
		return err
	}
	offer, statusErr := journal.ProposalStatus(proposal, port)
	if err := nfsCommand(ctx, "ip", "addr", "del", candidate, "dev", device); err != nil {
		return err
	}
	if !errors.Is(statusErr, networkpolicy.ErrIPv4TrialReconciliation) || offer.Valid() {
		return fmt.Errorf("an existing IPv4 alias did not withhold the first offer: %v", statusErr)
	}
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
