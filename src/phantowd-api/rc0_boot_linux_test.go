// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package main

import (
	"strings"
	"testing"
)

func TestRC0BootPlanRequiresExplicitBoundStateAndIdentity(t *testing.T) {
	digest := strings.Repeat("a", 64)
	valid := `{"format":"phantowd-rc0-boot-v1","installation_id":"c71c2ba76bd04d29816335c13c31a380",` +
		`"listen_address":"127.0.0.1:8443","origin":"https://127.0.0.1:8443","state_mount_id":6000000001,` +
		`"state_root_inode":12,"policy_sha256":"` + digest + `","tls_leaf_sha256":"` + digest + `"}`
	plan, err := decodeRC0BootPlan([]byte(valid))
	if err != nil || plan.StateMountID != 6000000001 || plan.StateRootInode != 12 || plan.TLSLeafSHA256 != digest {
		t.Fatalf("valid boot handoff was refused: %v", err)
	}
	for name, input := range map[string]string{
		"plaintext":  strings.Replace(valid, "https://", "http://", 1),
		"wrong port": strings.Replace(valid, "https://127.0.0.1:8443", "https://127.0.0.1:8444", 1),
		"duplicate":  `{"origin":"https://127.0.0.1:8443",` + valid[1:],
		"unknown":    `{"device_path":"/untrusted",` + valid[1:],
		"no mount":   strings.Replace(valid, `"state_mount_id":6000000001,`, "", 1),
		"no inode":   strings.Replace(valid, `"state_root_inode":12,`, "", 1),
		"bad hash":   strings.Replace(valid, digest, strings.Repeat("A", 64), 1),
		"trailing":   valid + "{}",
		"oversize":   valid + strings.Repeat(" ", rc0BootMaxBytes),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := decodeRC0BootPlan([]byte(input)); err == nil {
				t.Fatal("unqualified boot handoff was accepted")
			}
		})
	}
}

func TestRC0BootTrialRequiresQualifiedBinding(t *testing.T) {
	digest := strings.Repeat("a", 64)
	valid := `{"format":"phantowd-rc0-boot-v1","installation_id":"c71c2ba76bd04d29816335c13c31a380",` +
		`"listen_address":"0.0.0.0:8443","origin":"https://nas.example:8443","state_mount_id":6000000001,` +
		`"state_root_inode":12,"policy_sha256":"` + digest + `","tls_leaf_sha256":"` + digest + `",` +
		`"network_trial_slot":"lan-1","network_trial_mac":"02:00:00:00:00:01","network_trial_proposal_sha256":"` + digest + `"}`
	plan, err := decodeRC0BootPlan([]byte(valid))
	if err != nil || plan.NetworkTrialSlot != "lan-1" || plan.NetworkTrialMAC != "02:00:00:00:00:01" || plan.NetworkTrialProposalSHA256 != digest {
		t.Fatalf("valid boot binding was refused: %v", err)
	}
	for name, input := range map[string]string{
		"fixed listener":        strings.Replace(valid, "0.0.0.0", "192.0.2.10", 1),
		"IPv6 wildcard":         strings.Replace(valid, "0.0.0.0", "[::]", 1),
		"absent slot":           strings.Replace(valid, `"network_trial_slot":"lan-1",`, "", 1),
		"absent MAC":            strings.Replace(valid, `,"network_trial_mac":"02:00:00:00:00:01"`, "", 1),
		"device name":           strings.Replace(valid, "lan-1", "eth0", 1),
		"multicast MAC":         strings.Replace(valid, "02:00:00:00:00:01", "01:00:00:00:00:01", 1),
		"proposal without port": strings.Replace(valid, `"network_trial_slot":"lan-1","network_trial_mac":"02:00:00:00:00:01",`, "", 1),
		"bad proposal digest":   strings.Replace(valid, `"network_trial_proposal_sha256":"`+digest, `"network_trial_proposal_sha256":"`+strings.Repeat("A", 64), 1),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := decodeRC0BootPlan([]byte(input)); err == nil {
				t.Fatal("incomplete or invalid network trial binding accepted")
			}
		})
	}
}

func TestRC0BootRecoveryRequiresBoundStorageAndDigest(t *testing.T) {
	digest := strings.Repeat("a", 64)
	approval := strings.Repeat("b", 64)
	recovery := strings.Repeat("c", 64)
	valid := `{"format":"phantowd-rc0-boot-v1","installation_id":"c71c2ba76bd04d29816335c13c31a380",` +
		`"listen_address":"0.0.0.0:8443","origin":"https://nas.example:8443","state_mount_id":6000000001,` +
		`"state_root_inode":12,"policy_sha256":"` + digest + `","tls_leaf_sha256":"` + digest + `",` +
		`"storage_sha256":"` + approval + `","nfs_recovery_sha256":"` + recovery + `"}`
	plan, err := decodeRC0BootPlan([]byte(valid))
	if err != nil || plan.NFSRecoverySHA256 != recovery || plan.StorageSHA256 != approval {
		t.Fatalf("recovery boot handoff was refused: %v", err)
	}
	for name, input := range map[string]string{
		"missing storage": strings.Replace(valid, `"storage_sha256":"`+approval+`",`, "", 1),
		"bad digest":      strings.Replace(valid, recovery, "short", 1),
		"duplicate scope": `{"nfs_recovery_sha256":"` + recovery + `",` + valid[1:],
		"network trial":   strings.TrimSuffix(valid, "}") + `,"network_trial_slot":"lan-1","network_trial_mac":"02:00:00:00:00:01"}`,
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := decodeRC0BootPlan([]byte(input)); err == nil {
				t.Fatal("unqualified NFS recovery boot handoff was accepted")
			}
		})
	}
}
