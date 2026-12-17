// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"testing"
	"testing/fstest"

	"github.com/PhantoNull/phantowd-ex4/phantowd-api/fileservice"
	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/iscsipolicy"
	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/naspolicy"
	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/naspolicystore"
	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/servicestatus"
	"github.com/PhantoNull/phantowd-ex4/phantowd-api/nfsconfig"
	"github.com/PhantoNull/phantowd-ex4/phantowd-api/shareconfig"
	"golang.org/x/sys/unix"
)

func TestRC0CoolingGateUsesExactResearchIdentity(t *testing.T) {
	for _, test := range []struct {
		name, model, compatible string
		research                bool
	}{
		{"Versatile PB", "ARM Versatile PB\x00", "arm,versatile-pb\x00", true},
		{"physical EX4", "WD My Cloud EX4\x00", "wd,my-cloud-ex4\x00marvell,kirkwood-88f6282\x00", false},
		{"partial model", "ARM Versatile PB", "arm,versatile-pb\x00", false},
		{"different model", "Other board\x00", "arm,versatile-pb\x00", false},
		{"ambiguous compatible", "ARM Versatile PB\x00", "arm,versatile-pb\x00arm,versatile-pb\x00", false},
		{"unavailable compatible", "ARM Versatile PB\x00", "", false},
	} {
		t.Run(test.name, func(t *testing.T) {
			properties := fstest.MapFS{deviceTreeModel: {Data: []byte(test.model)}}
			if test.compatible != "" {
				properties[ex4DeviceTree] = &fstest.MapFile{Data: []byte(test.compatible)}
			}
			if got := rc0VersatileResearchMachine(properties); got != test.research {
				t.Errorf("research identity = %t, want %t", got, test.research)
			}
		})
	}
}

func TestRC0ConsoleCoolingStatusDoesNotReuseTemperature(t *testing.T) {
	const sensor = ex4ThermalDirectory + "/thermal_zone0"
	check := func(sys thermalSource, want string) {
		t.Helper()
		var output bytes.Buffer
		if err := writeRC0CoolingStatus(&output, sys); err != nil || output.String() != want+"\n" {
			t.Fatalf("got %q, want %q (%v)", output.String(), want, err)
		}
	}
	check(nil, "cooling=unverified soc_temperature_status=unavailable")
	sys := thermalFixtureFS{fstest.MapFS{
		deviceTreeModel: {Data: []byte("ARM Versatile PB\x00")},
		ex4DeviceTree:   {Data: []byte("arm,versatile-pb\x00")},
	}}
	check(sys, "cooling=qemu-research soc_temperature_status=not-applicable")
	sys.MapFS[deviceTreeModel].Data = []byte("Unverified board\x00")
	check(sys, "cooling=unverified soc_temperature_status=not-applicable")
	sys.MapFS[ex4DeviceTree].Data = []byte("wd,my-cloud-ex4\x00marvell,kirkwood-88f6282\x00")
	sys.MapFS[sensor+"/type"] = &fstest.MapFile{Data: []byte("kirkwood_thermal\n")}
	sys.MapFS[sensor+"/temp"] = &fstest.MapFile{Data: []byte("-733\n")}
	check(sys, "cooling=unverified soc_temperature_status=observed soc_temperature_millicelsius=-733")
	sys.MapFS[sensor+"/temp"].Data = []byte("-733")
	check(sys, "cooling=unverified soc_temperature_status=invalid-reading")
	delete(sys.MapFS, sensor+"/temp")
	check(sys, "cooling=unverified soc_temperature_status=unavailable")
}

func TestRC0CoolingGateWithholdsDataBeforeTheStartupOwners(t *testing.T) {
	if got, status := rc0StartupStorage(nil, false); got != nil || !status.Valid() ||
		status.CoolingGate != servicestatus.CoolingVerificationRequired ||
		status.SMB != servicestatus.Inactive || status.NFS != servicestatus.Inactive || status.ISCSI != servicestatus.Inactive {
		t.Fatalf("idle board should still report the cooling decision: %+v", status)
	}
	approval := &rc0StorageApproval{SMB: &rc0ServiceEndpoint{}, NFS: &rc0NFSApproval{}, ISCSI: &rc0ISCSIApproval{}}
	if got, status := rc0StartupStorage(approval, true); got != approval || !status.Valid() ||
		status.CoolingGate != servicestatus.CoolingQEMUResearch ||
		status.SMB != servicestatus.Starting || status.NFS != servicestatus.Starting || status.ISCSI != servicestatus.Starting {
		t.Fatalf("research approval changed: %+v", status)
	}
	if got, status := rc0StartupStorage(approval, false); got != nil || !status.Valid() ||
		status.SMB != servicestatus.ReviewRequired || status.NFS != servicestatus.ReviewRequired || status.ISCSI != servicestatus.ReviewRequired ||
		status.Reasons != (servicestatus.ReviewReasons{SMB: servicestatus.CoolingUnverified, NFS: servicestatus.CoolingUnverified, ISCSI: servicestatus.CoolingUnverified}) {
		t.Fatalf("data admission without thermal evidence: %+v", status)
	}
	if got, status := rc0StartupStorage(&rc0StorageApproval{NFS: approval.NFS}, false); got != nil || !status.Valid() ||
		status.SMB != servicestatus.Inactive || status.NFS != servicestatus.ReviewRequired || status.ISCSI != servicestatus.Inactive ||
		status.Reasons != (servicestatus.ReviewReasons{NFS: servicestatus.CoolingUnverified}) {
		t.Fatalf("only the requested service should require review: %+v", status)
	}
}

func TestRC0SambaReviewReportsOnlyPreviouslyStartingServices(t *testing.T) {
	approval := &rc0StorageApproval{SMB: &rc0ServiceEndpoint{}, ISCSI: &rc0ISCSIApproval{}}
	_, status := rc0StartupStorage(approval, true)
	review := rc0SambaReviewStatus(status)
	if !review.Valid() || review.CoolingGate != status.CoolingGate ||
		review.SMB != servicestatus.ReviewRequired || review.NFS != servicestatus.Inactive ||
		review.ISCSI != servicestatus.ReviewRequired ||
		review.ReviewLabels()["smb"] != "samba_journal_unresolved" ||
		review.ReviewLabels()["iscsi"] != "samba_journal_unresolved" {
		t.Fatalf("withheld services report the wrong startup state: %+v", review)
	}
	_, coolingHold := rc0StartupStorage(approval, false)
	if got := rc0SambaReviewStatus(coolingHold); got != coolingHold {
		t.Fatalf("existing cooling refusal changed: %+v", got)
	}
}

func TestRC0SeparatesLegacySMBAndNFSAtBoot(t *testing.T) {
	approval := &rc0StorageApproval{SMB: &rc0ServiceEndpoint{}, NFS: &rc0NFSApproval{}, ISCSI: &rc0ISCSIApproval{}}
	_, starting := rc0StartupStorage(approval, true)
	config := fileservice.Config{
		Shares: shareconfig.Config{Shares: []shareconfig.Share{{VolumeID: "volume", RelativePath: "media"}}},
		NFS:    nfsconfig.Policy{Exports: []nfsconfig.Export{{VolumeID: "volume", RelativePath: "media/archive"}}},
	}
	held, status := rc0StartupFileServices(config, approval, starting)
	if held == approval || held.SMB != nil || held.NFS != nil || held.ISCSI != approval.ISCSI {
		t.Fatalf("wrong endpoints after the file service hold: %+v", held)
	}
	if !status.Valid() || status.SMB != servicestatus.ReviewRequired || status.NFS != servicestatus.ReviewRequired ||
		status.Reasons.SMB != servicestatus.FileServicePathOverlap || status.Reasons.NFS != servicestatus.FileServicePathOverlap ||
		status.ISCSI != servicestatus.Starting || status.CoolingGate != starting.CoolingGate {
		t.Fatalf("wrong review status: %+v", status)
	}
	reported := (&rc0ServiceOwners{}).status(status)
	if reported.SMB != status.SMB || reported.NFS != status.NFS || reported.Reasons != status.Reasons ||
		reported.CoolingGate != starting.CoolingGate {
		t.Fatalf("publishing a runtime observation lost startup holds: %+v", reported)
	}
	if approval.SMB == nil || approval.NFS == nil {
		t.Fatal("startup modified the original endpoint approval")
	}
	config.NFS.Exports[0].RelativePath = "archive"
	if got, status := rc0StartupFileServices(config, approval, starting); got != approval || status != starting {
		t.Fatalf("separate folders on the same volume must stay eligible: %+v", status)
	}
}

func TestRC0RecoveryGrantRequiresOriginalNFSOnlyApproval(t *testing.T) {
	policy := []byte("approved policy")
	plan := rc0BootPlan{NFSRecoverySHA256: "approved recovery", PolicySHA256: fmt.Sprintf("%x", sha256.Sum256(policy))}
	nfs := &rc0NFSApproval{}
	if !rc0NFSRecoveryGrantAllowed(plan, &rc0StorageApproval{NFS: nfs}, policy) {
		t.Fatal("original NFS-only approval was refused")
	}
	for _, approval := range []*rc0StorageApproval{
		nil,
		{SMB: &rc0ServiceEndpoint{}},
		{NFS: nfs, SMB: &rc0ServiceEndpoint{}},
		{NFS: nfs, ISCSI: &rc0ISCSIApproval{}},
	} {
		if rc0NFSRecoveryGrantAllowed(plan, approval, policy) {
			t.Fatalf("recovery admitted an unqualified approval: %+v", approval)
		}
	}
	if rc0NFSRecoveryGrantAllowed(plan, &rc0StorageApproval{NFS: nfs}, []byte("other policy")) {
		t.Fatal("recovery accepted different policy bytes")
	}
}

func TestRC0OpenRoleRefusesSymlinksAndUsesOriginalRoot(t *testing.T) {
	base := t.TempDir()
	dir := filepath.Join(base, "state")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	root := mustOpenRC0Fixture(t, dir)
	if err := os.Mkdir(filepath.Join(dir, "accounts"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("accounts", filepath.Join(dir, "link")); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(dir, filepath.Join(base, "retained")); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	role, err := openRC0Role(root, "accounts", unix.O_PATH|unix.O_DIRECTORY)
	if err != nil {
		t.Fatalf("original state root was not retained: %v", err)
	}
	defer role.Close()
	if role, err := openRC0Role(root, "link", unix.O_PATH|unix.O_DIRECTORY); err == nil {
		role.Close()
		t.Fatal("symbolic link accepted as a state role")
	}
}

func TestRC0PolicyAdmissionRequiresIndependentExactConfirmation(t *testing.T) {
	const installation = "c71c2ba76bd04d29816335c13c31a380"
	dir := privateProvisioningDirectory(t)
	root := mustOpenRC0Fixture(t, dir)
	policy := naspolicy.Config{
		Format: naspolicy.Format, SchemaVersion: 1, Revision: 1,
		FileServices: fileservice.Config{
			Format: fileservice.ConfigFormat, SchemaVersion: 1, Revision: 1,
			Shares: shareconfig.Config{Format: shareconfig.Format, SchemaVersion: 1, Revision: 1,
				Volumes: []shareconfig.Volume{}, Users: []shareconfig.User{}, Shares: []shareconfig.Share{}},
			NFS: nfsconfig.Policy{Format: nfsconfig.Format, SchemaVersion: 1, Revision: 1, VolumeRevision: 1, Exports: []nfsconfig.Export{}},
		},
		ISCSI: iscsipolicy.Policy{Format: iscsipolicy.Format, SchemaVersion: 1, Revision: 1, VolumeRevision: 1,
			Backings: []iscsipolicy.Backing{}, Targets: []iscsipolicy.Target{}},
	}
	known, err := json.Marshal(policy)
	if err != nil {
		t.Fatal(err)
	}
	if err := naspolicystore.ProvisionInitial(root, installation, known); err != nil {
		t.Fatal(err)
	}
	role := mustOpenRC0Fixture(t, filepath.Join(dir, "nas-policy"))
	current := mustOpenRC0Fixture(t, filepath.Join(dir, "nas-policy", "nas-services.json"))
	var info unix.Stat_t
	if err := unix.Fstat(int(current.Fd()), &info); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if owner, err := admitRC0Policy(ctx, role, installation, known, info); owner != nil || err == nil {
		t.Fatal("current policy was accepted as its own confirmation")
	}
	proofPath := filepath.Join(t.TempDir(), "separate-proof.json")
	if err := os.WriteFile(proofPath, known, 0600); err != nil {
		t.Fatal(err)
	}
	proof := mustOpenRC0Fixture(t, proofPath)
	confirmed, info, err := readPrivateStartupFile(proof, uint32(os.Geteuid()), naspolicy.MaxInputBytes)
	if err != nil {
		t.Fatal(err)
	}
	if owner, err := admitRC0Policy(ctx, role, installation, append(confirmed, '\n'), info); owner != nil || err == nil {
		t.Fatal("different confirmation bytes were accepted")
	}
	owner, err := admitRC0Policy(ctx, role, installation, confirmed, info)
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Close()
	if snapshot, err := owner.Snapshot(ctx); err != nil || snapshot.Revision != 1 {
		t.Fatalf("original policy was not admitted: %v", err)
	}
}

func TestManagementAPIPeerRequiresExpectedProcessAndCredentials(t *testing.T) {
	dir, err := os.MkdirTemp("", "rc0-peer-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Remove(dir) })
	addr := &net.UnixAddr{Name: filepath.Join(dir, "channel"), Net: "unix"}
	listener, err := net.ListenUnix("unix", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	client, err := net.DialUnix("unix", nil, addr)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	peer, err := listener.AcceptUnix()
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	pid, uid, gid := os.Getpid(), uint32(os.Getuid()), uint32(os.Getgid())
	if !managementAPIPeer(peer, pid, uid, gid) || managementAPIPeer(peer, pid+1, uid, gid) ||
		managementAPIPeer(peer, pid, uid+1, gid) || managementAPIPeer(peer, pid, uid, gid+1) {
		t.Fatal("wrong peer credentials admitted or original rejected")
	}
}

func mustOpenRC0Fixture(t *testing.T, path string) *os.File {
	t.Helper()
	file, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { file.Close() })
	return file
}
