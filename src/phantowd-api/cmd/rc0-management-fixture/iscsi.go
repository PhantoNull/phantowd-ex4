// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

//go:build linux && qemu

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strings"

	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/backingpin"
	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/processowner"
	"golang.org/x/sys/unix"
)

const iscsiFixtureLUNs = `"backings":[
	{"id":"first","volume_id":"boot-data","relative_path":"iscsi/first","capacity_bytes":4096,"block_size":512,"allocation":"preallocated"},
	{"id":"second","volume_id":"boot-data","relative_path":"iscsi/second","capacity_bytes":8192,"block_size":4096,"allocation":"preallocated"}
], "targets":[{
	"id":"fixture-target","name":"iqn.2026-10.invalid.phantowd:lio-fixture","state":"enabled",
	"luns":[{"id":"first-lun","number":0,"backing_id":"first","access":"rw"},
		{"id":"second-lun","number":7,"backing_id":"second","access":"rw"}],
	"initiators":[{"name":"iqn.2026-10.invalid.phantowd:client",
		"authentication":{"mode":"chap","initiator_user":"fixture","initiator_secret_ref":"incoming"},
		"grants":[{"lun_id":"first-lun","access":"rw"},{"lun_id":"second-lun","access":"rw"}]}]
}]`

func iscsiArchiveIndex(phase string) int {
	switch phase {
	case "iscsi-archive-seed-server", "iscsi-archive-seed-client":
		return 0
	case "iscsi-archive-candidate-server", "iscsi-archive-candidate-client", "iscsi-archive-interrupt-server", "iscsi-archive-interrupt-client":
		return 1
	case "iscsi-archive-fallback-server", "iscsi-archive-fallback-client":
		return 2
	default:
		return -1
	}
}

func iscsiClient(phase string) error {
	initiator := fixtureFile("initiator")
	if phase == "iscsi-loss-client" || phase == "iscsi-storage-loss-client" {
		return backingpin.RunQEMULIONetworkPeer(initiator, true)
	}
	if archive := iscsiArchiveIndex(phase); archive >= 0 {
		if err := backingpin.RunQEMULIOArchivedNetworkPeer(initiator, archive, phase == "iscsi-archive-interrupt-client"); err != nil {
			return err
		}
		fmt.Printf("PHANTOWD_RC0_ISCSI_ARCHIVE_CLIENT phase=%s stage=%d prior_blocks=verified new_blocks=flushed\n", phase, archive)
		return nil
	}
	if err := backingpin.RunQEMULIORestoredNetworkPeer(initiator); err != nil {
		return err
	}
	fmt.Println("PHANTOWD_RC0_ISCSI_RESTORE_CLIENT lun_0=read lun_7=read before_write=true")
	return nil
}

func iscsiServer(ctx context.Context, credentials []byte, phase string) error {
	archive := iscsiArchiveIndex(phase)
	nic, err := nfsInterface("52:54:00:12:34:01")
	if err != nil {
		return err
	}
	if err := setNFSIPv4(ctx, nic, rc0NFSServer); err != nil {
		return err
	}
	volumes := fmt.Sprintf(`"volumes":[{"id":"boot-data","filesystem_uuid":%q}]`, storageUUID)
	confirmed := strings.NewReplacer(`"volumes":[]`, volumes, `"backings":[],"targets":[]`, iscsiFixtureLUNs).Replace(policy)
	if archive <= 0 {
		if err := seed(ctx, credentials, confirmed, false); err != nil {
			return fmt.Errorf("iSCSI state preparation: %w", err)
		}
	}
	if archive >= 0 {
		raw, err := os.ReadFile(root + "/nas-policy/nas-services.json")
		if err != nil || string(raw) != confirmed {
			return errors.Join(errors.New("retained iSCSI policy differs from the original confirmed bytes"), err)
		}
	}
	if err := os.WriteFile(proof, []byte(confirmed), 0600); err != nil {
		return err
	}
	backing := storageSource + "/iscsi"
	if archive <= 0 {
		backing, err = prepareFixtureISCSIBacking(ctx)
		if err != nil {
			return err
		}
	}
	if phase == "iscsi-server" || archive == 0 {
		if err := restoreFixtureISCSILUNs(ctx, backing); err != nil {
			return fmt.Errorf("restore synthetic LUNs: %w", err)
		}
	}
	if archive >= 0 {
		if err := checkArchivedFixtureISCSILUNs(backing, archive); err != nil {
			return err
		}
	}
	if err := prepareNetworkStorageApproval("iscsi", nic.Index); err != nil {
		return err
	}
	if err := publishInitGrant(ctx, proof, func(plan *bootPlan) {
		plan.PolicySHA256 = fmt.Sprintf("%x", sha256.Sum256([]byte(confirmed)))
	}); err != nil {
		return fmt.Errorf("publish iSCSI boot grant: %w", err)
	}
	if err := runInitHook(ctx, "start"); err != nil {
		return fmt.Errorf("ordinary iSCSI startup: %w", err)
	}
	if err := errors.Join(checkBootStorage(true), checkBootRoleLock(chapRole, true)); err != nil {
		return err
	}
	// The peer's first control connection means the target is already ready.
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.ParseIP(rc0NFSServer), Port: 16511})
	if err != nil {
		return err
	}
	defer listener.Close()
	deadline, _ := ctx.Deadline()
	if err := listener.SetDeadline(deadline); err != nil {
		return err
	}
	peer, err := acceptNFSTestPeer(listener, rc0NFSAllowed, deadline)
	if err != nil {
		return err
	}
	defer peer.Close()
	if err := readISCSISignal(peer, 'A'); err != nil {
		return err
	}
	if phase == "iscsi-server" {
		var exit *exec.ExitError
		if err := runFixtureCHAPRotate(ctx, 1); !errors.As(err, &exit) || ctx.Err() != nil {
			return errors.New("offline CHAP rotation was accepted while a client was connected")
		}
	}
	switch phase {
	case "iscsi-loss-server":
		return iscsiLossServer(ctx, peer, backing)
	case "iscsi-storage-loss-server":
		return iscsiStorageLossServer(ctx, credentials, peer, backing)
	}
	for attempt := 0; attempt < 2; attempt++ {
		if err := readFixtureStopReply(ctx, 'S', 'B'); err != nil {
			return err
		}
	}
	if _, err := observeServiceStatus(ctx, credentials, "iscsi", "admitted"); err != nil {
		return fmt.Errorf("HTTPS during iSCSI drain: %w", err)
	}
	if _, err := peer.Write([]byte{'F'}); err != nil {
		return err
	}
	if phase == "iscsi-archive-interrupt-server" {
		if err := readISCSISignal(peer, 'I'); err != nil {
			return err
		}
		if err := checkArchivedFixtureISCSILUNs(backing, archive+1); err != nil {
			return err
		}
		if err := syncFixtureFilesystems(backing, root); err != nil {
			return err
		}
		inode, idle, err := processowner.ObserveISCSITransport(ctx, netip.MustParseAddr(rc0NFSServer))
		if err != nil || inode == 0 || idle {
			return errors.Join(errors.New("the iSCSI session was not retained at the interruption boundary"), err)
		}
		fmt.Println("PHANTOWD_RC0_ISCSI_INTERRUPT_SERVER policy=retained data=synced state=synced session=held")
		<-ctx.Done()
		return errors.New("fixture controller did not interrupt the iSCSI server")
	}
	if err := readISCSISignal(peer, 'D'); err != nil {
		return err
	}
	if archive < 0 {
		if err := checkISCSIBackings(backing, [2]byte{'Z', 'W'}); err != nil {
			return err
		}
	}
	if err := runInitHook(ctx, "stop"); err != nil {
		return fmt.Errorf("ordinary iSCSI stop after logout: %w", err)
	}
	if err := errors.Join(checkBootStorage(false), checkBootRoleLock(chapRole, false), checkISCSIRelease(ctx)); err != nil {
		return err
	}
	if archive >= 0 {
		if err := checkArchivedFixtureISCSILUNs(backing, archive+1); err != nil {
			return err
		}
	} else if err := checkRestoredFixtureISCSILUNs(backing, true); err != nil {
		return err
	}
	if phase == "iscsi-server" {
		var exit *exec.ExitError
		if err := runFixtureCHAPRotate(ctx, 1); !errors.As(err, &exit) || ctx.Err() != nil {
			return errors.New("offline CHAP rotation was accepted with the old storage grant still published")
		}
	}
	if err := withdrawInitGrant(ctx); err != nil {
		return err
	}
	fmt.Println("PHANTOWD_RC0_ISCSI_SERVER boot=init storage=approved chap=retained busy_stop=refused https=preserved write=verified release=verified")
	if archive >= 0 {
		fmt.Printf("PHANTOWD_RC0_ISCSI_ARCHIVE_SERVER phase=%s stage=%d saved_policy=verified retained_chap=verified backing_bytes=verified\n", phase, archive)
	} else {
		fmt.Println("PHANTOWD_RC0_ISCSI_RESTORE_SERVER backup=unchanged restored_checkpoints=retained protocol_writes=verified extents=verified")
	}
	if phase == "iscsi-server" {
		return reopenFixtureWithRotatedCHAP(ctx, peer, nic.Index, confirmed, backing)
	}
	return nil
}

func reopenFixtureWithRotatedCHAP(ctx context.Context, peer net.Conn, index int, policy, backing string) error {
	var exit *exec.ExitError
	if err := runFixtureCHAPRotate(ctx, 2); !errors.As(err, &exit) || ctx.Err() != nil {
		return errors.New("offline CHAP rotation accepted a stale vault revision")
	}
	intent := chapRole + "/.chap-secrets.intent"
	if err := os.WriteFile(intent, nil, 0600); err != nil {
		return err
	}
	var before, after unix.Stat_t
	if err := unix.Stat(intent, &before); err != nil {
		return err
	}
	if err := runFixtureCHAPRotate(ctx, 1); !errors.As(err, &exit) || ctx.Err() != nil {
		return errors.New("offline CHAP rotation accepted an interrupted credential publication")
	}
	if err := runFixtureCHAPRevision(ctx, "--resume-rc0-iscsi-rotation", 1, "synthetic-rotated-only-2026"); !errors.As(err, &exit) || ctx.Err() != nil {
		return errors.New("recovery accepted the old CHAP revision before rename")
	}
	if err := unix.Stat(intent, &after); err != nil || after != before {
		return errors.Join(errors.New("offline CHAP rotation changed retained intent"), err)
	}
	if err := publishFixtureISCSIStage(ctx, intent, before); err != nil {
		return err
	}
	if err := recoverFixtureCommittedCHAP(ctx, intent); err != nil {
		return err
	}
	if err := runFixtureCHAPRotate(ctx, 1); err != nil {
		return fmt.Errorf("reconcile committed CHAP rotation: %w", err)
	}
	if err := prepareStorageApprovalAtRevision(index, 2, "iscsi"); err != nil {
		return err
	}
	if err := publishInitGrant(ctx, proof, func(plan *bootPlan) {
		plan.PolicySHA256 = fmt.Sprintf("%x", sha256.Sum256([]byte(policy)))
	}); err != nil {
		return err
	}
	if err := runInitHook(ctx, "start"); err != nil {
		return fmt.Errorf("iSCSI startup with confirmed CHAP revision: %w", err)
	}
	if _, err := peer.Write([]byte{'R'}); err != nil {
		return err
	}
	if err := readISCSISignal(peer, 'V'); err != nil {
		return err
	}
	if err := runInitHook(ctx, "stop"); err != nil {
		return err
	}
	if err := errors.Join(checkISCSIRelease(ctx), checkBootStorage(false), checkBootRoleLock(chapRole, false),
		checkRestoredFixtureISCSILUNs(backing, true), checkISCSIBackings(backing, [2]byte{'Z', 'W'})); err != nil {
		return err
	}
	if err := withdrawInitGrant(ctx); err != nil {
		return err
	}
	fmt.Println("PHANTOWD_RC0_ISCSI_ROTATION live=refused old_grant=refused stale=refused intent=retained retry=verified revision=2 original_luns=verified")
	return nil
}

func publishFixtureISCSIStage(ctx context.Context, intent string, intentBefore unix.Stat_t) error {
	const old = "synthetic-chap-only-2026"
	const next = "synthetic-rotated-only-2026"
	pending := chapRole + "/.chap-secrets.pending"
	current := chapRole + "/chap-secrets.json"
	data := fixtureSingleCHAPRevision(2, next)
	if err := os.WriteFile(pending, data, 0600); err != nil {
		clear(data)
		return err
	}
	clear(data)
	var original, after unix.Stat_t
	if err := unix.Lstat(pending, &original); err != nil {
		return err
	}
	for range 2 {
		if err := runFixtureCHAPStagePublication(ctx,
			fixtureSingleCHAPRevision(1, old), fixtureSingleCHAPRevision(2, next), false, old, next); err != nil {
			return fmt.Errorf("publish approved staged CHAP rotation: %w", err)
		}
		if unix.Lstat(current, &after) != nil || after.Dev != original.Dev || after.Ino != original.Ino ||
			unix.Lstat(intent, &after) != nil || after != intentBefore {
			return errors.New("CHAP stage publication changed the original inode or active intent")
		}
	}
	fmt.Println("PHANTOWD_RC0_ISCSI_ROTATION_STAGE approved=published original_inode=retained intent=preserved retry=verified")
	return nil
}

func recoverFixtureCommittedCHAP(ctx context.Context, intent string) error {
	const mode = "--resume-rc0-iscsi-rotation"
	const next = "synthetic-rotated-only-2026"
	current := chapRole + "/chap-secrets.json"
	var original, after unix.Stat_t
	if err := unix.Stat(current, &original); err != nil {
		return err
	}
	var before unix.Stat_t
	if err := unix.Stat(intent, &before); err != nil {
		return err
	}
	var exit *exec.ExitError
	if err := runFixtureCHAPRevision(ctx, mode, 1, "synthetic-unapproved-2026"); !errors.As(err, &exit) || ctx.Err() != nil {
		return errors.New("rotation recovery accepted different private values")
	}
	pending := chapRole + "/.chap-secrets.pending"
	if err := os.WriteFile(pending, []byte("unpublished fixture replacement"), 0600); err != nil {
		return err
	}
	if err := runFixtureCHAPRevision(ctx, mode, 1, next); !errors.As(err, &exit) || ctx.Err() != nil {
		return errors.New("rotation recovery accepted a second pending file")
	}
	if err := unix.Stat(intent, &after); err != nil || after != before {
		return errors.Join(errors.New("rotation recovery changed the barrier before confirmation"), err)
	}
	if err := os.Remove(pending); err != nil {
		return err
	}
	for range 2 {
		if err := runFixtureCHAPRevision(ctx, mode, 1, next); err != nil {
			return fmt.Errorf("confirm already published CHAP revision: %w", err)
		}
	}
	if unix.Stat(current, &after) != nil || after != original || unix.Lstat(intent, &after) != unix.ENOENT {
		return errors.New("rotation recovery replaced the original published credential inode or retained the barrier")
	}
	fmt.Println("PHANTOWD_RC0_ISCSI_ROTATION_RECOVERY pre_rename=refused mismatch=refused pending=refused published_inode=retained retry=verified")
	return nil
}

func prepareFixtureISCSIBacking(ctx context.Context) (string, error) {
	// This value belongs to the repository's disposable libiscsi peer.
	const secret = "synthetic-chap-only-2026"
	input := fmt.Appendf(nil, `{"format":"phantowd-chap-credentials","schema_version":1,"revision":1,"entries":[{"ref":"incoming","secret":%q}]}`, secret)
	if err := runFixtureCHAPProvision(ctx, proof, input, secret); err != nil {
		return "", fmt.Errorf("iSCSI fixture credentials: %w", err)
	}
	backing := storageSource + "/iscsi"
	if err := os.Mkdir(backing, 0700); err != nil {
		return "", err
	}
	for i, name := range []string{"first", "second"} {
		file, err := os.OpenFile(backing+"/"+name, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0600)
		if err != nil {
			return "", err
		}
		allocate := unix.Fallocate(int(file.Fd()), 0, 0, int64(4096*(i+1)))
		if err := errors.Join(allocate, file.Sync(), file.Close()); err != nil {
			return "", err
		}
	}
	return backing, nil
}

func checkISCSIBackings(backing string, sent [2]byte) error {
	for i, name := range []string{"first", "second"} {
		block := []int{512, 4096}[i]
		body, err := os.ReadFile(backing + "/" + name)
		if err != nil || len(body) != 4096*(i+1) || !bytes.Equal(body[block:2*block], bytes.Repeat([]byte{sent[i]}, block)) {
			return errors.New("iSCSI writes did not reach the original backing files")
		}
	}
	return nil
}
func readISCSISignal(conn net.Conn, expected byte) error {
	var signal [1]byte
	_, err := io.ReadFull(conn, signal[:])
	if err != nil || signal[0] != expected {
		return errors.Join(errors.New("iSCSI peer signal differed"), err)
	}
	return nil
}

func checkISCSIRelease(ctx context.Context) error {
	var fs unix.Statfs_t
	if unix.Statfs("/sys/kernel/config", &fs) != nil || fs.Type != unix.SYSFS_MAGIC {
		return errors.New("iSCSI platform did not restore its sysfs point")
	}
	ino, idle, err := processowner.ObserveISCSITransport(ctx, netip.MustParseAddr(rc0NFSServer))
	if err != nil || ino != 0 || !idle {
		return errors.New("iSCSI transport did not disappear")
	}
	tables, err := exec.CommandContext(ctx, "/usr/sbin/nft", "-j", "list", "tables").Output()
	if err != nil || bytes.Contains(tables, []byte("phantowd_iscsi")) {
		return errors.New("iSCSI ingress filter did not disappear")
	}
	return nil
}
