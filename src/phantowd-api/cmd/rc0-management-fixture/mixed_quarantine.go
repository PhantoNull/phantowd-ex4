// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

//go:build linux && qemu

package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"os"
	"os/exec"
	"time"

	"golang.org/x/sys/unix"
)

type mixedLoss int

const (
	mixedNoLoss mixedLoss = iota
	mixedCoolingLoss
	mixedStorageReadOnly
	mixedDiskDetach
)

func proveMixedQuarantine(ctx context.Context, credentials []byte, peer net.Conn, smbDir, nfsDir, backing string, uid, gid int, loss mixedLoss) error {
	change, reason, gate := withUnverifiedCoolingModel, "cooling_unverified", "admission_lost"
	switch loss {
	case mixedStorageReadOnly:
		change, reason, gate = withReadOnlyFixtureSource, storageReviewReason, "qemu_research"
	case mixedDiskDetach:
		change, reason, gate = detachFixtureDataDisk, storageReviewReason, "qemu_research"
	}
	name, payload := mixedRoundFile(0)
	verifyData := func() error {
		return errors.Join(waitSMBContents(ctx, smbDir+"/"+name, payload),
			verifyNFSWritePayload(nfsDir+"/"+name, payload, uid, gid),
			checkISCSIBackings(backing, mixedLUNWrites[0]))
	}
	_, err := observeHTTPSWithProbe(ctx, credentials, func(client *http.Client) error {
		if _, err := io.WriteString(peer, "write\n"); err != nil {
			return err
		}
		admitted := map[string]string{"smb": "admitted", "nfs": "admitted", "iscsi": "admitted"}
		if err := awaitMixedQuarantineStatus(ctx, client, admitted, nil, "qemu_research"); err != nil {
			return err
		}
		if err := verifyMixedServerRound(ctx, peer, smbDir+"/"+name, payload); err != nil {
			return err
		}
		if err := verifyData(); err != nil {
			return err
		}
		if err := os.WriteFile(nfsDir+"/"+retainedNFSFile, []byte(rc0NFSGreeting), 0644); err != nil {
			return err
		}
		review := map[string]string{"smb": "review_required", "nfs": "review_required", "iscsi": "review_required"}
		reasons := map[string]string{"smb": reason, "nfs": reason, "iscsi": reason}
		if err := change(func() error {
			return errors.Join(awaitMixedQuarantineStatus(ctx, client, review, reasons, gate),
				waitForSMBQuarantine(ctx), waitForNFSQuarantine(ctx), waitForISCSIQuarantine(ctx))
		}); err != nil {
			return err
		}
		if loss == mixedCoolingLoss {
			status, err := runFixtureCoolingConsole(ctx)
			if err != nil || status != "cooling=qemu-research soc_temperature_status=not-applicable\n" {
				return errors.New("fixture did not restore the original model observation")
			}
		}
		if _, err := io.WriteString(peer, "quarantined\n"); err != nil {
			return err
		}
		if err := readNFSTestMessage(peer, "blocked\n"); err != nil {
			return err
		}
		if err := awaitMixedQuarantineStatus(ctx, client, review, reasons, gate); err != nil {
			return err
		}
		var dataErr error
		if loss != mixedDiskDetach {
			dataErr = verifyData()
		}
		return errors.Join(dataErr, checkBootStorage(true), waitForSMBQuarantine(ctx),
			waitForNFSQuarantine(ctx), waitForISCSIQuarantine(ctx))
	})
	if err != nil {
		return err
	}
	if _, err := io.WriteString(peer, "verified\n"); err != nil {
		return err
	}
	switch loss {
	case mixedDiskDetach:
		fmt.Println("PHANTOWD_RC0_MIXED_DISK_SERVER admitted=smb,nfs,iscsi device=detached mounts=retained ingress=quarantined https=authenticated")
	case mixedStorageReadOnly:
		fmt.Println("PHANTOWD_RC0_MIXED_STORAGE_SERVER admitted=smb,nfs,iscsi source=read-only same_mount=verified original_bind=writable source_restored=review cooling=verified ingress=quarantined data=preserved https=authenticated")
	default:
		fmt.Println("PHANTOWD_RC0_MIXED_COOLING_SERVER admitted=smb,nfs,iscsi runtime_loss=latched model_restored=verified ingress=quarantined data=preserved https=authenticated")
	}
	return nil
}

func awaitMixedQuarantineStatus(ctx context.Context, client *http.Client, want, reasons map[string]string, gate string) error {
	budget, cancel := context.WithTimeout(ctx, fixtureRuntimeStatusTimeout)
	defer cancel()
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	for {
		observed, err := readFixtureRuntimeStatus(budget, client)
		if err != nil {
			return err
		}
		if observed.CoolingGate == gate && maps.Equal(observed.Services, want) && maps.Equal(observed.ReviewReasons, reasons) {
			return nil
		}
		// Each service observes the change on its own watchdog tick.
		select {
		case <-budget.Done():
			return fmt.Errorf("mixed status did not settle with cooling %q: gate=%q, services=%v, reasons=%v: %w",
				gate, observed.CoolingGate, observed.Services, observed.ReviewReasons, budget.Err())
		case <-ticker.C:
		}
	}
}

func withUnverifiedCoolingModel(run func() error) (result error) {
	const alternate = "/run/cooling-fixture-runtime-model"
	const model = "/sys/firmware/devicetree/base/model"
	if err := os.WriteFile(alternate, []byte("Unverified board fixture\x00"), 0600); err != nil {
		return err
	}
	defer func() { result = errors.Join(result, os.Remove(alternate)) }()
	if err := unix.Mount(alternate, model, "", unix.MS_BIND, ""); err != nil {
		return err
	}
	defer func() { result = errors.Join(result, unix.Unmount(model, 0)) }()
	return run()
}

func verifyMixedQuarantineClient(ctx context.Context, peer net.Conn, initiator *exec.Cmd, input io.Writer, output *bufio.Scanner, loss mixedLoss) error {
	if err := readNFSTestMessage(peer, "quarantined\n"); err != nil {
		return err
	}
	dialer := net.Dialer{Timeout: 800 * time.Millisecond}
	for _, port := range append(fixtureNFSPorts(), "445", "3260") {
		conn, err := dialer.DialContext(ctx, "tcp4", net.JoinHostPort(rc0NFSServer, port))
		if err == nil {
			conn.Close()
			return fmt.Errorf("mixed quarantine left TCP port %s reachable", port)
		}
		var timeout net.Error
		if !errors.As(err, &timeout) || !timeout.Timeout() || ctx.Err() != nil {
			return fmt.Errorf("mixed quarantine did not drop TCP port %s: %w", port, err)
		}
	}
	if _, err := os.ReadFile(rc0NFSClientDir + "/" + retainedNFSFile); !errors.Is(err, unix.EIO) && !errors.Is(err, unix.ETIMEDOUT) {
		return fmt.Errorf("existing NFS mount did not lose access: %v", err)
	}
	if _, err := io.WriteString(input, "B\n"); err != nil {
		return err
	}
	if !output.Scan() || output.Text() != "PHANTOWD_LIO_HELD_READ_BLOCKED" {
		return errors.Join(errors.New("original iSCSI session did not prove a blocked read"), output.Err())
	}
	proof := "PHANTOWD_RC0_MIXED_COOLING"
	switch loss {
	case mixedStorageReadOnly:
		proof = "PHANTOWD_RC0_MIXED_STORAGE"
	case mixedDiskDetach:
		proof = "PHANTOWD_RC0_MIXED_DISK"
	}
	fmt.Printf("%s_ISCSI_READ session=original request=sent result=timeout reconnect=disabled\n", proof)
	if _, err := io.WriteString(peer, "blocked\n"); err != nil {
		return err
	}
	if err := readNFSTestMessage(peer, "verified\n"); err != nil {
		return err
	}
	if err := stopHeldMixedISCSI(ctx, initiator); err != nil {
		return fmt.Errorf("stop held iSCSI client after quarantine: %w", err)
	}
	fmt.Printf("%s_CLIENT sessions=held original_writes=verified smb_new=dropped nfs_new=dropped nfs_mounted_io=blocked iscsi_new=dropped\n", proof)
	return nil
}
