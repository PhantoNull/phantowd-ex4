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

func proveMixedCoolingLoss(ctx context.Context, credentials []byte, peer net.Conn, smbDir, nfsDir, backing string, uid, gid int) error {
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
		if err := expectMixedCoolingStatus(ctx, client, admitted, nil, "qemu_research"); err != nil {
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
		reasons := map[string]string{"smb": "cooling_unverified", "nfs": "cooling_unverified", "iscsi": "cooling_unverified"}
		if err := withUnverifiedCoolingModel(func() error {
			return errors.Join(expectMixedCoolingStatus(ctx, client, review, reasons, "verification_required"),
				waitForSMBQuarantine(ctx), waitForNFSQuarantine(ctx), waitForISCSIQuarantine(ctx))
		}); err != nil {
			return err
		}
		// The platform check reads the original model again. The retained
		// supervisor must keep all quarantines while that evidence is visible.
		status, err := runFixtureCoolingConsole(ctx)
		if err != nil || status != "cooling=qemu-research soc_temperature_status=not-applicable\n" {
			return errors.New("fixture did not restore the original model observation")
		}
		if _, err := io.WriteString(peer, "cooling-quarantined\n"); err != nil {
			return err
		}
		if err := readNFSTestMessage(peer, "cooling-blocked\n"); err != nil {
			return err
		}
		if err := expectMixedCoolingStatus(ctx, client, review, reasons, "verification_required"); err != nil {
			return err
		}
		return errors.Join(verifyData(), checkBootStorage(true), waitForSMBQuarantine(ctx),
			waitForNFSQuarantine(ctx), waitForISCSIQuarantine(ctx))
	})
	if err != nil {
		return err
	}
	if _, err := io.WriteString(peer, "verified\n"); err != nil {
		return err
	}
	fmt.Println("PHANTOWD_RC0_MIXED_COOLING_SERVER admitted=smb,nfs,iscsi runtime_loss=latched model_restored=verified ingress=quarantined data=preserved https=authenticated")
	return nil
}

func expectMixedCoolingStatus(ctx context.Context, client *http.Client, want, reasons map[string]string, gate string) error {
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
		// Owners observe cooling loss on separate watchdog ticks. Read a full
		// matching snapshot only after all three have completed quarantine.
		select {
		case <-budget.Done():
			return fmt.Errorf("cooling status did not settle to %q: gate=%q, services=%v, reasons=%v: %w",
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

func verifyMixedCoolingClient(ctx context.Context, peer net.Conn, initiator *exec.Cmd, input io.Writer, output *bufio.Scanner) error {
	if err := readNFSTestMessage(peer, "cooling-quarantined\n"); err != nil {
		return err
	}
	dialer := net.Dialer{Timeout: 800 * time.Millisecond}
	for _, port := range []string{"445", "111", "2049", "20048", "3260"} {
		conn, err := dialer.DialContext(ctx, "tcp4", net.JoinHostPort(rc0NFSServer, port))
		if err == nil {
			conn.Close()
			return fmt.Errorf("loss of cooling approval left TCP port %s reachable", port)
		}
		var timeout net.Error
		if !errors.As(err, &timeout) || !timeout.Timeout() || ctx.Err() != nil {
			return fmt.Errorf("cooling quarantine did not drop TCP port %s: %w", port, err)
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
	fmt.Println("PHANTOWD_RC0_MIXED_COOLING_ISCSI_READ session=original request=sent result=timeout reconnect=disabled")
	if _, err := io.WriteString(peer, "cooling-blocked\n"); err != nil {
		return err
	}
	if err := readNFSTestMessage(peer, "verified\n"); err != nil {
		return err
	}
	if err := stopHeldMixedISCSI(ctx, initiator); err != nil {
		return fmt.Errorf("stop held iSCSI client after cooling quarantine: %w", err)
	}
	fmt.Println("PHANTOWD_RC0_MIXED_COOLING_CLIENT sessions=held original_writes=verified smb_new=dropped nfs_new=dropped nfs_mounted_io=blocked iscsi_new=dropped")
	return nil
}
