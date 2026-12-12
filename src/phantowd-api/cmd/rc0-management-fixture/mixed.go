// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

//go:build linux && qemu

package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"time"

	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/processowner"
	"golang.org/x/sys/unix"
)

// The corresponding SCSI payloads are fixed in owned_session.
var mixedLUNWrites = [...][2]byte{{'Z', 'W'}, {'Q', 'R'}}

func mixedRoundFile(round int) (name, payload string) {
	name = fmt.Sprintf("round-%d", round+1)
	return name, "RC0 concurrent transfer " + name + "\n"
}

func mixedServer(ctx context.Context, credentials, secret []byte, loss mixedLoss, disableSamba bool) error {
	nic, err := nfsInterface("52:54:00:12:34:01")
	if err != nil {
		return err
	}
	if err := setNFSIPv4(ctx, nic, rc0NFSServer); err != nil {
		return err
	}
	uid, gid, err := nfsAnonymousIdentity()
	if err != nil {
		return err
	}
	volume := fmt.Sprintf(`"volumes":[{"id":"boot-data","filesystem_uuid":%q}]`, storageUUID)
	users, shares := fixtureSMBPolicy()
	confirmed := strings.NewReplacer(
		`"volumes":[]`, volume, `"users":[]`, users, `"shares":[]`, shares,
		`"exports":[]`, fixtureNFSExport(uid, gid), `"backings":[],"targets":[]`, iscsiFixtureLUNs,
	).Replace(policy)
	if err := seed(ctx, credentials, confirmed, false); err != nil {
		return fmt.Errorf("mixed state provisioning: %w", err)
	}
	if err := seedSMBAccount(ctx, secret); err != nil {
		return fmt.Errorf("mixed SMB account provisioning: %w", err)
	}
	nfsDir, err := prepareFixtureNFSFolder(uid, gid, false)
	if err != nil {
		return err
	}
	smbDir, err := prepareFixtureSMBFolder()
	if err != nil {
		return err
	}
	if err := os.WriteFile(proof, []byte(confirmed), 0600); err != nil {
		return err
	}
	backing, err := prepareFixtureISCSIBacking(ctx)
	if err != nil {
		return err
	}
	if err := prepareStorageApprovalWithEndpoints(nic.Index, "nfs", "smb", "iscsi"); err != nil {
		return err
	}
	if err := publishInitGrant(ctx, proof, func(plan *bootPlan) {
		plan.PolicySHA256 = fmt.Sprintf("%x", sha256.Sum256([]byte(confirmed)))
	}); err != nil {
		return fmt.Errorf("mixed boot grant: %w", err)
	}
	if loss == mixedNoLoss {
		if err := checkFixtureListeners(""); err != nil {
			return fmt.Errorf("mixed sockets before startup: %w", err)
		}
	}
	initStart := time.Now()
	if err := runInitHook(ctx, "start"); err != nil {
		return fmt.Errorf("mixed normal startup: %w", err)
	}
	initElapsed := time.Since(initStart)
	if err := errors.Join(checkBootStorage(true), checkPersistentServiceLocks(true), checkBootRoleLock(chapRole, true)); err != nil {
		return err
	}
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.ParseIP(rc0NFSServer), Port: 30001})
	if err != nil {
		return err
	}
	defer listener.Close()
	deadline, _ := ctx.Deadline()
	if err := listener.SetDeadline(deadline); err != nil {
		return err
	}
	fmt.Println("PHANTOWD_RC0_MIXED_LISTENING scope=qemu-armv5")
	peer, err := acceptNFSTestPeer(listener, rc0NFSAllowed, deadline)
	if err != nil {
		return err
	}
	defer peer.Close()
	if err := listener.Close(); err != nil {
		return fmt.Errorf("close mixed rendezvous listener: %w", err)
	}
	if err := readNFSTestMessage(peer, "ready\n"); err != nil {
		return err
	}
	if loss != mixedNoLoss {
		return proveMixedQuarantine(ctx, credentials, peer, smbDir, nfsDir, backing, uid, gid, loss)
	}

	// An ordinary management-only stop has no NFS drain confirmation.
	var exit *exec.ExitError
	if err := runInitHook(ctx, "stop"); !errors.As(err, &exit) || ctx.Err() != nil {
		return errors.New("ordinary stop accepted live mixed services")
	}
	var before fixtureSystemObservation
	var roundMemory [len(mixedLUNWrites)]uint64
	var memoryBeforePressure, memoryAfterPressure uint64
	var cpuActive, cpuTotal uint64
	var managementElapsed, transferElapsed time.Duration
	_, err = observeHTTPSWithProbe(ctx, credentials, func(client *http.Client) error {
		var err error
		before, err = readFixtureSystemObservation(ctx, client)
		if err != nil {
			return err
		}
		cpuStart, err := readGuestCPUCounters()
		if err != nil {
			return fmt.Errorf("initial CPU sample: %w", err)
		}
		var pressure []byte
		defer func() {
			if pressure != nil {
				_ = unix.Munmap(pressure)
			}
		}()
		transferStart := time.Now()
		for round, blocks := range mixedLUNWrites {
			if round == 1 {
				baseline, err := readFixtureSystemObservation(ctx, client)
				if err != nil {
					return err
				}
				memoryBeforePressure = *baseline.Memory.AvailableBytes
				pressure, err = allocateMixedMemory(memoryBeforePressure)
				if err != nil {
					return fmt.Errorf("mixed memory pressure: %w", err)
				}
			}
			if _, err := io.WriteString(peer, "write\n"); err != nil {
				return err
			}
			if round == 0 {
				want := map[string]string{"smb": "admitted", "nfs": "admitted", "iscsi": "admitted"}
				status, cancel := context.WithTimeout(ctx, fixtureRuntimeStatusTimeout)
				err := awaitFixtureRuntimeStatus(status, client, want, nil)
				cancel()
				if err != nil {
					return fmt.Errorf("mixed services not simultaneously admitted: %w", err)
				}
			}
			managementStart := time.Now()
			active, err := readFixtureSystemObservation(ctx, client)
			managementElapsed = max(managementElapsed, time.Since(managementStart))
			if err != nil {
				return err
			}
			if err := checkFixtureClockObservation(active); err != nil {
				return err
			}
			if before.Memory.TotalBytes != active.Memory.TotalBytes {
				return errors.New("mixed system memory total changed between observations")
			}
			roundMemory[round] = *active.Memory.AvailableBytes
			if round == 1 && roundMemory[round]+mixedPressureDelta > memoryBeforePressure {
				return errors.New("mixed guest memory did not fall during the pressure round")
			}
			name, payload := mixedRoundFile(round)
			if err := verifyMixedServerRound(ctx, peer, smbDir+"/"+name, payload); err != nil {
				return fmt.Errorf("mixed SMB round %d: %w", round+1, err)
			}
			if err := errors.Join(verifyNFSWritePayload(nfsDir+"/"+name, payload, uid, gid),
				checkISCSIBackings(backing, blocks)); err != nil {
				return fmt.Errorf("mixed backing data in round %d: %w", round+1, err)
			}
			if round == 0 {
				err := withFullFixtureSpace(storageSource, 16<<20, func() error {
					if _, err := io.WriteString(peer, "volume-full\n"); err != nil {
						return err
					}
					if err := readNFSTestMessage(peer, "full-checked\n"); err != nil {
						return err
					}
					var fs unix.Statfs_t
					if err := unix.Statfs(storageSource, &fs); err != nil || fs.Bavail != 0 {
						return errors.New("mixed iSCSI full-volume write left the volume with available blocks")
					}
					_, observed := readFixtureSystemObservation(ctx, client)
					return errors.Join(observed, verifyNFSWritePayload(nfsDir+"/"+name, payload, uid, gid),
						checkISCSIBackings(backing, [2]byte{'D', 'E'}))
				})
				if err != nil {
					return fmt.Errorf("mixed full data volume: %w", err)
				}
			}
		}
		if err := unix.Munmap(pressure); err != nil {
			return fmt.Errorf("release mixed memory pressure: %w", err)
		}
		pressure = nil
		released, err := readFixtureSystemObservation(ctx, client)
		if err != nil {
			return err
		}
		memoryAfterPressure = *released.Memory.AvailableBytes
		if memoryAfterPressure < roundMemory[1]+mixedPressureDelta {
			return errors.New("mixed guest memory did not recover after the pressure round")
		}
		transferElapsed = time.Since(transferStart)
		cpuEnd, err := readGuestCPUCounters()
		if err != nil {
			return fmt.Errorf("final CPU sample: %w", err)
		}
		cpuActive, cpuTotal, err = guestCPUTicks(cpuStart, cpuEnd)
		if err != nil || !disableSamba {
			return err
		}
		return proveMixedSambaDisable(ctx, peer, client, smbDir, nfsDir, backing, uid, gid)
	})
	if err != nil {
		return fmt.Errorf("mixed transfer and management: %w", err)
	}
	if err := drainMixedServices(ctx, peer, credentials); err != nil {
		return err
	}
	if err := errors.Join(verifyNFSRelease(ctx), checkISCSIRelease(ctx), checkBootStorage(false),
		checkPersistentServiceLocks(false), checkBootRoleLock(chapRole, false)); err != nil {
		return err
	}
	tables, err := exec.CommandContext(ctx, "/usr/sbin/nft", "-j", "list", "tables").Output()
	if err != nil || strings.Contains(string(tables), `"phantowd_smb"`) {
		return errors.Join(errors.New("mixed stop retained SMB firewall"), err)
	}
	if err := withdrawInitGrant(ctx); err != nil {
		return err
	}
	if err := checkFixtureListeners(""); err != nil {
		return fmt.Errorf("mixed sockets after drain: %w", err)
	}
	fmt.Println("PHANTOWD_RC0_MIXED_SOCKET_DRAIN tcp_listeners=zero bound_udp=zero before_start=verified after_drain=verified")
	if err := checkMixedGuestOOM(); err != nil {
		return fmt.Errorf("mixed server OOM observation: %w", err)
	}
	if _, err := io.WriteString(peer, "verified\n"); err != nil {
		return err
	}
	fmt.Printf("PHANTOWD_RC0_MIXED_OBSERVATION scope=qemu-armv5 init_us=%d transfer_window_us=%d system_request_us=%d memory_total_bytes=%d memory_before_bytes=%d memory_round1_bytes=%d memory_round2_bytes=%d cpu_active_ticks=%d cpu_total_ticks=%d\n",
		initElapsed.Microseconds(), transferElapsed.Microseconds(), managementElapsed.Microseconds(),
		before.Memory.TotalBytes, *before.Memory.AvailableBytes, roundMemory[0], roundMemory[1], cpuActive, cpuTotal)
	fmt.Printf("PHANTOWD_RC0_MIXED_ROUNDS count=%d management_each_round=true original_backings=verified\n", len(mixedLUNWrites))
	fmt.Println("PHANTOWD_RC0_MIXED_FULL_VOLUME ext4=exhausted https=authenticated retained_backings=verified resumed_writes=verified")
	fmt.Println("PHANTOWD_RC0_MIXED_FULL_ISCSI_SERVER preallocated_luns=2 no_available_blocks=verified backing_bytes=verified")
	fmt.Printf("PHANTOWD_RC0_MIXED_MEMORY_PRESSURE allocated_bytes=%d before_bytes=%d released_bytes=%d\n",
		mixedPressureBytes, memoryBeforePressure, memoryAfterPressure)
	fmt.Println("PHANTOWD_RC0_MIXED_SERVER boot=normal https=authenticated admitted=smb,nfs,iscsi writes=verified stop_without_drain=refused release=verified")
	return nil
}

func drainMixedServices(ctx context.Context, peer net.Conn, credentials []byte) error {
	if _, err := io.WriteString(peer, "release-files\n"); err != nil {
		return err
	}
	if err := readNFSTestMessage(peer, "files-closed\n"); err != nil {
		return err
	}
	// The NFS peer has flushed and unmounted. This stop reaches the real
	// service drain with the original iSCSI session still connected.
	const action = "stop-nfs-drained"
	output, err := exec.CommandContext(ctx, initHook, action).CombinedOutput()
	var exit *exec.ExitError
	if !errors.As(err, &exit) || ctx.Err() != nil ||
		!bytes.Contains(output, []byte("RC0 file service drain is pending")) {
		return fmt.Errorf("mixed stop did not report a pending drain: %q (%v)", output, err)
	}
	inode, idle, err := processowner.ObserveISCSITransport(ctx, netip.MustParseAddr(rc0NFSServer))
	if err != nil || inode == 0 || idle {
		return errors.Join(errors.New("mixed stop did not retain the active iSCSI transport"), err)
	}
	_, err = observeHTTPSWithProbe(ctx, credentials, func(client *http.Client) error {
		want := map[string]string{"smb": "admitted", "nfs": "admitted", "iscsi": "admitted"}
		status, cancel := context.WithTimeout(ctx, fixtureRuntimeStatusTimeout)
		defer cancel()
		return awaitFixtureRuntimeStatus(status, client, want, nil)
	})
	if err != nil {
		return fmt.Errorf("mixed service status during pending iSCSI drain: %w", err)
	}
	if err := errors.Join(checkBootStorage(true), checkPersistentServiceLocks(true), checkBootRoleLock(chapRole, true)); err != nil {
		return err
	}
	if _, err := io.WriteString(peer, "release-iscsi\n"); err != nil {
		return err
	}
	if err := readNFSTestMessage(peer, "closed\n"); err != nil {
		return err
	}
	if err := runInitHook(ctx, action); err != nil {
		return fmt.Errorf("mixed drain after iSCSI logout: %w", err)
	}
	fmt.Println("PHANTOWD_RC0_MIXED_DRAIN nfs=unmounted smb=disconnected iscsi=busy stop=pending https=preserved logout=verified retry=stopped")
	return nil
}

func mixedClient(ctx context.Context, loss mixedLoss, disableSamba bool) error {
	nic, err := nfsInterface("52:54:00:12:34:02")
	if err != nil {
		return err
	}
	if err := setNFSIPv4(ctx, nic, rc0NFSAllowed); err != nil {
		return err
	}
	peer, err := dialNFSTestPeer(ctx)
	if err != nil {
		return err
	}
	defer peer.Close()
	if err := mountFixtureNFS(ctx, false, false); err != nil {
		return err
	}
	defer unix.Unmount(rc0NFSClientDir, 0)

	defer os.Remove(smbAuthPath)
	smb, smbInput, err := startFixtureSMB(ctx, smbPayload)
	if err != nil {
		return err
	}
	defer reapMixedClient(smb)
	if _, err := io.WriteString(smbInput, "get marker /run/rc0-smb-original\n"); err != nil {
		return err
	}
	if err := waitSMBContents(ctx, "/run/rc0-smb-original", smbMarker); err != nil {
		return err
	}

	iscsiMode := "network-owned-hold"
	if loss != mixedNoLoss {
		iscsiMode = "network-owned-cooling-hold"
	}
	iscsi := exec.CommandContext(ctx, fixtureFile("initiator"), iscsiMode)
	iscsi.Stderr = os.Stderr
	iscsiInput, err := iscsi.StdinPipe()
	if err != nil {
		return err
	}
	out, err := iscsi.StdoutPipe()
	if err != nil {
		return errors.Join(err, iscsiInput.Close())
	}
	if err := iscsi.Start(); err != nil {
		return err
	}
	defer reapMixedClient(iscsi)
	reader := bufio.NewScanner(io.LimitReader(out, 1024))
	if !reader.Scan() || reader.Text() != "PHANTOWD_LIO_HELD_READY" {
		return errors.New("mixed iSCSI session did not open")
	}
	if _, err := io.WriteString(peer, "ready\n"); err != nil {
		return err
	}
	for round := range mixedLUNWrites {
		if err := readNFSTestMessage(peer, "write\n"); err != nil {
			return err
		}
		name, payload := mixedRoundFile(round)
		if err := runMixedClientRound(ctx, peer, smbInput, iscsiInput, reader, name, payload); err != nil {
			return fmt.Errorf("mixed client round %d: %w", round+1, err)
		}
		if _, err := io.WriteString(peer, "written\n"); err != nil {
			return err
		}
		if loss != mixedNoLoss {
			return verifyMixedQuarantineClient(ctx, peer, iscsi, iscsiInput, reader, loss)
		}
		if round == 0 {
			if err := checkMixedClientFullVolume(ctx, peer, smbInput, iscsiInput, reader, name, payload); err != nil {
				return err
			}
		}
	}
	if disableSamba {
		if err := proveMixedSambaDisableClient(ctx, peer, iscsiInput, reader); err != nil {
			return err
		}
		reapMixedClient(smb)
	}
	if err := readNFSTestMessage(peer, "release-files\n"); err != nil {
		return err
	}
	if err := unix.Unmount(rc0NFSClientDir, 0); err != nil {
		return err
	}
	if !disableSamba {
		if _, err := io.WriteString(smbInput, "quit\n"); err != nil {
			return err
		}
		if err := errors.Join(smbInput.Close(), smb.Wait()); err != nil {
			return err
		}
	}
	if _, err := io.WriteString(peer, "files-closed\n"); err != nil {
		return err
	}
	if err := readNFSTestMessage(peer, "release-iscsi\n"); err != nil {
		return err
	}
	if _, err := io.WriteString(iscsiInput, "L\n"); err != nil || !reader.Scan() ||
		reader.Text() != "PHANTOWD_LIO_CLIENT_READY case=network-owned-hold" || reader.Scan() || reader.Err() != nil {
		return errors.Join(errors.New("mixed iSCSI logout failed"), err)
	}
	if err := errors.Join(iscsiInput.Close(), iscsi.Wait()); err != nil {
		return err
	}
	if _, err := io.WriteString(peer, "closed\n"); err != nil {
		return err
	}
	if err := readNFSTestMessage(peer, "verified\n"); err != nil {
		return err
	}
	if err := checkMixedGuestOOM(); err != nil {
		return fmt.Errorf("mixed client OOM observation: %w", err)
	}
	fmt.Println("PHANTOWD_RC0_MIXED_CLIENT sessions=concurrent nfs=fsynced smb=readback iscsi=readback disconnect=verified")
	fmt.Println("PHANTOWD_RC0_MIXED_FULL_CLIENT nfs_write=enospc nfs_read=verified smb_read=verified resumed_writes=verified")
	fmt.Println("PHANTOWD_RC0_MIXED_FULL_ISCSI_CLIENT same_socket=verified luns=2 writes=flushed readback=verified")
	return nil
}

func checkMixedClientFullVolume(ctx context.Context, peer net.Conn, smbInput, iscsiInput io.Writer,
	reader *bufio.Scanner, name, payload string) error {
	if err := readNFSTestMessage(peer, "volume-full\n"); err != nil {
		return err
	}
	if err := writeFixtureNFSFile("full-probe", strings.Repeat("w", 8192)); !errors.Is(err, unix.ENOSPC) {
		return fmt.Errorf("mixed full volume did not return ENOSPC for the NFS write: %v", err)
	}
	data, err := os.ReadFile(rc0NFSClientDir + "/" + name)
	if err != nil || string(data) != payload {
		return errors.Join(errors.New("mixed full volume lost readable NFS data"), err)
	}
	local := "/run/rc0-smb-full-readback"
	if _, err := fmt.Fprintf(smbInput, "get %s %s\n", name, local); err != nil {
		return err
	}
	transfer, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	if err := waitSMBContents(transfer, local, payload); err != nil {
		return fmt.Errorf("mixed full volume SMB readback: %w", err)
	}
	if _, err := io.WriteString(iscsiInput, "V\n"); err != nil || !reader.Scan() || reader.Text() != "PHANTOWD_LIO_HELD_FULL_WRITE_FLUSHED" {
		return errors.Join(errors.New("mixed full-volume iSCSI write and readback failed"), err, reader.Err())
	}
	_, err = io.WriteString(peer, "full-checked\n")
	return err
}

func verifyMixedServerRound(ctx context.Context, peer net.Conn, file, payload string) error {
	transfer, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	if err := waitSMBContents(transfer, file, payload); err != nil {
		return err
	}
	// Interactive smbclient consumes commands as it becomes ready. Request
	// readback only after observing the new bytes on the original volume.
	if _, err := io.WriteString(peer, "smb-readable\n"); err != nil {
		return err
	}
	if err := readNFSTestMessage(peer, "written\n"); err != nil {
		return err
	}
	var st unix.Stat_t
	if err := unix.Stat(file, &st); err != nil || st.Uid != 23000 || st.Gid != 23000 {
		return errors.Join(errors.New("mixed SMB write did not use its confirmed identity"), err)
	}
	return nil
}

func runMixedClientRound(ctx context.Context, peer net.Conn, smbInput, iscsiInput io.Writer,
	reader *bufio.Scanner, name, payload string) error {
	results := make(chan error, 3)
	go func() { results <- writeFixtureNFSFile(name, payload) }()
	go func() { results <- writeAndReadMixedSMB(ctx, peer, smbInput, name, payload) }()
	go func() {
		_, err := io.WriteString(iscsiInput, "C\n")
		if err != nil || !reader.Scan() || reader.Text() != "PHANTOWD_LIO_HELD_IO_READY" {
			results <- errors.Join(errors.New("mixed iSCSI read and write failed"), err)
			return
		}
		results <- nil
	}()
	return errors.Join(<-results, <-results, <-results)
}

func writeAndReadMixedSMB(ctx context.Context, peer net.Conn, input io.Writer, name, payload string) error {
	local := "/run/rc0-smb-" + name
	if err := os.WriteFile(local, []byte(payload), 0600); err != nil {
		return err
	}
	if _, err := fmt.Fprintf(input, "put %s %s\n", local, name); err != nil {
		return err
	}
	if err := readNFSTestMessage(peer, "smb-readable\n"); err != nil {
		return err
	}
	readback := local + "-readback"
	if _, err := fmt.Fprintf(input, "get %s %s\n", name, readback); err != nil {
		return err
	}
	transfer, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	return waitSMBContents(transfer, readback, payload)
}

func stopHeldMixedISCSI(ctx context.Context, cmd *exec.Cmd) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := cmd.Process.Kill(); err != nil {
		return err
	}
	// Wait closes the still-open command pipe once the helper has exited.
	// An ordinary exit here cannot prove that the held session was terminated.
	var exit *exec.ExitError
	if err := cmd.Wait(); !errors.As(err, &exit) {
		return fmt.Errorf("held iSCSI client did not report signal termination: %v", err)
	}
	if status, ok := exit.Sys().(syscall.WaitStatus); !ok || !status.Signaled() || status.Signal() != syscall.SIGKILL {
		return errors.New("held iSCSI client did not exit from the requested stop")
	}
	return ctx.Err()
}

func reapMixedClient(cmd *exec.Cmd) {
	if cmd.ProcessState == nil {
		// During cooling quarantine the helper may still wait for a command.
		// Terminate it before Wait closes the input pipe, which would otherwise
		// let the helper interpret EOF as a missing command.
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	}
}
