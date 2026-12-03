//go:build qemu && linux

// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package backingpin

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"time"

	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/iscsipolicy"
	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/mountowner"
	"golang.org/x/sys/unix"
)

const lioFixtureControl = "192.0.2.1:16511"
const lioFixturePortal = "192.0.2.1:3260"

func qemuLIONetworkServer() error {
	anchor, original, err := openLIOPlatformAnchor()
	if err != nil {
		return err
	}
	if err := anchor.Close(); err != nil {
		return err
	}
	if err := qemuLIOPlatformRefusals(); err != nil {
		fmt.Println("PHANTOWD_LIO_ERROR phase=config-domain-refusals")
		return err
	}
	if err := mountowner.WithQEMUMountedSet("/srv/phantowd/volumes/qemu-only", func(set *mountowner.MountedVolumeSet) error {
		workspace, err := os.MkdirTemp("/srv/phantowd/volumes/qemu-plan", "lio-network-")
		if err != nil {
			return err
		}
		defer os.RemoveAll(workspace) // Synthetic fixture data after the target owner returns.
		if err := qemuLIOAllocationRefusals(set, workspace); err != nil {
			return err
		}
		return runQEMULIOTargetCase(set, workspace, "network")
	}); err != nil {
		return err
	}
	anchor, restored, err := openLIOPlatformAnchor()
	if err != nil || anchor.Close() != nil || original != restored {
		return ErrReview
	}
	fmt.Println("PHANTOWD_LIO_PLATFORM_READY occupied=preserved foreign=preserved mounted=owned roles=released anchor=restored")
	fmt.Println("PHANTOWD_LIO_NETWORK_SERVER portal=verified busy_transport=observed fence=verified retryable_drain=verified data=verified teardown=verified")
	return nil
}

func qemuLIOPlatformRefusals() error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	const flags = unix.MS_NOSUID | unix.MS_NODEV | unix.MS_NOEXEC
	if err := unix.Mount("configfs", lioConfigMount, "configfs", flags, ""); err != nil {
		return err
	}
	before, original, err := openLIOConfigDirectory(nil, lioConfigMount)
	if err != nil || before.Close() != nil {
		return ErrReview
	}
	domain, refusal := openLIOConfigDomain(ctx, true)
	after, observed, err := openLIOConfigDirectory(nil, lioConfigMount)
	if domain != nil || !errors.Is(refusal, ErrUnavailable) || err != nil || after.Close() != nil ||
		observed != original || unix.Unmount(lioConfigMount, 0) != nil {
		return ErrReview
	}
	foreign := "/run/phantowd-lio/foreign-config"
	if os.Mkdir(foreign, 0700) != nil || unix.Mount("configfs", foreign, "configfs", flags, "") != nil {
		return ErrReview
	}
	role := foreign + "/target/iscsi"
	if os.Mkdir(role, 0755) != nil {
		return ErrReview
	}
	fabric, err := os.Stat(role)
	if err != nil {
		return err
	}
	domain, refusal = openLIOConfigDomain(ctx, true)
	retained, err := os.Stat(role)
	if domain != nil || !errors.Is(refusal, ErrReview) || err != nil || !os.SameFile(fabric, retained) ||
		os.Remove(role) != nil || unix.Unmount(foreign, 0) != nil || os.Remove(foreign) != nil {
		return ErrReview
	}
	return nil
}

func provisionQEMUPreallocatedBacking(path string, size int64) error {
	file, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	allocate := unix.Fallocate(int(file.Fd()), 0, 0, size)
	return errors.Join(allocate, file.Sync(), file.Close())
}

func qemuLIOAllocationRefusals(set *mountowner.MountedVolumeSet, workspace string) (result error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	lease, _, err := set.Acquire(ctx)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, lease.Close()) }()
	const size = 3 * 4096
	path := filepath.Join(workspace, "allocation-control")
	if err := provisionQEMUPreallocatedBacking(path, size); err != nil {
		return err
	}
	definition := iscsipolicy.Backing{ID: "fixture-allocation", VolumeID: "qemu-plan", CapacityBytes: size,
		RelativePath: filepath.Base(workspace) + "/allocation-control", BlockSize: 512, Allocation: "preallocated"}
	input, err := openPreallocatedTargetBacking(ctx, lease, definition)
	if err != nil {
		return err
	}
	punchErr := unix.Fallocate(int(input.file.Fd()), unix.FALLOC_FL_PUNCH_HOLE|unix.FALLOC_FL_KEEP_SIZE, 4096, 4096)
	probe := &writableOwner{pin: input.pin, file: input.file}
	recheckErr := probe.checkPreallocatedBinding(ctx, size)
	if err := errors.Join(punchErr, input.file.Close(), input.pin.Close()); err != nil {
		return err
	}
	if !errors.Is(recheckErr, ErrReview) {
		return ErrReview
	}
	refused, err := openPreallocatedTargetBacking(ctx, lease, definition)
	if err == nil {
		return errors.Join(ErrReview, refused.file.Close(), refused.pin.Close())
	}
	if !errors.Is(err, ErrUnavailable) {
		return err
	}
	fmt.Println("PHANTOWD_LIO_ALLOCATION_READY ext4_unwritten=admitted same_size_hole=refused preflight_drift=refused")
	return nil
}

func qemuLIONetworkExchange(ctx context.Context, owner *writableOwner) error {
	addr, err := net.ResolveTCPAddr("tcp4", lioFixtureControl)
	if err != nil {
		return err
	}
	listener, err := net.ListenTCP("tcp4", addr)
	if err != nil {
		return err
	}
	defer listener.Close()
	deadline, _ := ctx.Deadline()
	if err := listener.SetDeadline(deadline); err != nil {
		return err
	}
	control, err := listener.AcceptTCP()
	if err != nil {
		return err
	}
	defer control.Close()
	if control.RemoteAddr().(*net.TCPAddr).IP.String() != "192.0.2.2" ||
		control.SetDeadline(deadline) != nil || !readLIOFixtureSignal(control, 'A') {
		return ErrReview
	}
	for attempt := 0; attempt < 2; attempt++ {
		if !errors.Is(owner.drainTarget(ctx), ErrBusy) || owner.phase != writableActive || owner.stopAttempted {
			return ErrReview
		}
	}
	if _, err := control.Write([]byte{'F'}); err != nil || !readLIOFixtureSignal(control, 'D') {
		return ErrReview
	}
	for attempt := 0; attempt < 30; attempt++ {
		err := owner.drainTarget(ctx)
		if !errors.Is(err, ErrBusy) {
			if err == nil && (owner.phase != writableActive || owner.stopAttempted) {
				return ErrReview
			}
			return err
		}
		time.Sleep(100 * time.Millisecond)
	}
	return ErrReview
}

func RunQEMULIONetworkPeer(initiator string, loss bool) error {
	return runQEMULIONetworkPeer(initiator, "network-owned-hold", loss, false)
}

func RunQEMULIORestoredNetworkPeer(initiator string) error {
	return runQEMULIONetworkPeer(initiator, "network-restored-owned-hold", false, false)
}

func RunQEMULIOArchivedNetworkPeer(initiator string, stage int, interrupt bool) error {
	modes := [...]string{"network-archive-seed", "network-archive-candidate", "network-archive-fallback"}
	if stage < 0 || stage >= len(modes) || (interrupt && stage != 1) {
		return ErrReview
	}
	return runQEMULIONetworkPeer(initiator, modes[stage], false, interrupt)
}

func runQEMULIONetworkPeer(initiator, mode string, loss, interrupt bool) error {
	ctx, cancel := context.WithTimeout(context.Background(), 75*time.Second)
	defer cancel()
	var control net.Conn
	for ctx.Err() == nil {
		dialer := net.Dialer{Timeout: 500 * time.Millisecond}
		conn, err := dialer.DialContext(ctx, "tcp4", lioFixtureControl)
		if err == nil {
			control = conn
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if control == nil {
		return ErrUnavailable
	}
	defer control.Close()
	deadline, _ := ctx.Deadline()
	if control.SetDeadline(deadline) != nil || !qemuLIOConnectionDropped(ctx, "192.0.2.3") {
		return ErrReview
	}
	cmd := exec.CommandContext(ctx, initiator, mode)
	cmd.Env, cmd.Dir = []string{"PATH=/usr/bin:/bin"}, "/run/phantowd-lio"
	in, err := cmd.StdinPipe()
	if err != nil {
		return err
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		_ = in.Close()
		return err
	}
	defer in.Close()
	defer out.Close()
	var failure bytes.Buffer
	cmd.Stderr = os.Stderr
	if loss {
		cmd.Stderr = &failure
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	defer func() {
		if cmd.ProcessState == nil {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}
	}()
	lines := bufio.NewScanner(io.LimitReader(out, 1024))
	if !lines.Scan() || lines.Text() != "PHANTOWD_LIO_HELD_READY" {
		return ErrReview
	}
	expected := byte('F')
	if loss {
		expected = 'Q'
	}
	if _, err := control.Write([]byte{'A'}); err != nil || !readLIOFixtureSignal(control, expected) ||
		!qemuLIOConnectionDropped(ctx, "192.0.2.2") {
		return ErrReview
	}
	if loss {
		if _, err := io.WriteString(in, "C\n"); err != nil || lines.Scan() || lines.Err() != nil {
			return ErrReview
		}
		var status *exec.ExitError
		if err := cmd.Wait(); !errors.As(err, &status) || status.ExitCode() != 1 ||
			failure.String() != "PHANTOWD_LIO_CLIENT_ERROR stage=owned-session-same-read\n" {
			return ErrReview
		}
		if _, err := control.Write([]byte{'D'}); err != nil {
			return err
		}
		fmt.Println("PHANTOWD_RC0_ISCSI_LOSS_CLIENT original_io=verified new=dropped established=dropped")
		return nil
	}
	if _, err := io.WriteString(in, "C\n"); err != nil || !lines.Scan() || lines.Text() != "PHANTOWD_LIO_HELD_IO_READY" {
		return ErrReview
	}
	if interrupt {
		if _, err := control.Write([]byte{'I'}); err != nil {
			return err
		}
		fmt.Println("PHANTOWD_RC0_ISCSI_INTERRUPT_CLIENT chap=verified prior_blocks=verified new_blocks=flushed session=held")
		<-ctx.Done()
		return errors.New("fixture controller did not interrupt the iSCSI client")
	}
	if _, err := io.WriteString(in, "L\n"); err != nil || !lines.Scan() || lines.Text() != "PHANTOWD_LIO_CLIENT_READY case="+mode ||
		lines.Scan() || lines.Err() != nil || cmd.Wait() != nil {
		return ErrReview
	}
	if _, err := control.Write([]byte{'D'}); err != nil {
		return err
	}
	if mode == "network-restored-owned-hold" {
		if !readLIOFixtureSignal(control, 'R') {
			return ErrReview
		}
		for _, test := range []string{"network-rotation-old", "network-rotation-new"} {
			probe := exec.CommandContext(ctx, initiator, test)
			probe.Env, probe.Dir = []string{"PATH=/usr/bin:/bin"}, "/run/phantowd-lio"
			proof, err := probe.CombinedOutput()
			if err != nil || string(proof) != "PHANTOWD_LIO_CLIENT_READY case="+test+"\n" {
				return errors.New("rotated network fixture did not verify " + test)
			}
		}
		if _, err := control.Write([]byte{'V'}); err != nil {
			return err
		}
		fmt.Println("PHANTOWD_RC0_ISCSI_ROTATION_CLIENT old_chap=refused new_chap=authenticated prior_blocks=verified logout=verified")
	}
	fmt.Println("PHANTOWD_LIO_NETWORK_CLIENT unlisted=dropped chap=verified new_fenced=dropped original_io=verified logout=verified")
	return nil
}

func readLIOFixtureSignal(conn net.Conn, want byte) bool {
	var actual [1]byte
	_, err := io.ReadFull(conn, actual[:])
	return err == nil && actual[0] == want
}

func qemuLIOConnectionDropped(ctx context.Context, address string) bool {
	dialer := net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP(address)}, Timeout: 350 * time.Millisecond}
	conn, err := dialer.DialContext(ctx, "tcp4", lioFixturePortal)
	if err == nil {
		_ = conn.Close()
		return false
	}
	var networkError net.Error
	return ctx.Err() == nil && errors.As(err, &networkError) && networkError.Timeout()
}
