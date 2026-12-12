// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"syscall"
	"time"

	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/constructionreview"
	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/iscsicredentials"
	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/naspolicy"
	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/naspolicyrpc"
	"golang.org/x/sys/unix"
)

const (
	rc0BootGrantName                = "phantowd-boot"
	rc0BootStagingName              = ".phantowd-boot.staging"
	rc0BootPublishingName           = ".phantowd-boot.publishing"
	rc0BootWithdrawingName          = ".phantowd-boot.withdrawing"
	rc0BootRetiredName              = ".phantowd-boot.retired"
	rc0BootControlName              = "phantowd-boot-control"
	rc0BootControlDir               = "/run/" + rc0BootControlName
	rc0BootControlSocket            = rc0BootControlDir + "/stop"
	rc0BootStartTimeout             = 20 * time.Second
	rc0BootExtendedServiceAllowance = 40 * time.Second
	rc0BootStopTimeout              = 45 * time.Second
	rc0BootStatusTimeout            = time.Second
	rc0BootStatusRequest            = 'Q'
	rc0BootReadyReply               = 'A'
	rc0BootPolicyReviewReply        = 'P'
	rc0StopRequest                  = 'S'
	rc0DrainedStopRequest           = 'D'
)

var errRC0BootStaging = errors.New("RC0 boot staging is unconfirmed")
var errRC0BootWithdrawal = errors.New("RC0 boot withdrawal is unconfirmed")

type rc0BootGrants struct {
	directory                    *os.File
	state, plan, policy, storage *os.File
	record                       rc0BootPlan
	approval                     *rc0StorageApproval
	timeout                      time.Duration
}

func (grants *rc0BootGrants) close() error {
	var err error
	for _, file := range []*os.File{grants.directory, grants.state, grants.plan, grants.policy, grants.storage} {
		if file != nil {
			err = errors.Join(err, file.Close())
		}
	}
	return err
}

func (grants *rc0BootGrants) verifyPolicy() error {
	data, _, err := readPrivateStartupFile(grants.policy, 0, naspolicy.MaxInputBytes)
	if err != nil {
		return err
	}
	if !grants.record.matchesPolicy(data) {
		return errRC0Review
	}
	return nil
}

func manageRC0BootService(ctx context.Context, action string) error {
	if developmentBrowserEnrollment || os.Getuid() != 0 || os.Geteuid() != 0 {
		return errRC0Review
	}
	if action == "run" {
		return runRC0BootService(ctx)
	}
	if action == "cooling-status" {
		sys, ok := openThermalSysFS()
		if !ok {
			return writeRC0CoolingStatus(os.Stdout, nil)
		}
		defer sys.Close()
		return writeRC0CoolingStatus(os.Stdout, sys)
	}
	if !safeRC0RunDirectory() {
		return errRC0Review
	}
	lock, err := lockRC0BootLifecycle()
	if err != nil {
		return err
	}
	defer lock.Close()
	switch action {
	case "start":
		return startRC0BootService(ctx)
	case "status":
		state, reason := rc0BootServiceStatus(ctx)
		if reason != "" {
			fmt.Fprintln(os.Stderr, "RC0 boot review: reason="+reason)
		}
		_, err := fmt.Println("state=" + state)
		return err
	case "state-media":
		_, err := fmt.Println("state_media=" + rc0BootStateMedia(ctx).Label())
		return err
	case "stop":
		return stopRC0BootService(ctx, rc0StopRequest)
	case "stop-nfs-drained":
		return stopRC0BootService(ctx, rc0DrainedStopRequest)
	case "maintenance-stop":
		return stopRC0BootForMaintenance(ctx, rc0StopRequest)
	case "maintenance-stop-nfs-drained":
		return stopRC0BootForMaintenance(ctx, rc0DrainedStopRequest)
	case "publish":
		return publishRC0BootGrant(ctx, false)
	case "resume-publication":
		return publishRC0BootGrant(ctx, true)
	case "withdraw":
		return withdrawRC0BootGrant(false)
	default:
		return errRC0Review
	}
}

func rc0BootServiceStatus(ctx context.Context) (state, reason string) {
	grants, err := openRC0BootGrants()
	if errors.Is(err, errRC0BootStaging) {
		return "review-required", "boot-staging-unconfirmed"
	}
	if errors.Is(err, errRC0BootWithdrawal) {
		return "review-required", "boot-withdrawal-unconfirmed"
	}
	if err != nil {
		return "review-required", "boot-grant-unconfirmed"
	}
	if grants != nil {
		defer grants.close()
		if grants.verifyPolicy() != nil {
			return "review-required", "policy-confirmation-unavailable"
		}
	}
	var control unix.Stat_t
	err = unix.Lstat(rc0BootControlDir, &control)
	if errors.Is(err, unix.ENOENT) {
		if !rc0RuntimeAbsent() {
			return "review-required", "control-directory-unconfirmed"
		}
		if grants == nil {
			return "waiting-for-grant", ""
		}
		if reason := stoppedRC0StateReview(ctx, grants); reason != "" {
			return "review-required", reason
		}
		return "stopped", ""
	}
	if err != nil || control.Mode != unix.S_IFDIR|0700 || control.Uid != 0 {
		return "review-required", "control-directory-unconfirmed"
	}
	if grants == nil {
		return "review-required", "boot-grant-unconfirmed"
	}
	switch probeRC0BootReadiness(ctx) {
	case rc0BootReadyReply:
		return "ready", ""
	case rc0BootPolicyReviewReply:
		return "review-required", "policy-reconciliation-required"
	default:
		if stage := observeRC0BootStartupStage(control); stage != "" {
			return "review-required", "startup-" + string(stage)
		}
		return "review-required", "supervisor-unconfirmed"
	}
}

func stoppedRC0StateReview(ctx context.Context, grants *rc0BootGrants) string {
	root, err := lockRC0StateRoot(grants.state)
	if err != nil {
		return "state-root-unconfirmed"
	}
	defer root.Close()
	uid, gid, err := managementAPIIdentity()
	if err != nil {
		return "administrator-state-unconfirmed"
	}
	accounts, err := checkRC0ProvisionedAdministrator(root, uid, gid)
	if err != nil || accounts.Close() != nil {
		return "administrator-state-unconfirmed"
	}
	if reason := reviewStoppedRC0NASPolicy(ctx, root, grants.record); reason != "" {
		return reason
	}
	identity, err := openRC0ApprovedTLSIdentity(root, grants.record)
	if err != nil || identity.Close() != nil {
		return "tls-identity-unconfirmed"
	}
	if !rc0AbsentRole(root, iscsicredentials.InitialStage) {
		return "iscsi-credentials-staging-unconfirmed"
	}
	chap, err := reviewPublishedRC0ISCSIState(ctx, root)
	if err != nil || chap.State == "uninitialized" {
		return "iscsi-credentials-unconfirmed"
	}
	if chap.StagePresent || chap.IntentPresent {
		return "iscsi-credentials-rotation-unconfirmed"
	}
	samba, err := openRC0SambaState(root)
	if err != nil || samba != nil && samba.Close() != nil {
		return "samba-state-unconfirmed"
	}
	if grants.record.NetworkTrialSlot != "" {
		network, err := reviewRC0NetworkState(ctx, root)
		if err != nil || network.State == "missing-directory" {
			return "network-trial-state-unconfirmed"
		}
		if network.StagePresent || network.IntentPresent {
			return "network-trial-publication-unconfirmed"
		}
		if grants.record.NetworkTrialProposalSHA256 != "" {
			if _, err := readRC0IPv4TrialProposal(root, grants.record); err != nil {
				return "network-trial-proposal-unconfirmed"
			}
		}
	}
	if grants.approval != nil {
		return reviewStoppedRC0Storage(ctx, root, grants.approval)
	}
	return ""
}

func rc0RuntimeAbsent() bool {
	_, err := os.Lstat(rc0RuntimeDirectory)
	return errors.Is(err, os.ErrNotExist)
}

func rc0BootStateMedia(ctx context.Context) naspolicyrpc.StateMedia {
	grants, err := openRC0BootStateGrant()
	if err != nil || grants == nil {
		return naspolicyrpc.StateMediaUnavailable
	}
	defer grants.close()
	return observeRC0StateMedia(ctx, grants.state)
}

func probeRC0BootReadiness(ctx context.Context) byte {
	ctx, cancel := context.WithTimeout(ctx, rc0BootStatusTimeout)
	defer cancel()
	dialer := net.Dialer{}
	conn, err := dialer.DialContext(ctx, "unix", rc0BootControlSocket)
	if err != nil {
		return 0
	}
	defer conn.Close()
	deadline, _ := ctx.Deadline()
	if !rootRC0BootPeer(conn) || conn.SetDeadline(deadline) != nil {
		return 0
	}
	if _, err := conn.Write([]byte{rc0BootStatusRequest}); err != nil {
		return 0
	}
	var reply [1]byte
	if _, err := io.ReadFull(conn, reply[:]); err != nil {
		return 0
	}
	return reply[0]
}

func lockRC0BootLifecycle() (*os.File, error) {
	fd, err := unix.Open("/run/.phantowd-boot.lock",
		unix.O_WRONLY|unix.O_CREAT|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0600)
	if err != nil {
		return nil, err
	}
	lock := os.NewFile(uintptr(fd), "rc0-boot-lifecycle-lock")
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Mode != unix.S_IFREG|0600 || st.Uid != 0 || st.Nlink != 1 ||
		unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB) != nil {
		return nil, errors.Join(errRC0Review, lock.Close())
	}
	return lock, nil
}

func withWithdrawnRC0Boot(ctx context.Context, operation func() error) (result error) {
	if developmentBrowserEnrollment || ctx == nil || ctx.Err() != nil ||
		os.Getuid() != 0 || os.Geteuid() != 0 || !safeRC0RunDirectory() {
		return errRC0Review
	}
	boot, err := lockRC0BootLifecycle()
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, boot.Close()) }()
	if !rc0BootServiceAbsent() {
		return errRC0Review
	}
	run, err := os.Open("/run")
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, run.Close()) }()
	for _, name := range []string{rc0BootGrantName, rc0BootStagingName, rc0BootPublishingName, rc0BootWithdrawingName, rc0BootRetiredName} {
		if !rc0AbsentRole(run, name) {
			return errRC0Review
		}
	}
	return operation()
}

func openRC0BootGrants() (_ *rc0BootGrants, result error) {
	grants, err := openRC0BootStateGrant()
	if err != nil || grants == nil {
		return nil, err
	}
	defer func() {
		if result != nil {
			result = errors.Join(result, grants.close())
		}
	}()
	grants.policy, err = openRC0PrivateFile(grants.directory, "policy.json", naspolicy.MaxInputBytes)
	if err != nil {
		return nil, err
	}
	hasStorage := grants.record.StorageSHA256 != ""
	if !fixedRC0BootInventory(grants.directory, hasStorage) {
		return nil, errRC0Review
	}
	grants.timeout = rc0BootStartTimeout
	if hasStorage {
		grants.storage, err = openRC0PrivateFile(grants.directory, rc0StorageRole, rc0StorageApprovalLimit)
		if err != nil {
			return nil, err
		}
		data, _, err := readPrivateStartupFile(grants.storage, 0, rc0StorageApprovalLimit)
		approval, decodeErr := decodeRC0StorageApproval(data, grants.record.StorageSHA256)
		if err := errors.Join(err, decodeErr); err != nil {
			return nil, err
		}
		grants.approval = &approval
		grants.timeout = rc0BootReadinessTimeout(approval)
	}
	return grants, nil
}

// Console state readers need the same protected mount and boot record as
// startup, even when the policy or protocol approval cannot be opened.
func openRC0BootStateGrant() (_ *rc0BootGrants, result error) {
	run, err := os.Open("/run")
	if err != nil {
		return nil, err
	}
	defer run.Close()
	if !rc0AbsentRole(run, rc0BootStagingName) || !rc0AbsentRole(run, rc0BootPublishingName) {
		return nil, errors.Join(errRC0Review, errRC0BootStaging)
	}
	if !rc0AbsentRole(run, rc0BootWithdrawingName) || !rc0AbsentRole(run, rc0BootRetiredName) {
		return nil, errors.Join(errRC0Review, errRC0BootWithdrawal)
	}
	grantDir, err := openRC0BootDirectory(run, rc0BootGrantName)
	if errors.Is(err, unix.ENOENT) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	grants := &rc0BootGrants{directory: grantDir}
	defer func() {
		if result != nil {
			result = errors.Join(result, grants.close())
		}
	}()
	grants.state, err = openRC0BootState(grantDir)
	if err != nil {
		return nil, err
	}
	grants.plan, err = openRC0PrivateFile(grantDir, "boot.json", rc0BootMaxBytes)
	if err != nil {
		return nil, err
	}
	data, _, err := readPrivateStartupFile(grants.plan, 0, rc0BootMaxBytes)
	if err != nil {
		return nil, err
	}
	grants.record, err = decodeRC0BootPlan(data)
	if err != nil || !grants.record.matchesState(grants.state) {
		return nil, errRC0Review
	}
	return grants, nil
}

// The service supervisor admits the selected protocols sequentially before
// publishing readiness. Each extended service contributes the additional
// time already available to its single-protocol boot. NFS contributes its
// ordinary boot window when it also needs to run after or before that work.
func rc0BootReadinessTimeout(approval rc0StorageApproval) time.Duration {
	wait := rc0BootStartTimeout
	if approval.SMB != nil {
		wait += rc0BootExtendedServiceAllowance
	}
	if approval.ISCSI != nil {
		wait += rc0BootExtendedServiceAllowance
	}
	if wait > rc0BootStartTimeout && approval.NFS != nil {
		wait += rc0BootStartTimeout
	}
	return wait
}

func openRC0BootDirectory(run *os.File, name string) (*os.File, error) {
	dir, err := openRC0Role(run, name, unix.O_RDONLY|unix.O_DIRECTORY)
	if err != nil {
		return nil, err
	}
	var st unix.Stat_t
	if unix.Fstat(int(dir.Fd()), &st) != nil || st.Mode != unix.S_IFDIR|0700 || st.Uid != 0 {
		return nil, errors.Join(errRC0Review, dir.Close())
	}
	return dir, nil
}

func openRC0BootState(grant *os.File) (*os.File, error) {
	// Only the fixed state role may cross into the admitted ext mount.
	fd, err := unix.Openat2(int(grant.Fd()), "state", &unix.OpenHow{
		Flags:   unix.O_PATH | unix.O_DIRECTORY | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS,
	})
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), "rc0-boot-state"), nil
}

func startRC0BootService(ctx context.Context) error {
	if !rc0BootServiceAbsent() {
		return errRC0Review
	}
	grants, err := openRC0BootGrants()
	if err != nil {
		return rc0StartupFailure(rc0StartupGrant, err)
	}
	if grants == nil {
		fmt.Println("PhantoWD management waiting for admitted boot state")
		return nil
	}
	defer grants.close()
	if err := grants.verifyPolicy(); err != nil {
		return rc0StartupFailure(rc0StartupGrant, err)
	}
	ack, childAck, err := os.Pipe()
	if err != nil {
		return err
	}
	defer ack.Close()
	defer childAck.Close()
	cmd := exec.Command("/proc/self/exe", "--rc0-boot-service=run")
	cmd.ExtraFiles = []*os.File{grants.state, grants.plan, grants.policy, childAck}
	if grants.storage != nil {
		cmd.ExtraFiles = append(cmd.ExtraFiles, grants.storage)
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := ack.SetReadDeadline(time.Now().Add(grants.timeout)); err != nil {
		return rc0StartupFailure(rc0StartupReadiness, err)
	}
	if err := cmd.Start(); err != nil {
		return rc0StartupFailure(rc0StartupSpawn, err)
	}
	childAck.Close()
	stop := context.AfterFunc(ctx, func() { _ = ack.SetReadDeadline(time.Now()) })
	defer stop()
	var reply [1]byte
	_, readyErr := io.ReadFull(ack, reply[:])
	if readyErr == nil && reply[0] == 'R' && ctx.Err() == nil {
		return cmd.Process.Release()
	}
	readyErr = errors.Join(readyErr, ctx.Err())
	if readyErr == nil {
		readyErr = errRC0Review
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	return errors.Join(errRC0Review, rc0StartupFailure(rc0StartupReadiness, readyErr), stopRC0API(cmd.Process, done))
}

func runRC0BootService(ctx context.Context) error {
	ack, err := takeStartupFile(6, unix.S_IFIFO)
	if err != nil {
		return err
	}
	defer ack.Close()
	if !safeRC0RunDirectory() {
		return errRC0Review
	}
	if err := os.Mkdir(rc0BootControlDir, 0700); err != nil {
		return err
	}
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: rc0BootControlSocket, Net: "unix"})
	if err != nil {
		return errors.Join(err, os.Remove(rc0BootControlDir))
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := make(chan *net.UnixConn, 1)
	control := &rc0BootStopAuthority{}
	go receiveRC0BootRequests(ctx, listener, control, cancel, stop)

	admitted := false
	err = runRC0BootManagement(ctx, control, func() error {
		admitted = true
		control.ready.Store(true)
		_, writeErr := ack.Write([]byte{'R'})
		return errors.Join(writeErr, ack.Close())
	})
	cancel()
	err = errors.Join(err, listener.Close())
	conn := <-stop
	if conn != nil {
		defer conn.Close()
	}
	// The policy worker has joined before runRC0BootManagement returns. Once
	// it admitted the API, preserve the already-reserved control directory
	// unless an explicit stop completed successfully. A killed supervisor
	// also leaves the directory behind.
	if constructionreview.Contains(err) || (admitted || control.nfs.Load() || control.stopSamba != nil || control.stopISCSI != nil) && (err != nil || conn == nil) {
		if !admitted {
			err = errors.Join(err, retainRC0BootStartupStage(err))
		}
		return errors.Join(errRC0Review, err)
	}
	if err := errors.Join(err, os.Remove(rc0BootControlDir)); err != nil || conn == nil {
		return err
	}
	if err := conn.SetWriteDeadline(time.Now().Add(time.Second)); err != nil {
		return err
	}
	_, err = conn.Write([]byte{'S'})
	return err
}

func receiveRC0BootRequests(ctx context.Context, listener *net.UnixListener, control *rc0BootStopAuthority, cancel context.CancelFunc, stop chan<- *net.UnixConn) {
	for {
		conn, err := listener.AcceptUnix()
		if err != nil {
			stop <- nil
			return
		}
		request, ok := readRC0BootRequest(conn)
		if ok && request == rc0SambaLogoffRequest {
			receiveRC0SambaLogoff(ctx, conn, control)
			conn.Close()
			continue
		}
		if ok && request == rc0BootStatusRequest {
			if ctx.Err() == nil && control.ready.Load() &&
				conn.SetWriteDeadline(time.Now().Add(rc0BootStatusTimeout)) == nil {
				reply := byte(rc0BootReadyReply)
				if control.policyReview.Load() {
					reply = rc0BootPolicyReviewReply
				}
				_, _ = conn.Write([]byte{reply})
			}
			conn.Close()
			continue
		}
		if ok && control.accept(request) {
			drainCtx, done := context.WithTimeout(ctx, rc0BootStopTimeout-time.Second)
			err := control.drainServices(drainCtx)
			done()
			if err != nil {
				if conn.SetWriteDeadline(time.Now().Add(time.Second)) == nil {
					reply := byte('B')
					if constructionreview.Contains(err) {
						reply = 'R'
					}
					_, _ = conn.Write([]byte{reply})
				}
				conn.Close()
				continue
			}
			control.drained.Store(true)
			stop <- conn
			cancel()
			return
		}
		conn.Close()
	}
}

func readRC0BootRequest(conn *net.UnixConn) (byte, bool) {
	if !rootRC0BootPeer(conn) || conn.SetReadDeadline(time.Now().Add(time.Second)) != nil {
		return 0, false
	}
	var request [1]byte
	_, err := io.ReadFull(conn, request[:])
	return request[0], err == nil
}

func rootRC0BootPeer(conn net.Conn) bool {
	socket, ok := conn.(*net.UnixConn)
	if !ok {
		return false
	}
	raw, err := socket.SyscallConn()
	if err != nil {
		return false
	}
	root := false
	err = raw.Control(func(fd uintptr) {
		peer, err := unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
		root = err == nil && peer.Uid == 0 && peer.Pid > 0
	})
	return err == nil && root
}

func stopRC0BootService(ctx context.Context, request byte) error {
	var st unix.Stat_t
	err := unix.Lstat(rc0BootControlDir, &st)
	if errors.Is(err, unix.ENOENT) {
		if request == rc0StopRequest && rc0RuntimeAbsent() {
			return nil
		}
		return errRC0Review
	}
	if err != nil || !safeRC0RunDirectory() || st.Mode != unix.S_IFDIR|0700 || st.Uid != 0 {
		return errRC0Review
	}
	ctx, cancel := context.WithTimeout(ctx, rc0BootStopTimeout)
	defer cancel()
	dialer := net.Dialer{}
	conn, err := dialer.DialContext(ctx, "unix", rc0BootControlSocket)
	if err != nil {
		return err
	}
	defer conn.Close()
	deadline, _ := ctx.Deadline()
	if err := conn.SetDeadline(deadline); err != nil {
		return err
	}
	if _, err := conn.Write([]byte{request}); err != nil {
		return err
	}
	var reply [1]byte
	if _, err := io.ReadFull(conn, reply[:]); err != nil {
		return errRC0Review
	}
	if reply[0] == 'B' {
		return errRC0DrainPending
	}
	if reply[0] != 'S' {
		return errRC0Review
	}
	return nil
}

// The caller holds the boot lifecycle lock until stop and withdrawal finish.
func stopRC0BootForMaintenance(ctx context.Context, request byte) error {
	if !rc0BootServiceAbsent() {
		if err := stopRC0BootService(ctx, request); err != nil {
			return err
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return withdrawRC0BootGrant(true)
}
