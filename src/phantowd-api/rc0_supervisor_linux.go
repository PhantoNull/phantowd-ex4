// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package main

import (
	"context"
	"errors"
	"log"
	"net"
	"os"
	"os/exec"
	"os/user"
	"runtime"
	"strconv"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/PhantoNull/phantowd-ex4/phantowd-api/identityowner"
	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/backingpin"
	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/naspolicy"
	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/naspolicyrpc"
	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/naspolicystore"
	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/networkpolicy"
	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/runtimebundle"
	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/servicestatus"
	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/smbexec"
	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/smbprovision"
	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/updatetrial"
	"github.com/PhantoNull/phantowd-ex4/phantowd-api/serviceaccounts"
	"golang.org/x/sys/unix"
)

const (
	rc0RuntimeDirectory = "/run/phantowd-rc0"
	rc0PolicyChannel    = rc0RuntimeDirectory + "/channel"
	rc0Confined         = unix.RESOLVE_BENEATH | unix.RESOLVE_NO_XDEV | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS
	rc0TLSIdentity      = "management-tls.pem"
	rc0TLSStage         = ".management-tls.provisioning"
)

var errRC0Review = errors.New("RC0 management authority requires review")

// runRC0Management composes management-only roles on a state root supplied by
// a trusted parent. This entry point neither discovers nor mounts the medium.
func runRC0Management(ctx context.Context, installation, address, origin string) (result error) {
	if developmentBrowserEnrollment || os.Getuid() != 0 || os.Geteuid() != 0 {
		return errRC0Review
	}
	plan := rc0BootPlan{Installation: installation, Address: address, Origin: origin}
	if !plan.validTransport() {
		return errRC0Review
	}
	state, err := takeStartupFile(3, unix.S_IFDIR)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, state.Close()) }()
	known, proofInfo, err := readRC0PolicyGrant(4)
	if err != nil {
		return err
	}
	return superviseRC0State(ctx, plan, state, known, proofInfo, nil, nil, nil)
}

func readRC0PolicyGrant(descriptor int) ([]byte, unix.Stat_t, error) {
	proof, err := takeStartupFile(descriptor, unix.S_IFREG)
	if err != nil {
		return nil, unix.Stat_t{}, err
	}
	known, proofInfo, readErr := readPrivateStartupFile(proof, 0, naspolicy.MaxInputBytes)
	return known, proofInfo, errors.Join(readErr, proof.Close())
}

func superviseRC0State(ctx context.Context, plan rc0BootPlan, state *os.File, known []byte, proofInfo unix.Stat_t, approval *rc0StorageApproval, control *rc0BootStopAuthority, started func() error) (result error) {
	uid, gid, err := managementAPIIdentity()
	if err != nil {
		return err
	}
	stateRoot, err := lockRC0StateRoot(state)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, stateRoot.Close()) }()
	if plan.StateMountID != 0 && !plan.matchesState(stateRoot) {
		return errRC0Review
	}
	accounts, err := checkRC0ProvisionedAdministrator(stateRoot, uid, gid)
	if err != nil {
		return rc0StartupFailure(rc0StartupAccounts, err)
	}
	defer func() { result = errors.Join(result, accounts.Close()) }()
	policy, err := openRC0Role(stateRoot, "nas-policy", unix.O_PATH|unix.O_DIRECTORY)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, policy.Close()) }()
	owner, err := admitRC0Policy(ctx, policy, plan.Installation, known, proofInfo)
	if owner != nil {
		defer func() { result = errors.Join(result, owner.Close()) }()
	}
	if err != nil {
		return err
	}
	var runtimeOwners atomic.Pointer[rc0ServiceOwners]
	approval, initialStatus := rc0StartupStorage(approval, rc0KernelVersatileResearchMachine())
	if plan.NFSRecoverySHA256 != "" && (approval == nil || approval.NFS == nil || control == nil || started == nil) {
		return rc0StartupFailure(rc0StartupNFSConfig, errRC0Review)
	}
	if approval != nil && approval.SMB != nil && approval.NFS != nil {
		document, err := owner.Snapshot(ctx)
		if err != nil {
			return err
		}
		approval, initialStatus = rc0StartupFileServices(document.FileServices, approval, initialStatus, plan.NFSRecoverySHA256 != "")
		if initialStatus.Reasons.SMB == servicestatus.FileServicePathOverlap {
			log.Print("RC0 startup withheld overlapping SMB and NFS folders. Review the saved policy in management.")
		}
	}
	var cooling *rc0RuntimeCooling
	if approval != nil {
		cooling = &rc0RuntimeCooling{observe: rc0KernelVersatileResearchMachine}
	}
	serviceView := func() servicestatus.Snapshot {
		status := initialStatus
		if services := runtimeOwners.Load(); services != nil {
			status = services.status(initialStatus)
		}
		if cooling != nil && cooling.lost.Load() {
			status.CoolingGate = servicestatus.CoolingAdmissionLost
		}
		return status
	}
	identity, err := openRC0ApprovedTLSIdentity(stateRoot, plan)
	if err != nil {
		return rc0StartupFailure(rc0StartupTLS, err)
	}
	defer func() { result = errors.Join(result, identity.Close()) }()
	if plan.StateMountID != 0 {
		if err := prepareRC0Entropy(ctx, stateRoot); err != nil {
			return rc0StartupFailure(rc0StartupEntropy, err)
		}
	}
	chap, err := openRC0ISCSICredentials(ctx, stateRoot)
	if err != nil {
		return rc0StartupFailure(rc0StartupISCSICredentials, err)
	}
	if chap != nil {
		defer func() {
			result = errors.Join(result, chap.check(context.WithoutCancel(ctx), stateRoot), chap.close())
		}()
	}
	samba, err := openRC0SambaState(stateRoot)
	if samba != nil {
		defer func() { result = errors.Join(result, samba.check(stateRoot, rc0SambaStateRole), samba.Close()) }()
	}
	if err != nil {
		return rc0StartupFailure(rc0StartupSMBState, err)
	}
	var identities *identityowner.Owner
	var enrollment *runtimebundle.SambaConfiguration
	var smbBackend *smbexec.EnrollmentBackend
	if approval != nil && approval.SMB != nil {
		identities, enrollment, smbBackend, err = openRC0SambaIdentityBackend(ctx, stateRoot, samba, nil,
			func(ctx context.Context, account serviceaccounts.Account) error {
				services := runtimeOwners.Load()
				if services == nil || services.smb == nil {
					return errRC0Review
				}
				return services.smb.revokeDisabledAccount(ctx, account)
			})
	} else {
		identities, err = openRC0ServiceIdentities(stateRoot)
	}
	if enrollment != nil {
		defer func() { result = errors.Join(result, enrollment.Close()) }()
	}
	if identities != nil {
		defer func() { result = errors.Join(result, identities.Close()) }()
	}
	if err != nil {
		// Retain the verified native owner for account review only. Preserve
		// the atomic storage admission decision and the NFS recovery contract.
		if !errors.Is(err, identityowner.ErrSambaJournalReview) || identities == nil ||
			enrollment != nil || plan.NFSRecoverySHA256 != "" {
			return err
		}
		initialStatus = rc0SambaReviewStatus(initialStatus)
		approval, cooling = nil, nil
		log.Print("RC0 Samba journal requires review. Management starts with data services withheld.")
	}
	storage, err := admitRC0BootStorage(ctx, stateRoot, approval, cooling)
	if storage != nil {
		defer func() { result = errors.Join(result, storage.Close(context.WithoutCancel(ctx))) }()
	}
	if err != nil {
		return rc0StartupFailure(rc0StartupStorageAdmission, err)
	}
	listener, err := openRC0PolicyListener(gid)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, listener.Close(), os.Remove(rc0RuntimeDirectory)) }()
	if err := ctx.Err(); err != nil {
		return err
	}
	networkOwner, networkErr := openRC0IPv4Trial(stateRoot, plan)
	var trials naspolicyrpc.NetworkTrials
	if networkOwner != nil {
		defer func() { result = errors.Join(result, networkOwner.journal.Close()) }()
		networkErr = networkOwner.journal.RecoverIPv4Alias(ctx, networkOwner.port)
		if networkErr == nil {
			trials.Confirm = networkOwner.confirm
			if plan.NetworkTrialProposalSHA256 != "" {
				trials.Offer, trials.Start = networkOwner.offer, networkOwner.start
			}
		}
	}
	if networkErr != nil {
		log.Print("RC0 IPv4 trial recovery requires review. Management listener startup continues.")
		trials.Offer = func(context.Context) (networkpolicy.IPv4TrialOffer, error) {
			return networkpolicy.IPv4TrialOffer{}, networkpolicy.ErrIPv4TrialReconciliation
		}
	}
	server, err := naspolicyrpc.NewServerWithObservations(owner, uid, serviceView, trials,
		func(ctx context.Context) updatetrial.RuntimeStatus {
			return observeRC0UpdateTrialStatus(ctx, stateRoot)
		}, func(ctx context.Context) (naspolicyrpc.StateMedia, *naspolicyrpc.StateMediaUsage) {
			return observeRC0StateMediaUsage(ctx, stateRoot)
		}, storage.Capacities, identities.ReviewAccounts, func(ctx context.Context) (smbprovision.SessionCounts, error) {
			if services := runtimeOwners.Load(); services != nil {
				return services.smb.sessionCounts(ctx)
			}
			return smbprovision.SessionCounts{}, errRC0Review
		}, func(ctx context.Context, request naspolicyrpc.SambaDisableRequest) error {
			services := runtimeOwners.Load()
			if services == nil || control == nil || !control.ready.Load() || control.stopping.Load() {
				return naspolicystore.ErrBusy
			}
			return services.smb.disableAccount(ctx, request.RegistryRevision, request.JournalRevision, request.AccountID)
		})
	if err != nil {
		return err
	}
	cmd := exec.Command("/proc/self/exe")
	cmd.Dir = "/"
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C",
		"PHANTOWD_STATE_FD=3", tlsIdentityFDEnv + "=4",
		listenAddressEnv + "=" + plan.Address, publicOriginEnv + "=" + plan.Origin,
		"PHANTOWD_NAS_POLICY_SOCKET=" + rc0PolicyChannel}
	if trials.Confirm != nil || trials.Offer != nil {
		cmd.Env = append(cmd.Env, rc0NetworkTrialEnv+"=1")
	}
	if started != nil {
		cmd.Env = append(cmd.Env, rc0PrebindEnv+"=1")
	}
	cmd.ExtraFiles = []*os.File{accounts, identity}
	cmd.Stderr = os.Stderr
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uid, Gid: gid, Groups: []uint32{}}, Pdeathsig: syscall.SIGKILL}
	ready := started
	if approval != nil && (approval.NFS != nil || approval.SMB != nil || approval.ISCSI != nil) {
		if started == nil || control == nil {
			return errRC0Review
		}
		var nfs *registeredNFS
		var monitor *rc0NFSMonitorState
		var recovery *rc0NFSRecoveryBoot
		if plan.NFSRecoverySHA256 != "" {
			recovery, err = openRC0NFSRecoveryBoot(ctx, stateRoot, plan, approval, known)
			if err != nil {
				return rc0StartupFailure(rc0StartupNFSConfig, err)
			}
			defer func() { result = errors.Join(result, recovery.close()) }()
			monitor = recovery.monitor
		} else if approval.NFS != nil {
			if err := settleRC0NFSPromotion(ctx, stateRoot, plan.Installation, known); err != nil {
				return rc0StartupFailure(rc0StartupNFSConfig, err)
			}
			monitor, err = openRC0NFSMonitorState(ctx, stateRoot)
			if err != nil {
				return rc0StartupFailure(rc0StartupNFSConfig, err)
			}
			if monitor != nil {
				defer func() { result = errors.Join(result, monitor.close()) }()
			}
		}
		var stopNFSWatch func()
		var smb *registeredSamba
		var iscsi *backingpin.NetworkTarget
		ready = func() error {
			var err error
			if approval.SMB != nil {
				smb, err = prepareRegisteredSamba(ctx, registeredSambaGrants{
					policy: owner, identity: identities, backend: smbBackend, storage: storage, state: samba,
					verifyState: func() error { return samba.check(stateRoot, rc0SambaStateRole) },
					endpoint:    *approval.SMB, authorize: control.authorizeSamba,
				})
				if err != nil {
					return rc0StartupFailure(rc0StartupSMBConfig, err)
				}
				if err := smb.Start(ctx); err != nil {
					return rc0StartupFailure(rc0StartupSMB, err)
				}
				control.stopSamba = smb.Stop
				control.logoffSamba = smb.logoffAccount
			}
			startCtx := ctx
			if recovery != nil {
				var stop context.CancelFunc
				startCtx, stop = context.WithTimeout(ctx, rc0NFSRecoveryStartupBudget)
				defer stop()
			}
			nfs, err = startRC0NFS(startCtx, control, approval, owner, identities, storage, monitor)
			if err != nil {
				return err
			}
			if recovery != nil {
				if err := recovery.notify(startCtx); err != nil {
					recovery.failed.Store(true)
					return rc0StartupFailure(rc0StartupNFSRecover, errors.Join(err, nfs.checkManagedStorage(context.WithoutCancel(ctx))))
				}
			}
			if nfs != nil {
				control.checkNFS = nfs.checkManagedStorage
				stopNFSWatch = nfs.watchStorage(ctx)
			}
			iscsi, err = startRC0ISCSI(ctx, approval.ISCSI, owner, chap, stateRoot, storage)
			if err != nil {
				return rc0StartupFailure(rc0StartupISCSI, err)
			}
			if iscsi != nil {
				control.stopISCSI = iscsi.Stop
			}
			runtimeOwners.Store(&rc0ServiceOwners{smb: smb, nfs: nfs, iscsi: iscsi})
			return started()
		}
		// The policy worker has joined before teardown. Close the NFS
		// lifetime before touching its original storage and identity claims.
		defer func() {
			if iscsi != nil {
				finish, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
				defer cancel()
				result = errors.Join(result, iscsi.Finish(finish))
			}
			if stopNFSWatch != nil {
				stopNFSWatch()
			}
			if nfs != nil {
				stopped := context.WithoutCancel(ctx)
				result = errors.Join(result, nfs.Close(stopped))
				if result == nil && recovery != nil && control.drained.Load() {
					snapshot, err := owner.Snapshot(stopped)
					if err != nil || snapshot.Revision != recovery.intent.PolicyRevision {
						result = errors.Join(errRC0Review, err)
					} else {
						result = recovery.promote(stopped, known)
					}
				}
			}
			if smb != nil {
				result = errors.Join(result, smb.Close())
			}
		}()
	}
	// The API takes its own lock on the original inherited account directory
	// and repeats the pending-stage check before it can serve credentials.
	if err := unix.Flock(int(accounts.Fd()), unix.LOCK_UN); err != nil {
		return rc0StartupFailure(rc0StartupAccounts, err)
	}
	return superviseRC0API(ctx, cmd, listener, server, uid, gid, control, ready)
}

func managementAPIIdentity() (uint32, uint32, error) {
	account, err := user.Lookup("phantowd")
	if err != nil {
		return 0, 0, errRC0Review
	}
	uid, uidErr := strconv.ParseUint(account.Uid, 10, 32)
	gid, gidErr := strconv.ParseUint(account.Gid, 10, 32)
	if uidErr != nil || gidErr != nil || uid == 0 || uid > 65534 || gid == 0 || gid > 65534 {
		return 0, 0, errRC0Review
	}
	return uint32(uid), uint32(gid), nil
}

func lockRC0StateRoot(state *os.File) (*os.File, error) {
	root, err := openRC0Role(state, ".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOATIME)
	if err != nil {
		return nil, err
	}
	fd := int(root.Fd())
	var st unix.Stat_t
	var fs unix.Statfs_t
	if unix.Fstat(fd, &st) != nil || st.Mode != unix.S_IFDIR|0700 || st.Uid != 0 ||
		unix.Fstatfs(fd, &fs) != nil || fs.Type != unix.EXT4_SUPER_MAGIC || unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB) != nil {
		return nil, errors.Join(errRC0Review, root.Close())
	}
	return root, nil
}

func openRC0Role(root *os.File, name string, flags uint64) (*os.File, error) {
	fd, err := unix.Openat2(int(root.Fd()), name, &unix.OpenHow{Flags: flags | unix.O_CLOEXEC, Resolve: rc0Confined})
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), "rc0-state-role"), nil
}

func openRC0TLSIdentity(root *os.File) (*os.File, error) {
	if !rc0AbsentRole(root, rc0TLSStage) {
		return nil, errRC0Review
	}
	return openRC0PrivateFile(root, rc0TLSIdentity, maxTLSIdentityBytes)
}

func openRC0ApprovedTLSIdentity(root *os.File, plan rc0BootPlan) (*os.File, error) {
	identity, err := openRC0TLSIdentity(root)
	if err != nil {
		return nil, err
	}
	if plan.TLSLeafSHA256 != "" && !plan.matchesTLS(identity) {
		return nil, errors.Join(errRC0Review, identity.Close())
	}
	return identity, nil
}

func openRC0PrivateFile(root *os.File, name string, limit int64) (*os.File, error) {
	return openRC0OwnedFile(root, name, 0, limit)
}

func openRC0OwnedFile(root *os.File, name string, owner uint32, limit int64) (*os.File, error) {
	return openRC0ValidatedFile(root, name, func(st unix.Stat_t) bool {
		return privateStartupFileSafe(st, owner, limit)
	})
}

func openRC0ValidatedFile(root *os.File, name string, valid func(unix.Stat_t) bool) (*os.File, error) {
	pinned, err := openRC0Role(root, name, unix.O_PATH)
	if err != nil {
		return nil, err
	}
	defer pinned.Close()
	var before, after unix.Stat_t
	var proc unix.Statfs_t
	if unix.Fstat(int(pinned.Fd()), &before) != nil || !valid(before) ||
		unix.Statfs("/proc/self/fd", &proc) != nil || proc.Type != unix.PROC_SUPER_MAGIC {
		return nil, errRC0Review
	}
	file, err := os.OpenFile("/proc/self/fd/"+strconv.FormatUint(uint64(pinned.Fd()), 10), os.O_RDONLY|unix.O_NOATIME, 0)
	if err != nil {
		return nil, err
	}
	if unix.Fstat(int(file.Fd()), &after) != nil || before != after {
		return nil, errors.Join(errRC0Review, file.Close())
	}
	return file, nil
}

func independentRC0PolicyProof(policy *os.File, proof unix.Stat_t) bool {
	var current unix.Stat_t
	return unix.Fstatat(int(policy.Fd()), "nas-services.json", &current, unix.AT_SYMLINK_NOFOLLOW) == nil &&
		(current.Dev != proof.Dev || current.Ino != proof.Ino)
}

func admitRC0Policy(ctx context.Context, policy *os.File, installation string, known []byte, proof unix.Stat_t) (owner *naspolicystore.Owner, result error) {
	if !independentRC0PolicyProof(policy, proof) {
		return nil, errRC0Review
	}
	bootstrap, err := naspolicystore.OpenOwnerBootstrapFromDirectory(ctx, policy, installation)
	if bootstrap != nil {
		defer func() {
			if closeErr := bootstrap.Close(); !errors.Is(closeErr, naspolicystore.ErrClosed) {
				result = errors.Join(result, closeErr)
			}
		}()
	}
	if err != nil {
		return nil, err
	}
	if _, err := bootstrap.Observe(ctx); err != nil {
		return nil, err
	}
	return bootstrap.Confirm(ctx, known)
}

func openRC0PolicyListener(gid uint32) (listener *net.UnixListener, result error) {
	if !safeRC0RunDirectory() {
		return nil, errRC0Review
	}
	if err := os.Mkdir(rc0RuntimeDirectory, 0700); err != nil {
		return nil, err
	}
	defer func() {
		if result != nil {
			if listener != nil {
				result = errors.Join(result, listener.Close())
			}
			result = errors.Join(result, os.Remove(rc0RuntimeDirectory))
			listener = nil
		}
	}()
	if err := errors.Join(os.Chown(rc0RuntimeDirectory, 0, int(gid)), os.Chmod(rc0RuntimeDirectory, 0710)); err != nil {
		return nil, err
	}
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: rc0PolicyChannel, Net: "unix"})
	if err != nil {
		return nil, err
	}
	if err := errors.Join(os.Chown(rc0PolicyChannel, 0, int(gid)), os.Chmod(rc0PolicyChannel, 0660)); err != nil {
		return listener, err
	}
	return listener, nil
}

func safeRC0RunDirectory() bool {
	var run unix.Stat_t
	var fs unix.Statfs_t
	return unix.Lstat("/run", &run) == nil && run.Mode == unix.S_IFDIR|0755 && run.Uid == 0 &&
		unix.Statfs("/run", &fs) == nil && fs.Type == unix.TMPFS_MAGIC
}

func superviseRC0API(ctx context.Context, cmd *exec.Cmd, listener *net.UnixListener, server *naspolicyrpc.Server, uid, gid uint32,
	control *rc0BootStopAuthority, started func() error) error {
	// Pdeathsig follows the forking thread on Linux. Keep it for this lifetime.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if err := cmd.Start(); err != nil {
		return rc0StartupFailure(rc0StartupAPI, err)
	}
	pidFD, pidErr := unix.PidfdOpen(cmd.Process.Pid, 0)
	childDone := make(chan error, 1)
	go func() { childDone <- cmd.Wait() }()
	if pidErr != nil {
		return errors.Join(errRC0Review, rc0StartupFailure(rc0StartupAPI, pidErr), stopRC0API(cmd.Process, childDone))
	}
	defer unix.Close(pidFD)
	rpcCtx, cancelRPC := context.WithCancel(context.Background())
	rpcDone := make(chan error, 1)
	go func() {
		rpcDone <- serveRC0Policy(rpcCtx, listener, server, cmd.Process.Pid, pidFD, uid, gid, started)
	}()

	var result error
	for {
		select {
		case <-ctx.Done():
			result = stopRC0API(cmd.Process, childDone)
		case err := <-childDone:
			result = errors.Join(errRC0Review, err)
		case err := <-rpcDone:
			rpcDone = nil
			if errors.Is(err, naspolicyrpc.ErrCommitReviewDelivered) {
				// Policy access ended. Preserve the live management peer and
				// the original stop authority for a controlled recovery.
				if control != nil {
					control.policyReview.Store(true)
				}
				continue
			}
			result = errors.Join(errRC0Review, err, stopRC0API(cmd.Process, childDone))
		}
		break
	}
	cancelRPC()
	if rpcDone != nil {
		<-rpcDone
	}
	return result
}

func serveRC0Policy(ctx context.Context, listener *net.UnixListener, server *naspolicyrpc.Server, pid, pidFD int, uid, gid uint32, started func() error) error {
	if err := listener.SetDeadline(time.Now().Add(6 * time.Second)); err != nil {
		return rc0StartupFailure(rc0StartupPolicy, err)
	}
	stop := context.AfterFunc(ctx, func() { _ = listener.SetDeadline(time.Now()) })
	defer stop()
	conn, err := listener.AcceptUnix()
	if err != nil {
		return rc0StartupFailure(rc0StartupPolicy, err)
	}
	if !managementAPIPeer(conn, pid, uid, gid) {
		return errors.Join(rc0StartupFailure(rc0StartupPolicy, errRC0Review), conn.Close())
	}
	if n, err := unix.Poll([]unix.PollFd{{Fd: int32(pidFD), Events: unix.POLLIN}}, 0); err != nil || n != 0 {
		return errors.Join(rc0StartupFailure(rc0StartupPolicy, errors.Join(errRC0Review, err)), conn.Close())
	}
	if started != nil {
		if err := started(); err != nil {
			return errors.Join(err, conn.Close())
		}
	}
	return server.Serve(ctx, conn)
}

func managementAPIPeer(conn *net.UnixConn, pid int, uid, gid uint32) bool {
	raw, err := conn.SyscallConn()
	if err != nil {
		return false
	}
	match := false
	err = raw.Control(func(fd uintptr) {
		creds, err := unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
		match = err == nil && int(creds.Pid) == pid && creds.Uid == uid && creds.Gid == gid
	})
	return err == nil && match
}

func stopRC0API(process *os.Process, done <-chan error) error {
	signalErr := process.Signal(syscall.SIGTERM)
	if errors.Is(signalErr, os.ErrProcessDone) {
		signalErr = nil
	}
	deadline := time.NewTimer(6 * time.Second)
	defer deadline.Stop()
	select {
	case err := <-done:
		return errors.Join(signalErr, err)
	case <-deadline.C:
		return errors.Join(errRC0Review, signalErr, process.Kill(), <-done)
	}
}
