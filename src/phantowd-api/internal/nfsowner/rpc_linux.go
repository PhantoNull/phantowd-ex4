// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package nfsowner

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"time"

	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/constructionreview"
	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/nfskernel"
	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/processowner"
)

// RPC owns the fixed foreground NFSv3 helpers and a retained rpcinfo probe.
// The platform owns namespace isolation, RPC port exposure and helper state.
type RPC struct {
	original                *RPC
	gate                    chan struct{}
	kernel                  *nfskernel.Controller
	address                 netip.Addr
	sets                    [2]*processowner.PinnedSet
	probe                   *os.File
	local                   rpcLocal
	monitor                 *nsmMonitor
	started                 int
	stopped, closed, review bool
}

type rpcConstructionReview struct {
	constructionreview.Marker
	rpc   *RPC
	cause error
}

func (*rpcConstructionReview) Error() string   { return "NFS RPC construction requires review" }
func (r *rpcConstructionReview) Unwrap() error { return r.cause }

// newRPC borrows a controller, admitted runtime state and executable grants.
// It starts no helper and keeps independent executable references.
func newRPC(ctx context.Context, kernel *nfskernel.Controller, address netip.Addr, bind, mount, probe *os.File,
	local rpcLocal, monitor *LinuxMonitorGrants) (_ *RPC, result error) {
	if err := kernel.CheckDomain(ctx, address); err != nil {
		return nil, err
	}
	pinned, err := processowner.RetainExecutable(probe)
	if err != nil {
		return nil, err
	}
	r := &RPC{gate: make(chan struct{}, 1), kernel: kernel, address: address, probe: pinned, local: local}
	r.original = r
	defer func() {
		if result != nil {
			cause, retain := constructionreview.Rollback(result, r.release)
			if retain {
				result = &rpcConstructionReview{rpc: r, cause: cause}
			} else {
				result = cause
			}
		}
	}()
	for i, role := range []struct {
		file *os.File
		name string
		path string
		args []string
	}{
		{bind, "rpcbind", "/usr/sbin/rpcbind", []string{"-f", "-h", address.String()}},
		{mount, "mountd", "/usr/sbin/rpc.mountd", []string{"-F", "-N", "2", "-N", "4", "-V", "3", "-u", "-p", strconv.Itoa(mountdPort)}},
	} {
		spec := processowner.Spec{Executable: role.path, Args: role.args, ReadyTimeout: 3 * time.Second,
			ProbeInterval: 50 * time.Millisecond, StopTimeout: time.Second, Ready: func(ctx context.Context) (bool, error) {
				return r.probeRole(ctx, i)
			}}
		r.sets[i], err = processowner.NewPinnedSet([]processowner.MemberSpec{{Name: role.name, Process: spec}}, []*os.File{role.file})
		if err != nil {
			return nil, err
		}
	}
	if monitor != nil {
		r.monitor, err = newNSMMonitor(local.state, *monitor, r.probeMonitor)
		if err != nil {
			return nil, err
		}
	}
	return r, nil
}

func (r *RPC) StartBinder(ctx context.Context) error { return r.start(ctx, 0) }
func (r *RPC) StartMountd(ctx context.Context) error { return r.start(ctx, 1) }

func (r *RPC) StartMonitor(ctx context.Context) error {
	if r == nil || ctx == nil {
		return ErrInvalid
	}
	if r.monitor == nil {
		return ctx.Err()
	}
	if err := r.enter(); err != nil {
		return err
	}
	defer r.leave()
	if r.review || r.stopped || r.started != 1 || r.monitor.attempted {
		return ErrState
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if err := checked(ctx, r.kernel.CheckPrepared, r.monitor.checkState, func(context.Context) error {
		return r.monitor.checkAbsent()
	}); err != nil {
		return err
	}
	err := r.withMonitorBinder(ctx, func() error {
		r.monitor.attempted = true
		current, err := r.monitor.process.Start(ctx)
		if err != nil {
			return err
		}
		pid, err := readyMonitorPID(current)
		if err != nil {
			return err
		}
		if err := r.monitor.pinPID(pid); err != nil {
			return err
		}
		return r.monitor.verify(ctx, true)
	})
	if err != nil {
		r.review = true
		return errors.Join(ErrReviewRequired, err)
	}
	return nil
}

func (r *RPC) withMonitorBinder(ctx context.Context, operation func() error) error {
	binder, err := r.sets[0].Observe(ctx)
	if err != nil {
		return err
	}
	pid, err := readyMonitorPID(binder)
	if err != nil {
		return err
	}
	if err := r.verifyLocalBind(ctx, binder, false); err != nil {
		return err
	}
	err = r.local.withMonitorRegistration(ctx, pid, r.monitor.identity, operation)
	return errors.Join(err, r.verifyLocalBind(context.WithoutCancel(ctx), binder, false))
}

func (r *RPC) start(ctx context.Context, role int) error {
	if err := r.enter(); err != nil {
		return err
	}
	defer r.leave()
	if r.review || r.stopped || r.started != role {
		return ErrState
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if err := r.kernel.CheckDomain(ctx, r.address); err != nil {
		return err
	}
	checkKernel := r.kernel.CheckPrepared
	if role == 1 {
		checkKernel = r.kernel.CheckRunning
	}
	if err := checkKernel(ctx); err != nil {
		return err
	}
	if role == 0 {
		if err := r.local.requireAbsent(); err != nil {
			return err
		}
	}
	if role == 1 {
		if err := checkMountTransport(ctx, 0); err != nil {
			return err
		}
		if r.monitor != nil {
			if err := r.monitor.verify(ctx, false); err != nil {
				return err
			}
		}
	}
	snapshot, err := r.sets[role].Start(ctx)
	if err != nil || snapshot.State != processowner.StateReady {
		r.review = true
		return errors.Join(ErrReviewRequired, err)
	}
	if role == 0 {
		if err := r.verifyLocalBind(ctx, snapshot, true); err != nil {
			r.review = true
			return errors.Join(ErrReviewRequired, err)
		}
	}
	if role == 1 {
		if err := r.verifyMountdTransport(ctx, snapshot); err != nil {
			r.review = true
			return errors.Join(ErrReviewRequired, err)
		}
	}
	r.started++
	return nil
}

func (r *RPC) probeRole(ctx context.Context, role int) (bool, error) {
	programs, versions := [2]string{"100000", "100005"}, [2]string{"4", "3"}
	return r.probeTCP(ctx, r.address.String(), programs[role], versions[role])
}

func (r *RPC) probeMonitor(ctx context.Context) (bool, error) {
	return r.probeTCP(ctx, nsmLoopback, "100024", "1")
}

func (r *RPC) probeTCP(ctx context.Context, address, program, version string) (bool, error) {
	if err := r.kernel.CheckDomain(ctx, r.address); err != nil {
		return false, err
	}
	command := exec.CommandContext(ctx, "/proc/self/fd/3", "-T", "tcp", address, program, version)
	command.Args[0] = "/usr/bin/rpcinfo"
	command.Dir = "/"
	command.Env = []string{"LC_ALL=C"}
	command.ExtraFiles = []*os.File{r.probe}
	command.WaitDelay = time.Second
	return command.Run() == nil, ctx.Err()
}

func (r *RPC) VerifyReady(ctx context.Context) error {
	if err := r.enter(); err != nil {
		return err
	}
	defer r.leave()
	if r.started != len(r.sets) || r.stopped || r.review {
		return ErrState
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	for i, set := range r.sets {
		state, err := set.Observe(ctx)
		if err != nil || state.State != processowner.StateReady {
			r.review = true
			return errors.Join(ErrReviewRequired, err)
		}
		if ready, err := r.probeRole(ctx, i); err != nil || !ready {
			r.review = true
			return errors.Join(ErrReviewRequired, err)
		}
		if i == 0 {
			if err := r.verifyLocalBind(ctx, state, false); err != nil {
				r.review = true
				return errors.Join(ErrReviewRequired, err)
			}
		}
		if i == 1 {
			if err := r.verifyMountdTransport(ctx, state); err != nil {
				r.review = true
				return errors.Join(ErrReviewRequired, err)
			}
		}
	}
	if r.monitor != nil {
		if err := r.monitor.verify(ctx, true); err != nil {
			r.review = true
			return errors.Join(ErrReviewRequired, err)
		}
		if ready, err := r.probeMonitor(ctx); err != nil || !ready {
			r.review = true
			return errors.Join(ErrReviewRequired, err)
		}
	}
	return nil
}

func (r *RPC) checkRunningMonitor(ctx context.Context) error {
	if r.monitor == nil {
		return ctx.Err()
	}
	if err := r.enter(); err != nil {
		return err
	}
	defer r.leave()
	if r.review || r.stopped {
		return ErrReviewRequired
	}
	return r.monitor.verify(ctx, false)
}

func (r *RPC) verifyLocalBind(ctx context.Context, original processowner.SetSnapshot, pin bool) error {
	if len(original.Members) != 1 || original.Members[0].Process.PID <= 0 {
		return ErrState
	}
	pid := original.Members[0].Process.PID
	check := r.local.check
	if pin {
		check = r.local.pin
	}
	if err := check(ctx, pid); err != nil {
		return err
	}
	current, err := r.sets[0].Observe(ctx)
	if err != nil || current.State != processowner.StateReady || current.Generation != original.Generation ||
		len(current.Members) != 1 || current.Members[0].Process.PID != pid {
		return errors.Join(ErrState, err)
	}
	return r.kernel.CheckDomain(ctx, r.address)
}

// The caller holds the RPC gate and the OS thread throughout the observations.
func (r *RPC) verifyMountdTransport(ctx context.Context, original processowner.SetSnapshot) error {
	if len(original.Members) != 1 || original.Members[0].Process.PID <= 0 {
		return ErrState
	}
	if err := r.kernel.CheckDomain(ctx, r.address); err != nil {
		return err
	}
	if err := checkMountTransport(ctx, original.Members[0].Process.PID); err != nil {
		return err
	}
	current, err := r.sets[1].Observe(ctx)
	if err != nil || current.State != processowner.StateReady || current.Generation != original.Generation ||
		len(current.Members) != 1 || current.Members[0].Process.PID != original.Members[0].Process.PID {
		return errors.Join(ErrState, err)
	}
	return r.kernel.CheckDomain(ctx, r.address)
}

func (r *RPC) Stop(ctx context.Context) error {
	if ctx == nil {
		return ErrInvalid
	}
	if err := r.enter(); err != nil {
		return err
	}
	defer r.leave()
	if r.stopped {
		return ErrState
	}
	r.stopped = true
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	for i := len(r.sets) - 1; i >= 0; i-- {
		// NFSD has already completed its unmonitor callbacks. Keep the
		// original binder alive for statd's deregistration.
		if i == 0 && r.monitor != nil && r.monitor.attempted {
			if err := r.withMonitorBinder(ctx, func() error {
				state, err := r.monitor.process.Stop(ctx)
				if err != nil || state.State != processowner.StateStopped {
					return errors.Join(ErrState, err)
				}
				return r.monitor.closePID()
			}); err != nil {
				r.review = true
				return errors.Join(ErrReviewRequired, err)
			}
		}
		state, err := r.sets[i].Stop(ctx)
		if err != nil || state.State != processowner.StateStopped {
			r.review = true
		}
	}
	if r.review {
		return ErrReviewRequired
	}
	return nil
}

func (r *RPC) VerifyStopped(ctx context.Context) error {
	if err := r.enter(); err != nil {
		return err
	}
	defer r.leave()
	return r.verifyStopped(ctx)
}

func (r *RPC) verifyStopped(ctx context.Context) error {
	if r.review || r.started != 0 && !r.stopped {
		return ErrState
	}
	for _, set := range r.sets {
		state, err := set.Observe(ctx)
		if err != nil || state.State != processowner.StateStopped {
			return errors.Join(ErrReviewRequired, err)
		}
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if err := r.kernel.CheckDomain(ctx, r.address); err != nil {
		return err
	}
	if err := checkMountTransport(ctx, 0); err != nil {
		return err
	}
	if err := r.local.requireAbsent(); err != nil {
		return err
	}
	if r.monitor != nil {
		current, err := r.monitor.process.Observe(ctx)
		if err != nil || current.State != processowner.StateStopped {
			return errors.Join(ErrReviewRequired, err)
		}
		if err := r.monitor.checkAbsent(); err != nil {
			return err
		}
	}
	return r.kernel.CheckDomain(ctx, r.address)
}

func (r *RPC) Close(ctx context.Context) error {
	if err := r.enter(); err != nil {
		return err
	}
	defer r.leave()
	if err := r.verifyStopped(ctx); err != nil {
		return err
	}
	if err := r.release(); err != nil {
		r.review = true
		return errors.Join(ErrReviewRequired, err)
	}
	r.closed = true
	return nil
}

func (r *RPC) release() error {
	if r.monitor != nil {
		if r.monitor.pid != nil {
			return ErrState
		}
		if err := r.monitor.process.Close(); err != nil {
			return err
		}
	}
	for _, slot := range []**os.File{&r.local.socket, &r.local.lock} {
		if *slot != nil {
			if err := (*slot).Close(); err != nil {
				return err
			}
			*slot = nil
		}
	}
	for _, set := range r.sets {
		if set != nil {
			if err := set.Close(); err != nil {
				return err
			}
		}
	}
	return r.probe.Close()
}

func (r *RPC) enter() error {
	if r == nil || r.original != r {
		return ErrInvalid
	}
	select {
	case r.gate <- struct{}{}:
		if r.closed {
			r.leave()
			return ErrState
		}
		return nil
	default:
		return ErrBusy
	}
}

func (r *RPC) leave() { <-r.gate }
