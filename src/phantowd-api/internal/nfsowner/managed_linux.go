// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package nfsowner

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"time"

	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/constructionreview"
	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/nfskernel"
)

// LinuxServiceGrants comes from the platform that owns the NFSD mount,
// namespaces and service ports. IngressIndex identifies the platform-selected
// interface in that domain and NFTables is the qualified nft executable.
// Quiescent verifies client quiescence in the domain within the context.
// VerifyStorage checks any surrounding storage authority before the retained
// NFS inputs are inspected. It must not reenter the NFS Owner.
type LinuxServiceGrants struct {
	Address                         netip.Addr
	NFSD, Network, MountNamespace   *os.File
	ExportFS, RPCBind, Mountd, Info *os.File
	NFTables                        *os.File
	IngressIndex                    int
	Quiescent                       func(context.Context) error
	VerifyStorage                   func(context.Context) error
	GuardLockd                      bool
	Monitor                         *LinuxMonitorGrants
}

type managedLinux struct {
	kernel          *nfskernel.Controller
	exports         *Exports
	rpc             *RPC
	state           *runtimeState
	firewall        *nfsFirewall
	quiescent       func(context.Context) error
	kernelAttempted bool
	exportAttempted bool
}

type managedConstructionReview struct {
	constructionreview.Marker
	runtime *managedLinux
	inputs  *RetainedInputs
	cause   error
}

func (*managedConstructionReview) Error() string { return "NFS runtime construction requires review" }
func (r *managedConstructionReview) Unwrap() error {
	return errors.Join(ErrReviewRequired, r.cause)
}

// NewManagedLinux attaches enabled original inputs to one NFSv3/TCP lifetime.
// It retains independent references to the file grants and starts no services.
// The runtime installs and verifies its packet filter before opening ports.
// The caller retains the borrowed policy and identity claims through Owner.Close.
func NewManagedLinux(ctx context.Context, inputs *RetainedInputs, grants LinuxServiceGrants) (*Owner, error) {
	return newManagedLinux(ctx, inputs, grants, false)
}

func newManagedLinux(ctx context.Context, inputs *RetainedInputs, grants LinuxServiceGrants, isolatedFixture bool) (_ *Owner, result error) {
	if err := inputs.enter(); err != nil {
		return nil, err
	}
	defer inputs.leave()
	if inputs.review {
		return nil, ErrReviewRequired
	}
	if inputs.closed || inputs.attached {
		return nil, ErrState
	}
	if ctx == nil || grants.Quiescent == nil {
		return nil, ErrInvalid
	}
	useFirewall := grants.NFTables != nil && grants.IngressIndex > 0
	if grants.Monitor != nil && (!useFirewall || !grants.GuardLockd) {
		return nil, ErrInvalid
	}
	if !useFirewall && (!isolatedFixture || grants.NFTables != nil || grants.IngressIndex != 0 || grants.GuardLockd) {
		return nil, ErrInvalid
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	m := &managedLinux{quiescent: grants.Quiescent}
	owner, err := newOwner(inputs.candidate, &retainedRuntime{Runtime: m, inputs: inputs, verifyStorage: grants.VerifyStorage})
	if err != nil || !owner.enabled {
		return nil, ErrInvalid
	}
	defer func() {
		if result == nil {
			return
		}
		cause, retained := constructionreview.Rollback(result, m.releaseUnstarted)
		if retained {
			inputs.review = true
			result = &managedConstructionReview{runtime: m, inputs: inputs, cause: cause}
		} else {
			result = cause
		}
	}()
	m.kernel, err = nfskernel.OpenLinux(ctx, grants.NFSD, grants.Network, grants.MountNamespace, grants.Address)
	if err != nil {
		return nil, fmt.Errorf("open NFSD: %w", err)
	}
	if useFirewall {
		_, _, roots, err := inputs.candidate.Documents()
		if err != nil {
			return nil, err
		}
		var sources []netip.Prefix
		for _, root := range roots {
			for _, client := range root.Clients {
				prefix, err := netip.ParsePrefix(client.Network)
				if err != nil {
					return nil, ErrInvalid
				}
				sources = append(sources, prefix)
			}
		}
		m.firewall, err = newNFSFirewall(ctx, func(ctx context.Context) error {
			return m.kernel.CheckDomain(ctx, grants.Address)
		}, grants.Address, grants.IngressIndex, sources, grants.NFTables, grants.GuardLockd)
		if err != nil {
			return nil, fmt.Errorf("retain NFS firewall: %w", err)
		}
	}
	m.state, err = prepareRuntimeState(ctx)
	if err != nil {
		return nil, fmt.Errorf("prepare NFS helper state: %w", err)
	}
	m.exports, err = newExports(ctx, inputs, m.kernel, grants.Address, grants.ExportFS)
	if err != nil {
		return nil, fmt.Errorf("retain exportfs: %w", err)
	}
	m.rpc, err = newRPC(ctx, m.kernel, grants.Address, grants.RPCBind, grants.Mountd, grants.Info,
		rpcLocal{state: m.state, legacy: isolatedFixture && !useFirewall}, grants.Monitor)
	if err != nil {
		return nil, fmt.Errorf("retain RPC helpers: %w", err)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	inputs.attached = true
	return owner, nil
}

// CheckManagedStorage revalidates the registered roster of a live Linux
// service. A failed check fences network access and retains the kernel and
// export lifetime for review, without treating the clients as drained.
func (o *Owner) CheckManagedStorage(ctx context.Context) error {
	if err := o.acquire(ctx); err != nil {
		return err
	}
	defer func() { <-o.gate }()
	if o.state == ReviewRequired {
		return ErrReviewRequired
	}
	backend, ok := o.backend.(*retainedRuntime)
	if o.state != Running || !ok || backend.verifyStorage == nil {
		return ErrState
	}
	managed, ok := backend.Runtime.(*managedLinux)
	if !ok || managed.firewall == nil {
		return ErrState
	}
	sample, cancel := context.WithTimeout(ctx, 5*time.Second)
	failure := checked(sample, backend.verifyStorage, managed.rpc.checkRunningMonitor)
	if failure == nil {
		failure = sample.Err()
	}
	cancel()
	if failure == nil {
		return nil
	}
	if err := ctx.Err(); err != nil && !constructionreview.Contains(failure) {
		return err
	}
	fence, cancelFence := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancelFence()
	cause := errors.Join(failure, managed.firewall.quarantine(fence))
	return errors.Join(o.review(cause), cause)
}

func (m *managedLinux) releaseUnstarted() error {
	if m.rpc != nil {
		if err := m.rpc.release(); err != nil {
			return err
		}
	}
	if m.exports != nil {
		if err := m.exports.code.Close(); err != nil {
			return err
		}
	}
	if m.state != nil {
		if err := m.state.release(); err != nil {
			return err
		}
	}
	if m.firewall != nil {
		if err := m.firewall.release(); err != nil {
			return err
		}
	}
	if m.kernel != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		return m.kernel.Close(ctx)
	}
	return nil
}

func (m *managedLinux) Start(ctx context.Context) error {
	startFirewall := func(ctx context.Context) error {
		if m.firewall == nil {
			return nil
		}
		return checked(ctx, m.firewall.requireUnclaimed, m.firewall.start, m.firewall.requireUnclaimed)
	}
	startNFSD := func(ctx context.Context) error {
		if err := m.firewall.checkLockdProfile(ctx); err != nil {
			return err
		}
		m.kernelAttempted = true
		return checked(ctx, m.kernel.Start, m.checkLockdReady)
	}
	publish := func(ctx context.Context) error {
		m.exportAttempted = true
		return m.exports.Publish(ctx)
	}
	return checkStartup(ctx,
		startupCheck{"check-volatile-state", m.state.check},
		startupCheck{"check-lockd-profile", m.firewall.checkLockdProfile},
		startupCheck{"start-firewall", startFirewall},
		startupCheck{"start-rpcbind", m.rpc.StartBinder},
		startupCheck{"start-state-monitor", m.rpc.StartMonitor},
		startupCheck{"start-nfsd", startNFSD},
		startupCheck{"recheck-volatile-state", m.state.check},
		startupCheck{"start-mountd", m.rpc.StartMountd},
		startupCheck{"verify-firewall", m.checkFirewall},
		startupCheck{"publish-exports", publish},
	)
}

func (m *managedLinux) VerifyReady(ctx context.Context) error {
	return checkStartup(ctx,
		startupCheck{"verify-firewall", m.checkFirewall},
		startupCheck{"verify-nfsd", m.kernel.CheckRunning},
		startupCheck{"verify-lockd", m.checkLockdReady},
		startupCheck{"check-volatile-state", m.state.check},
		startupCheck{"verify-rpc", m.rpc.VerifyReady},
		startupCheck{"verify-exports", m.exports.CheckPublished},
	)
}

func (m *managedLinux) Stop(ctx context.Context) error {
	if err := m.checkQuiescence(ctx); err != nil {
		return err
	}
	if m.kernelAttempted {
		if err := m.kernel.Stop(ctx); err != nil {
			return err
		}
	}
	return checked(ctx, m.state.check, m.exports.Withdraw, m.rpc.Stop)
}

func (m *managedLinux) VerifyStopped(ctx context.Context) error {
	checkKernel := m.kernel.CheckPrepared
	if m.kernelAttempted {
		checkKernel = m.kernel.CheckStopped
	}
	verifyPorts := func(ctx context.Context) error {
		if m.firewall != nil && m.firewall.rules.guardLockd {
			return m.firewall.requireUnclaimed(ctx)
		}
		return ctx.Err()
	}
	return checked(ctx, m.checkQuiescence, checkKernel, m.state.check, m.exports.VerifyEmpty, m.rpc.VerifyStopped, m.checkFirewall, verifyPorts)
}

func (m *managedLinux) checkQuiescence(ctx context.Context) error {
	if !m.exportAttempted {
		return ctx.Err()
	}
	return checked(ctx, m.quiescent)
}

func (m *managedLinux) Close(ctx context.Context) error {
	return checked(ctx, m.state.check, m.exports.Close, m.rpc.Close, func(context.Context) error {
		return m.state.release()
	}, m.closeFirewall, m.kernel.Close)
}

func (m *managedLinux) checkFirewall(ctx context.Context) error {
	if m.firewall == nil {
		return nil
	}
	return m.firewall.check(ctx)
}

func (m *managedLinux) checkLockdReady(ctx context.Context) error {
	if m.firewall == nil || !m.firewall.rules.guardLockd {
		return nil
	}
	return checked(ctx, m.firewall.checkLockdRunning, m.rpc.verifyLockdRegistration)
}

func (m *managedLinux) closeFirewall(ctx context.Context) error {
	if m.firewall == nil {
		return nil
	}
	return m.firewall.close(ctx)
}
