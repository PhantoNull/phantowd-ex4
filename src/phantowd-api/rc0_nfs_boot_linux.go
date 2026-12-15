// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package main

import (
	"context"
	"net/netip"
	"sync/atomic"

	"github.com/PhantoNull/phantowd-ex4/phantowd-api/identityowner"
	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/naspolicystore"
	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/nfsowner"
)

type rc0NFSApproval = rc0ServiceEndpoint

type rc0ServiceEndpoint struct {
	Address      netip.Addr `json:"address"`
	IngressIndex int        `json:"ingress_index"`
}

func (a rc0ServiceEndpoint) valid() bool {
	return a.Address.Is4() && a.Address.IsGlobalUnicast() && a.IngressIndex > 0
}

// The private stop socket admits one request to the original supervisor.
// Drain confirmation is volatile and accepted only together with that stop.
type rc0BootStopAuthority struct {
	nfs, ready, stopping, drained, policyReview atomic.Bool
	// Assigned before ready is published and retained for the boot lifetime.
	stopSamba   func(context.Context) error
	logoffSamba func(context.Context, uint64, string) error
	stopISCSI   func(context.Context) error
	checkNFS    func(context.Context) error
}

func (a *rc0BootStopAuthority) authorizeSamba(ctx context.Context) error {
	if a.stopSamba == nil || !a.stopping.Load() {
		return errRC0Review
	}
	return ctx.Err()
}

// Try the locally verifiable service drains before cancelling management.
// A later authenticated request can continue draining the fenced service.
func (a *rc0BootStopAuthority) drainServices(ctx context.Context) error {
	if !a.stopping.Load() {
		return errRC0Review
	}
	for _, stop := range []func(context.Context) error{a.stopISCSI, a.stopSamba, a.checkNFS} {
		if stop != nil {
			if err := stop(ctx); err != nil {
				a.stopping.Store(false)
				return err
			}
		}
	}
	return nil
}

func (a *rc0BootStopAuthority) accept(request byte) bool {
	if !a.ready.Load() {
		return false
	}
	expected := byte(rc0StopRequest)
	if a.nfs.Load() {
		expected = rc0DrainedStopRequest
	}
	return request == expected && a.stopping.CompareAndSwap(false, true)
}

func (a *rc0BootStopAuthority) quiescent(ctx context.Context) error {
	if !a.nfs.Load() || !a.stopping.Load() {
		return errRC0Review
	}
	return ctx.Err()
}

func startRC0NFS(ctx context.Context, control *rc0BootStopAuthority, approval *rc0StorageApproval,
	policy *naspolicystore.Owner, identity *identityowner.Owner, storage *registeredStorage, monitor *rc0NFSMonitorState) (*registeredNFS, error) {
	if approval == nil || approval.NFS == nil {
		return nil, nil
	}
	if control == nil || identity == nil || storage == nil {
		return nil, rc0StartupFailure(rc0StartupNFSConfig, errRC0Review)
	}
	document, err := policy.Snapshot(ctx)
	if err != nil {
		return nil, rc0StartupFailure(rc0StartupNFSConfig, err)
	}
	if len(document.FileServices.NFS.Exports) == 0 {
		return nil, rc0StartupFailure(rc0StartupNFSConfig, errRC0Review)
	}
	runtime := nfsowner.LinuxServiceGrants{
		Address: approval.NFS.Address, IngressIndex: approval.NFS.IngressIndex, Quiescent: control.quiescent,
		GuardLockd: true,
	}
	if monitor != nil {
		runtime.Monitor = &nfsowner.LinuxMonitorGrants{
			Directory: monitor.directory, Identity: rc0NFSMonitorOwner, CheckState: monitor.check,
		}
	}
	nfs, err := prepareLocalRegisteredNFS(ctx, registeredNFSGrants{
		policy: policy, identity: identity, storage: storage, desired: document.Revision, rc0: true,
		withoutSMB: approval.SMB == nil, runtime: runtime,
	})
	if err != nil {
		return nil, rc0StartupFailure(rc0StartupNFSConfig, err)
	}
	// Protect a partial start as soon as publication becomes possible.
	control.nfs.Store(true)
	if err := nfs.Start(ctx); err != nil {
		return nfs, rc0StartupFailure(rc0StartupNFS, err)
	}
	return nfs, nil
}
