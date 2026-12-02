// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package backingpin

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"sync"
	"time"

	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/iscsicredentials"
	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/iscsipolicy"
	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/mountowner"
	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/naspolicystore"
	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/servicestatus"
)

type NetworkTargetGrant struct {
	Policy    *naspolicystore.Owner
	Secrets   *iscsicredentials.Owner
	Volumes   *mountowner.MountedVolumeSet
	Target    iscsipolicy.TargetID
	Revision  uint64
	Address   netip.Addr
	Interface int
	Sources   []netip.Addr
	Filter    *os.File
	Verify    func(context.Context) error
}

// NetworkTarget owns the original mounted backings through verified shutdown.
// Only its supervisor can request a drain and release.
type NetworkTarget struct {
	nonSerializable
	mu      sync.Mutex
	lease   *mountowner.MountedVolumeSetLease
	uses    *backingUseOwner
	inputs  []targetSelection
	backend *lioBackend
	owner   *writableOwner
	verify  func(context.Context) error
	cancel  context.CancelFunc
	done    chan struct{}
	review  error
	closed  bool
}

func StartNetworkTarget(ctx context.Context, grant NetworkTargetGrant) (_ *NetworkTarget, result error) {
	if ctx == nil || ctx.Err() != nil || grant.Policy == nil || grant.Secrets == nil || grant.Volumes == nil ||
		grant.Revision == 0 || grant.Verify == nil || grant.Filter == nil {
		return nil, ErrInvalid
	}
	if err := grant.Verify(ctx); err != nil {
		return nil, err
	}
	document, err := grant.Policy.Snapshot(ctx)
	if err != nil {
		return nil, err
	}
	target, definitions, err := lioTargetDefinition(document, grant.Target)
	if err != nil || !knownTargetUseAllowed(document, grant.Target) {
		return nil, ErrInvalid
	}
	service := &NetworkTarget{uses: newBackingUseOwner(), verify: grant.Verify}
	defer func() {
		if result == nil {
			return
		}
		result = rollbackLIOConstruction(result, service, func() error {
			closeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), writableSupervisionOperationTimeout)
			defer cancel()
			return service.releasePreparation(closeCtx)
		})
	}()
	service.lease, _, err = grant.Volumes.Acquire(ctx)
	if err != nil {
		return nil, err
	}
	for _, lun := range target.LUNs {
		input, err := openPreallocatedTargetBacking(ctx, service.lease, definitions[lun.BackingID])
		if err != nil {
			return nil, err
		}
		service.inputs = append(service.inputs, input)
	}
	service.backend, err = newLIONetworkBackend(ctx, document, grant.Target, grant.Address, grant.Interface, grant.Sources, grant.Filter)
	if err != nil {
		return nil, err
	}
	service.owner, err = newTargetWritableOwner(ctx, service.inputs, service.backend, grant.Policy, document.Revision,
		grant.Secrets, grant.Revision, grant.Target, service.uses)
	if errors.Is(err, ErrReview) {
		return nil, service.retain(err)
	}
	if err != nil {
		return nil, err
	}
	service.inputs = nil // The target owner now controls every descriptor.
	if err := grant.Verify(ctx); err != nil {
		return nil, err
	}
	if err := service.owner.start(ctx); err != nil {
		if service.owner.started && !service.owner.released {
			return nil, service.retain(err)
		}
		return nil, err
	}
	if err := grant.Verify(ctx); err != nil {
		return nil, service.fenceReview(ctx, err)
	}
	watch, cancel := context.WithCancel(context.Background())
	service.cancel = cancel
	service.done = make(chan struct{})
	go service.watch(watch)
	return service, nil
}

func (s *NetworkTarget) releasePreparation(ctx context.Context) error {
	if s.owner != nil && s.owner.started {
		// A failed start can release its inputs only after verified backend stop.
		if !s.owner.released {
			return ErrReview
		}
		return s.releaseLease()
	}
	if s.backend != nil && s.backend.stop(ctx) != nil {
		return ErrReview
	}
	if s.owner != nil && !s.owner.released && s.owner.close() != nil {
		return ErrReview
	}
	for _, input := range s.inputs {
		if input.file.Close() != nil || input.pin.Close() != nil {
			return ErrReview
		}
	}
	return s.releaseLease()
}

func (s *NetworkTarget) releaseLease() error {
	if s.uses.close() != nil || (s.lease != nil && s.lease.Close() != nil) {
		return ErrReview
	}
	return nil
}

func (s *NetworkTarget) retain(cause error) error {
	if s.review == nil {
		s.review = &lioConstructionReview{lifetime: s, cause: errors.Join(ErrReview, cause)}
	}
	return s.review
}

func (s *NetworkTarget) check(ctx context.Context) error {
	if err := s.verify(ctx); err != nil {
		return s.fenceReview(ctx, err)
	}
	if err := s.owner.observe(ctx); err != nil {
		return s.fenceReview(ctx, err)
	}
	return nil
}

func (s *NetworkTarget) fenceReview(ctx context.Context, cause error) error {
	// A retained filter can fence a failed data source independently. The
	// guard still checks the original network and configfs identities.
	var fence error
	if !s.owner.released {
		// Observation or drain may have consumed its own deadline. Packet
		// containment must still have time to finish.
		containment, cancel := context.WithTimeout(context.WithoutCancel(ctx), writableSupervisionOperationTimeout)
		defer cancel()
		fence = s.backend.ingress.guard.Quarantine(containment)
	}
	return s.retain(errors.Join(cause, fence))
}

func (s *NetworkTarget) watch(ctx context.Context) {
	defer close(s.done)
	timer := time.NewTimer(writableSupervisionInterval)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
		s.mu.Lock()
		if s.closed || s.review != nil || ctx.Err() != nil {
			s.mu.Unlock()
			return
		}
		sample, cancel := context.WithTimeout(context.Background(), writableSupervisionOperationTimeout)
		err := s.check(sample)
		cancel()
		s.mu.Unlock()
		if err != nil {
			return
		}
		// Leave time for stop and status calls after a slow observation.
		timer.Reset(writableSupervisionInterval)
	}
}

// RuntimeStatus reports the retained supervisor state without performing I/O.
// A draining but still retained target remains admitted.
func (s *NetworkTarget) RuntimeStatus() (servicestatus.State, servicestatus.Reason) {
	if s == nil {
		return servicestatus.Inactive, 0
	}
	if !s.mu.TryLock() {
		return servicestatus.Transitioning, 0
	}
	defer s.mu.Unlock()
	switch {
	case s.review != nil:
		return servicestatus.ReviewRequired, servicestatus.ReasonForReview(s.review)
	case s.closed:
		return servicestatus.Stopped, 0
	default:
		return servicestatus.Admitted, 0
	}
}

// Stop may return ErrBusy after fencing new connections. A later request can
// continue the same drain. All references stay live until verified teardown.
func (s *NetworkTarget) Stop(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.review != nil || s.closed {
		return s.review
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := s.check(ctx); err != nil {
		return err
	}
	if err := s.owner.drainTarget(ctx); err != nil {
		if errors.Is(err, ErrBusy) {
			return err
		}
		return s.fenceReview(ctx, err)
	}
	if err := s.owner.stop(ctx); err != nil {
		return s.fenceReview(ctx, err)
	}
	if err := s.releaseLease(); err != nil {
		return s.retain(err)
	}
	s.closed = true
	s.cancel()
	return nil
}

// Finish joins the observer. An exit without an authenticated stop retains
// review and fences the admitted target when its original filter is verifiable.
func (s *NetworkTarget) Finish(ctx context.Context) error {
	s.cancel()
	<-s.done
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.review != nil {
		return s.review
	}
	return s.fenceReview(ctx, ErrReview)
}
