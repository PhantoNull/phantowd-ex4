// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package main

import (
	"context"
	"errors"
	"io/fs"

	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/smartdevice"
	"github.com/PhantoNull/phantowd-ex4/phantowd-api/volumeprobe"
)

// This private bridge owns only metadata witnesses. It starts no child, opens
// no device path, reads no contents, and supplies no SMART command admission.
// The trusted constructor caller owns the borrowed source set during Retain;
// the sysfs reader is fixed at construction, never supplied per observation.
type smartCensusWitnessSet struct {
	self             *smartCensusWitnessSet
	gate             chan struct{}
	sysfs            fs.FS
	baseline         smartDiskCensus
	witnesses        []*smartdevice.Witness
	review, closed   bool
	releaseUncertain bool
}

// openSMARTCensusWitnessSet reuses the fixed read-only device opener after
// reconciling discovery. Retain checks the same census again after the opens.
// A successful handoff owns only the witnesses. Opening a block device is not
// evidence that doing so respects its physical standby policy.
func openSMARTCensusWitnessSet(ctx context.Context, sysfs fs.FS, discovered smartDiskCensus) (*smartCensusWitnessSet, error) {
	current, err := reconcileSMARTCensusForWitness(ctx, sysfs, discovered)
	if err != nil {
		return nil, err
	}
	devices := make([]volumeprobe.ObservedBlockDevice, len(current.disks))
	for i, disk := range current.disks {
		devices[i] = volumeprobe.ObservedBlockDevice{Name: disk.name, Generation: disk.generation}
	}
	sources, err := volumeprobe.OpenObservedBlockSources(devices)
	if err != nil {
		return nil, smartCensusWitnessError(ctx)
	}
	set, retainErr := retainSMARTCensusWitnessSet(ctx, sysfs, discovered, sources)
	var releaseErr error
	for _, source := range sources {
		if source.File.Close() != nil {
			releaseErr = smartdevice.ErrReview
		}
	}
	if retainErr != nil {
		return nil, errors.Join(retainErr, releaseErr)
	}
	if err := errors.Join(ctx.Err(), releaseErr); err != nil {
		return nil, errors.Join(err, set.Close(context.Background()))
	}
	return set, nil
}

func reconcileSMARTCensusForWitness(ctx context.Context, sysfs fs.FS, discovered smartDiskCensus) (smartDiskCensus, error) {
	if ctx == nil || sysfs == nil {
		return smartDiskCensus{}, smartdevice.ErrUnsafe
	}
	current, err := collectSMARTDiskCensus(ctx, sysfs)
	if err != nil || !sameSMARTDiskCensus(discovered, current) {
		return smartDiskCensus{}, smartCensusWitnessError(ctx)
	}
	return current, ctx.Err()
}

// retainSMARTCensusWitnessSet binds one borrowed read-only block FD per whole
// leaf to the complete census the caller used to select those sources. It
// reconciles the entire inventory before retaining duplicates and around the
// kernel generation rechecks. This preserves the discovery baseline even when
// a change only affects a non-leaf node or private identity evidence.
func retainSMARTCensusWitnessSet(ctx context.Context, sysfs fs.FS, discovered smartDiskCensus, sources []volumeprobe.BlockDeviceSource) (*smartCensusWitnessSet, error) {
	baseline, err := reconcileSMARTCensusForWitness(ctx, sysfs, discovered)
	if err != nil {
		return nil, err
	}
	generations := make([]volumeprobe.BlockDeviceGeneration, len(baseline.disks))
	for i, disk := range baseline.disks {
		generations[i] = disk.generation
	}
	ordered, err := volumeprobe.OrderCompleteBlockSources(generations, sources)
	if err != nil {
		return nil, smartdevice.ErrUnsafe
	}
	s := &smartCensusWitnessSet{gate: make(chan struct{}, 1), sysfs: sysfs, baseline: baseline}
	s.self = s
	for _, source := range ordered {
		witness, err := smartdevice.Retain(ctx, source.File, source.Generation)
		if err != nil {
			return nil, errors.Join(smartCensusWitnessError(ctx), s.Close(context.Background()))
		}
		s.witnesses = append(s.witnesses, witness)
	}
	if err := s.Check(ctx); err != nil {
		return nil, errors.Join(err, s.Close(context.Background()))
	}
	return s, nil
}

func smartCensusWitnessError(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return smartdevice.ErrUnsafe
}

func (s *smartCensusWitnessSet) enter(ctx context.Context) error {
	if s == nil || s.self != s || s.gate == nil || ctx == nil {
		return smartdevice.ErrUnsafe
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	select {
	case s.gate <- struct{}{}:
		return nil
	default:
		return smartdevice.ErrBusy
	}
}

// Check is a point-in-time metadata observation, not a media lease, transport
// qualification or sample provenance. Any failed observation keeps review
// sticky, even if the full census later returns to its baseline. Cooperative
// context checks do not make synchronous sysfs reads/kernel ioctls interruptible.
func (s *smartCensusWitnessSet) Check(ctx context.Context) error {
	if err := s.enter(ctx); err != nil {
		return err
	}
	defer func() { <-s.gate }()
	if s.closed {
		return smartdevice.ErrClosed
	}
	if s.review {
		return smartdevice.ErrReview
	}
	for phase := 0; phase < 2; phase++ {
		census, err := collectSMARTDiskCensus(ctx, s.sysfs)
		if err != nil || !sameSMARTDiskCensus(s.baseline, census) {
			s.review = true
			return smartCensusWitnessError(ctx)
		}
		if phase == 0 {
			for _, witness := range s.witnesses {
				if err := witness.Check(ctx); err != nil {
					s.review = true
					return smartCensusWitnessError(ctx)
				}
			}
		}
	}
	return nil
}

// Close releases only owned duplicates, never the caller's sources. No command
// uses these descriptors. Once release starts it attempts all closes regardless
// of caller cancellation; uncertain release stays review and cannot be retried
// into success. It does not signal/stop a future capture or clear review.
func (s *smartCensusWitnessSet) Close(ctx context.Context) error {
	if err := s.enter(ctx); err != nil {
		return err
	}
	defer func() { <-s.gate }()
	if s.releaseUncertain {
		return smartdevice.ErrReview
	}
	if s.closed {
		return nil
	}
	for _, witness := range s.witnesses {
		if err := witness.Close(context.Background()); err != nil {
			s.releaseUncertain, s.review = true, true
		}
	}
	if s.releaseUncertain {
		return smartdevice.ErrReview
	}
	s.closed = true
	s.witnesses, s.sysfs, s.baseline = nil, nil, smartDiskCensus{}
	return nil
}

func (smartCensusWitnessSet) MarshalJSON() ([]byte, error) { return nil, errSMARTCensusPrivate }
func (*smartCensusWitnessSet) UnmarshalJSON([]byte) error  { return errSMARTCensusPrivate }
