//go:build qemu && linux

// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/constructionreview"
	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/servicestatus"
	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/thermalpolicy"
	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/volumeregistry"
	"github.com/PhantoNull/phantowd-ex4/phantowd-api/shareconfig"
	"golang.org/x/sys/unix"
)

// Synthetic values for the isolated peer guest only. Switch to a stopped
// rotor on evidence of a real bind, independently of the observer call count.
func proveQEMUCoolingMountRollback(ctx context.Context, dir *os.File, approved registeredStorageGrant) error {
	profile := thermalpolicy.Profile{
		Temperatures: map[thermalpolicy.TemperatureSource]thermalpolicy.TemperatureLimits{
			thermalpolicy.SoC: {MinimumMilliC: 10000, WarningMilliC: 50000, ShutdownMilliC: 60000, MaximumMilliC: 90000},
		},
		MinimumFanRPM: 600, MaximumFanRPM: 1800, FanPulsesPerRevolution: 2, MaximumFanPulseSilence: 100 * time.Millisecond,
		MaximumAge: 3 * time.Second, MaximumSkew: time.Second, MaximumWarningDuration: 2 * time.Second,
	}
	supervisor, err := thermalpolicy.NewSupervisor(profile)
	if err != nil {
		return err
	}
	at := func(t time.Duration) *thermalpolicy.AcquisitionWindow {
		return &thermalpolicy.AcquisitionWindow{Earliest: t, Latest: t}
	}
	sample := func(now time.Duration, stopped bool) thermalpolicy.Snapshot {
		fan := &thermalpolicy.TachometerCapture{Start: at(now - time.Second), End: at(now), Continuous: true}
		if !stopped {
			fan.Pulses = 30
			fan.LastPulse = at(now - 10*time.Millisecond)
		}
		return thermalpolicy.Snapshot{
			Temperatures: map[thermalpolicy.TemperatureSource]thermalpolicy.Reading[int32]{thermalpolicy.SoC: {Window: at(now), Value: 35000}},
			Controller:   &thermalpolicy.Reading[bool]{Window: at(now), Value: true},
			Tachometer:   fan,
		}
	}
	if !rc0KernelVersatileResearchMachine() || supervisor.Admit(time.Second, sample(time.Second, false)).Action != thermalpolicy.Ready {
		return errors.New("peer cooling fixture did not admit healthy rotation")
	}
	target := filepath.Join(shareconfig.VolumeMountRoot, approved.mount.VolumeID)
	attempt, cancel := context.WithCancel(ctx)
	defer cancel()
	var bound, stalled bool
	var probeErr error
	cooling := &rc0RuntimeCooling{observe: func() bool {
		var stat unix.Statx_t
		probeErr = unix.Statx(unix.AT_FDCWD, target, unix.AT_SYMLINK_NOFOLLOW, unix.STATX_TYPE, &stat)
		if probeErr != nil || stat.Attributes_mask&unix.STATX_ATTR_MOUNT_ROOT == 0 || !rc0KernelVersatileResearchMachine() {
			return false
		}
		bound = stat.Attributes&unix.STATX_ATTR_MOUNT_ROOT != 0
		if !bound {
			return true
		}
		decision := supervisor.Observe(2*time.Second, sample(2*time.Second, true))
		stalled = decision == (thermalpolicy.Decision{Action: thermalpolicy.ShutdownRequired, Issues: thermalpolicy.FanTooSlow})
		// Cancellation during observation cannot hide a known fault or prevent rollback.
		cancel()
		return decision.Action == thermalpolicy.Ready
	}}
	got, err := admitRegisteredStorage(attempt, dir, 2, []registeredStorageGrant{approved}, cooling)
	if got != nil {
		return errors.Join(errors.New("peer storage admitted after fan loss"), got.Close(context.WithoutCancel(ctx)))
	}
	if probeErr != nil || !bound || !stalled || attempt.Err() != context.Canceled || !errors.Is(err, servicestatus.ErrCoolingUnverified) || constructionreview.Contains(err) {
		return errors.Join(errors.New("peer did not roll back a mounted volume after fan loss"), probeErr, err)
	}
	if err := requireUnboundRC0Targets([]rc0VolumeApproval{{ID: shareconfig.VolumeID(approved.mount.VolumeID)}}); err != nil {
		return errors.Join(errors.New("service mount survived fan loss"), err)
	}
	writer, err := volumeregistry.OpenWriter(dir)
	if err != nil {
		return errors.Join(errors.New("registry lock survived fan loss"), err)
	}
	if err := writer.Close(); err != nil {
		return err
	}
	if !errors.Is(cooling.verify(ctx), servicestatus.ErrCoolingUnverified) || supervisor.Admit(3*time.Second, sample(3*time.Second, false)).Action != thermalpolicy.ShutdownRequired {
		return errors.New("fan recovery unexpectedly readmitted the failed owner")
	}
	fmt.Println("PHANTOWD_COOLING_MOUNT_ROLLBACK fan=synthetic_stall bind=removed registry=released admission=latched")
	return nil
}
