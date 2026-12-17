// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package main

import (
	"context"
	"math"
	"slices"
	"strings"

	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/naspolicyrpc"
	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/naspolicystore"
	"github.com/PhantoNull/phantowd-ex4/phantowd-api/shareconfig"
	"golang.org/x/sys/unix"
)

func (s *registeredStorage) Capacities(ctx context.Context) ([]naspolicyrpc.VolumeCapacity, error) {
	if s == nil || ctx == nil || ctx.Err() != nil || !s.mu.TryLock() {
		return nil, naspolicystore.ErrBusy
	}
	defer s.mu.Unlock()
	if err := s.recheckCapacityAdmissionLocked(ctx); err != nil {
		return nil, err
	}
	report := make([]naspolicyrpc.VolumeCapacity, 0, len(s.sources))
	for _, source := range s.sources {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		root, err := source.root.OpenDirectory(".")
		if err != nil {
			return nil, err
		}
		fs, status := observeRC0StateMediaStats(ctx, root)
		if err := root.Close(); err != nil {
			return nil, err
		}
		usage := stateMediaUsage(fs, status)
		if usage == nil || !usage.Valid(status) {
			return nil, naspolicystore.ErrBusy
		}
		report = append(report, naspolicyrpc.VolumeCapacity{
			VolumeID: shareconfig.VolumeID(source.id), State: status, Usage: *usage, Size: dataVolumeSize(fs),
		})
	}
	if err := s.recheckCapacityAdmissionLocked(ctx); err != nil {
		return nil, err
	}
	slices.SortFunc(report, func(a, b naspolicyrpc.VolumeCapacity) int {
		return strings.Compare(string(a.VolumeID), string(b.VolumeID))
	})
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return report, nil
}

func (s *registeredStorage) recheckCapacityAdmissionLocked(ctx context.Context) error {
	_, err := s.volumesLocked(ctx)
	if s.review != nil {
		return naspolicyrpc.ErrVolumeCapacityReview
	}
	return err
}

func dataVolumeSize(fs unix.Statfs_t) *naspolicyrpc.VolumeSize {
	size := stateMediaBlockSize(fs)
	if size == 0 || fs.Blocks == 0 || fs.Bfree > fs.Blocks || fs.Blocks > math.MaxUint64/size {
		return nil
	}
	return &naspolicyrpc.VolumeSize{
		TotalBytes: fs.Blocks * size,
		UsedBytes:  (fs.Blocks - fs.Bfree) * size,
	}
}
