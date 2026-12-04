// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package main

import (
	"context"
	"slices"
	"strings"

	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/naspolicyrpc"
	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/naspolicystore"
	"github.com/PhantoNull/phantowd-ex4/phantowd-api/shareconfig"
)

func (s *registeredStorage) Capacities(ctx context.Context) ([]naspolicyrpc.VolumeCapacity, error) {
	if s == nil || ctx == nil || ctx.Err() != nil || !s.mu.TryLock() {
		return nil, naspolicystore.ErrBusy
	}
	defer s.mu.Unlock()
	if _, err := s.volumesLocked(ctx); err != nil {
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
		status, usage := observeRC0StateMediaUsage(ctx, root)
		if err := root.Close(); err != nil {
			return nil, err
		}
		if usage == nil || !usage.Valid(status) {
			return nil, naspolicystore.ErrBusy
		}
		report = append(report, naspolicyrpc.VolumeCapacity{
			VolumeID: shareconfig.VolumeID(source.id), State: status, Usage: *usage,
		})
	}
	if _, err := s.volumesLocked(ctx); err != nil {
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
