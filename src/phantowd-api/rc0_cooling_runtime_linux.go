// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package main

import (
	"context"
	"sync/atomic"

	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/servicestatus"
)

// rc0RuntimeCooling retains the admission basis shared by the data owners.
// The only installed provider currently verifies the QEMU research profile.
// Loss is sticky across new observations in this supervisor lifetime.
type rc0RuntimeCooling struct {
	observe func() bool
	lost    atomic.Bool
}

func (c *rc0RuntimeCooling) verify(ctx context.Context) error {
	if c == nil {
		return servicestatus.ErrCoolingUnverified
	}
	if c.lost.Load() {
		return servicestatus.ErrCoolingUnverified
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	// An observation already made is independent of the caller's lifetime.
	// A canceled caller must not let other owners reuse disproved admission.
	if c.observe == nil || !c.observe() {
		c.lost.Store(true)
	}
	if c.lost.Load() {
		return servicestatus.ErrCoolingUnverified
	}
	return ctx.Err()
}
