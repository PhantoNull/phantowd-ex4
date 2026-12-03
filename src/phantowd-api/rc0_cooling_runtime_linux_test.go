// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package main

import (
	"context"
	"errors"
	"testing"

	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/servicestatus"
)

func TestRC0RuntimeCoolingLossStaysLatched(t *testing.T) {
	ctx := context.Background()
	good, observations := true, 0
	cooling := &rc0RuntimeCooling{observe: func() bool {
		observations++
		return good
	}}
	if err := cooling.verify(ctx); err != nil {
		t.Fatal(err)
	}
	good = false
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if err := cooling.verify(canceled); !errors.Is(err, context.Canceled) || cooling.lost.Load() || observations != 1 {
		t.Fatal("canceled check observed or latched a loss", err)
	}
	if err := cooling.verify(ctx); servicestatus.ReasonForReview(err) != servicestatus.CoolingUnverified || !cooling.lost.Load() {
		t.Fatal("loss was not latched as cooling review", err)
	}
	good = true
	if err := cooling.verify(ctx); !errors.Is(err, servicestatus.ErrCoolingUnverified) || observations != 2 {
		t.Fatal("remaining owners re-admitted restored evidence", err)
	}
}
