// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package main

import (
	"context"
	"errors"
	"os"
	"sync/atomic"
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

func TestRC0RuntimeCoolingKeepsAnObservedLossWhenTheCallerCancels(t *testing.T) {
	for _, valid := range []bool{false, true} {
		ctx, cancel := context.WithCancel(context.Background())
		calls := 0
		cooling := &rc0RuntimeCooling{observe: func() bool {
			calls++
			cancel()
			return valid
		}}
		err := cooling.verify(ctx)
		if valid {
			if !errors.Is(err, context.Canceled) || cooling.lost.Load() {
				t.Fatal("an accepted observation changed the cancellation result", err)
			}
			continue
		}
		if !errors.Is(err, servicestatus.ErrCoolingUnverified) || !cooling.lost.Load() {
			t.Fatal("cancellation discarded the observed loss", err)
		}
		if err := cooling.verify(context.Background()); !errors.Is(err, servicestatus.ErrCoolingUnverified) || calls != 1 {
			t.Fatal("next owner did not inherit the cooling review", err)
		}
	}
}

func TestRC0RuntimeCoolingRequiresAnOwner(t *testing.T) {
	ctx := context.Background()
	t.Run("missing owner", func(t *testing.T) {
		var cooling *rc0RuntimeCooling
		if err := cooling.verify(ctx); !errors.Is(err, servicestatus.ErrCoolingUnverified) {
			t.Fatalf("check without cooling owner returned %v", err)
		}
	})
	t.Run("missing observer", func(t *testing.T) {
		cooling := &rc0RuntimeCooling{}
		if err := cooling.verify(ctx); !errors.Is(err, servicestatus.ErrCoolingUnverified) || !cooling.lost.Load() {
			t.Fatalf("check without observer returned %v", err)
		}
	})
	t.Run("unowned services", func(t *testing.T) {
		storage := &registeredStorage{closed: true}
		if err := storage.verifyServiceVolumes(ctx, nil); !errors.Is(err, servicestatus.ErrCoolingUnverified) {
			t.Fatalf("missing cooling owner did not stop service validation: %v", err)
		}
	})
	t.Run("before registry", func(t *testing.T) {
		dir, err := os.Open(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		defer dir.Close()
		if got, err := admitRC0BootStorage(ctx, dir, &rc0StorageApproval{RegistryRevision: 1}, nil); got != nil || !errors.Is(err, servicestatus.ErrCoolingUnverified) {
			t.Fatalf("expected cooling refusal before opening the registry, got %v, %v", got, err)
		}
		if got, err := admitRC0BootStorage(ctx, dir, nil, nil); got != nil || err != nil {
			t.Fatalf("management-only admission changed: %v, %v", got, err)
		}
	})
}

func TestRC0RuntimeCoolingConcurrentLossWins(t *testing.T) {
	entered, resume := make(chan struct{}), make(chan struct{})
	var observations atomic.Int32
	cooling := &rc0RuntimeCooling{observe: func() bool {
		if observations.Add(1) == 1 {
			close(entered)
			<-resume
			return true
		}
		return false
	}}
	ctx := context.Background()
	pending := make(chan error, 1)
	go func() { pending <- cooling.verify(ctx) }()
	<-entered
	loss := cooling.verify(ctx)
	close(resume)
	if !errors.Is(loss, servicestatus.ErrCoolingUnverified) || !errors.Is(<-pending, servicestatus.ErrCoolingUnverified) {
		t.Fatal("late success hid a concurrent cooling loss")
	}
	if err := cooling.verify(ctx); !errors.Is(err, servicestatus.ErrCoolingUnverified) || observations.Load() != 2 {
		t.Fatalf("later owner reused a revoked decision: %v", err)
	}
}
