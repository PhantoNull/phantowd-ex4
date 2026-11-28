// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package backingpin

import (
	"context"
	"net/netip"
	"os"
	"runtime"
	"time"

	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/iscsipolicy"
	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/naspolicy"
	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/nftguard"
	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/processowner"
)

// lioIngress is serialized by the target owner. Its filter is retained until
// the original configfs portal and socket have both disappeared.
type lioIngress struct {
	guard             *nftguard.Ingress
	listener          uint64
	staged            bool
	published, fenced bool
}

func newLIONetworkBackend(ctx context.Context, document naspolicy.Config, id iscsipolicy.TargetID, address netip.Addr,
	index int, allowed []netip.Addr, nft *os.File) (*lioBackend, error) {
	b, err := prepareLIOBackend(ctx, document, id, true)
	if err != nil {
		return nil, err
	}
	guard, err := nftguard.NewISCSI(ctx, func(ctx context.Context) error {
		if ctx.Err() != nil || b.checkRoots() != nil {
			return ErrReview
		}
		return nil
	}, address, index, allowed, nft)
	if err != nil {
		return nil, rollbackLIOConstruction(err, b, func() error {
			closeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
			defer cancel()
			return b.stop(closeCtx)
		})
	}
	b.ingress = &lioIngress{guard: guard}
	return b, nil
}

func (i *lioIngress) stage(ctx context.Context) error {
	if err := i.expectTransport(ctx, 0, true); err != nil {
		return err
	}
	if i.guard.Stage(ctx) != nil {
		return ErrReview
	}
	i.staged = true
	return i.expectTransport(ctx, 0, true)
}

func (i *lioIngress) portal() string {
	return netip.AddrPortFrom(i.guard.Address(), 3260).String()
}

func (i *lioIngress) publish(ctx context.Context) error {
	if i.guard.CheckStaged(ctx) != nil {
		return ErrReview
	}
	listener, idle, err := processowner.ObserveISCSITransport(ctx, i.guard.Address())
	if err != nil || listener == 0 || !idle {
		return ErrReview
	}
	i.listener = listener
	if i.guard.Publish(ctx) != nil {
		return ErrReview
	}
	i.published = true
	return i.check(ctx)
}

func (i *lioIngress) check(ctx context.Context) error {
	check := i.guard.CheckPublished
	if i.fenced {
		check = i.guard.CheckFenced
	}
	if check(ctx) != nil {
		return ErrReview
	}
	return i.expectTransport(ctx, i.listener, false)
}

// beginDrain fences new connections while allowing the original established
// streams to finish. The operator can wait for transport drain before stop.
func (i *lioIngress) beginDrain(ctx context.Context) error {
	if !i.published {
		if i.staged && i.guard.CheckStaged(ctx) != nil {
			return ErrReview
		}
		return nil
	}
	if !i.fenced {
		if i.guard.Fence(ctx) != nil {
			return ErrReview
		}
		i.fenced = true
	}
	return i.check(ctx)
}

func (b *lioBackend) drainTarget(ctx context.Context) error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if b == nil || b.ingress == nil {
		return ErrInvalid
	}
	if live, err := b.running(ctx); err != nil || !live {
		return ErrReview
	}
	if err := b.ingress.beginDrain(ctx); err != nil {
		return err
	}
	if err := b.ingress.expectTransport(ctx, b.ingress.listener, true); err != nil {
		return err
	}
	return b.checkIdleSessions(ctx)
}

func (i *lioIngress) expectTransport(ctx context.Context, listener uint64, requireIdle bool) error {
	observed, idle, err := processowner.ObserveISCSITransport(ctx, i.guard.Address())
	if err != nil || observed != listener {
		return ErrReview
	}
	if requireIdle && !idle {
		return ErrBusy
	}
	return nil
}

func (i *lioIngress) close(ctx context.Context) error {
	if i.staged && i.expectTransport(ctx, 0, true) != nil {
		return ErrReview
	}
	return i.guard.Close(ctx)
}
