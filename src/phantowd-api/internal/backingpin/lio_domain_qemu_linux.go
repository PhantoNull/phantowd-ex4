//go:build qemu && linux

// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package backingpin

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"

	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/constructionreview"
	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/naspolicy"
	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/processowner"
	"golang.org/x/sys/unix"
)

func qemuLIOBackendForCase(ctx context.Context, policy naspolicy.Config, kind string) (*lioBackend, error) {
	if kind == "network" {
		device, err := net.InterfaceByName("eth0")
		if err != nil {
			return nil, err
		}
		nft, err := os.Open("/usr/sbin/nft")
		if err != nil {
			return nil, err
		}
		defer nft.Close()
		address := netip.MustParseAddr("192.0.2.1")
		sources := []netip.Addr{netip.MustParseAddr("192.0.2.2")}
		candidate, refusal := newLIONetworkBackend(ctx, policy, "fixture-target", address, device.Index, sources, nil)
		if candidate != nil || !errors.Is(refusal, processowner.ErrInvalid) || constructionreview.Contains(refusal) {
			return nil, ErrReview
		}
		anchor, _, err := openLIOPlatformAnchor()
		if err != nil || anchor.Close() != nil {
			return nil, ErrReview
		}
		fmt.Println("PHANTOWD_LIO_PLATFORM_ROLLBACK backend=refused anchor=restored")
		return newLIONetworkBackend(ctx, policy, "fixture-target", address, device.Index, sources, nft)
	}
	if kind == "normal" {
		for _, path := range []string{
			lioConfigMount + "/target/iscsi/iqn.2026-10.invalid.phantowd:foreign-writer",
			lioConfigMount + "/target/core/fileio_0/foreign-writer",
		} {
			// These test-owned objects have no portal or enabled storage.
			if os.Mkdir(path, 0755) != nil {
				return nil, ErrUnavailable
			}
			original, statErr := os.Stat(path)
			candidate, startErr := newLIOBackendInDomain(ctx, policy, "fixture-target")
			if startErr == nil {
				_ = candidate.stop(ctx)
			}
			observed, observeErr := os.Stat(path)
			if statErr != nil || observeErr != nil || !os.SameFile(original, observed) || !errors.Is(startErr, ErrReview) || os.Remove(path) != nil {
				return nil, ErrReview
			}
		}
		return newLIOBackendInDomain(ctx, policy, "fixture-target")
	}
	fabric, err := os.Open(lioConfigMount + "/target/iscsi")
	if err != nil {
		return nil, err
	}
	core, err := os.Open(lioConfigMount + "/target/core/fileio_0")
	if err != nil {
		return nil, errors.Join(err, fabric.Close())
	}
	backend, createErr := newLIOBackend(policy, "fixture-target", fabric, core)
	// The raw fault cases must retain independent roots even after these close.
	if err := errors.Join(createErr, fabric.Close(), core.Close()); err != nil {
		return nil, err
	}
	return backend, nil
}

func qemuLIOCheckWriterContention(ctx context.Context, policy naspolicy.Config) (result error) {
	other, err := newLIOBackendInDomain(ctx, policy, "fixture-target")
	if err == nil {
		return errors.Join(ErrReview, other.stop(ctx))
	}
	if !errors.Is(err, ErrBusy) {
		return ErrReview
	}
	alias := "/run/phantowd-lio/configfs-alias"
	if os.Mkdir(alias, 0700) != nil {
		return ErrUnavailable
	}
	defer func() { result = errors.Join(result, os.Remove(alias)) }()
	if unix.Mount(lioConfigMount, alias, "", unix.MS_BIND, "") != nil {
		return ErrUnavailable
	}
	defer func() { result = errors.Join(result, unix.Unmount(alias, 0)) }()
	canonical, canonicalID, err := openLIOConfigDirectory(nil, lioConfigMount+"/target")
	if err != nil {
		return ErrUnavailable
	}
	defer func() { result = errors.Join(result, canonical.Close()) }()
	aliased, aliasID, err := openLIOConfigDirectory(nil, alias+"/target")
	if err != nil {
		return ErrUnavailable
	}
	defer func() { result = errors.Join(result, aliased.Close()) }()
	if canonicalID.mount == aliasID.mount || canonicalID.inode != aliasID.inode ||
		canonicalID.major != aliasID.major || canonicalID.minor != aliasID.minor ||
		!errors.Is(unix.Flock(int(aliased.Fd()), unix.LOCK_EX|unix.LOCK_NB), unix.EWOULDBLOCK) {
		return ErrReview
	}
	return nil
}
