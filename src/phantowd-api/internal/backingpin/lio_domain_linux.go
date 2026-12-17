// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package backingpin

import (
	"context"
	"errors"
	"os"
	"runtime"

	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/constructionreview"
	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/iscsipolicy"
	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/naspolicy"
	"golang.org/x/sys/unix"
)

const lioConfigMount = "/sys/kernel/config"

var lioThreadNamespaces = [...]string{"/proc/thread-self/ns/mnt", "/proc/thread-self/ns/net"}

// lioConfigDomain excludes cooperating writers to the global target configfs
// subsystem. Its flock is on the subsystem directory inode, shared by configfs
// mount aliases. The appliance still needs to exclude independent privileged
// writers and hold network admission before it can expose a portal.
type lioConfigDomain struct {
	root, target, fabric, coreParent, fileio       *os.File
	rootID, targetID, fabricID, parentID, fileioID lioAuthIdentity
	namespaces                                     [len(lioThreadNamespaces)]*os.File
	nsIDs                                          [len(lioThreadNamespaces)]unix.Stat_t
	platform                                       *lioPlatform
	createdFabric, createdFileio                   bool
}

func newLIOBackendInDomain(ctx context.Context, document naspolicy.Config, id iscsipolicy.TargetID) (*lioBackend, error) {
	return prepareLIOBackend(ctx, document, id, false)
}

func prepareLIOBackend(ctx context.Context, document naspolicy.Config, id iscsipolicy.TargetID, managed bool) (*lioBackend, error) {
	if _, _, err := lioTargetDefinition(document, id); err != nil {
		return nil, err
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	domain, err := openLIOConfigDomain(ctx, managed)
	if err != nil {
		return nil, err
	}
	backend, err := newLIOBackend(document, id, domain.fabric, domain.fileio)
	if err != nil {
		return nil, rollbackLIOConstruction(err, domain, domain.close)
	}
	backend.domain = domain
	return backend, nil
}

func rollbackLIOConstruction(cause error, lifetime any, close func() error) error {
	err, retained := constructionreview.Rollback(cause, close)
	if retained {
		return &lioConstructionReview{lifetime: lifetime, cause: errors.Join(ErrReview, err)}
	}
	return err
}

// Caller stays on one OS thread through acquisition and each backend transaction.
// Only the managed path creates platform roles and only under the target lock.
func openLIOConfigDomain(ctx context.Context, managed bool) (_ *lioConfigDomain, result error) {
	if ctx == nil || ctx.Err() != nil || os.Getuid() != 0 || os.Geteuid() != 0 {
		return nil, ErrUnavailable
	}
	d := &lioConfigDomain{}
	defer func() {
		if result != nil {
			result = rollbackLIOConstruction(result, d, d.close)
		}
	}()
	var err error
	if managed {
		d.platform, err = openLIOPlatform()
		if err != nil {
			return nil, err
		}
	}
	d.root, d.rootID, err = openLIOConfigDirectory(nil, lioConfigMount)
	if err != nil {
		return nil, ErrUnavailable
	}
	d.target, d.targetID, err = openLIOConfigDirectory(d.root, "target")
	if err != nil || d.targetID.mount != d.rootID.mount {
		return nil, ErrUnavailable
	}
	if err := unix.Flock(int(d.target.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		if errors.Is(err, unix.EWOULDBLOCK) {
			return nil, ErrBusy
		}
		return nil, ErrUnavailable
	}
	for i, path := range lioThreadNamespaces {
		d.namespaces[i], err = os.Open(path)
		if err != nil || unix.Fstat(int(d.namespaces[i].Fd()), &d.nsIDs[i]) != nil || d.nsIDs[i].Ino == 0 {
			return nil, ErrUnavailable
		}
	}
	d.coreParent, d.parentID, err = openLIOConfigDirectory(d.target, "core")
	if err != nil {
		return nil, err
	}
	if managed {
		if d.platform.checkMount() != nil {
			return nil, &lioConstructionReview{lifetime: d, cause: ErrReview}
		}
		if checkLIOConfigRoster(d.target, []string{"version", "dbroot", "core"}) != nil ||
			checkLIOConfigRoster(d.coreParent, []string{"alua"}) != nil || ctx.Err() != nil {
			return nil, ErrReview
		}
		if unix.Mkdirat(int(d.target.Fd()), "iscsi", 0755) != nil {
			return nil, ErrUnavailable
		}
		d.createdFabric = true
	}
	d.fabric, d.fabricID, err = openLIOConfigDirectory(d.target, "iscsi")
	if err != nil {
		return nil, err
	}
	if managed {
		if unix.Mkdirat(int(d.coreParent.Fd()), "fileio_0", 0755) != nil {
			return nil, ErrUnavailable
		}
		d.createdFileio = true
	}
	d.fileio, d.fileioID, err = openLIOConfigDirectory(d.coreParent, "fileio_0")
	if err != nil {
		return nil, err
	}
	if d.check(nil) != nil {
		if managed {
			return nil, &lioConstructionReview{lifetime: d, cause: ErrReview}
		}
		return nil, ErrReview
	}
	if ctx.Err() != nil {
		return nil, ErrUnavailable
	}
	return d, nil
}

func openLIOConfigDirectory(parent *os.File, name string) (*os.File, lioAuthIdentity, error) {
	fd := unix.AT_FDCWD
	resolve := uint64(unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS)
	if parent != nil {
		fd = int(parent.Fd())
		resolve |= unix.RESOLVE_BENEATH | unix.RESOLVE_NO_XDEV
	}
	next, err := unix.Openat2(fd, name, &unix.OpenHow{
		Flags:   unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC | unix.O_NOFOLLOW,
		Resolve: resolve,
	})
	if err != nil {
		return nil, lioAuthIdentity{}, ErrUnavailable
	}
	f := os.NewFile(uintptr(next), "lio-config-domain-directory")
	id, err := lioConfigIdentity(f, true)
	if err != nil {
		return nil, lioAuthIdentity{}, errors.Join(ErrUnavailable, f.Close())
	}
	return f, id, nil
}

func (d *lioConfigDomain) check(backend *lioBackend) error {
	if d.platform != nil && d.platform.checkMount() != nil {
		return ErrReview
	}
	for i, path := range lioThreadNamespaces {
		var held, current unix.Stat_t
		if unix.Fstat(int(d.namespaces[i].Fd()), &held) != nil || unix.Stat(path, &current) != nil ||
			held.Ino != d.nsIDs[i].Ino || held.Dev != d.nsIDs[i].Dev || current.Ino != held.Ino || current.Dev != held.Dev {
			return ErrReview
		}
	}
	for _, role := range []struct {
		file, parent *os.File
		name         string
		id           lioAuthIdentity
	}{
		{d.root, nil, lioConfigMount, d.rootID},
		{d.target, d.root, "target", d.targetID},
		{d.fabric, d.target, "iscsi", d.fabricID},
		{d.coreParent, d.target, "core", d.parentID},
		{d.fileio, d.coreParent, "fileio_0", d.fileioID},
	} {
		if held, err := lioConfigIdentity(role.file, true); err != nil || held != role.id || held.mount != d.rootID.mount {
			return ErrReview
		}
		current, observed, err := openLIOConfigDirectory(role.parent, role.name)
		if err != nil || current.Close() != nil || observed != role.id {
			return ErrReview
		}
	}
	fabric := []string{"discovery_auth", "lio_version", "cpus_allowed_list"}
	fileio := []string{"hba_info", "hba_mode"}
	if backend != nil {
		for _, entry := range backend.entries {
			if entry.removed {
				continue
			}
			switch entry.parent {
			case backend.fabric:
				fabric = append(fabric, entry.name)
			case backend.core:
				fileio = append(fileio, entry.name)
			}
		}
	}
	if checkLIOConfigRoster(d.target, []string{"version", "dbroot", "core", "iscsi"}) != nil ||
		checkLIOConfigRoster(d.coreParent, []string{"alua", "fileio_0"}) != nil ||
		checkLIOConfigRoster(d.fabric, fabric) != nil || checkLIOConfigRoster(d.fileio, fileio) != nil {
		return ErrReview
	}
	return nil
}

func (d *lioConfigDomain) close() error {
	if d.platform != nil && d.releasePlatformRoles() != nil {
		return ErrReview
	}
	// The target descriptor carries the flock. Close it last, and retain it if
	// closing an earlier reference reports uncertainty after a live lifetime.
	for _, file := range []*os.File{d.fileio, d.coreParent, d.fabric, d.root, d.namespaces[0], d.namespaces[1], d.target} {
		if file != nil && file.Close() != nil {
			return ErrReview
		}
	}
	if d.platform != nil {
		return d.platform.close()
	}
	return nil
}

func (d *lioConfigDomain) releasePlatformRoles() error {
	if d.platform.checkMount() != nil {
		return ErrReview
	}
	for _, role := range []struct {
		created      bool
		file, parent *os.File
		name         string
		id           lioAuthIdentity
		entries      []string
	}{
		{d.createdFileio, d.fileio, d.coreParent, "fileio_0", d.fileioID, []string{"hba_info", "hba_mode"}},
		{d.createdFabric, d.fabric, d.target, "iscsi", d.fabricID, []string{"discovery_auth", "lio_version", "cpus_allowed_list"}},
	} {
		if !role.created {
			continue
		}
		if held, err := lioConfigIdentity(role.file, true); err != nil || held != role.id {
			return ErrReview
		}
		current, observed, err := openLIOConfigDirectory(role.parent, role.name)
		if err != nil || current.Close() != nil || observed != role.id || checkLIOConfigRoster(role.file, role.entries) != nil ||
			unix.Unlinkat(int(role.parent.Fd()), role.name, unix.AT_REMOVEDIR) != nil {
			return ErrReview
		}
	}
	return nil
}
