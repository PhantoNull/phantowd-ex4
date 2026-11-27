// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package backingpin

import (
	"context"
	"errors"
	"os"
	"runtime"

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
}

func newLIOBackendInDomain(ctx context.Context, document naspolicy.Config, id iscsipolicy.TargetID) (*lioBackend, error) {
	if _, _, err := lioTargetDefinition(document, id); err != nil {
		return nil, err
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	domain, err := openLIOConfigDomain(ctx)
	if err != nil {
		return nil, err
	}
	backend, err := newLIOBackend(document, id, domain.fabric, domain.fileio)
	if err != nil {
		return nil, errors.Join(err, domain.close())
	}
	backend.domain = domain
	return backend, nil
}

// Caller stays on one OS thread through acquisition and each complete backend
// transaction. Neither acquisition nor a failed contender changes configfs.
func openLIOConfigDomain(ctx context.Context) (_ *lioConfigDomain, result error) {
	if ctx == nil || ctx.Err() != nil || os.Getuid() != 0 || os.Geteuid() != 0 {
		return nil, ErrUnavailable
	}
	d := &lioConfigDomain{}
	defer func() {
		if result != nil {
			result = errors.Join(result, d.close())
		}
	}()
	var err error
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
	d.fabric, d.fabricID, err = openLIOConfigDirectory(d.target, "iscsi")
	if err != nil {
		return nil, err
	}
	d.coreParent, d.parentID, err = openLIOConfigDirectory(d.target, "core")
	if err != nil {
		return nil, err
	}
	d.fileio, d.fileioID, err = openLIOConfigDirectory(d.coreParent, "fileio_0")
	if err != nil {
		return nil, err
	}
	if ctx.Err() != nil || d.check(nil) != nil {
		return nil, ErrReview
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
	// The target descriptor carries the flock. Close it last, and retain it if
	// closing an earlier reference reports uncertainty after a live lifetime.
	for _, file := range []*os.File{d.fileio, d.coreParent, d.fabric, d.root, d.namespaces[0], d.namespaces[1], d.target} {
		if file != nil && file.Close() != nil {
			return ErrReview
		}
	}
	return nil
}
