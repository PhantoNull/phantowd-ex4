// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package identityowner

import (
	"context"
	"errors"
	"io"
	"os"
	"slices"
	"strconv"

	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/smbprovision"
	"github.com/PhantoNull/phantowd-ex4/phantowd-api/serviceaccounts"
	"github.com/PhantoNull/phantowd-ex4/phantowd-api/serviceaccountstore"
	"golang.org/x/sys/unix"
)

const (
	stateDirectory = "service-identities"
	stateStage     = ".service-identities.provisioning"
)

// ProvisionInitial publishes a fresh ledger for a supervisor-supplied native
// ID range under its admitted private state directory. It makes no Unix or
// Samba accounts. A staged or existing identity authority is never replaced.
func ProvisionInitial(ctx context.Context, parent *os.File, first, last uint32) (result error) {
	if ctx == nil || ctx.Err() != nil || parent == nil || os.Getuid() != 0 || os.Geteuid() != 0 {
		return ErrInvalid
	}
	if _, err := serviceaccounts.New(first, last); err != nil {
		return ErrInvalid
	}
	root, err := borrowPrivateDirectory(parent)
	if err != nil {
		return err
	}
	defer func() {
		if err := unix.Close(root); err != nil {
			result = errors.Join(result, ErrReview)
		}
	}()
	if !identityStateAbsent(root, stateStage) {
		return ErrReview
	}
	if !identityStateAbsent(root, stateDirectory) {
		return ErrConflict
	}
	// The fixed stage and final no-replace rename arbitrate competing calls,
	// including when the supervisor already holds its own parent lock.
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if unix.Mkdirat(root, stateStage, 0700) != nil || unix.Fsync(root) != nil {
		return ErrReview
	}
	stage, original, err := openPrivateDirectoryAt(root, stateStage)
	if err != nil {
		return ErrReview
	}
	defer func() { result = errors.Join(result, unix.Close(stage)) }()
	if unix.Flock(stage, unix.LOCK_EX|unix.LOCK_NB) != nil || initializeIdentityStage(stage, first, last) != nil {
		return ErrReview
	}
	return renameInitialIdentityStage(ctx, root, original, stateDirectory)
}

// ResumeInitial publishes a complete interrupted initial stage with the
// independently supplied allocation range. A repeat can confirm the same
// pristine published role. The caller must fence boot and lock the parent.
func ResumeInitial(ctx context.Context, parent *os.File, first, last uint32) (result error) {
	if ctx == nil || ctx.Err() != nil || parent == nil || os.Getuid() != 0 || os.Geteuid() != 0 {
		return ErrInvalid
	}
	if _, err := serviceaccounts.New(first, last); err != nil {
		return ErrInvalid
	}
	root, err := borrowPrivateDirectory(parent)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, unix.Close(root)) }()

	name := stateStage
	if identityStateAbsent(root, name) {
		name = stateDirectory
	} else if !identityStateAbsent(root, stateDirectory) {
		return ErrConflict
	}
	stage, original, err := lockInitialIdentityRole(root, name)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, unix.Close(stage)) }()
	if err := verifyInitialIdentityStage(stage, first, last); err != nil {
		return ErrReview
	}
	if name == stateStage {
		return renameInitialIdentityStage(ctx, root, original, stateDirectory)
	}
	if ctx.Err() != nil || !identityStateAbsent(root, stateStage) ||
		!sameInitialIdentityRole(root, name, original) || unix.Fsync(root) != nil {
		return ErrReview
	}
	return nil
}

func lockInitialIdentityRole(root int, name string) (int, unix.Stat_t, error) {
	fd, original, err := openPrivateDirectoryAt(root, name)
	if err != nil {
		return -1, unix.Stat_t{}, ErrReview
	}
	if err := unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB); err != nil {
		reason := ErrReview
		if errors.Is(err, unix.EWOULDBLOCK) {
			reason = ErrBusy
		}
		return -1, unix.Stat_t{}, errors.Join(reason, unix.Close(fd))
	}
	return fd, original, nil
}

func renameInitialIdentityStage(ctx context.Context, root int, original unix.Stat_t, destination string) error {
	if ctx.Err() != nil || !sameInitialIdentityRole(root, stateStage, original) ||
		unix.Renameat2(root, stateStage, root, destination, unix.RENAME_NOREPLACE) != nil || unix.Fsync(root) != nil {
		return ErrReview
	}
	return nil
}

func sameInitialIdentityRole(root int, name string, original unix.Stat_t) bool {
	fd, named, err := openPrivateDirectoryAt(root, name)
	return err == nil && unix.Close(fd) == nil && named.Dev == original.Dev && named.Ino == original.Ino
}

func verifyInitialIdentityStage(stage int, first, last uint32) error {
	if !exactIdentityRoles(stage, "registry", "operations", nativeIdentityDirectory, nativeIdentityMarker) {
		return ErrReview
	}
	registry, registryInfo, err := openPrivateDirectoryAt(stage, "registry")
	if err != nil {
		return err
	}
	defer unix.Close(registry)
	operations, operationsInfo, err := openPrivateDirectoryAt(stage, "operations")
	if err != nil {
		return err
	}
	defer unix.Close(operations)
	native, nativeInfo, err := openPrivateDirectoryAt(stage, nativeIdentityDirectory)
	if err != nil {
		return err
	}
	defer unix.Close(native)
	const registryFile = "service-accounts.json"
	if !exactIdentityRoles(registry, registryFile) || !exactIdentityRoles(operations) ||
		!exactIdentityRoles(native, nativeIdentityFile) {
		return ErrReview
	}

	ledger, err := openInitialIdentityDocument(registry, registryFile)
	if err != nil {
		return err
	}
	defer ledger.Close()
	initial, err := serviceaccounts.Decode(ledger)
	if err != nil || initial.Revision != 1 || initial.FirstID != first || initial.LastID != last || len(initial.Accounts) != 0 {
		return ErrReview
	}
	nativeDocument, err := openInitialIdentityDocument(native, nativeIdentityFile)
	if err != nil {
		return err
	}
	defer nativeDocument.Close()
	identities, err := nativeIdentityCodec().Decode(nativeDocument)
	if err != nil || identities.Revision != 1 || len(identities.Records) != 0 {
		return ErrReview
	}
	marker, err := openInitialIdentityDocument(stage, nativeIdentityMarker)
	if err != nil {
		return err
	}
	defer marker.Close()
	info, err := marker.Stat()
	if err != nil || info.Size() != 0 ||
		!sameInitialIdentityRole(stage, "registry", registryInfo) ||
		!sameInitialIdentityRole(stage, "operations", operationsInfo) ||
		!sameInitialIdentityRole(stage, nativeIdentityDirectory, nativeInfo) {
		return ErrReview
	}
	return errors.Join(ledger.Sync(), nativeDocument.Sync(), marker.Sync(),
		unix.Fsync(registry), unix.Fsync(operations), unix.Fsync(native), unix.Fsync(stage))
}

func exactIdentityRoles(dir int, expected ...string) bool {
	names, err := initialIdentityRoleNames(dir, expected...)
	return err == nil && len(names) == len(expected)
}

func initialIdentityRoleNames(dir int, allowed ...string) ([]string, error) {
	flags := unix.O_RDONLY | unix.O_DIRECTORY | unix.O_NOATIME | unix.O_CLOEXEC
	fd, err := unix.Openat2(dir, ".", &unix.OpenHow{Flags: uint64(flags),
		Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_XDEV | unix.RESOLVE_NO_SYMLINKS})
	if err != nil {
		return nil, ErrReview
	}
	reader := os.NewFile(uintptr(fd), "identity-stage-census")
	names, readErr := reader.Readdirnames(len(allowed) + 1)
	if reader.Close() != nil || readErr != nil && !errors.Is(readErr, io.EOF) || len(names) > len(allowed) {
		return nil, ErrReview
	}
	for _, name := range names {
		if !slices.Contains(allowed, name) {
			return nil, ErrReview
		}
	}
	return names, nil
}

func openInitialIdentityDocument(dir int, name string) (*os.File, error) {
	pinned, err := unix.Openat2(dir, name, &unix.OpenHow{Flags: unix.O_PATH | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_XDEV | unix.RESOLVE_NO_SYMLINKS})
	if err != nil {
		return nil, ErrReview
	}
	defer unix.Close(pinned)
	var before, after unix.Stat_t
	var proc unix.Statfs_t
	if unix.Fstat(pinned, &before) != nil || before.Mode != unix.S_IFREG|0600 || before.Uid != 0 || before.Nlink != 1 ||
		unix.Statfs("/proc/self/fd", &proc) != nil || proc.Type != unix.PROC_SUPER_MAGIC {
		return nil, ErrReview
	}
	file, err := os.OpenFile("/proc/self/fd/"+strconv.Itoa(pinned), os.O_RDONLY|unix.O_NOATIME, 0)
	if err != nil {
		return nil, ErrReview
	}
	if unix.Fstat(int(file.Fd()), &after) != nil || before != after {
		return nil, errors.Join(ErrReview, file.Close())
	}
	return file, nil
}

func initializeIdentityStage(stage int, first, last uint32) error {
	for _, role := range []string{"registry", "operations"} {
		if err := unix.Mkdirat(stage, role, 0700); err != nil {
			return err
		}
	}
	registry, _, err := openPrivateDirectoryAt(stage, "registry")
	if err != nil {
		return err
	}
	file := os.NewFile(uintptr(registry), "identity-ledger-stage")
	store, err := serviceaccountstore.OpenFromDirectory(file)
	if err != nil {
		return errors.Join(err, file.Close())
	}
	err = errors.Join(store.Initialize(first, last), store.Close(), file.Close())
	if err != nil {
		return err
	}
	if err := initializeNativeIdentityRole(stage); err != nil {
		return err
	}
	return unix.Fsync(stage)
}

// OpenProvisioned opens the fixed committed role from the original admitted
// RC0 state directory. A pending stage takes precedence over the final role.
func OpenProvisioned(parent *os.File, inventory Inventory) (*Owner, error) {
	return openProvisioned(parent, ownerDependencies(inventory))
}

// OpenProvisionedForSambaReview binds the original stores without recovering
// their operations. The returned Owner carries no credential backend and
// refuses ordinary identity operations.
func OpenProvisionedForSambaReview(parent *os.File, inventory Inventory) (*Owner, error) {
	deps := ownerDependencies(inventory)
	deps.reviewOnly = true
	return openProvisioned(parent, deps)
}

// OpenProvisionedWithSMBBackend binds a trusted isolated backend to the
// original provisioned descriptor. The backend transfers on entry and is
// closed if the authority cannot open.
func OpenProvisionedWithSMBBackend(parent *os.File, inventory Inventory, backend smbprovision.Backend) (*Owner, error) {
	if backend == nil {
		return nil, ErrInvalid
	}
	deps := ownerDependencies(inventory)
	deps.smbBackend = backend
	return openProvisioned(parent, deps)
}

func openProvisioned(parent *os.File, deps dependencies) (*Owner, error) {
	deps.provisioned = true
	transferred := false
	defer func() {
		if !transferred {
			closeSMBBackend(deps.smbBackend)
		}
	}()
	if parent == nil || deps.inventory == nil || os.Getuid() != 0 || os.Geteuid() != 0 {
		return nil, ErrInvalid
	}
	root, err := borrowPrivateDirectory(parent)
	if err != nil {
		return nil, err
	}
	if !identityStateAbsent(root, stateStage) {
		return nil, errors.Join(ErrReview, unix.Close(root))
	}
	dir, _, err := openPrivateDirectoryAt(root, stateDirectory)
	closeErr := unix.Close(root)
	if err != nil {
		return nil, errors.Join(err, closeErr)
	}
	if closeErr != nil {
		return nil, errors.Join(ErrReview, closeErr, unix.Close(dir))
	}
	transferred = true
	return openOwned(dir, deps)
}

func identityStateAbsent(root int, name string) bool {
	var stat unix.Stat_t
	return errors.Is(unix.Fstatat(root, name, &stat, unix.AT_SYMLINK_NOFOLLOW|unix.AT_NO_AUTOMOUNT), unix.ENOENT)
}
