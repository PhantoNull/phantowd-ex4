// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"

	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/nfsowner"
	"golang.org/x/sys/unix"
)

// Publication pins the launcher's already admitted state. It never searches
// for media or mounts a block device.
func publishRC0BootGrant(ctx context.Context, completeInterrupted bool) error {
	state, err := takeStartupFile(3, unix.S_IFDIR)
	if err != nil {
		return err
	}
	defer state.Close()
	plan, err := readRC0BootGrant(4)
	if err != nil {
		return err
	}
	policy, proofInfo, err := readRC0PolicyGrant(5)
	if err != nil || !plan.matchesPolicy(policy) {
		return errRC0Review
	}
	approval, storage, err := takeRC0StorageApproval(plan, 6)
	if err != nil {
		return err
	}
	if approval != nil {
		if err := requireUnboundRC0Targets(approval.Volumes); err != nil {
			return err
		}
	}
	root, err := lockRC0StateRoot(state)
	if err != nil {
		return err
	}
	defer root.Close()
	if !plan.matchesState(root) || !rc0BootServiceAbsent() || ctx.Err() != nil {
		return errRC0Review
	}
	policyDir, err := openRC0Role(root, "nas-policy", unix.O_PATH|unix.O_DIRECTORY)
	if err != nil {
		return err
	}
	defer policyDir.Close()
	if !independentRC0PolicyProof(policyDir, proofInfo) {
		return errRC0Review
	}
	if plan.NFSRecoverySHA256 != "" &&
		(!rc0AbsentRole(root, rc0NFSRetryAdoptingRole) || !rc0AbsentRole(root, nfsowner.RecoveryRetryRole)) {
		owner, err := admitRC0Policy(ctx, policyDir, plan.Installation, policy, proofInfo)
		if owner != nil {
			defer owner.Close()
		}
		if err != nil {
			return err
		}
	}
	tls, err := openRC0TLSIdentity(root)
	if err != nil {
		return err
	}
	matches := plan.matchesTLS(tls)
	if err := tls.Close(); err != nil || !matches {
		return errRC0Review
	}
	return stageRC0BootGrant(ctx, root, plan, policy, storage, approval, completeInterrupted)
}

// The caller holds the boot lifecycle and original state-root locks.
func stageRC0BootGrant(ctx context.Context, root *os.File, plan rc0BootPlan, policy, storage []byte, approval *rc0StorageApproval, completeInterrupted bool) (result error) {
	if !rc0BootServiceAbsent() || ctx.Err() != nil {
		return errRC0Review
	}
	var recheckRegistry func() error
	if approval != nil {
		reader, snapshot, err := pinRC0StorageApproval(ctx, root, approval)
		if err != nil {
			return errors.Join(errRC0Review, err)
		}
		defer func() { result = errors.Join(result, reader.Close()) }()
		recheckRegistry = func() error { return reader.Recheck(ctx, snapshot) }
	}
	uid, gid, err := managementAPIIdentity()
	if err != nil {
		return err
	}
	accounts, err := checkRC0ProvisionedAdministrator(root, uid, gid)
	if err != nil {
		return rc0StartupFailure(rc0StartupAccounts, err)
	}
	defer accounts.Close()
	run, err := os.Open("/run")
	if err != nil {
		return err
	}
	defer run.Close()
	if !rc0AbsentRole(run, rc0BootGrantName) || !rc0AbsentRole(run, rc0BootStagingName) ||
		!rc0AbsentRole(run, rc0BootWithdrawingName) || !rc0AbsentRole(run, rc0BootRetiredName) {
		return errRC0Review
	}
	// The old staging name could also contain an interrupted withdrawal.
	// Only the dedicated publication role is eligible for a retry.
	resume := !rc0AbsentRole(run, rc0BootPublishingName)
	if !resume && completeInterrupted {
		return errRC0Review
	}
	if plan.NFSRecoverySHA256 != "" {
		if resume && (!rc0AbsentRole(root, rc0NFSRetryAdoptingRole) || !rc0AbsentRole(root, nfsowner.RecoveryRetryRole)) {
			return errRC0Review
		}
		plan, err = resolveRC0NFSRetryGrant(ctx, root, plan, approval, policy)
		if err != nil {
			return err
		}
		if _, _, _, err := validateRC0NFSRecoveryBoot(ctx, root, plan, approval, policy); err != nil {
			return err
		}
	}
	if !resume {
		if err := unix.Mkdirat(int(run.Fd()), rc0BootPublishingName, 0700); err != nil {
			return err
		}
	}
	stage, err := openRC0BootDirectory(run, rc0BootPublishingName)
	if err != nil {
		return err
	}
	defer stage.Close()
	var observed unix.Statx_t
	if resume {
		observed, err = inspectRC0BootCloneFrom(root, stage)
	} else {
		if err := unix.Mkdirat(int(stage.Fd()), "state", 0700); err != nil {
			return err
		}
		observed, err = attachRC0BootClone(root, stage)
	}
	if err != nil || observed.Mnt_id == plan.StateMountID || observed.Ino != plan.StateRootInode {
		return errRC0Review
	}
	plan.StateMountID = observed.Mnt_id
	data, err := json.Marshal(plan)
	if err != nil {
		return err
	}
	if len(data) > rc0BootMaxBytes {
		return errRC0Review
	}
	roles := []rc0BootRoleData{{"boot.json", data}, {"policy.json", policy}}
	if storage != nil {
		roles = append(roles, rc0BootRoleData{rc0StorageRole, storage})
	}
	if err := prepareRC0BootRoles(ctx, stage, roles, resume, completeInterrupted); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if recheckRegistry != nil {
		if err := recheckRegistry(); err != nil {
			return errors.Join(errRC0Review, err)
		}
	}
	fd := int(run.Fd())
	return unix.Renameat2(fd, rc0BootPublishingName, fd, rc0BootGrantName, unix.RENAME_NOREPLACE)
}

type rc0BootRoleData struct {
	name string
	data []byte
}

func prepareRC0BootRoles(ctx context.Context, stage *os.File, roles []rc0BootRoleData, resume, completeInterrupted bool) error {
	missing := roles
	if resume {
		if !validRC0BootInventory(stage, len(roles), completeInterrupted) {
			return errRC0Review
		}
		missing = make([]rc0BootRoleData, 0, len(roles))
		// Check every retained role before creating any missing role.
		for _, role := range roles {
			if completeInterrupted && rc0AbsentRole(stage, role.name) {
				missing = append(missing, role)
				continue
			}
			if err := verifyRC0BootRole(stage, role.name, role.data); err != nil {
				return err
			}
		}
	}
	for _, role := range missing {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := writeRC0BootRole(stage, role.name, role.data); err != nil {
			return err
		}
	}
	return nil
}

func verifyRC0BootRole(stage *os.File, name string, expected []byte) error {
	limit := int64(len(expected))
	file, err := openRC0PrivateFile(stage, name, limit)
	if err != nil {
		return err
	}
	data, _, readErr := readPrivateStartupFile(file, 0, limit)
	if err := errors.Join(readErr, file.Close()); err != nil {
		return err
	}
	if !bytes.Equal(data, expected) {
		return errRC0Review
	}
	return nil
}

func attachRC0BootClone(source, stage *os.File) (unix.Statx_t, error) {
	target, err := openRC0Role(stage, "state", unix.O_PATH|unix.O_DIRECTORY)
	if err != nil {
		return unix.Statx_t{}, err
	}
	defer target.Close()
	fd, err := unix.OpenTree(int(source.Fd()), "", unix.AT_EMPTY_PATH|unix.OPEN_TREE_CLONE|unix.OPEN_TREE_CLOEXEC)
	if err != nil {
		return unix.Statx_t{}, err
	}
	defer unix.Close(fd)
	attr := unix.MountAttr{Attr_set: unix.MOUNT_ATTR_NOSUID | unix.MOUNT_ATTR_NODEV | unix.MOUNT_ATTR_NOEXEC}
	if err := unix.MountSetattr(fd, "", unix.AT_EMPTY_PATH, &attr); err != nil {
		return unix.Statx_t{}, err
	}
	if err := unix.MoveMount(fd, "", int(target.Fd()), "",
		unix.MOVE_MOUNT_F_EMPTY_PATH|unix.MOVE_MOUNT_T_EMPTY_PATH); err != nil {
		return unix.Statx_t{}, err
	}
	return inspectRC0BootCloneFrom(source, stage)
}

func inspectRC0BootCloneFrom(source, stage *os.File) (unix.Statx_t, error) {
	attached, err := openRC0BootState(stage)
	if err != nil {
		return unix.Statx_t{}, err
	}
	defer attached.Close()
	observed, err := inspectRC0BootClone(attached)
	var original unix.Stat_t
	if err != nil || unix.Fstat(int(source.Fd()), &original) != nil ||
		unix.Mkdev(observed.Dev_major, observed.Dev_minor) != uint64(original.Dev) {
		return unix.Statx_t{}, errRC0Review
	}
	return observed, nil
}

func inspectRC0BootClone(file *os.File) (unix.Statx_t, error) {
	const mask = unix.STATX_MNT_ID_UNIQUE | unix.STATX_INO
	const flags = unix.ST_NOSUID | unix.ST_NODEV | unix.ST_NOEXEC
	fd := int(file.Fd())
	var observed unix.Statx_t
	var fs unix.Statfs_t
	if unix.Statx(fd, "", unix.AT_EMPTY_PATH|unix.AT_NO_AUTOMOUNT, mask, &observed) != nil ||
		observed.Mask&mask != mask || observed.Mnt_id == 0 || observed.Attributes&unix.STATX_ATTR_MOUNT_ROOT == 0 ||
		unix.Fstatfs(fd, &fs) != nil || fs.Type != unix.EXT4_SUPER_MAGIC || fs.Flags&flags != flags {
		return unix.Statx_t{}, errRC0Review
	}
	return observed, nil
}

func writeRC0BootRole(stage *os.File, name string, data []byte) error {
	fd, err := unix.Openat(int(stage.Fd()), name,
		unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0600)
	if err != nil {
		return err
	}
	file := os.NewFile(uintptr(fd), name)
	_, err = file.Write(data)
	return errors.Join(err, file.Close())
}

func rc0BootServiceAbsent() bool {
	_, err := os.Lstat(rc0BootControlDir)
	return errors.Is(err, os.ErrNotExist) && rc0RuntimeAbsent()
}

func withdrawRC0BootGrant(allowAbsent bool) error {
	run, err := os.Open("/run")
	if err != nil {
		return err
	}
	defer run.Close()
	if !rc0BootServiceAbsent() || !rc0AbsentRole(run, rc0BootStagingName) ||
		!rc0AbsentRole(run, rc0BootPublishingName) {
		return errRC0Review
	}
	published := !rc0AbsentRole(run, rc0BootGrantName)
	withdrawing := !rc0AbsentRole(run, rc0BootWithdrawingName)
	if !rc0AbsentRole(run, rc0BootRetiredName) {
		if published || withdrawing {
			return errRC0Review
		}
		return removeRetiredRC0BootGrant(run)
	}
	if allowAbsent && !published && !withdrawing {
		return nil
	}
	name := rc0BootGrantName
	if withdrawing {
		if published {
			return errRC0Review
		}
		name = rc0BootWithdrawingName
	}
	if err := detachRC0BootGrant(run, name); err != nil {
		return err
	}
	return removeRetiredRC0BootGrant(run)
}

func detachRC0BootGrant(run *os.File, name string) error {
	grant, err := openRC0BootDirectory(run, name)
	if err != nil {
		return err
	}
	defer grant.Close()
	planFile, err := openRC0PrivateFile(grant, "boot.json", rc0BootMaxBytes)
	if err != nil {
		return err
	}
	data, _, readErr := readPrivateStartupFile(planFile, 0, rc0BootMaxBytes)
	if err := errors.Join(readErr, planFile.Close()); err != nil {
		return err
	}
	plan, err := decodeRC0BootPlan(data)
	if err != nil {
		return err
	}
	if !fixedRC0BootInventory(grant, plan.StorageSHA256 != "") {
		return errRC0Review
	}
	if err := requireWithdrawableRC0BootStorage(grant, plan); err != nil {
		return err
	}
	// A retry after unmount may find only the empty tmpfs placeholder.
	// A normal withdrawal must still identify the published ext clone.
	if name != rc0BootWithdrawingName || !emptyRC0BootStatePlaceholder(grant) {
		if err := unmountRC0BootGrant(run, grant, name, plan); err != nil {
			return err
		}
	}
	if !emptyRC0BootStatePlaceholder(grant) {
		return errRC0Review
	}
	fd := int(run.Fd())
	return unix.Renameat2(fd, rc0BootWithdrawingName, fd, rc0BootRetiredName, unix.RENAME_NOREPLACE)
}

func unmountRC0BootGrant(run, grant *os.File, name string, plan rc0BootPlan) error {
	state, err := openRC0BootState(grant)
	if err != nil {
		return err
	}
	defer state.Close()
	root, err := lockRC0StateRoot(state)
	if err != nil {
		return err
	}
	defer root.Close()
	observed, err := inspectRC0BootClone(root)
	if err != nil || observed.Mnt_id != plan.StateMountID || observed.Ino != plan.StateRootInode {
		return errRC0Review
	}

	fd := int(run.Fd())
	if name == rc0BootGrantName {
		if err := unix.Renameat2(fd, name, fd, rc0BootWithdrawingName, unix.RENAME_NOREPLACE); err != nil {
			return err
		}
	}
	// The clone's descriptors would keep the mount busy. The published path
	// has already been removed and the lifecycle lock still excludes init.
	if err := errors.Join(root.Close(), state.Close()); err != nil {
		return err
	}
	return unix.Unmount("/run/"+rc0BootWithdrawingName+"/state", 0)
}

func emptyRC0BootStatePlaceholder(grant *os.File) bool {
	// The confined open rejects any filesystem mounted at this role.
	state, err := openRC0BootDirectory(grant, "state")
	if err != nil {
		return false
	}
	defer state.Close()
	entries, err := state.ReadDir(1)
	return len(entries) == 0 && errors.Is(err, io.EOF)
}

func removeRetiredRC0BootGrant(run *os.File) error {
	grant, err := openRC0BootDirectory(run, rc0BootRetiredName)
	if err != nil {
		return err
	}
	defer grant.Close()
	// Detachment is recorded by the rename to retired before cleanup.
	// Validate the full remaining inventory before deleting any role.
	entries, err := grant.ReadDir(5)
	if (err != nil && !errors.Is(err, io.EOF)) || len(entries) > 4 {
		return errRC0Review
	}
	dir := int(grant.Fd())
	for _, entry := range entries {
		switch entry.Name() {
		case "state":
			if !emptyRC0BootStatePlaceholder(grant) {
				return errRC0Review
			}
		case "boot.json", "policy.json", rc0StorageRole:
			file, err := openRC0Role(grant, entry.Name(), unix.O_PATH)
			if err != nil {
				return err
			}
			var metadata unix.Stat_t
			statErr := unix.Fstat(int(file.Fd()), &metadata)
			if errors.Join(statErr, file.Close()) != nil || metadata.Uid != 0 || metadata.Nlink != 1 ||
				(metadata.Mode != unix.S_IFREG|0400 && metadata.Mode != unix.S_IFREG|0600) {
				return errRC0Review
			}
		default:
			return errRC0Review
		}
	}
	for _, entry := range entries {
		flags := 0
		if entry.Name() == "state" {
			flags = unix.AT_REMOVEDIR
		}
		if err := unix.Unlinkat(dir, entry.Name(), flags); err != nil {
			return err
		}
	}
	return unix.Unlinkat(int(run.Fd()), rc0BootRetiredName, unix.AT_REMOVEDIR)
}

func fixedRC0BootInventory(grant *os.File, hasStorage bool) bool {
	roleCount := 2
	if hasStorage {
		roleCount++
	}
	return validRC0BootInventory(grant, roleCount, false)
}

func validRC0BootInventory(grant *os.File, roleCount int, allowMissing bool) bool {
	entries, err := grant.ReadDir(5)
	expected := roleCount + 1
	if (err != nil && !errors.Is(err, io.EOF)) || len(entries) > expected ||
		(!allowMissing && len(entries) != expected) {
		return false
	}
	hasState := false
	for _, entry := range entries {
		switch entry.Name() {
		case "boot.json", "policy.json":
			if !entry.Type().IsRegular() {
				return false
			}
		case rc0StorageRole:
			if roleCount != 3 || !entry.Type().IsRegular() {
				return false
			}
		case "state":
			if !entry.IsDir() {
				return false
			}
			hasState = true
		default:
			return false
		}
	}
	return hasState
}
