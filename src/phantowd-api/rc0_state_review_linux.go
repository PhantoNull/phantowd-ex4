// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package main

import (
	"encoding/json"
	"errors"
	"io"
	"os"
	"slices"
	"strconv"

	"github.com/PhantoNull/phantowd-ex4/phantowd-api/admincredentials"
	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/naspolicy"
	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/naspolicyevidence"
	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/naspolicystore"
	"golang.org/x/sys/unix"
)

type rc0StateReview struct {
	SchemaVersion      int      `json:"schema_version"`
	Status             string   `json:"status"`
	Published          string   `json:"published"`
	Staged             string   `json:"staged"`
	Retained           string   `json:"retained,omitempty"`
	RetainedStageCount int      `json:"retained_stage_count,omitempty"`
	MissingRoles       []string `json:"missing_stage_roles,omitempty"`
}

func lockInheritedRC0StateRoot() (*os.File, error) {
	if developmentBrowserEnrollment || os.Getuid() != 0 || os.Geteuid() != 0 {
		return nil, errRC0Review
	}
	parent, err := takeStartupFile(3, unix.S_IFDIR)
	if err != nil {
		return nil, err
	}
	root, err := lockRC0StateRoot(parent)
	if closeErr := parent.Close(); closeErr != nil {
		if root != nil {
			closeErr = errors.Join(closeErr, root.Close())
		}
		return nil, errors.Join(err, closeErr)
	}
	if err != nil {
		return nil, err
	}
	return root, nil
}

func writeInheritedRC0StateReview(output io.Writer) error {
	root, err := lockInheritedRC0StateRoot()
	if err != nil {
		return err
	}
	report, err := inspectRC0InitialState(root)
	if err := errors.Join(err, root.Close()); err != nil {
		return err
	}
	return json.NewEncoder(output).Encode(report)
}

func inspectRC0InitialState(root *os.File) (rc0StateReview, error) {
	report := rc0StateReview{SchemaVersion: 1, Status: "review-required"}
	var before, after unix.Stat_t
	if unix.Fstat(int(root.Fd()), &before) != nil {
		return rc0StateReview{}, errRC0Review
	}
	published, publishedStatus := openRC0ReviewDirectory(root, rc0StateName, 0)
	stage, stageStatus := openRC0ReviewDirectory(root, rc0StateStage, 0)
	report.Published, report.Staged = publishedStatus, stageStatus
	if _, count, err := inspectRC0RetainedStages(root); err != nil {
		report.Retained = "unavailable"
	} else if count > 0 {
		report.Retained, report.RetainedStageCount = "present", count
	}
	for _, directory := range []*os.File{published, stage} {
		if directory != nil {
			defer directory.Close()
		}
	}
	if stage != nil {
		stageRoot, err := lockRC0StateRoot(stage)
		if err != nil {
			report.Staged = "unavailable"
		} else {
			var stamp unix.Stat_t
			if unix.Fstat(int(stageRoot.Fd()), &stamp) != nil {
				err = errRC0Review
			} else {
				report.MissingRoles, err = inspectRC0InitialStage(stageRoot, false)
			}
			if !matchesRC0InitialStamp(root, rc0StateStage, stamp) {
				err = errRC0Review
			}
			if err = errors.Join(err, stageRoot.Close()); err != nil {
				report.Staged, report.MissingRoles = "requires-review", nil
			} else if len(report.MissingRoles) > 0 {
				report.Staged = "incomplete"
			} else {
				report.Staged = "initial-layout"
			}
		}
	}
	switch {
	case report.Retained == "unavailable":
	case report.Published == "absent" && report.Staged == "absent":
		report.Status = "not-provisioned"
		if report.Retained == "present" {
			report.Status = "incomplete-stage-retained"
		}
	case report.Published == "absent" && report.Staged == "incomplete":
		report.Status = "stage-incomplete"
	case report.Published == "absent" && report.Staged == "initial-layout":
		report.Status = "stage-layout-present"
	case report.Published == "present" && report.Staged == "absent":
		report.Status = "published"
	}
	if unix.Fstat(int(root.Fd()), &after) != nil || after != before {
		return rc0StateReview{}, errRC0Review
	}
	return report, nil
}

func openRC0ReviewDirectory(root *os.File, name string, owner uint32) (*os.File, string) {
	directory, err := openRC0Role(root, name, unix.O_PATH|unix.O_DIRECTORY)
	if errors.Is(err, unix.ENOENT) {
		return nil, "absent"
	}
	if err != nil {
		return nil, "unavailable"
	}
	var info unix.Stat_t
	if unix.Fstat(int(directory.Fd()), &info) != nil || info.Mode != unix.S_IFDIR|0700 || info.Uid != owner {
		directory.Close()
		return nil, "unavailable"
	}
	return directory, "present"
}

func inspectRC0InitialStage(stage *os.File, syncFiles bool) ([]string, error) {
	names, err := listRC0InitialRoles(stage, 3)
	if err != nil {
		return nil, err
	}
	for _, name := range names {
		switch name {
		case "accounts", rc0TLSIdentity, rc0TLSStage, "nas-policy", naspolicystore.InitialStageName:
		default:
			return nil, errRC0Review
		}
	}
	var missing []string
	if complete, err := inspectRC0InitialAccounts(stage, names, syncFiles); err != nil {
		return nil, err
	} else if !complete {
		missing = append(missing, "accounts")
	}
	if complete, err := inspectRC0InitialTLS(stage, names, syncFiles); err != nil {
		return nil, err
	} else if !complete {
		missing = append(missing, rc0TLSIdentity)
	}
	if complete, err := inspectRC0InitialPolicy(stage, names, syncFiles); err != nil {
		return nil, err
	} else if !complete {
		missing = append(missing, "nas-policy")
	}
	return missing, nil
}

type rc0ReviewFile struct {
	name          string
	size          int64
	allowEmpty    bool
	allowModeZero bool
}

func inspectRC0InitialTLS(stage *os.File, names []string, syncFile bool) (bool, error) {
	final, pending := slices.Contains(names, rc0TLSIdentity), slices.Contains(names, rc0TLSStage)
	switch {
	case final && pending:
		return false, errRC0Review
	case final:
		return true, inspectRC0InitialFile(stage, rc0ReviewFile{name: rc0TLSIdentity, size: maxTLSIdentityBytes}, 0, nil, syncFile)
	case pending:
		return false, inspectRC0InitialFile(stage, rc0ReviewFile{
			name: rc0TLSStage, size: maxTLSIdentityBytes, allowEmpty: true, allowModeZero: true,
		}, 0, nil, syncFile)
	default:
		return false, nil
	}
}

func inspectRC0InitialPolicy(stage *os.File, names []string, syncFiles bool) (bool, error) {
	final, pending := slices.Contains(names, "nas-policy"), slices.Contains(names, naspolicystore.InitialStageName)
	if final && pending {
		return false, errRC0Review
	}
	if !final && !pending {
		return false, nil
	}
	name := "nas-policy"
	if pending {
		name = naspolicystore.InitialStageName
	}
	files := []rc0ReviewFile{
		{name: "nas-evidence.json", size: naspolicyevidence.MaxRecordBytes, allowEmpty: pending},
		{name: "nas-services.json", size: naspolicy.MaxInputBytes, allowEmpty: pending},
	}
	complete, err := inspectRC0InitialDirectory(stage, name, 0, nil, syncFiles, files...)
	return complete && final, err
}

func inspectRC0InitialAccounts(stage *os.File, names []string, syncFiles bool) (bool, error) {
	if !slices.Contains(names, "accounts") {
		return false, nil
	}
	uid, gid, err := managementAPIIdentity()
	if err != nil {
		return false, err
	}
	if directory, status := openRC0ReviewDirectory(stage, "accounts", 0); status == "present" {
		// The initial command creates the directory before giving it to the API user.
		_, inspectErr := inspectRC0InitialDirectory(stage, "accounts", 0, nil, syncFiles)
		return false, errors.Join(directory.Close(), inspectErr)
	}
	files := []rc0ReviewFile{
		{name: "accounts.json", size: admincredentials.MaxBytes},
		{name: admincredentials.PendingName, size: admincredentials.MaxBytes, allowEmpty: true},
	}
	return inspectRC0InitialDirectory(stage, "accounts", uid, &gid, syncFiles, files...)
}

func inspectRC0InitialDirectory(stage *os.File, name string, owner uint32, group *uint32, syncFiles bool, files ...rc0ReviewFile) (_ bool, result error) {
	directory, status := openRC0ReviewDirectory(stage, name, owner)
	if status != "present" {
		return false, errRC0Review
	}
	defer func() { result = errors.Join(result, directory.Close()) }()
	var before unix.Stat_t
	if unix.Fstat(int(directory.Fd()), &before) != nil || (group != nil && before.Gid != *group) {
		return false, errRC0Review
	}
	limit := len(files)
	if name == "accounts" && limit > 1 {
		limit = 1 // The account writer has either pending or published state.
	}
	names, err := listRC0InitialRoles(directory, limit)
	if err != nil {
		return false, err
	}
	found := 0
	complete := len(names) == limit
	for _, file := range files {
		if !slices.Contains(names, file.name) {
			continue
		}
		if err := inspectRC0InitialFile(directory, file, owner, group, syncFiles); err != nil {
			return false, err
		}
		found++
		complete = complete && !file.allowEmpty
	}
	if syncFiles {
		readable, err := openRC0Role(directory, ".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOATIME)
		if err != nil {
			return false, err
		}
		if err := errors.Join(readable.Sync(), readable.Close()); err != nil {
			return false, err
		}
	}
	if found != len(names) || !matchesRC0InitialStamp(stage, name, before) {
		return false, errRC0Review
	}
	return complete, nil
}

func inspectRC0InitialFile(root *os.File, spec rc0ReviewFile, owner uint32, group *uint32, syncFile bool) (result error) {
	pin, err := openRC0Role(root, spec.name, unix.O_PATH)
	if err != nil {
		return errRC0Review
	}
	defer func() { result = errors.Join(result, pin.Close()) }()
	var info unix.Stat_t
	if unix.Fstat(int(pin.Fd()), &info) != nil || (group != nil && info.Gid != *group) {
		return errRC0Review
	}
	checked := info
	if spec.allowEmpty && checked.Size == 0 {
		checked.Size = 1
	}
	if spec.allowModeZero && info.Size == 0 && checked.Mode == unix.S_IFREG {
		checked.Mode |= 0600
	}
	if !privateStartupFileSafe(checked, owner, spec.size) {
		return errRC0Review
	}
	if syncFile {
		var proc unix.Statfs_t
		if unix.Statfs("/proc/self/fd", &proc) != nil || proc.Type != unix.PROC_SUPER_MAGIC {
			return errRC0Review
		}
		file, err := os.OpenFile("/proc/self/fd/"+strconv.FormatUint(uint64(pin.Fd()), 10), os.O_RDONLY|unix.O_NOATIME, 0)
		if err != nil {
			return err
		}
		var opened unix.Stat_t
		if unix.Fstat(int(file.Fd()), &opened) != nil || opened != info {
			return errors.Join(errRC0Review, file.Close())
		}
		if err := errors.Join(file.Sync(), file.Close()); err != nil {
			return err
		}
	}
	if !matchesRC0InitialStamp(root, spec.name, info) {
		return errRC0Review
	}
	return nil
}
