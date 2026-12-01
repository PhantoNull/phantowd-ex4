// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package main

import (
	"encoding/json"
	"errors"
	"io"
	"os"
	"slices"

	"github.com/PhantoNull/phantowd-ex4/phantowd-api/admincredentials"
	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/naspolicy"
	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/naspolicyevidence"
	"golang.org/x/sys/unix"
)

type rc0StateReview struct {
	SchemaVersion int      `json:"schema_version"`
	Status        string   `json:"status"`
	Published     string   `json:"published"`
	Staged        string   `json:"staged"`
	MissingRoles  []string `json:"missing_stage_roles,omitempty"`
}

func writeInheritedRC0StateReview(output io.Writer) error {
	if developmentBrowserEnrollment || os.Getuid() != 0 || os.Geteuid() != 0 {
		return errRC0Review
	}
	parent, err := takeStartupFile(3, unix.S_IFDIR)
	if err != nil {
		return err
	}
	root, err := lockRC0StateRoot(parent)
	if closeErr := parent.Close(); closeErr != nil {
		if root != nil {
			closeErr = errors.Join(closeErr, root.Close())
		}
		return errors.Join(err, closeErr)
	}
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
				report.MissingRoles, err = inspectRC0InitialStage(stageRoot)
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
	case report.Published == "absent" && report.Staged == "absent":
		report.Status = "not-provisioned"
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

func inspectRC0InitialStage(stage *os.File) ([]string, error) {
	names, err := listRC0InitialRoles(stage, 3)
	if err != nil {
		return nil, err
	}
	known := []string{"accounts", rc0TLSIdentity, "nas-policy"}
	for _, name := range names {
		if !slices.Contains(known, name) {
			return nil, errRC0Review
		}
	}
	var missing []string
	for _, name := range known {
		if !slices.Contains(names, name) {
			missing = append(missing, name)
			continue
		}
		var complete bool
		switch name {
		case "accounts":
			uid, gid, identityErr := managementAPIIdentity()
			if identityErr != nil {
				return nil, identityErr
			}
			complete, err = inspectRC0InitialDirectory(stage, name, uid, &gid, rc0ReviewFile{"accounts.json", admincredentials.MaxBytes})
		case "nas-policy":
			complete, err = inspectRC0InitialDirectory(stage, name, 0, nil,
				rc0ReviewFile{"nas-evidence.json", naspolicyevidence.MaxRecordBytes}, rc0ReviewFile{"nas-services.json", naspolicy.MaxInputBytes})
		default:
			err = inspectRC0InitialFile(stage, rc0ReviewFile{name, maxTLSIdentityBytes}, 0, nil)
			complete = err == nil
		}
		if err != nil {
			return nil, err
		}
		if !complete {
			missing = append(missing, name)
		}
	}
	return missing, nil
}

type rc0ReviewFile struct {
	name string
	size int64
}

func inspectRC0InitialDirectory(stage *os.File, name string, owner uint32, group *uint32, files ...rc0ReviewFile) (_ bool, result error) {
	directory, status := openRC0ReviewDirectory(stage, name, owner)
	if status != "present" {
		return false, errRC0Review
	}
	defer func() { result = errors.Join(result, directory.Close()) }()
	var before unix.Stat_t
	if unix.Fstat(int(directory.Fd()), &before) != nil || (group != nil && before.Gid != *group) {
		return false, errRC0Review
	}
	names, err := listRC0InitialRoles(directory, len(files))
	if err != nil {
		return false, err
	}
	found := 0
	for _, file := range files {
		if !slices.Contains(names, file.name) {
			continue
		}
		if err := inspectRC0InitialFile(directory, file, owner, group); err != nil {
			return false, errRC0Review
		}
		found++
	}
	if found != len(names) || !matchesRC0InitialStamp(stage, name, before) {
		return false, errRC0Review
	}
	return found == len(files), nil
}

func inspectRC0InitialFile(root *os.File, spec rc0ReviewFile, owner uint32, group *uint32) error {
	// Pin metadata without opening the object for I/O, even if it is a device or FIFO.
	file, err := openRC0Role(root, spec.name, unix.O_PATH)
	if err != nil {
		return errRC0Review
	}
	var info unix.Stat_t
	statErr := unix.Fstat(int(file.Fd()), &info)
	if err := errors.Join(statErr, file.Close()); err != nil || !privateStartupFileSafe(info, owner, spec.size) ||
		(group != nil && info.Gid != *group) || !matchesRC0InitialStamp(root, spec.name, info) {
		return errRC0Review
	}
	return nil
}
