// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"slices"

	"golang.org/x/sys/unix"
)

type rc0SambaStateReview struct {
	SchemaVersion int      `json:"schema_version"`
	State         string   `json:"state"`
	Published     string   `json:"published"`
	Staged        string   `json:"staged"`
	MissingRoles  []string `json:"missing_stage_roles,omitempty"`
	ReadOnly      bool     `json:"state_read_only,omitempty"`
}

func writeInheritedRC0SambaStateReview(ctx context.Context, output io.Writer) error {
	return withWithdrawnRC0Boot(ctx, func() (result error) {
		root, err := lockInheritedRC0StateRoot()
		if err != nil {
			return err
		}
		defer func() { result = errors.Join(result, root.Close()) }()
		report, err := inspectRC0SambaState(root)
		if err != nil || ctx.Err() != nil {
			return errRC0Review
		}
		return json.NewEncoder(output).Encode(report)
	})
}

func inspectRC0SambaState(root *os.File) (rc0SambaStateReview, error) {
	var before, after unix.Stat_t
	_, readOnly, err := inspectRC0StateDirectory(root, 0)
	if err != nil || unix.Fstat(int(root.Fd()), &before) != nil {
		return rc0SambaStateReview{}, errRC0Review
	}
	published, _ := inspectRC0SambaLayout(root, rc0SambaStateRole)
	staged, missing := inspectRC0SambaLayout(root, rc0SambaStateStage)
	_, currentReadOnly, err := inspectRC0StateDirectory(root, 0)
	if err != nil || readOnly != currentReadOnly || unix.Fstat(int(root.Fd()), &after) != nil || before != after {
		return rc0SambaStateReview{}, errRC0Review
	}
	report := rc0SambaStateReview{
		SchemaVersion: 1, State: "review-required", Published: published, Staged: staged,
		MissingRoles: missing, ReadOnly: readOnly,
	}
	switch {
	case published == "absent" && staged == "absent":
		report.State = "unprovisioned"
	case published == "absent" && staged == "empty":
		report.State = "staged-empty"
	case published == "empty" && staged == "absent":
		report.State = "published-empty"
	case published == "contains-data" && staged == "absent":
		report.State = "published-data"
	}
	return report, nil
}

func inspectRC0SambaLayout(root *os.File, name string) (state string, missing []string) {
	const readDirectory = unix.O_RDONLY | unix.O_DIRECTORY | unix.O_NOATIME
	dir, err := openRC0Role(root, name, readDirectory)
	if errors.Is(err, unix.ENOENT) {
		return "absent", nil
	}
	if err != nil {
		return "requires-review", nil
	}
	defer func() {
		if dir.Close() != nil {
			state, missing = "requires-review", nil
		}
	}()
	binding, _, err := inspectRC0StateDirectory(dir, 0)
	var stamp unix.Stat_t
	if err != nil || unix.Flock(int(dir.Fd()), unix.LOCK_EX|unix.LOCK_NB) != nil ||
		unix.Fstat(int(dir.Fd()), &stamp) != nil {
		return "requires-review", nil
	}
	names, err := readRC0SambaRoleNames(dir)
	if err != nil || name == rc0SambaStateRole && len(names) != len(rc0SambaPersistentRoles) {
		return "requires-review", nil
	}
	var children [len(rc0SambaPersistentRoles)]*os.File
	var stamps [len(rc0SambaPersistentRoles)]unix.Stat_t
	hasData := false
	for i, role := range rc0SambaPersistentRoles {
		if !slices.Contains(names, role) {
			missing = append(missing, role)
			continue
		}
		child, err := openRC0Role(dir, role, readDirectory)
		if err != nil {
			return "requires-review", nil
		}
		children[i] = child
		defer func() {
			if child.Close() != nil {
				state, missing = "requires-review", nil
			}
		}()
		if unix.Fstat(int(child.Fd()), &stamps[i]) != nil {
			return "requires-review", nil
		}
		if _, _, err := inspectRC0StateDirectory(child, 0); err != nil {
			return "requires-review", nil
		}
		empty, err := rc0SambaRoleEmpty(child)
		if err != nil {
			return "requires-review", nil
		}
		hasData = hasData || !empty
	}
	for i, child := range children {
		if child == nil {
			continue
		}
		observed, _, err := inspectRC0StateDirectory(child, 0)
		role := rc0SambaPersistentRoles[i]
		if err != nil || !sameRC0PrivateStateRole(dir, role, observed) || !matchesRC0InitialStamp(dir, role, stamps[i]) {
			return "requires-review", nil
		}
	}
	if !sameRC0PrivateStateRole(root, name, binding) || !matchesRC0InitialStamp(root, name, stamp) {
		return "requires-review", nil
	}
	if hasData {
		return "contains-data", missing
	}
	return "empty", missing
}
