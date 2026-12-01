// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package main

import (
	"errors"
	"os"
	"time"

	"golang.org/x/sys/unix"
)

func retainInheritedIncompleteRC0TLS(origin, current string) (result error) {
	parsed, err := parseOrigin(origin)
	if err != nil || parsed.Scheme != "https" || (current != "absent" && !validRC0SHA256(current)) {
		return errRC0TLSProvision
	}
	root, err := lockInheritedRC0TLSRoot()
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, root.Close()) }()
	return retainIncompleteRC0TLS(root, parsed.Hostname(), current, time.Now())
}

// Clear the active staging name only for a private incomplete file while the
// current identity is independently confirmed. The fixed retention name is
// never overwritten or used for serving HTTPS.
func retainIncompleteRC0TLS(root *os.File, host, current string, now time.Time) error {
	report, before, err := inspectRC0TLS(root, host, now)
	if err != nil || !matchesRC0TLSCurrent(report.Current, current) {
		return errRC0TLSProvision
	}
	staged := before[rc0TLSStageIndex]
	retained := before[rc0TLSRetainedIndex]
	dir := int(root.Fd())
	if !staged.present {
		if !incompleteRC0TLSRole(inspectRC0TLSRole(root, rc0TLSRetainedStage, retained, host, now)) {
			return errRC0TLSProvision
		}
		if err := syncRC0TLSRole(root, rc0TLSRetainedStage, retained); err != nil {
			return err
		}
		if after, err := stampRC0TLSRoles(root); err != nil || after != before {
			return errRC0TLSProvision
		}
		return unix.Fsync(dir)
	}
	if retained.present || !incompleteRC0TLSRole(report.Staged) {
		return errRC0TLSProvision
	}
	if err := syncRC0TLSRole(root, rc0TLSStage, staged); err != nil {
		return err
	}
	if after, err := stampRC0TLSRoles(root); err != nil || after != before {
		return errRC0TLSProvision
	}
	if err := unix.Renameat2(dir, rc0TLSStage, dir, rc0TLSRetainedStage, unix.RENAME_NOREPLACE); err != nil {
		return err
	}
	if err := unix.Fsync(dir); err != nil {
		return err
	}
	after, err := stampRC0TLSRoles(root)
	if err != nil || after[rc0TLSCurrentIndex] != before[rc0TLSCurrentIndex] || after[rc0TLSStageIndex].present {
		return errRC0TLSProvision
	}
	observed := after[rc0TLSRetainedIndex]
	// Renaming updates ctime. The retained object must otherwise still be
	// the file inspected and synced under the staging name.
	observed.stat.Ctim = staged.stat.Ctim
	if observed != staged {
		return errRC0TLSProvision
	}
	return nil
}

func incompleteRC0TLSRole(report rc0TLSRoleReview) bool {
	return report.Status == "empty" || report.Status == "invalid-bundle"
}
