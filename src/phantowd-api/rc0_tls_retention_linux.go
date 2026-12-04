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
// current identity is independently confirmed. Keep the original file in
// the next fixed retention slot and preserve the preceding evidence.
func retainIncompleteRC0TLS(root *os.File, host, current string, now time.Time) error {
	report, before, err := inspectRC0TLS(root, host, now)
	if err != nil || !matchesRC0TLSCurrent(report.Current, current) {
		return errRC0TLSProvision
	}
	stage := before[rc0TLSStageIndex]
	next := rc0TLSRetainedIndex + report.RetainedStageCount
	for index := rc0TLSRetainedIndex; index < next; index++ {
		if !incompleteRC0TLSRole(inspectRC0TLSRole(root, rc0TLSRoleNames[index], before[index], host, now)) {
			return errRC0TLSProvision
		}
	}
	dir := int(root.Fd())
	if !stage.present {
		if next == rc0TLSRetainedIndex {
			return errRC0TLSProvision
		}
		last := next - 1
		if err := syncRC0TLSRole(root, rc0TLSRoleNames[last], before[last]); err != nil {
			return err
		}
		if after, err := stampRC0TLSRoles(root); err != nil || after != before {
			return errRC0TLSProvision
		}
		return unix.Fsync(dir)
	}
	if next == len(rc0TLSRoleNames) || !incompleteRC0TLSRole(report.Staged) {
		return errRC0TLSProvision
	}
	if err := syncRC0TLSRole(root, rc0TLSStage, stage); err != nil {
		return err
	}
	if after, err := stampRC0TLSRoles(root); err != nil || after != before {
		return errRC0TLSProvision
	}
	if err := unix.Renameat2(dir, rc0TLSStage, dir, rc0TLSRoleNames[next], unix.RENAME_NOREPLACE); err != nil {
		return err
	}
	if err := unix.Fsync(dir); err != nil {
		return err
	}
	after, err := stampRC0TLSRoles(root)
	if err != nil {
		return errRC0TLSProvision
	}
	// The rename updates ctime. All other metadata and the older roles must
	// still match the exact observations from before publication.
	before[rc0TLSStageIndex] = rc0TLSRoleStamp{}
	before[next] = stage
	before[next].stat.Ctim = after[next].stat.Ctim
	if after != before {
		return errRC0TLSProvision
	}
	return nil
}

func incompleteRC0TLSRole(report rc0TLSRoleReview) bool {
	return report.Status == "empty" || report.Status == "invalid-bundle"
}
