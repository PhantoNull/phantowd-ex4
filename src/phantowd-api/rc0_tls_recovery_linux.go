// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package main

import (
	"encoding/json"
	"errors"
	"io"
	"os"
	"time"

	"golang.org/x/sys/unix"
)

type rc0TLSRoleReview struct {
	Status            string `json:"status"`
	CertificateSHA256 string `json:"certificate_sha256,omitempty"`
}

type rc0TLSReview struct {
	SchemaVersion int              `json:"schema_version"`
	Status        string           `json:"status"`
	Current       rc0TLSRoleReview `json:"current"`
	Staged        rc0TLSRoleReview `json:"staged"`
}

type rc0TLSRoleStamp struct {
	stat    unix.Stat_t
	present bool
}

var rc0TLSRoleNames = [...]string{rc0TLSIdentity, rc0TLSStage}

func lockInheritedRC0TLSRoot() (*os.File, error) {
	if developmentBrowserEnrollment || os.Getuid() != 0 || os.Geteuid() != 0 {
		return nil, errRC0TLSProvision
	}
	state, err := takeStartupFile(3, unix.S_IFDIR)
	if err != nil {
		return nil, err
	}
	root, err := lockRC0StateRoot(state)
	if closeErr := state.Close(); closeErr != nil {
		if root != nil {
			closeErr = errors.Join(closeErr, root.Close())
		}
		return nil, errors.Join(err, closeErr)
	}
	return root, err
}

func writeInheritedRC0TLSReview(output io.Writer, origin string) error {
	parsed, err := parseOrigin(origin)
	if err != nil || parsed.Scheme != "https" {
		return errRC0TLSProvision
	}
	root, err := lockInheritedRC0TLSRoot()
	if err != nil {
		return err
	}
	report, _, err := inspectRC0TLS(root, parsed.Hostname(), time.Now())
	if err = errors.Join(err, root.Close()); err != nil {
		return err
	}
	return json.NewEncoder(output).Encode(report)
}

func stampRC0TLSRoles(root *os.File) ([2]rc0TLSRoleStamp, error) {
	var stamps [2]rc0TLSRoleStamp
	for i, name := range rc0TLSRoleNames {
		var info unix.Stat_t
		err := unix.Fstatat(int(root.Fd()), name, &info, unix.AT_SYMLINK_NOFOLLOW|unix.AT_NO_AUTOMOUNT)
		switch {
		case err == nil:
			stamps[i] = rc0TLSRoleStamp{stat: info, present: true}
		case !errors.Is(err, unix.ENOENT):
			return [2]rc0TLSRoleStamp{}, errRC0TLSProvision
		}
	}
	return stamps, nil
}

func inspectRC0TLS(root *os.File, host string, now time.Time) (rc0TLSReview, [2]rc0TLSRoleStamp, error) {
	stamps, err := stampRC0TLSRoles(root)
	if err != nil {
		return rc0TLSReview{}, stamps, err
	}
	current := inspectRC0TLSRole(root, rc0TLSIdentity, stamps[0], host, now)
	staged := inspectRC0TLSRole(root, rc0TLSStage, stamps[1], host, now)
	if after, err := stampRC0TLSRoles(root); err != nil || after != stamps {
		return rc0TLSReview{}, stamps, errRC0TLSProvision
	}
	status := "review-required"
	if staged.Status == "absent" {
		switch current.Status {
		case "absent":
			status = "not-provisioned"
		case "valid":
			status = "current-valid"
		}
	}
	return rc0TLSReview{SchemaVersion: 1, Status: status, Current: current, Staged: staged}, stamps, nil
}

func inspectRC0TLSRole(root *os.File, name string, stamp rc0TLSRoleStamp, host string, now time.Time) rc0TLSRoleReview {
	if !stamp.present {
		return rc0TLSRoleReview{Status: "absent"}
	}
	file, err := openRC0PrivateFile(root, name, maxTLSIdentityBytes)
	if err != nil {
		return rc0TLSRoleReview{Status: "unavailable"}
	}
	bundle, info, err := readPrivateStartupFile(file, 0, maxTLSIdentityBytes)
	defer clear(bundle)
	if err = errors.Join(err, file.Close()); err != nil || info != stamp.stat {
		return rc0TLSRoleReview{Status: "unavailable"}
	}
	return reviewRC0TLSBundle(bundle, host, now)
}

func resumeInheritedRC0TLS(origin, current, staged string) (result error) {
	parsed, err := parseOrigin(origin)
	if err != nil || parsed.Scheme != "https" || !validRC0SHA256(staged) ||
		(current != "absent" && !validRC0SHA256(current)) || current == staged {
		return errRC0TLSProvision
	}
	root, err := lockInheritedRC0TLSRoot()
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, root.Close()) }()
	return resumeRC0TLS(root, parsed.Hostname(), current, staged, time.Now())
}

// The trusted caller supplies both expected leaf identities from independent
// records. No incomplete stage, unknown current role or live supervisor may
// be used to replace an identity.
func resumeRC0TLS(root *os.File, host, current, staged string, now time.Time) error {
	report, stamps, err := inspectRC0TLS(root, host, now)
	if err != nil {
		return err
	}
	if report.Status == "current-valid" && report.Current.CertificateSHA256 == staged {
		// A prior rename may have completed before its reply or directory
		// sync. Revalidate under the same lock and finish the durable sync.
		return unix.Fsync(int(root.Fd()))
	}
	if report.Staged.Status != "valid" || report.Staged.CertificateSHA256 != staged ||
		(current == "absent" && report.Current.Status != "absent") ||
		(current != "absent" && report.Current.CertificateSHA256 != current) {
		return errRC0TLSProvision
	}
	file, err := openRC0PrivateFile(root, rc0TLSStage, maxTLSIdentityBytes)
	if err != nil {
		return err
	}
	var stat unix.Stat_t
	err = unix.Fstat(int(file.Fd()), &stat)
	if err == nil && stat == stamps[1].stat {
		err = file.Sync()
	} else {
		err = errRC0TLSProvision
	}
	if err = errors.Join(err, file.Close()); err != nil {
		return err
	}
	if after, err := stampRC0TLSRoles(root); err != nil || after != stamps {
		return errRC0TLSProvision
	}
	if err := publishStagedRC0TLS(root, current != "absent"); err != nil {
		return err
	}
	final, _, err := inspectRC0TLS(root, host, now)
	if err != nil || final.Status != "current-valid" || final.Current.CertificateSHA256 != staged {
		return errRC0TLSProvision
	}
	return nil
}
