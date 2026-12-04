// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package main

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"strings"

	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/nfsowner"
	"github.com/PhantoNull/phantowd-ex4/phantowd-api/nfsconfig"
	"golang.org/x/sys/unix"
)

type rc0NFSRecoveryReview struct {
	SchemaVersion   int                  `json:"schema_version"`
	State           string               `json:"state"`
	PolicyRevision  uint64               `json:"policy_revision"`
	PolicyDigest    string               `json:"policy_sha256"`
	Counter         uint32               `json:"state_counter,omitempty"`
	NextCounter     uint32               `json:"next_state_counter,omitempty"`
	Active          int                  `json:"active_peer_count"`
	Retired         int                  `json:"retired_peer_count"`
	Evidence        string               `json:"evidence_sha256,omitempty"`
	ReservedCounter uint32               `json:"reserved_state_counter,omitempty"`
	Delivery        *rc0NFSRetryDelivery `json:"previous_delivery,omitempty"`
}

type rc0NFSObservedPeer struct {
	directory *os.File
	role      string
	peer      netip.Addr
	digest    [sha256.Size]byte
	stamp     unix.Stat_t
	contents  []byte
}

func writeInheritedRC0NFSRecoveryReview(ctx context.Context, installation string, output io.Writer) error {
	return writeInheritedRC0NFSRecovery(ctx, installation, "", output)
}

func writeInheritedRC0NFSRecovery(ctx context.Context, installation, expected string, output io.Writer) error {
	report := rc0NFSRecoveryReview{SchemaVersion: 1, State: "not-provisioned"}
	err := withInheritedRC0NASPublication(ctx, installation, func(policy, root *os.File, approved []byte, proof unix.Stat_t) (result error) {
		owner, err := admitRC0Policy(ctx, policy, installation, approved, proof)
		if owner != nil {
			defer func() { result = errors.Join(result, owner.Close()) }()
		}
		if err != nil {
			return err
		}
		current, err := owner.Snapshot(ctx)
		if err != nil {
			return err
		}
		report.PolicyRevision = current.Revision
		report.PolicyDigest = fmt.Sprintf("%x", sha256.Sum256(approved))
		journal, err := nfsowner.ObserveRecoveryDeliveryPreparation(ctx, root)
		if err != nil {
			return err
		}
		hasWorkspace := !rc0AbsentRole(root, rc0NFSRecoveryActiveRole)
		if hasWorkspace && journal == nfsowner.RecoveryDeliveryHasEntries {
			err = reviewRC0NFSRetry(ctx, root, current.FileServices.NFS, installation, expected, &report)
		} else {
			if !hasWorkspace && journal != nfsowner.RecoveryDeliveryAbsent {
				return errRC0Review
			}
			err = inspectRC0NFSRecovery(ctx, root, current.FileServices.NFS, installation, expected, &report)
			if err == nil && hasWorkspace {
				err = checkRC0NFSRecoveryPreparation(ctx, root, journal, report.NextCounter)
			}
		}
		if err != nil {
			return err
		}
		// The same policy authority must still cover the complete NFS census.
		_, err = owner.Snapshot(ctx)
		return err
	})
	if err != nil {
		return err
	}
	return json.NewEncoder(output).Encode(report)
}

func inspectRC0NFSRecovery(ctx context.Context, root *os.File, policy nfsconfig.Policy, installation, expected string, report *rc0NFSRecoveryReview) error {
	return censusRC0NFSRecovery(ctx, root, policy, installation, report, func(records []rc0NFSObservedPeer) error {
		return reconcileRC0NFSRecoveryIntent(ctx, root, installation, expected, report, records)
	})
}

func censusRC0NFSRecovery(ctx context.Context, root *os.File, policy nfsconfig.Policy, installation string,
	report *rc0NFSRecoveryReview, visit func([]rc0NFSObservedPeer) error) (result error) {
	state, err := openRC0NFSMonitorLayout(ctx, root)
	if err != nil {
		return err
	}
	if state == nil {
		return visit(nil)
	}
	defer func() { result = errors.Join(result, state.close()) }()
	var layoutStamp unix.Stat_t
	if unix.Fstat(int(state.directory.Fd()), &layoutStamp) != nil {
		return errRC0Review
	}
	hostname, err := os.Hostname()
	if err != nil || hostname == "" || len(hostname) > 64 {
		return errRC0Review
	}
	prefixes, err := nfsRecoveryPrefixes(policy)
	if err != nil {
		return err
	}
	var counterStamp unix.Stat_t
	if state.hasCounter {
		report.Counter, counterStamp, err = readRC0NFSStateNumber(state.directory)
		if err != nil {
			return err
		}
	} else if !rc0AbsentRole(state.directory, "state") {
		return errRC0Review
	}
	var directoryStamps [len(rc0NFSMonitorDirectories)]unix.Stat_t
	var records []rc0NFSObservedPeer
	defer func() {
		for _, record := range records {
			clear(record.contents)
		}
	}()
	seen := make(map[netip.Addr]bool)
	for i, child := range state.children {
		if unix.Fstat(int(child.Fd()), &directoryStamps[i]) != nil {
			return errRC0Review
		}
		names, err := listRC0InitialRoles(child, nfsowner.MaxRecoveryPeers-len(records))
		if err != nil {
			return err
		}
		for _, name := range names {
			if ctx.Err() != nil {
				return errRC0Review
			}
			record, err := readRC0NFSRecoveryPeer(child, rc0NFSMonitorDirectories[i], name, hostname, prefixes)
			if err != nil || seen[record.peer] {
				clear(record.contents)
				return errRC0Review
			}
			seen[record.peer] = true
			records = append(records, record)
		}
		if i == 0 {
			report.Active = len(names)
		} else {
			report.Retired = len(names)
		}
	}
	if len(records) != 0 && !state.hasCounter {
		return errRC0Review
	}
	if !matchesRC0InitialStamp(root, rc0NFSStateRole, layoutStamp) ||
		(state.hasCounter && !matchesRC0InitialStamp(state.directory, "state", counterStamp)) ||
		(!state.hasCounter && !rc0AbsentRole(state.directory, "state")) {
		return errRC0Review
	}
	for i, name := range rc0NFSMonitorDirectories {
		if !matchesRC0InitialStamp(state.directory, name, directoryStamps[i]) {
			return errRC0Review
		}
	}
	for _, record := range records {
		if !matchesRC0InitialStamp(record.directory, record.peer.String(), record.stamp) {
			return errRC0Review
		}
	}
	if err := state.checkLayout(ctx); err != nil {
		return err
	}

	switch {
	case report.Retired != 0:
		report.State = "notification-interrupted"
	case report.Active == 0:
		report.State = "clean"
	case report.Counter == 0x7ffffffd:
		report.State = "counter-exhausted"
	default:
		report.State = "recovery-required"
		report.NextCounter = report.Counter + 2
	}
	report.Evidence = rc0NFSRecoveryEvidence(installation, *report, records)
	return visit(records)
}

func rc0NFSRecoveryEvidence(installation string, report rc0NFSRecoveryReview, records []rc0NFSObservedPeer) string {
	evidence := sha256.New()
	fmt.Fprintf(evidence, "phantowd-rc0-nfs-recovery-v1\n%s\n%d\n%s\n%d\n",
		installation, report.PolicyRevision, report.PolicyDigest, report.Counter)
	for _, record := range records {
		fmt.Fprintf(evidence, "%s %s %x\n", record.role, record.peer, record.digest)
	}
	return hex.EncodeToString(evidence.Sum(nil))
}

func nfsRecoveryPrefixes(policy nfsconfig.Policy) ([]netip.Prefix, error) {
	var prefixes []netip.Prefix
	for _, export := range policy.Exports {
		for _, client := range export.Clients {
			prefix, err := netip.ParsePrefix(client.Network)
			if err != nil {
				return nil, errRC0Review
			}
			if prefix.Addr().Is4() {
				prefixes = append(prefixes, prefix)
			}
		}
	}
	return prefixes, nil
}

func readRC0NFSRecoveryPeer(directory *os.File, role, name, hostname string, prefixes []netip.Prefix) (_ rc0NFSObservedPeer, result error) {
	peer, err := netip.ParseAddr(name)
	if err != nil || !peer.Is4() || !peer.IsGlobalUnicast() || peer.String() != name {
		return rc0NFSObservedPeer{}, errRC0Review
	}
	allowed := false
	for _, prefix := range prefixes {
		if prefix.Contains(peer) {
			allowed = true
			break
		}
	}
	if !allowed {
		return rc0NFSObservedPeer{}, errRC0Review
	}
	file, err := openRC0ValidatedFile(directory, name, func(st unix.Stat_t) bool {
		return privateStartupFileSafe(st, rc0NFSMonitorOwner, nfsowner.MaxRecoveryRecordBytes) &&
			st.Gid == rc0NFSMonitorOwner && st.Mode == unix.S_IFREG|0600
	})
	if err != nil {
		return rc0NFSObservedPeer{}, err
	}
	defer func() { result = errors.Join(result, file.Close()) }()
	if _, err := unix.Fgetxattr(int(file.Fd()), "system.posix_acl_access", nil); !errors.Is(err, unix.ENODATA) && !errors.Is(err, unix.ENOTSUP) {
		return rc0NFSObservedPeer{}, errRC0Review
	}
	data, stamp, err := readPrivateStartupFile(file, rc0NFSMonitorOwner, nfsowner.MaxRecoveryRecordBytes)
	if err != nil || !validRC0NFSRecoveryPeer(data, name, hostname) {
		clear(data)
		return rc0NFSObservedPeer{}, errRC0Review
	}
	return rc0NFSObservedPeer{
		directory: directory, role: role, peer: peer, digest: sha256.Sum256(data), stamp: stamp, contents: data,
	}, nil
}

// Match nfs-utils' canonical record renderer and Linux's local NSM callback
// registration. The vendor prints the callback address as a native-endian
// integer. Remote names are deliberately limited to exact numeric filenames.
func validRC0NFSRecoveryPeer(data []byte, peer, hostname string) bool {
	line, newline := strings.CutSuffix(string(data), "\n")
	if !newline || strings.ContainsAny(line, "\n\r\x00\t") {
		return false
	}
	fields := strings.Split(line, " ")
	if len(fields) != 7 || fields[0] != fmt.Sprintf("%08x", binary.NativeEndian.Uint32([]byte{127, 0, 0, 1})) ||
		fields[1] != "000186b5" || fields[2] != "00000003" || fields[3] != "00000010" ||
		fields[5] != peer || fields[6] != hostname || len(fields[4]) != 32 {
		return false
	}
	cookie, err := hex.DecodeString(fields[4])
	defer clear(cookie)
	return err == nil && hex.EncodeToString(cookie) == fields[4]
}
