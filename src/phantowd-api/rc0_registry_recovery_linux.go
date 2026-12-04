// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"

	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/revisionstore"
	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/volumeregistry"
	"golang.org/x/sys/unix"
)

type rc0PublicationReview struct {
	SchemaVersion   int    `json:"schema_version"`
	State           string `json:"state"`
	CurrentRevision uint64 `json:"current_revision,omitempty"`
	StagePresent    bool   `json:"stage_present"`
	IntentPresent   bool   `json:"intent_present"`
}

func (r *rc0PublicationReview) observe(observed revisionstore.PublicationReview) {
	r.CurrentRevision = observed.CurrentRevision
	r.StagePresent = observed.StagePresent
	r.IntentPresent = observed.IntentPresent
	switch {
	case observed.StagePresent:
		r.State = "stage-present"
	case observed.IntentPresent:
		r.State = "intent-present"
	case observed.CurrentRevision == 0:
		r.State = "uninitialized"
	default:
		r.State = "current-observed"
	}
}

func writeInheritedRC0VolumeReview(ctx context.Context, output io.Writer) error {
	report := rc0PublicationReview{SchemaVersion: 1}
	if err := withWithdrawnRC0Boot(ctx, func() (result error) {
		root, err := lockInheritedRC0StateRoot()
		if err != nil {
			return err
		}
		defer func() { result = errors.Join(result, root.Close()) }()
		role, err := openRC0Role(root, rc0VolumeRegistryRole, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOATIME)
		if errors.Is(err, unix.ENOENT) {
			report.State = "missing-directory"
			return nil
		}
		if err != nil {
			return err
		}
		defer func() { result = errors.Join(result, role.Close()) }()
		identity, err := observeRC0PrivateStateDirectory(role)
		if err != nil || !sameRC0PrivateStateRole(root, rc0VolumeRegistryRole, identity) {
			return errRC0Review
		}
		observed, err := volumeregistry.ReviewPublication(ctx, role)
		if err != nil || !sameRC0PrivateStateRole(root, rc0VolumeRegistryRole, identity) {
			return errRC0Review
		}
		report.observe(observed)
		return nil
	}); err != nil {
		return err
	}
	return json.NewEncoder(output).Encode(report)
}

func confirmInheritedRC0VolumePublication(ctx context.Context) error {
	return withInheritedRC0VolumePublication(ctx, func(role, _ *os.File, approved []byte, _ unix.Stat_t) error {
		return volumeregistry.ConfirmPublished(ctx, role, approved)
	})
}

func retainInheritedRC0VolumeStage(ctx context.Context) error {
	return withInheritedRC0VolumePublication(ctx, func(role, root *os.File, approved []byte, _ unix.Stat_t) error {
		return volumeregistry.RetainStage(ctx, role, root, approved)
	})
}

func resumeInheritedRC0VolumeStage(ctx context.Context) error {
	return withInheritedRC0VolumePublication(ctx, func(role, _ *os.File, base []byte, baseProof unix.Stat_t) (result error) {
		proof, err := takeStartupFile(5, unix.S_IFREG)
		if err != nil {
			return err
		}
		defer func() { result = errors.Join(result, proof.Close()) }()
		next, nextProof, err := readPrivateStartupFile(proof, 0, volumeregistry.MaxInputBytes)
		if err != nil {
			return err
		}
		return volumeregistry.ResumeStage(ctx, role, base, next, baseProof, nextProof)
	})
}

func withInheritedRC0VolumePublication(ctx context.Context, operation func(role, root *os.File, approved []byte, proofInfo unix.Stat_t) error) error {
	return withWithdrawnRC0Boot(ctx, func() (result error) {
		state, err := takeStartupFile(3, unix.S_IFDIR)
		if err != nil {
			return err
		}
		defer func() { result = errors.Join(result, state.Close()) }()
		proof, err := takeStartupFile(4, unix.S_IFREG)
		if err != nil {
			return err
		}
		defer func() { result = errors.Join(result, proof.Close()) }()
		approved, proofInfo, err := readPrivateStartupFile(proof, 0, volumeregistry.MaxInputBytes)
		if err != nil {
			return err
		}
		root, err := lockRC0StateRoot(state)
		if err != nil {
			return err
		}
		defer func() { result = errors.Join(result, root.Close()) }()
		role, err := openRC0Role(root, rc0VolumeRegistryRole, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOATIME)
		if err != nil {
			return err
		}
		defer func() { result = errors.Join(result, role.Close()) }()
		identity, err := observeRC0PrivateStateDirectory(role)
		var current unix.Stat_t
		if err != nil || !sameRC0PrivateStateRole(root, rc0VolumeRegistryRole, identity) ||
			unix.Fstatat(int(role.Fd()), "volumes.json", &current, unix.AT_SYMLINK_NOFOLLOW|unix.AT_NO_AUTOMOUNT) != nil ||
			(current.Dev == proofInfo.Dev && current.Ino == proofInfo.Ino) {
			return errRC0Review
		}
		if err := operation(role, root, approved, proofInfo); err != nil {
			return err
		}
		if !sameRC0PrivateStateRole(root, rc0VolumeRegistryRole, identity) {
			return errRC0Review
		}
		return nil
	})
}
