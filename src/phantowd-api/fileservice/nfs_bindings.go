// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package fileservice

import (
	"errors"

	"github.com/PhantoNull/phantowd-ex4/phantowd-api/shareconfig"
)

var ErrOverlappingProtocolShare = errors.New("SMB share and NFS export paths overlap")

// ValidateSeparateRoots checks a configuration that has no prior revision.
// Callers also validate the policy structure before admitting it.
func (c Config) ValidateSeparateRoots() error {
	if configuredCrossProtocolPathOverlap(c.Shares, c.NFS) {
		return ErrOverlappingProtocolShare
	}
	return nil
}

// ValidateTransition rejects newly shared or nested roots while keeping
// existing policy readable and permitting removal of a legacy overlap.
func ValidateTransition(current, next Config) error {
	if err := ValidateRetainedNFSBindings(current, next); err != nil {
		return err
	}
	previous := overlappingProtocolRoots(current)
	for root := range overlappingProtocolRoots(next) {
		if !previous[root] {
			return ErrOverlappingProtocolShare
		}
	}
	return nil
}

type overlappingRoots struct {
	filesystem shareconfig.FilesystemUUID
	shareID    string
	sharePath  string
	exportID   string
	exportPath string
}

func overlappingProtocolRoots(config Config) map[overlappingRoots]bool {
	volumes := make(map[shareconfig.VolumeID]shareconfig.FilesystemUUID, len(config.Shares.Volumes))
	for _, volume := range config.Shares.Volumes {
		volumes[volume.ID] = volume.FilesystemUUID
	}
	roots := make(map[overlappingRoots]bool)
	for _, share := range config.Shares.Shares {
		for _, export := range config.NFS.Exports {
			if share.VolumeID == export.VolumeID && configuredPathsOverlap(share.RelativePath, export.RelativePath) {
				roots[overlappingRoots{filesystem: volumes[share.VolumeID],
					shareID: share.ID, sharePath: share.RelativePath, exportID: export.ID, exportPath: export.RelativePath}] = true
			}
		}
	}
	return roots
}

// ValidateRetainedNFSBindings compares sources only for export IDs present in
// both desired documents. It provides no historical ID ledger or service authority.
func ValidateRetainedNFSBindings(current, next Config) error {
	if current.Validate() != nil || next.Validate() != nil {
		return ErrConfig
	}
	bindings := func(c Config) map[string][3]string {
		result := make(map[string][3]string, len(c.NFS.Exports))
		for _, export := range c.NFS.Exports {
			for _, volume := range c.Shares.Volumes {
				if volume.ID == export.VolumeID {
					result[export.ID] = [3]string{string(volume.ID), string(volume.FilesystemUUID), export.RelativePath}
				}
			}
		}
		return result
	}
	previous := bindings(current)
	for id, source := range bindings(next) {
		if old, retained := previous[id]; retained && old != source {
			return ErrConfig
		}
	}
	return nil
}
