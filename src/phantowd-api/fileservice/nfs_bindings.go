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
	currentVolumes := volumeFilesystems(current.Shares.Volumes)
	nextVolumes := volumeFilesystems(next.Shares.Volumes)
	previousShares := make(map[string]protocolRoot, len(current.Shares.Shares))
	for _, share := range current.Shares.Shares {
		previousShares[share.ID] = protocolRoot{currentVolumes[share.VolumeID], share.RelativePath}
	}
	previousExports := make(map[string]protocolRoot, len(current.NFS.Exports))
	for _, export := range current.NFS.Exports {
		previousExports[export.ID] = protocolRoot{currentVolumes[export.VolumeID], export.RelativePath}
	}
	// Each validated filesystem UUID belongs to a single volume. When both
	// IDs retain their filesystem and path, any overlap already existed.
	for _, share := range next.Shares.Shares {
		filesystem := nextVolumes[share.VolumeID]
		shareChanged := previousShares[share.ID] != (protocolRoot{filesystem, share.RelativePath})
		for _, export := range next.NFS.Exports {
			if share.VolumeID == export.VolumeID &&
				(shareChanged || previousExports[export.ID] != (protocolRoot{filesystem, export.RelativePath})) &&
				configuredPathsOverlap(share.RelativePath, export.RelativePath) {
				return ErrOverlappingProtocolShare
			}
		}
	}
	return nil
}

type protocolRoot struct {
	filesystem shareconfig.FilesystemUUID
	path       string
}

func volumeFilesystems(volumes []shareconfig.Volume) map[shareconfig.VolumeID]shareconfig.FilesystemUUID {
	filesystems := make(map[shareconfig.VolumeID]shareconfig.FilesystemUUID, len(volumes))
	for _, volume := range volumes {
		filesystems[volume.ID] = volume.FilesystemUUID
	}
	return filesystems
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
