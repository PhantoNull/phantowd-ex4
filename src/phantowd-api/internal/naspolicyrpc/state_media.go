// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package naspolicyrpc

// StateMedia is a current observation of the admitted management state mount.
type StateMedia byte

const (
	StateMediaUnavailable StateMedia = iota + 1
	StateMediaSpaceAvailable
	StateMediaNoAvailableBlocks
	StateMediaNoFreeInodes
	StateMediaReadOnly
)

func (s StateMedia) Label() string {
	switch s {
	case StateMediaUnavailable:
		return "unavailable"
	case StateMediaSpaceAvailable:
		return "space_available"
	case StateMediaNoAvailableBlocks:
		return "no_available_blocks"
	case StateMediaNoFreeInodes:
		return "no_free_inodes"
	case StateMediaReadOnly:
		return "read_only"
	default:
		return ""
	}
}
