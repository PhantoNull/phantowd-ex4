// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package naspolicyrpc

// StateMedia is a current observation of the admitted management state mount.
type StateMedia byte

// StateMediaUsage describes kernel allocation counters from the same observation.
type StateMediaUsage struct {
	AvailableBytes uint64
	FreeInodes     uint64
}

func (u StateMediaUsage) Valid(state StateMedia) bool {
	switch state {
	case StateMediaSpaceAvailable:
		return u.AvailableBytes > 0 && u.FreeInodes > 0
	case StateMediaNoAvailableBlocks:
		return u.AvailableBytes == 0 && u.FreeInodes > 0
	case StateMediaNoFreeInodes:
		return u.FreeInodes == 0
	case StateMediaReadOnly:
		return true
	default:
		return false
	}
}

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
