// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package naspolicyrpc

import (
	"errors"

	"github.com/PhantoNull/phantowd-ex4/phantowd-api/shareconfig"
)

const maxVolumeCapacityBytes = 4096

// ErrVolumeCapacityReview means the admitted storage entered review and size
// observations are withheld. Other observations can still use the channel.
var ErrVolumeCapacityReview = errors.New("volume capacity requires storage review")

type VolumeCapacity struct {
	VolumeID shareconfig.VolumeID `json:"volume_id"`
	State    StateMedia           `json:"state"`
	Usage    StateMediaUsage      `json:"usage"`
	Size     *VolumeSize          `json:"size,omitempty"`
}

type VolumeSize struct {
	TotalBytes uint64
	UsedBytes  uint64
}

func ValidVolumeCapacities(report []VolumeCapacity) bool {
	if report == nil || len(report) > shareconfig.MaxVolumes {
		return false
	}
	var previous shareconfig.VolumeID
	for _, row := range report {
		if !row.VolumeID.Valid() || row.VolumeID <= previous || !row.Usage.Valid(row.State) {
			return false
		}
		if row.Size != nil && (row.Size.TotalBytes == 0 || row.Size.UsedBytes > row.Size.TotalBytes ||
			row.Usage.AvailableBytes > row.Size.TotalBytes-row.Size.UsedBytes) {
			return false
		}
		previous = row.VolumeID
	}
	return true
}
