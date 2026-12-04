// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package naspolicyrpc

import "github.com/PhantoNull/phantowd-ex4/phantowd-api/shareconfig"

const maxVolumeCapacityBytes = 4096

type VolumeCapacity struct {
	VolumeID shareconfig.VolumeID `json:"volume_id"`
	State    StateMedia           `json:"state"`
	Usage    StateMediaUsage      `json:"usage"`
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
		previous = row.VolumeID
	}
	return true
}
