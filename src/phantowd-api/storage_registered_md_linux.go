// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package main

import (
	"io/fs"
	"path"
	"strings"

	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/volumeregistry"
)

type registeredMDGeometry struct {
	raidDisks uint32
	degraded  uint32
}

type registeredMDBacking struct {
	identity mdArrayStorageIdentity
	geometry registeredMDGeometry
}

func captureRegisteredMDBackings(sysfs fs.FS, arrays []mdArrayStorageIdentity) ([]registeredMDBacking, error) {
	backings := make([]registeredMDBacking, 0, len(arrays))
	for _, array := range arrays {
		geometry, err := observeRegisteredMDBacking(sysfs, array)
		if err != nil {
			return nil, err
		}
		backings = append(backings, registeredMDBacking{identity: array, geometry: geometry})
	}
	return backings, nil
}

func verifyRegisteredMDBackings(sysfs fs.FS, backings []registeredMDBacking) error {
	for _, backing := range backings {
		current, err := observeRegisteredMDBacking(sysfs, backing.identity)
		if err != nil || current != backing.geometry {
			return volumeregistry.ErrObservation
		}
	}
	return nil
}

// A failed MD member can retain its block device and original generation. Read
// only sysfs and verify the admitted array's direct membership and geometry.
func observeRegisteredMDBacking(sysfs fs.FS, array mdArrayStorageIdentity) (registeredMDGeometry, error) {
	failure := registeredMDGeometry{}
	base := "class/block/" + array.arrayName + "/"
	sequence, err := readBlockDiskSequence(sysfs, base+"diskseq")
	if err != nil || sequence != array.arrayDiskSeq {
		return failure, volumeregistry.ErrObservation
	}
	level, levelErr := readSysfsAttribute(sysfs, base+"md/level")
	uuidText, uuidErr := readSysfsAttribute(sysfs, base+"md/uuid")
	uuid, valid := canonicalMDArrayUUID(uuidText)
	if levelErr != nil || strings.TrimSpace(level) != array.level || uuidErr != nil || !valid || uuid != array.arrayUUID {
		return failure, volumeregistry.ErrObservation
	}
	target, err := readSysfsBlockTarget(sysfs, array.arrayName)
	if err != nil {
		return failure, volumeregistry.ErrObservation
	}
	slaves, err := readSysfsBlockRelations(sysfs, target, "slaves")
	members := make(map[string]bool, len(array.memberDisks))
	for _, member := range array.memberDisks {
		members[member.memberName] = true
	}
	if err != nil || len(slaves) != len(members) {
		return failure, volumeregistry.ErrObservation
	}
	for _, slave := range slaves {
		if !members[path.Base(slave)] {
			return failure, volumeregistry.ErrObservation
		}
	}
	geometry, err := readRegisteredMDGeometry(sysfs, base+"md/", array.level)
	last, sequenceErr := readBlockDiskSequence(sysfs, base+"diskseq")
	if err != nil || sequenceErr != nil || last != sequence {
		return failure, volumeregistry.ErrObservation
	}
	return geometry, nil
}

func readRegisteredMDGeometry(sysfs fs.FS, base, level string) (registeredMDGeometry, error) {
	count, err := readSysfsAttribute(sysfs, base+"raid_disks")
	raidDisks, parseErr := parseBoundedMDInteger(count, maxMDMemberEntries)
	if err != nil || parseErr != nil || raidDisks == 0 {
		return registeredMDGeometry{}, volumeregistry.ErrObservation
	}
	geometry := registeredMDGeometry{raidDisks: raidDisks}
	switch level {
	case "raid1", "raid4", "raid5", "raid6", "raid10":
		count, err := readSysfsAttribute(sysfs, base+"degraded")
		degraded, parseErr := parseBoundedMDInteger(count, maxMDMemberEntries)
		if err != nil || parseErr != nil || degraded > geometry.raidDisks {
			return registeredMDGeometry{}, volumeregistry.ErrObservation
		}
		geometry.degraded = degraded
	}
	return geometry, nil
}
