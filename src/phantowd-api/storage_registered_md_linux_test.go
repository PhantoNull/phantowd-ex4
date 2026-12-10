// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package main

import (
	"io/fs"
	"testing"
	"testing/fstest"
)

func TestRegisteredMDBackingRechecksMemberAvailability(t *testing.T) {
	const target = "devices/virtual/block/md0"
	const uuid = "379ee980-92e6-380a-d9ad-02d354c1c429"
	fixture := func() fstest.MapFS {
		sysfs := fstest.MapFS{
			"class/block/md0":         {Mode: fs.ModeSymlink, Data: []byte("../../" + target)},
			target + "/diskseq":       {Data: []byte("48\n")},
			target + "/md/level":      {Data: []byte("raid1\n")},
			target + "/md/uuid":       {Data: []byte(uuid + "\n")},
			target + "/md/raid_disks": {Data: []byte("2\n")},
			target + "/md/degraded":   {Data: []byte("0\n")},
		}
		addSysfsBlockRelation(sysfs, target, "slaves", "sda1", "../../sda/sda1")
		addSysfsBlockRelation(sysfs, target, "slaves", "sdb1", "../../sdb/sdb1")
		return sysfs
	}
	array := mdArrayStorageIdentity{
		arrayName: "md0", arrayUUID: uuid, arrayDiskSeq: 48, level: "raid1",
		memberDisks: []mdMemberDiskIdentity{{memberName: "sda1"}, {memberName: "sdb1"}},
	}
	backings, err := captureRegisteredMDBackings(fixture(), []mdArrayStorageIdentity{array})
	if err != nil {
		t.Fatal(err)
	}
	if err := verifyRegisteredMDBackings(fixture(), backings); err != nil {
		t.Fatal("original array was refused", err)
	}
	for _, change := range []struct{ name, key, value string }{
		{"faulted but still attached", "/md/degraded", "1\n"},
		{"configured count", "/md/raid_disks", "3\n"},
		{"replacement array", "/diskseq", "51\n"},
		{"different UUID", "/md/uuid", "11111111-2222-3333-4444-555555555555\n"},
		{"missing health attribute", "/md/degraded", ""},
		{"removed member", "/slaves/sdb1", ""},
	} {
		t.Run(change.name, func(t *testing.T) {
			sysfs := fixture()
			if change.value == "" {
				delete(sysfs, target+change.key)
			} else {
				sysfs[target+change.key].Data = []byte(change.value)
			}
			if err := verifyRegisteredMDBackings(sysfs, backings); err == nil {
				t.Fatal("changed registered MD backing was accepted")
			}
		})
	}
	spare := fixture()
	addSysfsBlockRelation(spare, target, "slaves", "sdc1", "../../sdc/sdc1")
	if err := verifyRegisteredMDBackings(spare, backings); err == nil {
		t.Fatal("an unapproved attached spare was accepted")
	}
}
