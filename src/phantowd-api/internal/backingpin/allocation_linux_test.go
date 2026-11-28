// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package backingpin

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"unsafe"

	"golang.org/x/sys/unix"
)

func TestFIEMAPLayoutAndCoverage(t *testing.T) {
	if unsafe.Offsetof(fileExtentMap{}.extents) != 32 || unsafe.Sizeof(fileExtent{}) != 56 {
		t.Fatal("FIEMAP UAPI layout changed")
	}
	const block = 4096
	valid := fileExtentMap{count: fiemapBatch, mapped: 2}
	valid.extents[0] = fileExtent{physical: 2 * block, length: block, flags: fiemapUnwritten}
	valid.extents[1] = fileExtent{logical: block, physical: 5 * block, length: 2 * block, flags: fiemapLast}
	if end, ok := valid.coverage(2*block+512, block); !ok || end != 3*block {
		t.Fatalf("covered partial last block: end=%d valid=%t", end, ok)
	}
	for name, mutate := range map[string]func(*fileExtentMap){
		"missing":       func(m *fileExtentMap) { m.mapped = 0 },
		"overcount":     func(m *fileExtentMap) { m.mapped = fiemapBatch + 1 },
		"early-last":    func(m *fileExtentMap) { m.extents[0].flags |= fiemapLast },
		"gap":           func(m *fileExtentMap) { m.extents[1].logical += block },
		"overlap":       func(m *fileExtentMap) { m.extents[1].logical = 0 },
		"empty":         func(m *fileExtentMap) { m.extents[1].length = 0 },
		"delalloc":      func(m *fileExtentMap) { m.extents[0].flags |= 0x0004 },
		"shared":        func(m *fileExtentMap) { m.extents[0].flags |= 0x2000 },
		"unknown":       func(m *fileExtentMap) { m.extents[0].flags |= 1 << 30 },
		"nonaligned":    func(m *fileExtentMap) { m.extents[0].physical++ },
		"physical-wrap": func(m *fileExtentMap) { m.extents[0].physical = ^uint64(0) &^ (block - 1) },
		"reserved":      func(m *fileExtentMap) { m.extents[0].reserved[0] = 1 },
	} {
		t.Run(name, func(t *testing.T) {
			bad := valid
			mutate(&bad)
			if _, ok := bad.coverage(2*block+512, block); ok {
				t.Fatal("invalid mapping admitted")
			}
		})
	}
}

func TestPreallocatedExtentsOnExt4(t *testing.T) {
	path := filepath.Join(t.TempDir(), "backing")
	file, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	fd := int(file.Fd())
	var fs unix.Statfs_t
	if err := unix.Fstatfs(fd, &fs); err != nil {
		t.Fatal(err)
	}
	if fs.Type != unix.EXT4_SUPER_MAGIC {
		t.Skip("requires a disposable ext4 test file")
	}
	block := int64(fs.Bsize)
	size := 3 * block
	ctx := context.Background()
	if err := unix.Fallocate(fd, 0, 0, size); err != nil {
		t.Fatal(err)
	}
	if err := checkPreallocatedExtents(ctx, file, uint64(size)); err != nil {
		t.Fatal("fully preallocated file refused", err)
	}
	if err := unix.Fallocate(fd, unix.FALLOC_FL_PUNCH_HOLE|unix.FALLOC_FL_KEEP_SIZE, block, block); err != nil {
		t.Fatal(err)
	}
	if err := unix.Fallocate(fd, unix.FALLOC_FL_KEEP_SIZE, size, 2*block); err != nil {
		t.Fatal(err)
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil || st.Size != size || st.Blocks*512 < size {
		t.Fatalf("expected a same-size hole despite sufficient charged blocks: %v", err)
	}
	if err := checkPreallocatedExtents(ctx, file, uint64(size)); err == nil {
		t.Fatal("same-size hole admitted")
	}
}
