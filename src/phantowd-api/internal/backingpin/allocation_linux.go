// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package backingpin

import (
	"context"
	"errors"
	"os"
	"runtime"
	"strconv"
	"unsafe"

	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/iscsipolicy"
	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/mountowner"
	"golang.org/x/sys/unix"
)

const (
	// Linux UAPI FS_IOC_FIEMAP = _IOWR('f', 11, struct fiemap).
	// Preserve the architecture-specific direction bits from another _IOWR.
	// The low 29 bits contain its type, number and architecture's pointer size.
	ioctlFiemap = (unix.PERF_EVENT_IOC_QUERY_BPF &^ ((1 << 29) - 1)) | (32 << 16) | ('f' << 8) | 11

	fiemapLast      = 0x0001
	fiemapUnwritten = 0x0800
	fiemapBatch     = 128
	fiemapMaxCalls  = 2048
	ext4ExtentsFlag = 0x00080000
)

// Field widths and padding follow linux/fiemap.h and are the same on ARMv5.
type fileExtent struct {
	logical, physical, length uint64
	reserved64                [2]uint64
	flags                     uint32
	reserved                  [3]uint32
}

type fileExtentMap struct {
	start, length                  uint64
	flags, mapped, count, reserved uint32
	extents                        [fiemapBatch]fileExtent
}

// Open the already pinned regular file through the original procfs reference.
// Reopening the desired name could open a different inode before statx.
func openPreallocatedTargetBacking(ctx context.Context, lease *mountowner.MountedVolumeSetLease,
	backing iscsipolicy.Backing) (_ targetSelection, result error) {
	if ctx == nil || ctx.Err() != nil || backing.Allocation != "preallocated" {
		return targetSelection{}, ErrInvalid
	}
	pin, _, err := OpenFromMountedLease(lease, string(backing.VolumeID), backing.RelativePath, backing.CapacityBytes)
	if err != nil {
		return targetSelection{}, err
	}
	var file *os.File
	defer func() {
		if result != nil {
			if file != nil && file.Close() != nil {
				result = ErrReview
				return // Retain the original mount pin if descriptor closure is uncertain.
			}
			result = errors.Join(result, pin.Close())
		}
	}()
	if pin.fileIdentity.uid != 0 || pin.fileIdentity.mode&07777 != 0600 || pin.fileIdentity.readOnly {
		return targetSelection{}, ErrUnavailable
	}
	dir, err := unix.Open("/proc/self/fd", unix.O_PATH|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return targetSelection{}, ErrUnavailable
	}
	var fs unix.Statfs_t
	if unix.Fstatfs(dir, &fs) == nil && fs.Type == unix.PROC_SUPER_MAGIC {
		fd, openErr := unix.Openat(dir, strconv.FormatUint(uint64(pin.file.Fd()), 10), unix.O_RDWR|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
		if openErr == nil {
			file = os.NewFile(uintptr(fd), "retained-target-backing")
		}
	}
	if unix.Close(dir) != nil {
		return targetSelection{}, ErrReview
	}
	if file == nil {
		return targetSelection{}, ErrUnavailable
	}
	probe := &writableOwner{pin: pin, file: file}
	if probe.checkPreallocatedBinding(ctx, backing.CapacityBytes) != nil {
		return targetSelection{}, ErrUnavailable
	}
	return targetSelection{backingID: backing.ID, pin: pin, file: file, preallocated: true}, nil
}

func (o *writableOwner) checkPreallocatedBinding(ctx context.Context, size uint64) error {
	o.pin.mu.Lock()
	defer o.pin.mu.Unlock()
	if o.checkDescriptorLocked() != nil || CheckPreallocatedExtents(ctx, o.file, size) != nil || o.checkDescriptorLocked() != nil {
		return ErrReview
	}
	return nil
}

func (m *fileExtentMap) coverage(size, blockSize uint64) (uint64, bool) {
	if size == 0 || blockSize == 0 || m.flags != 0 || m.reserved != 0 ||
		m.mapped == 0 || m.mapped > m.count || m.mapped > fiemapBatch {
		return 0, false
	}
	end := m.start
	for i, extent := range m.extents[:m.mapped] {
		if end >= size || extent.logical != end || extent.length == 0 ||
			extent.physical == 0 || extent.logical%blockSize != 0 ||
			extent.physical%blockSize != 0 || extent.length%blockSize != 0 ||
			extent.length > ^uint64(0)-end || extent.length > ^uint64(0)-extent.physical ||
			extent.flags&^(fiemapLast|fiemapUnwritten) != 0 ||
			extent.reserved64 != [2]uint64{} || extent.reserved != [3]uint32{} {
			return 0, false
		}
		end += extent.length
		if extent.flags&fiemapLast != 0 && (end < size || i+1 != int(m.mapped)) {
			return 0, false
		}
	}
	return end, true
}

// CheckPreallocatedExtents observes file allocation without flushing, filling holes or accessing its
// data. An ext4 unwritten extent already owns blocks. Unknown, delayed, shared
// or otherwise unsupported mappings and incomplete coverage all refuse.
func CheckPreallocatedExtents(ctx context.Context, file *os.File, size uint64) error {
	if ctx == nil || ctx.Err() != nil || file == nil {
		return ErrUnavailable
	}
	var filesystem unix.Statfs_t
	fd := int(file.Fd())
	var flags uint32
	_, _, flagErr := unix.Syscall(unix.SYS_IOCTL, file.Fd(), unix.FS_IOC_GETFLAGS, uintptr(unsafe.Pointer(&flags)))
	runtime.KeepAlive(&flags)
	if flagErr != 0 || flags&ext4ExtentsFlag == 0 ||
		unix.Fstatfs(fd, &filesystem) != nil || filesystem.Type != unix.EXT4_SUPER_MAGIC || filesystem.Bsize <= 0 {
		return ErrUnavailable
	}
	var before, after unix.Statx_t
	const version = unix.STATX_CTIME | unix.STATX_SIZE
	if unix.Statx(fd, "", unix.AT_EMPTY_PATH|unix.AT_NO_AUTOMOUNT, version, &before) != nil ||
		before.Mask&version != version || before.Size != size || size == 0 {
		return ErrUnavailable
	}
	end := uint64(0)
	for calls := 0; end < size && calls < fiemapMaxCalls; calls++ {
		if ctx.Err() != nil {
			return ErrUnavailable
		}
		mapping := fileExtentMap{start: end, length: size - end, count: fiemapBatch}
		_, _, errno := unix.Syscall(unix.SYS_IOCTL, file.Fd(), ioctlFiemap, uintptr(unsafe.Pointer(&mapping)))
		runtime.KeepAlive(&mapping)
		next, ok := mapping.coverage(size, uint64(filesystem.Bsize))
		if errno != 0 || !ok {
			return ErrUnavailable
		}
		end = next
	}
	if ctx.Err() != nil || end < size ||
		unix.Statx(fd, "", unix.AT_EMPTY_PATH|unix.AT_NO_AUTOMOUNT, version, &after) != nil ||
		after.Mask&version != version || after.Size != size || after.Ctime != before.Ctime {
		return ErrUnavailable
	}
	return nil
}
