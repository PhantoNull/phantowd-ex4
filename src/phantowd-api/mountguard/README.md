# Qualified-mount descriptor guard (Linux)

This package retains a previously qualified mount and resolves directory
descriptors on it. It checks the mounted filesystem UUID through a read-only
kernel ioctl. It does not discover unmounted volumes, prove
uniqueness/compatibility, check user permissions, mount/unmount filesystems or
activate services. There is no HTTP route for it.

## Required caller contract

A future trusted volume/lifecycle component must first establish the intended
filesystem and its compatibility, then supply the expected **unique mount ID**,
root inode, device major/minor and filesystem magic in the current mount
namespace/kernel. These values must not come from an HTTP client or simply be
learned from whatever directory happens to occupy the desired path.
`FilesystemUUID` must separately come from the intended volume in trusted
desired policy: canonical lowercase, nonzero, 128-bit UUID text is required.
`RequireWritable` rejects read-only mounts, and `RequireReadOnly` rejects
writable mounts. Leave both unset when either mode is acceptable. Filesystem magic is
an identity comparison, not an approved-filesystem list or integrity check.

The unique ID is `STATX_MNT_ID_UNIQUE`, not the recyclable mountinfo ID.
Do not persist this tuple as stable disk identity, reuse it after reboot or
share it across namespaces. Filesystem UUID collision detection, WD layouts
and permission qualification are separate prerequisites that remain unfinished.

The expected UUID is compared with `FS_IOC_GETFSUUID` from a safely reopened
directory descriptor on the pinned mount, not a path name, label, device name,
udev symlink or blkid cache. The read-only ioctl returns the kernel's external
filesystem UUID; it does not prove on-disk integrity or uniqueness. Clones can
have the same UUID. No block device is opened, filesystem mounted, directory
listed or data file read. Zero or non-128-bit replies and unsupported ioctls
fail closed. The metadata descriptor is reopened with O_NOATIME, requiring
appropriate ownership/capability; there is no weaker retry or privilege gain.

## Operations

- `Open(anchor, expected)` opens a canonical non-root absolute directory with
  `openat2`, rejects symlinks in all components, and checks the expected tuple,
  directory type, mount-root attribute and expected filesystem UUID. It retains
  an `O_PATH` descriptor; the temporary read-only ioctl descriptor is closed.
- `Verify()` reopens the named anchor and compares its identity/state and the
  retained descriptor, including the expected UUID. A failed anchor identity
  or state check permanently revokes this `Root` and closes its retained
  descriptor. A missing mount, replacement or changed writable state cannot
  quietly become a directory on the system filesystem; after the mount is
  requalified, the caller must open a new `Root`.
- `OpenDirectory(relative)` revalidates the anchor then resolves an existing
  directory relative to the retained descriptor. `RESOLVE_BENEATH`,
  `RESOLVE_NO_SYMLINKS`, `RESOLVE_NO_MAGICLINKS` and `RESOLVE_NO_XDEV` reject
  traversal, links and nested mounts, including binds of the same filesystem.
  A failed identity/state revalidation or a resolved descriptor that no longer
  matches the expected mount permanently revokes the `Root`; a rejected
  relative path does not. The result is a caller-owned `O_PATH` file that must
  be closed; it does not read or write file contents. `.` means the mount root.
- `Close()` releases the guard; repeat close and zero-value close are safe.
  Methods are serialized, but the object must not be copied.

Unsupported syscalls, absent required statx masks/attributes and resolution
errors fail closed. There is no `realpath`/ordinary-open fallback. The intended
target kernel is the project-pinned modern Linux; this is not stock EX4 Linux
3.2 compatibility code. See the upstream [openat2](https://man7.org/linux/man-pages/man2/openat2.2.html)
and [statx](https://man7.org/linux/man-pages/man2/statx.2.html) contracts.
The UUID ABI and generic read-only implementation are defined in Linux
[fs.h](https://github.com/torvalds/linux/blob/v6.18/include/uapi/linux/fs.h)
and [ioctl.c](https://github.com/torvalds/linux/blob/v6.18/fs/ioctl.c); the same
definitions were checked in the project-pinned Linux 6.18.53 build sources.

## Important limits

Checks are point-in-time observations. On an identity/state check failure,
`Root` permanently closes its own retained descriptor, so that same guard
cannot become usable again merely because the pathname later looks valid. Any
directory descriptors already returned by `OpenDirectory` remain caller-owned
and are not automatically revoked; they can continue to pin the old mount.
A directory can also be renamed after it is opened. The eventual activator
must own the mount lifecycle/namespace, safely hand off references, and revoke
dependent services and handles on storage loss. It must not throw away a
qualified descriptor and hand a newly resolved, unchecked textual path to
Samba/exportfs. This package does not implement that service handoff/lifecycle
and is not a complete service lease.

Only directories are resolved. No data-file API, recursive permission change,
UID mapping, authentication, ACL management or privileged RPC is added.
An `O_PATH` descriptor is a reference, not proof that an SMB/NFS user can read
or write beneath it.

## Mounted ambiguity inventory

`ObserveMounted(anchors)` collects an internal, all-or-error snapshot from
1–64 caller-selected **already mounted, block-backed ext-family** roots. It
retains directory descriptors, obtains kernel UUIDs and rechecks all anchors
before returning. Missing, unsupported, inaccessible, non-root and symlink
entries abort the whole snapshot; none are silently skipped. Results are
sorted independently of input enumeration order. Raw UUIDs and paths are
internal data, not public diagnostics output.

The result lists `ConflictingUUIDs` when one UUID appears on distinct kernel
devices. Bind aliases of the same device are not counted as clones. Different
UUID observations for the same device invalidate the snapshot. Device numbers
are used only to compare this retained-descriptor snapshot, never as persisted
identity. Multipath/stacked-device ambiguity is not automatically resolved.

An empty conflict list does **not** prove global uniqueness: unmounted,
inaccessible or omitted devices were not discovered. No volume is selected,
no activation capability is returned and no filesystem compatibility or
integrity is certified. The caller must control the mount namespace and supply
local anchors without automount side effects; ordinary pathname traversal is
not a general no-I/O/time-bound guarantee. The function issues no mount syscall,
opens no block device and reads no directory listing or data file. It is not
permission to mount unknown media to inspect it. All retained descriptors are
closed on return, so this is not a service lease or revocation mechanism.

## Tests

Linux host tests exercise identity masks/tuple matching, read-only logic,
unsafe path refusal, UUID syntax/byte order/width, unsupported procfs UUID,
real descriptor resolution and closed-state concurrency.
Mount-changing tests run only in guarded ARMv5 QEMU on the fresh synthetic
data disk. It verifies the actual kernel-returned UUID against the fixture's
known mkfs UUID and rejects a different expected UUID. The fixture uses private
bind mounts to test symlink refusal,
same-filesystem nested-mount refusal, read-only transitions, same-device/root
overmount replacement and refusal to fall back after unmount. Identity/state
mismatch revokes the existing `Root`; restoration is accepted only after a
fresh tuple and new `Root` are obtained. Ordinary unmounts must succeed after
references close; no lazy/forced unmount is used.
This does not qualify physical EX4 storage, arbitrary mount races or migration.

The QEMU harness also supplies a second disposable virtual disk with a cloned
UUID, presented read-only. The mounted inventory detects that distinct device
while accepting the original mount and its bind alias as one filesystem.
An additional invalid anchor makes the scan fail without partial results.
