#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

"""Capture a Linux file share manifest for offline restore verification."""

import argparse
from contextlib import contextmanager
from dataclasses import asdict, dataclass
import errno
import hashlib
import json
import os
import stat
import sys


@dataclass(frozen=True)
class Entry:
    mode: int
    uid: int
    gid: int
    mtime_ns: int
    attributes: tuple[tuple[str, bytes], ...]
    size_bytes: int | None
    content: str | None
    hardlink_anchor: str | None
    sparse_holes: tuple[tuple[int, int], ...] | None


@dataclass
class LinkGroup:
    anchor: str
    metadata: tuple[int, ...]
    link_count: int
    observed: int = 0


@contextmanager
def opened(path, flags, parent=None):
    descriptor = os.open(path, flags | os.O_CLOEXEC, dir_fd=parent)
    try:
        yield descriptor
    finally:
        os.close(descriptor)


def mount_id(descriptor):
    with open(f"/proc/self/fdinfo/{descriptor}", encoding="ascii") as info:
        for line in info:
            if line.startswith("mnt_id:"):
                return int(line.split()[1])
    raise RuntimeError("could not identify the pinned Linux mount")


def attributes(path):
    if isinstance(path, int):
        return tuple((name, os.getxattr(path, name)) for name in sorted(os.listxattr(path)))
    names = sorted(os.listxattr(path, follow_symlinks=False))
    return tuple((name, os.getxattr(path, name, follow_symlinks=False)) for name in names)


def stable_metadata(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid,
            info.st_size, info.st_mtime_ns, info.st_ctime_ns, info.st_nlink)


def require_metadata(info, expected, relative):
    if stable_metadata(info) != expected:
        raise RuntimeError(f"entry changed during collection at {relative!r}")


def hash_exact_file(descriptor, size):
    """Hash the observed file size and probe for EOF without following growth."""
    digest = hashlib.sha256()
    remaining = size
    while remaining:
        chunk = os.read(descriptor, min(remaining, 1 << 20))
        if not chunk:
            return None
        digest.update(chunk)
        remaining -= len(chunk)
    if os.read(descriptor, 1):
        return None
    return digest.hexdigest()


def sparse_holes(descriptor, size):
    holes = []
    position = 0
    while position < size:
        start = os.lseek(descriptor, position, os.SEEK_HOLE)
        if start == size:
            break
        if not position <= start < size:
            raise RuntimeError("invalid sparse-file hole boundary")
        try:
            end = os.lseek(descriptor, start, os.SEEK_DATA)
        except OSError as error:
            if error.errno != errno.ENXIO:
                raise
            end = size
        if not start < end <= size:
            raise RuntimeError("invalid sparse-file data boundary")
        holes.append((start, end))
        position = end
    return tuple(holes)


def manifest(root):
    """Inspect one quiesced tree. The returned paths are relative to root."""
    root = os.fspath(root)
    if not root:
        raise RuntimeError("a share root is required")
    root = root.rstrip("/") or "/"
    result = {}
    observations = {}
    link_groups = {}

    def link_anchor(info, relative, single_anchor):
        identity = (info.st_dev, info.st_ino)
        group = link_groups.get(identity)
        if group is None:
            if info.st_nlink == 1:
                return single_anchor
            if info.st_nlink == 0:
                raise RuntimeError(f"entry changed during collection at {relative!r}")
            group = LinkGroup(relative, stable_metadata(info), info.st_nlink)
            link_groups[identity] = group
        elif stable_metadata(info) != group.metadata:
            raise RuntimeError(f"hard-linked entries changed during collection at {relative!r}")
        group.observed += 1
        return group.anchor

    def walk_children(directory, relative, expected_mount, visit):
        for name in sorted(os.listdir(directory)):
            child = name if relative == "." else f"{relative}/{name}"
            with opened(name, os.O_PATH | os.O_NOFOLLOW, directory) as entry:
                observed = visit(entry, child, expected_mount, f"/proc/self/fd/{directory}/{name}")
            current = os.stat(name, dir_fd=directory, follow_symlinks=False)
            require_metadata(current, stable_metadata(observed), child)

    def collect(descriptor, relative, expected_mount, link_path=None):
        if mount_id(descriptor) != expected_mount:
            raise RuntimeError(f"nested mount at {relative!r}")
        before = os.fstat(descriptor)
        size = content = anchor = holes = None
        fd_path = f"/proc/self/fd/{descriptor}"
        if stat.S_ISDIR(before.st_mode):
            # Reopen the pinned inode, then resolve its children relative to
            # that directory. Paths under the share cannot redirect the walk.
            with opened(fd_path, os.O_RDONLY | os.O_DIRECTORY) as directory:
                xattrs = attributes(directory)
                walk_children(directory, relative, expected_mount, collect)
        elif stat.S_ISREG(before.st_mode):
            size = before.st_size
            anchor = link_anchor(before, relative, relative)
            if anchor == relative:
                with opened(fd_path, os.O_RDONLY) as file:
                    xattrs = attributes(file)
                    content = hash_exact_file(file, size)
                    if content is None:
                        raise RuntimeError(f"entry changed during collection at {relative!r}")
                    holes = sparse_holes(file, size)
            else:
                original = result[anchor]
                xattrs, content, holes = original.attributes, original.content, original.sparse_holes
        elif stat.S_ISLNK(before.st_mode):
            anchor = link_anchor(before, relative, None)
            content = os.readlink("", dir_fd=descriptor)
            xattrs = attributes(link_path)
        else:
            raise RuntimeError(f"unsupported entry type at {relative!r}")
        after = os.fstat(descriptor)
        expected = stable_metadata(before)
        require_metadata(after, expected, relative)
        observations[relative] = expected
        result[relative] = Entry(before.st_mode, before.st_uid, before.st_gid,
                                 before.st_mtime_ns, xattrs, size, content, anchor, holes)
        return after

    def recheck(descriptor, relative, expected_mount, _link_path=None):
        if mount_id(descriptor) != expected_mount:
            raise RuntimeError(f"nested mount at {relative!r}")
        expected = observations.pop(relative, None)
        before = os.fstat(descriptor)
        require_metadata(before, expected, relative)
        if stat.S_ISDIR(before.st_mode):
            with opened(f"/proc/self/fd/{descriptor}", os.O_RDONLY | os.O_DIRECTORY) as directory:
                walk_children(directory, relative, expected_mount, recheck)
            require_metadata(os.fstat(descriptor), expected, relative)
        return before

    with opened(root, os.O_PATH | os.O_NOFOLLOW | os.O_DIRECTORY) as descriptor:
        expected_mount = mount_id(descriptor)
        collect(descriptor, ".", expected_mount)
        # A file can change after its directory has already been collected.
        observed = recheck(descriptor, ".", expected_mount)
        if observations:
            raise RuntimeError(f"entry changed during collection at {next(iter(observations))!r}")
        if stable_metadata(os.stat(root, follow_symlinks=False)) != stable_metadata(observed):
            raise RuntimeError("share root changed during collection")
        for group in link_groups.values():
            if group.observed != group.link_count:
                raise RuntimeError(f"hard-link group is incomplete inside the share at {group.anchor!r}")
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", help="root of a quiesced source or restored share")
    args = parser.parse_args()
    try:
        entries = {}
        for path, entry in manifest(args.root).items():
            row = asdict(entry)
            row["attributes"] = {name: value.hex() for name, value in entry.attributes}
            entries[path] = row
        json.dump({"format": "phantowd-share-restore-manifest-v2", "entries": entries},
                  sys.stdout, sort_keys=True, separators=(",", ":"))
        sys.stdout.write("\n")
    except (OSError, RuntimeError) as error:
        print(f"Share manifest collection failed: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
