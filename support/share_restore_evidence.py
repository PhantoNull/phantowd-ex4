#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

"""Capture a Linux file share manifest for offline restore verification."""

import argparse
from collections import Counter
from contextlib import contextmanager
from dataclasses import asdict, dataclass
import errno
import hashlib
from itertools import chain
import json
import os
import re
import stat
import sys

MANIFEST_FORMAT = "phantowd-share-restore-manifest-v2"
ENTRY_FIELDS = {
    "mode", "uid", "gid", "mtime_ns", "attributes", "size_bytes",
    "content", "hardlink_anchor", "sparse_holes",
}
ACL_NAMES = {"system.posix_acl_access", "system.posix_acl_default"}
DIGEST = re.compile(r"[0-9a-f]{64}")
HEX_BYTES = re.compile(r"(?:[0-9a-f]{2})*")
EXT_BLOCK_BYTES = tuple(1 << exponent for exponent in range(10, 17))
MAX_UINT64 = (1 << 64) - 1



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


@contextmanager
def retained_input_file(path, role, *, max_bytes=None, excluded_device=None, check_device=None):
    """Keep the input descriptor and check its pathname before emitting evidence."""
    with opened(path, os.O_PATH | os.O_NOFOLLOW) as pinned:
        before = os.fstat(pinned)
        if not stat.S_ISREG(before.st_mode) or (max_bytes is not None and not 0 < before.st_size <= max_bytes):
            raise ValueError(f"{role} must be a regular file of an accepted length")
        if before.st_dev == excluded_device:
            raise ValueError(f"{role} shares the destination filesystem")
        if check_device is not None:
            check_device(before.st_dev)
        expected, expected_mount = stable_metadata(before), mount_id(pinned)

        def recheck():
            with opened(path, os.O_PATH | os.O_NOFOLLOW) as observed:
                if (stable_metadata(os.fstat(pinned)) != expected or
                        stable_metadata(os.fstat(observed)) != expected or mount_id(observed) != expected_mount):
                    raise ValueError(f"{role} changed during verification")

        yield pinned, before.st_size, recheck
        recheck()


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
    with retained_manifest(root) as entries:
        return entries


@contextmanager
def retained_manifest(root, required_mount=None):
    """Keep the tree anchored and recheck every entry before publishing evidence."""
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
        if required_mount is not None and expected_mount != required_mount:
            raise RuntimeError("share root is on a different mount")
        collect(descriptor, ".", expected_mount)
        for group in link_groups.values():
            if group.observed != group.link_count:
                raise RuntimeError(f"hard-link group is incomplete inside the share at {group.anchor!r}")
        yield result
        # A file can change after its directory has already been collected.
        observed = recheck(descriptor, ".", expected_mount)
        if observations:
            raise RuntimeError(f"entry changed during collection at {next(iter(observations))!r}")
        with opened(root, os.O_PATH | os.O_NOFOLLOW | os.O_DIRECTORY) as current:
            if stable_metadata(os.fstat(current)) != stable_metadata(observed) or mount_id(current) != expected_mount:
                raise RuntimeError("share root changed during collection")


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate manifest field")
        result[key] = value
    return result


def valid_path(path):
    if path == ".":
        return True
    return "\0" not in path and all(part not in ("", ".", "..") for part in path.split("/"))


def valid_extents(holes, size):
    if not isinstance(holes, list):
        return False
    previous = 0
    for hole in holes:
        if (not isinstance(hole, list) or len(hole) != 2 or
                any(type(bound) is not int for bound in hole)):
            return False
        start, end = hole
        if not previous <= start < end <= size:
            return False
        previous = end
    return True


def valid_entry(row):
    if not isinstance(row, dict) or set(row) != ENTRY_FIELDS:
        return False
    mode, uid, gid = (row[key] for key in ("mode", "uid", "gid"))
    if (any(type(value) is not int for value in (mode, uid, gid, row["mtime_ns"])) or
            not 0 <= mode <= 0xffff or not 0 <= uid <= 0xffffffff or not 0 <= gid <= 0xffffffff):
        return False
    attributes = row["attributes"]
    if not isinstance(attributes, dict) or any(
        not key or "\0" in key or not isinstance(value, str) or not HEX_BYTES.fullmatch(value)
        for key, value in attributes.items()
    ):
        return False
    size, content, anchor, holes = (row[key] for key in ("size_bytes", "content", "hardlink_anchor", "sparse_holes"))
    if anchor is not None and (not isinstance(anchor, str) or not valid_path(anchor)):
        return False
    if stat.S_ISDIR(mode):
        return size is content is anchor is holes is None
    if stat.S_ISLNK(mode):
        return size is holes is None and isinstance(content, str) and bool(content) and "\0" not in content
    return (stat.S_ISREG(mode) and type(size) is int and size >= 0 and
            isinstance(content, str) and DIGEST.fullmatch(content) is not None and
            anchor is not None and valid_extents(holes, size))


def complete_entries(report):
    if (not isinstance(report, dict) or set(report) != {"format", "entries"} or
            report["format"] != MANIFEST_FORMAT or not isinstance(report["entries"], dict)):
        raise ValueError("expected a complete version 2 share manifest")
    entries = report["entries"]
    for path, row in entries.items():
        if not valid_path(path) or not valid_entry(row):
            raise ValueError("invalid manifest entry")
    root = entries.get(".")
    if root is None or not stat.S_ISDIR(root["mode"]):
        raise ValueError("missing manifest root")
    groups = Counter(row["hardlink_anchor"] for row in entries.values() if row["hardlink_anchor"] is not None)
    for path, row in entries.items():
        if path != ".":
            parent = entries.get(path.rpartition("/")[0] or ".")
            if parent is None or not stat.S_ISDIR(parent["mode"]):
                raise ValueError("missing manifest parent")
        anchor = row["hardlink_anchor"]
        if anchor is not None and (
            anchor not in entries or entries[anchor] != row or (stat.S_ISLNK(row["mode"]) and groups[anchor] < 2)
        ):
            raise ValueError("inconsistent manifest link group")
    return entries


@contextmanager
def verified_entries(path, expected_sha256=None, *, excluded_device=None, check_device=None):
    # Inspect the object before opening it for input. The read is bounded
    # by its original length, and the pathname must still name that object.
    with retained_input_file(path, "share manifest", excluded_device=excluded_device,
                             check_device=check_device) as (descriptor, size, recheck):
        with open(f"/proc/self/fd/{descriptor}", "rb") as file:
            if expected_sha256 is not None:
                # Check the independent pin in bounded chunks before allocating
                # space for the JSON or walking the restored tree.
                if hash_exact_file(file.fileno(), size) != expected_sha256:
                    raise ValueError("source manifest SHA-256 differs")
                file.seek(0)
            payload = file.read(size + 1)
        if len(payload) != size:
            raise ValueError("manifest changed while being read")
        if expected_sha256 is not None and hashlib.sha256(payload).hexdigest() != expected_sha256:
            raise ValueError("source manifest SHA-256 changed")
        recheck()
        entries = complete_entries(json.loads(payload.decode("utf-8"), object_pairs_hook=unique_object))
        del payload
        yield entries


def load_entries(path, expected_sha256=None):
    with verified_entries(path, expected_sha256) as entries:
        return entries


def differences(before, after):
    left_mode, right_mode = before["mode"], after["mode"]
    same_type = stat.S_IFMT(left_mode) == stat.S_IFMT(right_mode)
    if not same_type:
        yield "file_type"
    if stat.S_IMODE(left_mode) != stat.S_IMODE(right_mode):
        yield "permissions"
    if any(before[key] != after[key] for key in ("uid", "gid")):
        yield "ownership"
    if before["mtime_ns"] != after["mtime_ns"]:
        yield "modification_time"
    old_attrs, new_attrs = before["attributes"], after["attributes"]
    changed_attrs = {key for key in old_attrs.keys() | new_attrs.keys() if old_attrs.get(key) != new_attrs.get(key)}
    if changed_attrs & ACL_NAMES:
        yield "posix_acl"
    if changed_attrs - ACL_NAMES:
        yield "extended_attributes"
    if same_type:
        if before["size_bytes"] != after["size_bytes"]:
            yield "size"
        if before["content"] != after["content"]:
            yield "symlink_target" if stat.S_ISLNK(left_mode) else "content"
        if before["hardlink_anchor"] != after["hardlink_anchor"]:
            yield "hardlink_group"
        if before["sparse_holes"] != after["sparse_holes"]:
            yield "sparse_holes"


def compare_entries(before, after):
    categories = Counter()
    changed = 0
    for path in before.keys() & after.keys():
        items = tuple(differences(before[path], after[path]))
        if items:
            changed += 1
            categories.update(items)
    missing = len(before.keys() - after.keys())
    added = len(after.keys() - before.keys())
    return {
        "verified": missing == added == changed == 0,
        "missing_entries": missing,
        "added_entries": added,
        "changed_entries": changed,
        "differences": dict(categories),
    }

def compare_manifests(source, restored):
    with verified_entries(source) as before, verified_entries(restored) as after:
        return {"format": "phantowd-share-restore-comparison-v1", **compare_entries(before, after)}


def collect_entries(root):
    return manifest_entries(manifest(root))


def manifest_entries(tree):
    entries = {}
    for path, entry in tree.items():
        row = asdict(entry)
        row["attributes"] = {name: value.hex() for name, value in entry.attributes}
        if entry.sparse_holes is not None:
            row["sparse_holes"] = [list(hole) for hole in entry.sparse_holes]
        entries[path] = row
    return entries


def manifest_chunks(entries):
    encoder = json.JSONEncoder(sort_keys=True, separators=(",", ":"))
    yield from encoder.iterencode({"format": MANIFEST_FORMAT, "entries": entries})
    yield "\n"


def compare_restored_entries(before, after):
    restored_sha256 = hashlib.sha256()
    for chunk in manifest_chunks(after):
        restored_sha256.update(chunk.encode("ascii"))
    return {
        "restored_manifest_sha256": restored_sha256.hexdigest(),
        **compare_entries(before, after),
    }


def add_backup_archive_arguments(parser):
    parser.add_argument("--backup-archive", help="quiesced regular file holding the backup archive")
    parser.add_argument("--backup-sha256", help="independently recorded SHA-256 of the backup archive")


def backup_archive_argument(parser, args, *, enabled, required=False):
    if args.backup_archive is None and args.backup_sha256 is None and not required:
        return None
    if not enabled:
        parser.error("backup archive options require a backup or restored-tree verification")
    if not args.backup_archive or not args.backup_sha256 or not DIGEST.fullmatch(args.backup_sha256):
        parser.error("--backup-archive and --backup-sha256 must be supplied together with a 64-digit lowercase SHA-256")
    return args.backup_archive, args.backup_sha256


@contextmanager
def verified_backup_archive(archive, *, excluded_device=None, check_device=None):
    if archive is None:
        yield {}
        return
    path, expected_sha256 = archive
    if not DIGEST.fullmatch(expected_sha256):
        raise ValueError("backup archive SHA-256 must be lowercase hexadecimal")
    with retained_input_file(path, "backup archive", excluded_device=excluded_device,
                             check_device=check_device) as (pinned, size, recheck):
        with opened(f"/proc/self/fd/{pinned}", os.O_RDONLY) as descriptor:
            if hash_exact_file(descriptor, size) != expected_sha256:
                raise ValueError("backup archive SHA-256 differs")
        recheck()
        yield {"backup_archive_sha256": expected_sha256, "backup_archive_bytes": size}


def verify_restored_tree(source, restored, source_sha256, *, backup_archive=None):
    if not DIGEST.fullmatch(source_sha256):
        raise ValueError("source manifest SHA-256 must be lowercase hexadecimal")
    with verified_entries(source, source_sha256) as before, verified_backup_archive(backup_archive) as backup:
        return {
            "format": "phantowd-share-restore-verification-v1",
            "source_manifest_sha256": source_sha256,
            **backup,
            **compare_restored_entries(before, collect_entries(restored)),
        }


def sparse_data_blocks(size, holes, block_bytes):
    blocks = 0
    last_block_end = 0
    offset = 0
    for hole_start, hole_end in chain(holes, ((size, size),)):
        if offset < hole_start:
            # Multiple data spans can touch the same destination block.
            start = max(offset // block_bytes, last_block_end)
            last_block_end = (hole_start + block_bytes - 1) // block_bytes
            blocks += last_block_end - start
        offset = hole_end
    return blocks


def estimate_restore_space(source, source_sha256, block_bytes, additional_bytes, additional_inodes=None):
    if not DIGEST.fullmatch(source_sha256):
        raise ValueError("source manifest SHA-256 must be lowercase hexadecimal")
    if block_bytes not in EXT_BLOCK_BYTES or not 0 <= additional_bytes <= MAX_UINT64:
        raise ValueError("invalid destination block size or additional byte allowance")
    if additional_inodes is not None and not 0 <= additional_inodes <= MAX_UINT64:
        raise ValueError("invalid additional inode allowance")
    entries = load_entries(source, source_sha256)
    inodes = directory_inodes = symlink_inodes = logical_bytes = dense_bytes = sparse_bytes = 0
    for path, entry in entries.items():
        mode = entry["mode"]
        anchor = entry["hardlink_anchor"]
        if stat.S_ISDIR(mode):
            directory_inodes += path != "."  # The destination root already exists.
            continue
        if stat.S_ISLNK(mode):
            symlink_inodes += anchor is None or path == anchor
            continue
        if path != anchor:
            continue
        size = entry["size_bytes"]
        inodes += 1
        logical_bytes += size
        dense_bytes += ((size + block_bytes - 1) // block_bytes) * block_bytes
        sparse_bytes += sparse_data_blocks(size, entry["sparse_holes"], block_bytes) * block_bytes
    required = dense_bytes + additional_bytes
    if required > MAX_UINT64:
        raise ValueError("restore byte estimate exceeds the inspectable filesystem byte range")
    report = {
        "format": "phantowd-share-restore-space-v1",
        "source_manifest_sha256": source_sha256,
        "destination_block_bytes": block_bytes,
        "regular_file_inodes": inodes,
        "logical_file_bytes": logical_bytes,
        "allocated_bytes_if_sparse_preserved": sparse_bytes,
        "allocated_bytes_if_dense": dense_bytes,
        "additional_bytes": additional_bytes,
        "required_per_filesystem_bytes": required,
    }
    if additional_inodes is not None:
        required_inodes = inodes + directory_inodes + symlink_inodes + additional_inodes
        if required_inodes > MAX_UINT64:
            raise ValueError("restore inode estimate exceeds the inspectable count range")
        report.update(format="phantowd-share-restore-space-v2", directory_inodes=directory_inodes,
                      symlink_inodes=symlink_inodes, additional_inodes=additional_inodes,
                      required_per_filesystem_inodes=required_inodes)
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", nargs="?", help="root of a quiesced source or restored share")
    parser.add_argument("--compare", nargs=2, metavar=("SOURCE", "RESTORED"),
                        help="compare two complete saved manifests")
    parser.add_argument("--verify-restored", nargs=2, metavar=("SOURCE_MANIFEST", "RESTORED_ROOT"),
                        help="compare an independently pinned source manifest with a fresh restored-tree observation")
    parser.add_argument("--verify-backup", metavar="SOURCE_MANIFEST",
                        help="verify the separately pinned source manifest and backup archive before a restore")
    parser.add_argument("--estimate-restore-space", metavar="SOURCE_MANIFEST",
                        help="estimate restore bytes and optional inode requirements from a pinned source manifest")
    parser.add_argument("--destination-block-bytes", type=int, choices=EXT_BLOCK_BYTES,
                        help="allocation block size of the intended non-bigalloc ext filesystem")
    parser.add_argument("--additional-bytes", type=int, help="extra bytes to add to the dense estimate")
    parser.add_argument("--additional-inodes", type=int,
                        help="enable inode budgeting and add this many destination inodes")
    parser.add_argument("--source-sha256", help="independently recorded SHA-256 of the source manifest")
    add_backup_archive_arguments(parser)
    args = parser.parse_args()
    modes = (args.root, args.compare, args.verify_restored, args.estimate_restore_space, args.verify_backup)
    if sum(value is not None for value in modes) != 1:
        parser.error("choose a share root, --compare, --verify-restored, --verify-backup or --estimate-restore-space")
    pinned_manifest = (args.verify_restored is not None or args.estimate_restore_space is not None
                       or args.verify_backup is not None)
    if (args.source_sha256 is not None) != pinned_manifest or (
            args.source_sha256 is not None and not DIGEST.fullmatch(args.source_sha256)):
        parser.error("pinned-manifest modes require --source-sha256 with 64 lowercase hexadecimal digits")
    backup_archive = backup_archive_argument(
        parser, args, enabled=args.verify_backup is not None or args.verify_restored is not None,
        required=args.verify_backup is not None,
    )
    if args.estimate_restore_space is None and (
            args.destination_block_bytes is not None or args.additional_bytes is not None or
            args.additional_inodes is not None):
        parser.error("destination block size and byte/inode allowances require --estimate-restore-space")
    if args.estimate_restore_space is not None:
        if args.destination_block_bytes is None:
            parser.error("--estimate-restore-space requires --destination-block-bytes")
        try:
            report = estimate_restore_space(args.estimate_restore_space, args.source_sha256,
                                            args.destination_block_bytes, args.additional_bytes or 0,
                                            args.additional_inodes)
        except (OSError, ValueError, RuntimeError, OverflowError):
            print("Share restore space estimate input is invalid, changed or unavailable", file=sys.stderr)
            return 1
        json.dump(report, sys.stdout, sort_keys=True, separators=(",", ":"))
        sys.stdout.write("\n")
        return 0
    if args.verify_backup is not None:
        try:
            with verified_entries(args.verify_backup, args.source_sha256), verified_backup_archive(backup_archive) as backup:
                report = {
                    "format": "phantowd-share-backup-verification-v1",
                    "source_manifest_sha256": args.source_sha256,
                    **backup,
                    "verified": True,
                }
        except (OSError, ValueError, RuntimeError, OverflowError):
            print("Share backup input is invalid, changed or unavailable", file=sys.stderr)
            return 1
        json.dump(report, sys.stdout, sort_keys=True, separators=(",", ":"))
        sys.stdout.write("\n")
        return 0
    if args.compare is not None or args.verify_restored is not None:
        try:
            comparison = (compare_manifests(*args.compare) if args.compare is not None
                          else verify_restored_tree(*args.verify_restored, args.source_sha256,
                                                    backup_archive=backup_archive))
        except (OSError, ValueError, RuntimeError, OverflowError):
            print("Share manifest comparison input is invalid, changed or unavailable", file=sys.stderr)
            return 1
        json.dump(comparison, sys.stdout, sort_keys=True, separators=(",", ":"))
        sys.stdout.write("\n")
        return 0 if comparison["verified"] else 2
    try:
        sys.stdout.writelines(manifest_chunks(collect_entries(args.root)))
    except (OSError, RuntimeError) as error:
        print(f"Share manifest collection failed: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
