#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors
"""Pack and check a read-only filesystem from a verified RC0 archive."""

import argparse
from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
from tempfile import TemporaryDirectory


BLOCK_SIZE = 131072
COMPONENT = re.compile(r"[-A-Za-z0-9._+@=,~:\[\]]+")
KINDS = {stat.S_IFDIR, stat.S_IFREG, stat.S_IFLNK}
SUPPORT = Path(__file__).resolve().parent
ENV = {**os.environ, "LC_ALL": "C", "TZ": "UTC", "GIT_NO_REPLACE_OBJECTS": "1"}
ENV.pop("SOURCE_DATE_EPOCH", None)


@dataclass
class Entry:
    inode: int
    mode: int
    uid: int
    gid: int
    size: int | None
    mtime: int = 0
    content: str | None = None


def run(*args, cwd=None):
    result = subprocess.run(args, cwd=cwd, env=ENV, capture_output=True, text=True)
    if result.returncode:
        detail = result.stderr.strip() or result.stdout.strip()
        raise ValueError(f"{Path(args[0]).name} failed: {detail[-2000:]}")
    return result.stdout


def sha256(path):
    with path.open("rb") as source:
        return hashlib.file_digest(source, "sha256").hexdigest()


def read_ext_metadata(image, scratch):
    entries = {}
    by_inode = defaultdict(list)
    directories = {2}
    pending = [(2, Path("."))]
    for number, parent in pending:
        listing = run("debugfs", "-R", f"ls -p -l <{number}>", image)
        for line in listing.splitlines():
            if not line:
                continue
            empty, inode, mode, uid, gid, name, size, trailing = line.split("/")
            if name == ".." or (name == "." and parent != Path(".")) or (inode == "0" and not name):
                continue
            path = parent / name
            kind = stat.S_IFMT(int(mode, 8))
            if empty or trailing or not COMPONENT.fullmatch(name) or path in entries or kind not in KINDS:
                raise ValueError(f"unsupported or repeated source entry {path}")
            entry = Entry(int(inode), int(mode, 8), int(uid), int(gid), int(size) if kind == stat.S_IFREG else None)
            entries[path] = entry
            by_inode[entry.inode].append(path)
            if kind == stat.S_IFDIR and name != ".":
                if entry.inode in directories:
                    raise ValueError(f"repeated source directory inode at {path}")
                directories.add(entry.inode)
                pending.append((entry.inode, path))
    if Path(".") not in entries or entries[Path(".")].inode != 2 or not stat.S_ISDIR(entries[Path(".")].mode):
        raise ValueError("ext filesystem root is absent")

    commands = scratch / "inodes.debugfs"
    commands.write_text("".join(f"stat <{inode}>\nea_list <{inode}>\n" for inode in by_inode), encoding="ascii")
    report = run("debugfs", "-f", commands, image)
    if "Extended attributes:" in report:
        raise ValueError("source extended attributes require a different packing path")
    seen = set()
    for record in re.finditer(r"^debugfs: stat <(\d+)>\s*\n(.*?)^debugfs: ea_list <\1>\s*$", report, re.M | re.S):
        number, details = int(record[1]), record[2]
        timestamp = re.search(r"^\s*mtime: 0x([0-9a-f]{8}):00000000\b", details, re.M)
        links = re.search(r"^Links: (\d+)", details, re.M)
        if number in seen or number not in by_inode or not timestamp or not links or "File ACL: 0\n" not in details:
            raise ValueError(f"unsupported or incomplete inode metadata for {number}")
        seen.add(number)
        paths = by_inode[number]
        if not stat.S_ISDIR(entries[paths[0]].mode) and int(links[1]) != len(paths):
            raise ValueError(f"incomplete source hard-link group at {paths[0]}")
        for path in paths:
            entries[path].mtime = int(timestamp[1], 16)
    if seen != by_inode.keys():
        raise ValueError("incomplete source inode inventory")
    return entries, [paths for paths in by_inode.values() if len(paths) > 1]


def filesystem_paths(root):
    return {Path(".")} | {path.relative_to(root) for path in root.rglob("*")}


def read_content(path, entry):
    observed = path.lstat()
    if stat.S_IFMT(observed.st_mode) != stat.S_IFMT(entry.mode):
        raise ValueError(f"filesystem entry type changed at {path.name}")
    if stat.S_ISREG(entry.mode):
        if observed.st_size != entry.size:
            raise ValueError(f"filesystem entry size changed at {path.name}")
        return sha256(path)
    if stat.S_ISLNK(entry.mode):
        return os.readlink(path)
    return None


def load_content(root, entries):
    if filesystem_paths(root) != entries.keys():
        raise ValueError("debugfs extraction differs from the ext directory inventory")
    for path, entry in entries.items():
        item = root / path
        entry.content = read_content(item, entry)
        if os.listxattr(item, follow_symlinks=False):
            raise ValueError(f"unexpected attributes in the extracted tree at {path}")


def restore_metadata(root, entries, groups, owners):
    load_content(root, entries)
    for group in groups:
        first = group[0]
        for path in group[1:]:
            if not stat.S_ISREG(entries[first].mode) or entries[path].content != entries[first].content:
                raise ValueError(f"unsupported source hard-link group at {path}")
            (root / path).unlink()
            os.link(root / first, root / path)
    overrides = []
    for path, entry in reversed(entries.items()):
        item = root / path
        if not stat.S_ISLNK(entry.mode):
            item.chmod(stat.S_IMODE(entry.mode))
        os.utime(item, (entry.mtime, entry.mtime), follow_symlinks=False)
        if entry.uid or entry.gid:
            overrides.append(f"{path.as_posix()} m {stat.S_IMODE(entry.mode):o} {entry.uid} {entry.gid}\n")
    owners.write_text("".join(sorted(overrides)), encoding="ascii")


def verify_packed(image, codec, epoch, entries, groups, scratch):
    summary = run("unsquashfs", "-s", image)
    required = (f"Compression {codec}", f"Block size {BLOCK_SIZE}", "Number of xattr ids 0")
    if not all(line in summary.splitlines() for line in required) or run("unsquashfs", "-mkfs-time", image).strip() != epoch:
        raise ValueError("SquashFS header differs from the requested format")
    listing = run("unsquashfs", "-lln", "-full-precision", image).splitlines()
    seen = set()
    for row in listing:
        permissions, owner, size, date, time, name = row.split(maxsplit=5)
        path, _, target = name.partition(" -> ")
        if path != "squashfs-root" and not path.startswith("squashfs-root/"):
            raise ValueError("unexpected SquashFS listing root")
        relative = Path(path.removeprefix("squashfs-root").lstrip("/"))
        entry = entries.get(relative)
        timestamp = datetime.fromisoformat(f"{date}T{time}").replace(tzinfo=timezone.utc)
        if (entry is None or relative in seen or permissions != stat.filemode(entry.mode)
                or owner != f"{entry.uid}/{entry.gid}" or int(timestamp.timestamp()) != entry.mtime
                or (stat.S_ISREG(entry.mode) and int(size) != entry.size)
                or (stat.S_ISLNK(entry.mode) and target != entry.content)):
            raise ValueError(f"SquashFS entry metadata differs at {relative}")
        seen.add(relative)
    root = scratch / "readback"
    run("unsquashfs", "-no-progress", "-strict-errors", "-processors", "2", "-d", root, image)
    if seen != entries.keys() or filesystem_paths(root) != entries.keys():
        raise ValueError("SquashFS path inventory differs from the ext source")
    by_inode = defaultdict(list)
    for path, entry in entries.items():
        item = root / path
        if read_content(item, entry) != entry.content:
            raise ValueError(f"SquashFS readback content differs at {path}")
        if stat.S_ISREG(entry.mode):
            by_inode[item.stat().st_ino].append(path)
    if {frozenset(paths) for paths in by_inode.values() if len(paths) > 1} != {frozenset(paths) for paths in groups}:
        raise ValueError("SquashFS hard-link groups differ from the ext source")


def pack_ext(image, packed, codec, epoch, scratch):
    entries, groups = read_ext_metadata(image, scratch)
    root = scratch / "extracted"
    root.mkdir()
    run("debugfs", "-R", "rdump / extracted", image, cwd=scratch)
    owners = scratch / "ownership.pseudo"
    restore_metadata(root, entries, groups, owners)
    run("mksquashfs", root, packed, "-noappend", "-comp", codec, "-b", str(BLOCK_SIZE),
        "-mkfs-time", epoch, "-processors", "2", "-all-root", "-pseudo-override", "-pf", owners,
        "-no-progress", "-exit-on-error")
    verify_packed(packed, codec, epoch, entries, groups, scratch)
    return len(entries)


def check_native(ext, image):
    ext, image = ext.absolute(), image.absolute()
    for path in (ext, image):
        if path.is_symlink() or not path.is_file() or path.stat().st_size == 0:
            raise ValueError(f"a regular {path.name} is required")
    ext_digest, image_digest = sha256(ext), sha256(image)
    with TemporaryDirectory(prefix="phantowd-native-xz-") as directory:
        scratch = Path(directory)
        entries, groups = read_ext_metadata(ext, scratch)
        root = scratch / "extracted"
        root.mkdir()
        run("debugfs", "-R", "rdump / extracted", ext, cwd=scratch)
        load_content(root, entries)
        # mke2fs creates this empty recovery directory after Buildroot stages the tree.
        lost = Path("lost+found")
        entry = entries.get(lost)
        if (entry is None or entry.mode != (stat.S_IFDIR | 0o700) or entry.uid or entry.gid
                or any(lost in path.parents for path in entries)):
            raise ValueError("the ext2 lost+found directory does not match the empty mke2fs directory")
        del entries[lost]
        verify_packed(image, "xz", str(entries[Path(".")].mtime), entries, groups, scratch)
    if sha256(ext) != ext_digest or sha256(image) != image_digest:
        raise ValueError("a native filesystem image changed during verification")
    return {
        "format": "phantowd-rc0-squashfs-evaluation-v1", "producer": "buildroot",
        "ext2_sha256": ext_digest, "ext2_bytes": ext.stat().st_size,
        "squashfs_sha256": image_digest, "squashfs_bytes": image.stat().st_size,
        "codec": "xz", "block_bytes": BLOCK_SIZE, "verified_paths": len(entries),
        "flashable": False, "installable": False,
    }


def build(args):
    checkout, archive, receipt = (path.absolute() for path in (args.checkout, args.archive, args.receipt))
    destination = args.output.resolve()
    if destination.exists() or args.output.is_symlink() or destination.is_relative_to(archive.resolve()):
        raise ValueError("choose a new output file outside the retained archive")
    if receipt.is_symlink() or not receipt.is_file():
        raise ValueError("a regular comparison receipt is required")
    with receipt.open("rb") as source:
        receipt_bytes = source.read(8193)
    if len(receipt_bytes) > 8192:
        raise ValueError("the comparison receipt is too large")
    with TemporaryDirectory(prefix="phantowd-squashfs-", dir=destination.parent) as temp:
        scratch = Path(temp)
        retained_receipt = scratch / "comparison.txt"
        retained_receipt.write_bytes(receipt_bytes)
        verification = run("sh", SUPPORT / "rc0-reproducibility-receipt.sh", "--verify-candidate",
                           archive, retained_receipt, args.run, args.attempt, args.lane, cwd=checkout)
        commit, tree, epoch = run("git", "show", "-s", "--format=%H%n%T%n%ct", "HEAD", cwd=checkout).splitlines()
        if f"commit={commit}" not in verification.splitlines() or f"tree={tree}" not in verification.splitlines():
            raise ValueError("the source checkout changed during verification")
        [expected] = re.findall(rb"^([0-9a-f]{64})  rootfs\.ext2$", receipt_bytes, re.M)
        original = archive / "rc0-armv5/rootfs.ext2"
        image = scratch / "original.ext2"
        run("cp", "--reflink=auto", "--", original, image)
        input_digest = sha256(image)
        if input_digest != expected.decode("ascii"):
            raise ValueError("the copied filesystem differs from the verified receipt")
        packed = scratch / "rootfs.squashfs"
        verified_paths = pack_ext(image, packed, args.codec, epoch, scratch)
        if sha256(original) != input_digest or sha256(image) != input_digest:
            raise ValueError("the input filesystem image changed during packing")
        report = {
            "format": "phantowd-rc0-squashfs-evaluation-v1", "commit": commit, "tree": tree,
            "run_id": args.run, "run_attempt": args.attempt, "lane": args.lane,
            "comparison_sha256": hashlib.sha256(receipt_bytes).hexdigest(), "ext2_sha256": input_digest,
            "ext2_bytes": image.stat().st_size,
            "squashfs_sha256": sha256(packed), "squashfs_bytes": packed.stat().st_size,
            "codec": args.codec, "block_bytes": BLOCK_SIZE, "verified_paths": verified_paths,
            "flashable": False, "installable": False,
        }
        os.link(packed, destination)
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    if sys.argv[1:2] == ["--check-native"]:
        parser.add_argument("ext2", type=Path)
        parser.add_argument("squashfs", type=Path)
        args = parser.parse_args(sys.argv[2:])
        try:
            report = check_native(args.ext2, args.squashfs)
        except (OSError, ValueError) as error:
            print(f"RC0 native SquashFS: {error}", file=sys.stderr)
            return 1
        print(json.dumps(report, sort_keys=True))
        return 0
    for name in ("checkout", "archive", "receipt", "output"):
        parser.add_argument(name, type=Path)
    parser.add_argument("--run", required=True)
    parser.add_argument("--attempt", required=True)
    parser.add_argument("--lane", choices=("one", "two"), required=True)
    parser.add_argument("--codec", choices=("gzip", "xz", "zstd"), required=True)
    try:
        report = build(parser.parse_args())
    except (OSError, ValueError) as error:
        print(f"RC0 SquashFS evaluation: {error}", file=sys.stderr)
        return 1
    print(json.dumps(report, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
