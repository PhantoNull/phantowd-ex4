#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

"""Rehearse restoring a generated share and LUN in disposable Linux storage."""

import hashlib
import os
import shutil
import stat
import struct
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path


ACCESS_ACL = "system.posix_acl_access"
DEFAULT_ACL = "system.posix_acl_default"
USER_ATTRIBUTE = "user.phantowd.fixture"
LUN_CAPACITY = 16 * 1024 * 1024
LUN_FS_UUID = "7ef3f7be-1f38-481c-a37d-2a1c35ddbb4a"
LUN_CONTENT = b"synthetic application checkpoint\n"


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


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def digest(path):
    with path.open("rb") as file:
        return hashlib.file_digest(file, "sha256").hexdigest()


def manifest(root):
    result = {}
    anchors = {}

    def collect(path):
        relative = path.relative_to(root).as_posix()
        info = path.lstat()
        attributes = tuple(
            (name, os.getxattr(path, name, follow_symlinks=False))
            for name in sorted(os.listxattr(path, follow_symlinks=False))
            if name.startswith("user.") or name in (ACCESS_ACL, DEFAULT_ACL)
        )
        content = anchor = size = None
        if stat.S_ISREG(info.st_mode):
            size = info.st_size
            content = digest(path)
            anchor = anchors.setdefault((info.st_dev, info.st_ino), relative)
        elif stat.S_ISLNK(info.st_mode):
            content = os.readlink(path)
        elif not stat.S_ISDIR(info.st_mode):
            raise RuntimeError(f"unexpected entry type in the fixture: {relative}")
        result[relative] = Entry(info.st_mode, info.st_uid, info.st_gid,
                                 info.st_mtime_ns, attributes, size, content, anchor)
        if stat.S_ISDIR(info.st_mode):
            for child in sorted(path.iterdir()):
                collect(child)

    collect(root)
    return result


def acl(named_uid):
    # Linux POSIX ACL xattr version 2. The named user differs from the owner.
    undefined_id = 0xFFFFFFFF
    owner, user, group, mask, other = 1, 2, 4, 16, 32
    entries = ((owner, 7, undefined_id), (user, 4, named_uid),
               (group, 0, undefined_id), (mask, 5, undefined_id),
               (other, 0, undefined_id))
    return struct.pack("<I", 2) + b"".join(struct.pack("<HHI", *entry) for entry in entries)


def make_share(source, alternate_gid):
    source.mkdir(mode=0o700)
    data = source / "data"
    data.mkdir(mode=0o750)
    document = data / "document"
    document.write_bytes(b"backup rehearsal\n")
    document.chmod(0o640)
    os.link(document, data / "alias")
    (data / "relative-link").symlink_to("document")
    (source / "link-outside-share").symlink_to("../outside")
    (source / "dangling-link").symlink_to("absent")
    content = data / "content"
    content.write_bytes(b"original\n")
    content.chmod(0o600)
    if alternate_gid is not None:
        os.chown(content, -1, alternate_gid)
    os.setxattr(content, USER_ATTRIBUTE, b"fixture\0version")
    with (data / "sparse").open("wb") as sparse:
        sparse.write(b"head")
        sparse.seek(8 * 1024 * 1024)
        sparse.write(b"tail")
    named_uid = 12345 if os.getuid() != 12345 else 12346
    named_acl = acl(named_uid)
    os.setxattr(document, ACCESS_ACL, named_acl)
    os.setxattr(data, DEFAULT_ACL, named_acl)


def tar(*args):
    environment = dict(os.environ, LC_ALL="C")
    environment.pop("TAR_OPTIONS", None)
    subprocess.run(["tar", *args], check=True, env=environment, timeout=20)


def restore(archive, destination, *, preserve_attributes=True):
    destination.mkdir(mode=0o700)
    attributes = ("--acls", "--xattrs") if preserve_attributes else ()
    tar("--extract", "--numeric-owner", "--same-owner", "--same-permissions",
        *attributes, "--file", archive, "--directory", destination)


def verify_faults(restored, expected, alternate_gid):
    content = restored / "data/content"
    before = content.stat()
    content.write_bytes(b"replaced\n")
    os.utime(content, ns=(before.st_atime_ns, before.st_mtime_ns))
    mutated = manifest(restored)
    require(mutated["data/content"].size_bytes == expected["data/content"].size_bytes and
            mutated["data/content"].mtime_ns == expected["data/content"].mtime_ns and
            mutated["data/content"].content != expected["data/content"].content,
            "the digest must distinguish changed bytes with the same size and mtime")

    document = restored / "data/document"
    before = document.stat()
    payload = document.read_bytes()
    document.unlink()
    document.write_bytes(payload)
    document.chmod(stat.S_IMODE(before.st_mode))
    os.utime(document, ns=(before.st_atime_ns, before.st_mtime_ns))
    mutated = manifest(restored)
    require(mutated["data/document"].content == expected["data/document"].content and
            mutated["data/document"].hardlink_anchor != expected["data/document"].hardlink_anchor,
            "the manifest must distinguish a copied file from its hard link")

    content.chmod(0o644)
    changed_link = restored / "data/relative-link"
    changed_link.unlink()
    changed_link.symlink_to("content")
    (restored / "dangling-link").unlink()
    (restored / "unexpected").touch()
    mutated = manifest(restored)
    require(mutated["data/content"].mode != expected["data/content"].mode and
            mutated["data/relative-link"].content != expected["data/relative-link"].content,
            "the manifest must distinguish changed modes and symbolic link targets")
    require("dangling-link" not in mutated and "unexpected" in mutated and
            mutated.keys() != expected.keys(), "the manifest must distinguish missing and extra entries")

    if alternate_gid is not None:
        os.chown(content, -1, os.getgid())
        require(manifest(restored)["data/content"].gid != expected["data/content"].gid,
                "the manifest must distinguish changed numeric group ownership")


def ext_tool(name, *args):
    environment = dict(os.environ, LC_ALL="C")
    environment["PATH"] = environment.get("PATH", os.defpath) + ":/usr/sbin:/sbin"
    return subprocess.run([name, *args], check=True, env=environment, timeout=20,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE).stdout


def copy_lun(source, destination, *, preallocate=False):
    with source.open("rb") as original, destination.open("xb") as restored:
        if preallocate:
            os.posix_fallocate(restored.fileno(), 0, LUN_CAPACITY)
        shutil.copyfileobj(original, restored, length=64 * 1024)
        restored.flush()
        os.fsync(restored.fileno())


def lun_mismatch(image, expected_sha256):
    info = image.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_size != LUN_CAPACITY:
        return "capacity"
    if digest(image) != expected_sha256:
        return "digest"
    # The restore writes every logical byte after reserving the capacity.
    # Require the host filesystem to report a continuous written region.
    with image.open("rb") as file:
        if os.lseek(file.fileno(), 0, os.SEEK_HOLE) != LUN_CAPACITY:
            return "allocation"
    return None


def rehearse_lun_restore(root):
    filesystem = root / "lun-data"
    filesystem.mkdir(mode=0o700)
    (filesystem / "checkpoint").write_bytes(LUN_CONTENT)
    source = root / "lun-source.raw"
    backup = root / "lun-backup.raw"
    restored = root / "lun-restored.raw"
    with source.open("xb") as image:
        os.posix_fallocate(image.fileno(), 0, LUN_CAPACITY)
    ext_tool("mke2fs", "-q", "-t", "ext4", "-b", "4096", "-m", "0", "-U", LUN_FS_UUID,
             "-E", "nodiscard,lazy_itable_init=0,lazy_journal_init=0", "-d", filesystem, source)
    expected_sha256 = digest(source)
    copy_lun(source, backup)
    require(backup.stat().st_size == LUN_CAPACITY and digest(backup) == expected_sha256,
            "the separate LUN backup must contain the exact logical bytes")
    copy_lun(backup, restored, preallocate=True)
    require(lun_mismatch(restored, expected_sha256) is None,
            "the restored LUN must match capacity, bytes and continuous allocation")
    ext_tool("e2fsck", "-f", "-n", restored)
    require(ext_tool("blkid", "-p", "-s", "UUID", "-o", "value", restored).strip() == LUN_FS_UUID.encode(),
            "the restored filesystem must retain its UUID")
    require(ext_tool("debugfs", "-R", "cat /checkpoint", restored) == LUN_CONTENT,
            "the restored application checkpoint must be readable")

    sparse = root / "lun-sparse.raw"
    subprocess.run(["cp", "--reflink=never", "--sparse=always", restored, sparse], check=True, timeout=20)
    require(lun_mismatch(sparse, expected_sha256) == "allocation",
            "the comparison must distinguish a sparse copy with identical logical bytes")
    with restored.open("r+b") as image:
        first_byte = image.read(1)
        image.seek(0)
        image.write(bytes((first_byte[0] ^ 1,)))
    require(lun_mismatch(restored, expected_sha256) == "digest",
            "the comparison must distinguish changed bytes at the same capacity")
    with restored.open("r+b") as image:
        image.truncate(LUN_CAPACITY - 4096)
    require(lun_mismatch(restored, expected_sha256) == "capacity",
            "the comparison must distinguish an interrupted restore")
    require(digest(source) == expected_sha256 and digest(backup) == expected_sha256,
            "restore and fault controls must preserve the source and backup")


def main():
    alternate_gid = next((gid for gid in os.getgroups() if gid != os.getgid()), None)
    with tempfile.TemporaryDirectory(prefix="phantowd-restore-") as directory:
        root = Path(directory)
        source = root / "source"
        archive = root / "backup.tar"
        restored = root / "restored"
        outside = root / "outside"
        outside.mkdir(mode=0o700)
        sentinel = outside / "sentinel"
        sentinel.write_bytes(b"outside the share\n")
        make_share(source, alternate_gid)
        expected = manifest(source)
        require("link-outside-share/sentinel" not in expected and
                {"data", "data/alias", "data/content", "data/document", "data/sparse",
                 "data/relative-link", "dangling-link", "link-outside-share"}.issubset(expected),
                "the manifest must record links without traversing them")
        require(ACCESS_ACL in dict(expected["data/document"].attributes) and
                DEFAULT_ACL in dict(expected["data"].attributes) and
                USER_ATTRIBUTE in dict(expected["data/content"].attributes),
                "the source fixture must have actual ACL and xattr metadata")
        tar("--create", "--format=pax", "--acls", "--xattrs", "--sparse",
            "--numeric-owner", "--file", archive, "--directory", source, ".")
        archive_hash = digest(archive)
        restore(archive, restored)
        require(manifest(restored) == expected, "the freshly restored tree differs from the source")
        for tree in (source, restored):
            sparse = (tree / "data/sparse").stat()
            require(sparse.st_blocks * 512 < sparse.st_size // 2, "expected a retained sparse file")
        verify_faults(restored, expected, alternate_gid)

        without_attributes = root / "without-attributes"
        restore(archive, without_attributes, preserve_attributes=False)
        incomplete = manifest(without_attributes)
        for path, name in (("data", DEFAULT_ACL), ("data/document", ACCESS_ACL),
                           ("data/content", USER_ATTRIBUTE)):
            require(name not in dict(incomplete[path].attributes) and
                    incomplete[path].attributes != expected[path].attributes,
                    f"restore without metadata support must lose {name}")
        require(manifest(source) == expected and digest(archive) == archive_hash and
                sentinel.read_bytes() == b"outside the share\n",
                "the source, archive and external sentinel must stay intact")
        rehearse_lun_restore(root)
    print("PHANTOWD_MIGRATION_RESTORE_REHEARSAL pass=true "
          f"distinct_group_exercised={str(alternate_gid is not None).lower()}")
    print("PHANTOWD_LUN_RESTORE_REHEARSAL pass=true ext4=verified capacity=verified allocation=verified "
          "sparse_copy=refused changed_bytes=refused truncated_copy=refused")


if __name__ == "__main__":
    main()
