#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

"""Rehearse restoring a generated file share in a disposable Linux directory."""

import hashlib
import os
import stat
import struct
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path


ACCESS_ACL = "system.posix_acl_access"
DEFAULT_ACL = "system.posix_acl_default"
USER_ATTRIBUTE = "user.phantowd.fixture"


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
    print("PHANTOWD_MIGRATION_RESTORE_REHEARSAL pass=true "
          f"distinct_group_exercised={str(alternate_gid is not None).lower()}")


if __name__ == "__main__":
    main()
