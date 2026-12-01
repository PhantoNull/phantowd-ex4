#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors
"""Populate a disposable QEMU volume from a synthetic SMB share backup."""

import os
from pathlib import Path
import struct
import subprocess
import sys

from share_restore_evidence import manifest


def prepare(scratch):
    writer_uid = 23000
    if os.getuid() == writer_uid or os.getgid() == writer_uid:
        raise RuntimeError("the file owner and group must differ from the fixture SMB identity")
    original = scratch / "share-original" / "restored-files"
    original.mkdir(parents=True)
    original.chmod(0o755)
    undefined_id = 0xFFFFFFFF
    for name, writer_permissions in (("readable", 4), ("restricted", 0)):
        path = original / name
        path.write_bytes(b"RC0 restored SMB file\n")
        # Linux POSIX ACL xattr version 2. The files differ only in the
        # named user entry. Owning group and other have no access.
        entries = ((1, 6, undefined_id), (2, writer_permissions, writer_uid),
                   (4, 0, undefined_id), (16, 4, undefined_id), (32, 0, undefined_id))
        acl = struct.pack("<I", 2) + b"".join(struct.pack("<HHI", *entry) for entry in entries)
        os.setxattr(path, "system.posix_acl_access", acl)
        directory = original / ("inherit-" + name)
        directory.mkdir(mode=0o755)
        directory.chmod(0o755)
        os.setxattr(directory, "system.posix_acl_default", acl)

    archive = scratch / "share-restore.tar"
    volume = scratch / "share-volume"
    volume.mkdir()
    environment = dict(os.environ, LC_ALL="C")
    environment.pop("TAR_OPTIONS", None)
    options = ["--acls", "--xattrs", "--numeric-owner", "--file", archive]
    subprocess.run(["tar", "--create", "--format=pax", *options,
                    "--directory", original.parent, original.name],
                   check=True, env=environment, timeout=20)
    subprocess.run(["tar", "--extract", "--same-owner", "--same-permissions", *options,
                    "--directory", volume],
                   check=True, env=environment, timeout=20)
    if manifest(original) != manifest(volume / original.name):
        raise RuntimeError("restored SMB fixture differs from its source manifest")


if __name__ == "__main__":
    prepare(Path(sys.argv[1]))
