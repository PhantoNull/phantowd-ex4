#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors
"""Populate a disposable QEMU volume from a synthetic share backup."""

import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
import sys

from share_identity_review import MAPPING_FORMAT, ROSTER_FORMAT, verify_remapped
from share_restore_evidence import collect_entries, manifest, manifest_chunks


def fixture_acl(uid, permissions):
    # Linux POSIX ACL xattr version 2. Owning group and other have no access.
    undefined_id = 0xFFFFFFFF
    entries = ((1, 6, undefined_id), (2, permissions, uid),
               (4, 0, undefined_id), (16, 4, undefined_id), (32, 0, undefined_id))
    return struct.pack("<I", 2) + b"".join(struct.pack("<HHI", *entry) for entry in entries)


def prepare(scratch, protocol, reader_uid):
    if os.getuid() == reader_uid:
        raise RuntimeError("the file owner must differ from the fixture client identity")
    owner_uid = os.getuid()
    legacy_reader = next(uid for uid in range(42000, 42003) if uid not in (reader_uid, owner_uid))
    share = "restored-files" if protocol == "smb" else "fixture-export"
    original = scratch / f"{protocol}-share-original" / share
    original.mkdir(parents=True)
    original.chmod(0o755)
    permissions = {"readable": 4, "restricted": 0}
    for name, access in permissions.items():
        path = original / name
        path.write_bytes(f"RC0 restored {protocol.upper()} file\n".encode("ascii"))
        acl = fixture_acl(legacy_reader, access)
        os.setxattr(path, "system.posix_acl_access", acl)
        directory = original / ("inherit-" + name)
        directory.mkdir(mode=0o755)
        directory.chmod(0o755)
        os.setxattr(directory, "system.posix_acl_default", acl)

    archive = scratch / f"{protocol}-share-restore.tar"
    volume = scratch / f"{protocol}-share-volume"
    volume.mkdir()
    environment = dict(os.environ, LC_ALL="C")
    environment.pop("TAR_OPTIONS", None)
    options = ["--acls", "--xattrs", "--numeric-owner", "--file", archive]
    subprocess.run(["tar", "--create", "--format=pax", *options,
                    "--directory", original.parent, original.name],
                   check=True, env=environment, timeout=20)
    archive_pin = hashlib.sha256(archive.read_bytes()).hexdigest()
    subprocess.run(["tar", "--extract", "--same-owner", "--same-permissions", *options,
                    "--directory", volume],
                   check=True, env=environment, timeout=20)
    restored = volume / original.name
    if manifest(original) != manifest(restored):
        raise RuntimeError("restored share fixture differs from its source manifest")
    for name, access in permissions.items():
        acl = fixture_acl(reader_uid, access)
        os.setxattr(restored / name, "system.posix_acl_access", acl)
        os.setxattr(restored / ("inherit-" + name), "system.posix_acl_default", acl)
    source = scratch / f"{protocol}-share-source.json"
    entries = collect_entries(original)
    owning_groups = sorted({row["gid"] for row in entries.values()})
    source.write_text("".join(manifest_chunks(entries)), encoding="ascii")
    roster = scratch / f"{protocol}-share-roster.json"
    roster.write_text(json.dumps({
        "format": ROSTER_FORMAT, "uids": [owner_uid, reader_uid], "gids": owning_groups,
    }), encoding="utf-8")
    mapping = scratch / f"{protocol}-share-mapping.json"
    mapping.write_text(json.dumps({
        "format": MAPPING_FORMAT, "uids": [[owner_uid, owner_uid], [legacy_reader, reader_uid]],
        "gids": [[gid, gid] for gid in owning_groups],
    }), encoding="utf-8")
    pins = [hashlib.sha256(path.read_bytes()).hexdigest() for path in (source, roster, mapping)]
    report = verify_remapped(source, roster, restored, mapping, *pins, backup_archive=(archive, archive_pin))
    if not report["verified"] or report["backup_archive_sha256"] != archive_pin:
        raise RuntimeError("the restored ACLs differ from the approved synthetic identity mapping")
    print(f"PHANTOWD_RC0_SHARE_REMAP protocol={protocol} identity_map=verified tree=verified archive=verified")


if __name__ == "__main__":
    prepare(Path(sys.argv[1]), sys.argv[2], int(sys.argv[3]))
