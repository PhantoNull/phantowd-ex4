#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

"""Verify a quiesced file-backed LUN restore on a Linux host."""

import argparse
import json
import os
import re
import stat
import subprocess
import sys
from uuid import UUID

from share_restore_evidence import hash_exact_file as hash_exact_image
from share_restore_evidence import opened, stable_metadata


EXT4_UUID = re.compile(r"[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}")


def check_rc0_allocation(descriptor, api):
    try:
        result = subprocess.run(
            [api, "--verify-lun-allocation"], stdin=descriptor,
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=15,
        )
    except (OSError, subprocess.TimeoutExpired):
        return "allocation-unavailable"
    if result.returncode == 0 and result.stdout == b"PHANTOWD_RC0_LUN_EXTENTS_VERIFIED\n":
        return None
    return "allocation" if result.returncode == 1 else "allocation-unavailable"


def check_ext4_restore(descriptor, expected_uuid):
    # The ext-family primary superblock starts at byte 1024. Refuse a journal
    # on another device or pending replay before invoking the checker.
    superblock = os.pread(descriptor, 1024, 1024)
    if len(superblock) != 1024 or superblock[0x38:0x3a] != b"\x53\xef":
        return "filesystem-type"
    if str(UUID(bytes=superblock[0x68:0x78])) != expected_uuid:
        return "filesystem-uuid"
    compat = int.from_bytes(superblock[0x5c:0x60], "little")
    incompat = int.from_bytes(superblock[0x60:0x64], "little")
    ro_compat = int.from_bytes(superblock[0x64:0x68], "little")
    if (incompat & 0x8 or any(superblock[0xd0:0xe0]) or any(superblock[0xe4:0xe8])
            or (compat & 0x4 and not any(superblock[0xe0:0xe4]))):
        return "filesystem-external-journal"
    if (superblock[0x3a:0x3c] != b"\x01\0" or incompat & 0x4
            or ro_compat & 0x10000 or any(superblock[0xe8:0xec])):
        return "filesystem-recovery-required"

    fd_path = f"/proc/self/fd/{descriptor}"
    try:
        probe = subprocess.run(["blkid", "-p", "-D", "-s", "TYPE", "-o", "value", "--", fd_path],
                               pass_fds=(descriptor,), stdout=subprocess.PIPE,
                               stderr=subprocess.DEVNULL, timeout=15)
        if probe.returncode == 0 and probe.stdout != b"ext4\n":
            return "filesystem-type"
        if probe.returncode in (2, 8):
            return "filesystem-type"
        if probe.returncode != 0:
            return "filesystem-check-unavailable"

        # If damaged metadata refers to an external journal during fsck,
        # resolution ends at this impossible child of the regular file.
        checked = subprocess.run(["e2fsck", "-f", "-n", "-j", f"{fd_path}/external-journal", "--", fd_path],
                                 pass_fds=(descriptor,), stdin=subprocess.DEVNULL,
                                 stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except (OSError, subprocess.TimeoutExpired):
        return "filesystem-check-unavailable"
    if checked.returncode > 0 and checked.returncode & 4:
        return "filesystem-inconsistent"
    return None if checked.returncode == 0 else "filesystem-check-unavailable"


def verify_image(path, capacity, expected_sha256, *, require_allocation=True,
                 rc0_api=None, ext4_uuid=None):
    """Check regular-file bytes and, by default, full LUN allocation."""
    if not 0 < capacity < (1 << 63) or not re.fullmatch(r"[0-9a-f]{64}", expected_sha256):
        raise ValueError("a positive capacity and a lowercase SHA-256 are required")
    if ext4_uuid is not None and (not EXT4_UUID.fullmatch(ext4_uuid) or UUID(ext4_uuid).int == 0):
        raise ValueError("the source ext4 UUID must be nonzero and in lowercase canonical form")
    try:
        with opened(path, os.O_PATH | os.O_NOFOLLOW) as pinned:
            original = os.fstat(pinned)
            if not stat.S_ISREG(original.st_mode):
                return "input-type"
            if original.st_size != capacity:
                return "capacity"
            expected_metadata = stable_metadata(original)
            # Reopen the pinned object only after rejecting special files.
            with opened(f"/proc/self/fd/{pinned}", os.O_RDONLY) as descriptor:
                observed = hash_exact_image(descriptor, capacity)
                failure = None
                if observed is None:
                    failure = "capacity"
                elif observed != expected_sha256:
                    failure = "digest"
                elif rc0_api is not None:
                    failure = check_rc0_allocation(descriptor, rc0_api)
                elif require_allocation:
                    try:
                        if os.lseek(descriptor, 0, os.SEEK_HOLE) != capacity:
                            failure = "allocation"
                    except OSError:
                        failure = "allocation-unavailable"
                if failure is None and ext4_uuid is not None:
                    failure = check_ext4_restore(descriptor, ext4_uuid)
                if stable_metadata(os.fstat(descriptor)) != expected_metadata:
                    return "changed"
            if stable_metadata(os.stat(path, follow_symlinks=False)) != expected_metadata:
                return "changed"
            return failure
    except OSError:
        return "unavailable"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("image", help="quiesced regular file holding the restored logical bytes")
    parser.add_argument("--capacity-bytes", required=True, type=int)
    parser.add_argument("--sha256", required=True, help="independently recorded SHA-256 of the source LUN")
    parser.add_argument("--rc0-api",
                        help="trusted host build of phantowd-api for the ext4 extent check")
    parser.add_argument("--ext4-uuid", help="also check the quiesced ext4 filesystem and its independently recorded UUID")
    args = parser.parse_args()
    try:
        failure = verify_image(args.image, args.capacity_bytes, args.sha256,
                               rc0_api=args.rc0_api, ext4_uuid=args.ext4_uuid)
    except ValueError as error:
        parser.error(str(error))

    report = {"format": "phantowd-lun-restore-check-v1", "verified": failure is None}
    if failure is None:
        report.update(capacity_bytes=args.capacity_bytes, sha256=args.sha256)
        if args.rc0_api is None:
            report["filesystem_reports_holes"] = False
        else:
            report["allocation_check"] = "rc0-ext4-extents"
        if args.ext4_uuid is not None:
            report["filesystem_check"] = "ext4-read-only"
    else:
        report["reason"] = failure
    print(json.dumps(report, sort_keys=True))
    return 0 if failure is None else 1


if __name__ == "__main__":
    sys.exit(main())
