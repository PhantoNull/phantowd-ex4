#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

"""Verify a quiesced file-backed LUN restore on a Linux host."""

import argparse
import hashlib
import json
import os
import re
import stat
import subprocess
import sys

from share_restore_evidence import opened, stable_metadata


def hash_exact_image(descriptor, capacity):
    hasher = hashlib.sha256()
    remaining = capacity
    while remaining:
        chunk = os.read(descriptor, min(remaining, 1 << 20))
        if not chunk:
            return None
        hasher.update(chunk)
        remaining -= len(chunk)
    if os.read(descriptor, 1):
        return None
    return hasher.hexdigest()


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


def verify_image(path, capacity, expected_sha256, *, require_allocation=True,
                 rc0_api=None):
    """Check regular-file bytes and, by default, full LUN allocation."""
    if not 0 < capacity < (1 << 63) or not re.fullmatch(r"[0-9a-f]{64}", expected_sha256):
        raise ValueError("a positive capacity and a lowercase SHA-256 are required")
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
    args = parser.parse_args()
    try:
        failure = verify_image(args.image, args.capacity_bytes, args.sha256,
                               rc0_api=args.rc0_api)
    except ValueError as error:
        parser.error(str(error))

    report = {"format": "phantowd-lun-restore-check-v1", "verified": failure is None}
    if failure is None:
        report.update(capacity_bytes=args.capacity_bytes, sha256=args.sha256)
        if args.rc0_api is None:
            report["filesystem_reports_holes"] = False
        else:
            report["allocation_check"] = "rc0-ext4-extents"
    else:
        report["reason"] = failure
    print(json.dumps(report, sort_keys=True))
    return 0 if failure is None else 1


if __name__ == "__main__":
    sys.exit(main())
