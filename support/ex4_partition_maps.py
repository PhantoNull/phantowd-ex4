# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

"""Shared read-only parser and comparison for normalized EX4 NAND maps."""

import hashlib
import os
import re
import stat

from share_restore_evidence import opened, stable_metadata


MAP_LIMIT = 16384
ROW = re.compile(rb"([A-Za-z0-9][A-Za-z0-9_-]{0,63})[ \t]+"
                 rb"(0|[1-9][0-9]{0,18})[ \t]+([1-9][0-9]{0,18})")


def read_map(path, chip, erase):
    with opened(path, os.O_PATH | os.O_NOFOLLOW) as pinned:
        original = os.fstat(pinned)
        if not stat.S_ISREG(original.st_mode):
            raise ValueError("input-type")
        if not 0 < original.st_size <= MAP_LIMIT:
            raise ValueError("input-size")
        with open(f"/proc/self/fd/{pinned}", "rb") as source:
            data = source.read(MAP_LIMIT + 1)
            expected = stable_metadata(original)
            if (len(data) != original.st_size
                    or stable_metadata(os.fstat(source.fileno())) != expected
                    or stable_metadata(os.stat(path, follow_symlinks=False))
                    != expected):
                raise ValueError("input-changed")
    ranges = {}
    for row in data.splitlines():
        match = ROW.fullmatch(row)
        if match is None:
            raise ValueError("invalid-row")
        role = match[1].decode("ascii")
        offset, length = int(match[2]), int(match[3])
        if role in ranges:
            raise ValueError("duplicate-role")
        if offset % erase or length % erase or offset + length > chip:
            raise ValueError("range-outside-geometry")
        ranges[role] = (offset, length)
    end = 0
    for offset, length in sorted(ranges.values()):
        if offset < end:
            raise ValueError("overlapping-ranges")
        end = offset + length
    return ranges, hashlib.sha256(data).hexdigest(), original


def compare_maps(bootloader_map, linux_map, chip, erase):
    report = {
        "format": "phantowd-ex4-nand-map-comparison-v1",
        "maps_agree": False,
        "recovery_qualified": False,
    }
    observations = []
    ranges = None
    for source, path in (("bootloader", bootloader_map),
                         ("linux", linux_map)):
        try:
            observations.append(read_map(path, chip, erase))
        except (OSError, ValueError) as error:
            reason = "unavailable" if isinstance(error, OSError) else str(error)
            report.update(source=source, reason=reason)
            break
    else:
        boot, kernel = observations
        boot_ranges, boot_digest, boot_witness = boot
        kernel_ranges, kernel_digest, kernel_witness = kernel
        if os.path.samestat(boot_witness, kernel_witness):
            report["reason"] = "shared-input"
        else:
            differing = sorted(
                role for role in boot_ranges.keys() | kernel_ranges.keys()
                if boot_ranges.get(role) != kernel_ranges.get(role)
            )
            report.update(maps_agree=not differing, differing_roles=differing,
                          bootloader_sha256=boot_digest,
                          linux_sha256=kernel_digest,
                          chip_bytes=chip, erase_bytes=erase,
                          bootloader_ranges=len(boot_ranges),
                          linux_ranges=len(kernel_ranges))
            if report["maps_agree"]:
                ranges = boot_ranges
    return report, ranges
