# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

"""Shared read-only parser and comparison for normalized EX4 NAND maps."""

from contextlib import ExitStack, contextmanager
import hashlib
import os
import re
import stat

from share_restore_evidence import mount_id, opened, stable_metadata


MAP_LIMIT = 16384
ROW = re.compile(rb"([A-Za-z0-9][A-Za-z0-9_-]{0,63})[ \t]+"
                 rb"(0|[1-9][0-9]{0,18})[ \t]+([1-9][0-9]{0,18})")


def validate_map_digests(digests):
    if any(digest is not None for digest in digests) and not all(
            re.fullmatch(r"[0-9a-f]{64}", digest or "") for digest in digests):
        raise ValueError("independent lowercase SHA-256 values are required for both partition maps")


def read_map(held, path, chip, erase, expected_digest):
    pinned = held.enter_context(opened(path, os.O_PATH | os.O_NOFOLLOW))
    original = os.fstat(pinned)
    if not stat.S_ISREG(original.st_mode):
        raise ValueError("input-type")
    if not 0 < original.st_size <= MAP_LIMIT:
        raise ValueError("input-size")
    expected, expected_mount = stable_metadata(original), mount_id(pinned)

    def unchanged():
        try:
            with opened(path, os.O_PATH | os.O_NOFOLLOW) as observed:
                return (stable_metadata(os.fstat(pinned)) == expected
                        and stable_metadata(os.fstat(observed)) == expected
                        and mount_id(observed) == expected_mount)
        except (OSError, RuntimeError):
            return False

    with open(f"/proc/self/fd/{pinned}", "rb") as source:
        data = source.read(MAP_LIMIT + 1)
        if (len(data) != original.st_size
                or stable_metadata(os.fstat(source.fileno())) != expected
                or not unchanged()):
            raise ValueError("input-changed")
    digest = hashlib.sha256(data).hexdigest()
    if expected_digest is not None and digest != expected_digest:
        raise ValueError("input-digest-mismatch")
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
    return ranges, digest, original, unchanged


@contextmanager
def retained_map_comparison(bootloader_map, linux_map, chip, erase, *, digests=(None, None)):
    report = {
        "format": "phantowd-ex4-nand-map-comparison-v1",
        "maps_agree": False,
        "recovery_qualified": False,
    }
    with ExitStack() as held:
        observations = {}
        for source, path, digest in zip(("bootloader", "linux"), (bootloader_map, linux_map), digests):
            try:
                observations[source] = read_map(held, path, chip, erase, digest)
            except (OSError, RuntimeError, ValueError) as error:
                reason = str(error) if isinstance(error, ValueError) else "unavailable"
                report.update(source=source, reason=reason)
                yield report, None
                return
        boot_ranges, boot_digest, boot_witness, boot_unchanged = observations["bootloader"]
        kernel_ranges, kernel_digest, kernel_witness, kernel_unchanged = observations["linux"]
        if os.path.samestat(boot_witness, kernel_witness):
            report["reason"] = "shared-input"
            yield report, None
            return
        differing = sorted(
            role for role in boot_ranges.keys() | kernel_ranges.keys()
            if boot_ranges.get(role) != kernel_ranges.get(role)
        )
        report.update(maps_agree=not differing, differing_roles=differing,
                      bootloader_sha256=boot_digest, linux_sha256=kernel_digest,
                      chip_bytes=chip, erase_bytes=erase,
                      bootloader_ranges=len(boot_ranges), linux_ranges=len(kernel_ranges))
        if digests[0] is not None:
            report["map_digests_verified"] = True
        try:
            yield report, None if differing else boot_ranges
        finally:
            for source, unchanged in (("bootloader", boot_unchanged), ("linux", kernel_unchanged)):
                if not unchanged():
                    report.pop("map_digests_verified", None)
                    report.update(maps_agree=False, source=source, reason="input-changed")
                    break


def compare_maps(bootloader_map, linux_map, chip, erase, *, digests=(None, None)):
    with retained_map_comparison(bootloader_map, linux_map, chip, erase, digests=digests) as (report, ranges):
        pass
    return report, ranges if report["maps_agree"] else None
