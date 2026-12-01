#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

"""Check an offline EX4 NAND capture and an optional packed view."""

import argparse
from contextlib import ExitStack
import hashlib
import json
import os
import re
import stat
import sys

from ex4_hamming_ecc import OOB_BYTES, PAGE_BYTES, page_status
from ex4_partition_maps import compare_maps
from lun_restore_evidence import hash_exact_image, verify_image
from share_restore_evidence import opened, stable_metadata


def expected_size(representation, *, chip_bytes, offset_bytes, window_bytes,
                  page_bytes, oob_bytes, erase_bytes, omitted_blocks):
    if not (0 < page_bytes <= erase_bytes <= chip_bytes < (1 << 63)
            and 0 < oob_bytes < (1 << 63)):
        raise ValueError(
            "positive page, OOB, erase-block and chip sizes are required")
    if erase_bytes % page_bytes or chip_bytes % erase_bytes:
        raise ValueError("chip, erase-block and page sizes are not aligned")
    if (offset_bytes < 0 or window_bytes <= 0 or offset_bytes % erase_bytes
            or window_bytes % erase_bytes
            or offset_bytes + window_bytes > chip_bytes):
        raise ValueError(
            "the capture window must contain whole erase blocks inside the chip")
    if not 0 <= omitted_blocks < window_bytes // erase_bytes:
        raise ValueError(
            "the omitted-block count must leave some of the physical window")
    if representation == "raw-page-oob":
        if omitted_blocks:
            raise ValueError("raw captures must retain every block of the window")
        length = window_bytes + (window_bytes // page_bytes) * oob_bytes
    elif representation == "packed-data":
        length = window_bytes - omitted_blocks * erase_bytes
    else:
        raise ValueError("unknown capture representation")
    if length >= (1 << 63):
        raise ValueError("expected capture length exceeds the host file-size range")
    return length


def validate_omissions(offsets, geometry):
    offset, erase = geometry["offset_bytes"], geometry["erase_bytes"]
    end = offset + geometry["window_bytes"]
    if (offsets != sorted(set(offsets))
            or any(block < offset or block >= end or block % erase for block in offsets)):
        raise ValueError("omitted offsets must be unique, sorted physical erase-block starts in the window")


def feed(stream, length, *hashes):
    while length:
        chunk = stream.read(min(length, 1 << 20))
        if not chunk:
            return False
        for hasher in hashes:
            hasher.update(chunk)
        length -= len(chunk)
    return True


def scan_raw_capture(stream, geometry, omitted, scan_reference):
    raw, data = hashlib.sha256(), hashlib.sha256()
    page_counts = {"matching_pages": 0, "different_pages": 0, "all_ff_pages": 0}
    page, oob = geometry["page_bytes"], geometry["oob_bytes"]
    offset, erase = geometry["offset_bytes"], geometry["erase_bytes"]
    end = offset + geometry["window_bytes"]
    for block in range(offset, end, erase):
        page_hashes = (raw,) if block in omitted else (raw, data)
        for _ in range(erase // page):
            if scan_reference:
                data_bytes, spare_bytes = stream.read(page), stream.read(oob)
                if len(data_bytes) != page or len(spare_bytes) != oob:
                    return None
                for hasher in page_hashes:
                    hasher.update(data_bytes)
                raw.update(spare_bytes)
                page_counts[page_status(data_bytes, spare_bytes)] += 1
            elif not feed(stream, page, *page_hashes) or not feed(stream, oob, raw):
                return None
    if stream.read(1):
        return None
    return raw.hexdigest(), data.hexdigest(), page_counts if scan_reference else None


def verify_raw_capture(raw_path, packed_path, lengths, digests, geometry, omitted,
                      scan_reference):
    try:
        with ExitStack() as stack:
            captures = []
            for label, path, length in zip(("raw", "packed"), (raw_path, packed_path), lengths):
                if path is None:
                    continue
                pinned = stack.enter_context(opened(path, os.O_PATH | os.O_NOFOLLOW))
                info = os.fstat(pinned)
                if not stat.S_ISREG(info.st_mode):
                    return f"{label}-input-type", None
                if info.st_size != length:
                    return f"{label}-capacity", None
                descriptor = stack.enter_context(opened(f"/proc/self/fd/{pinned}", os.O_RDONLY))
                captures.append((label, path, descriptor, stable_metadata(info)))
            _, _, raw, _ = captures[0]
            with os.fdopen(raw, "rb", closefd=False) as stream:
                scan = scan_raw_capture(stream, geometry, set(omitted), scan_reference)
            packed_digest = None
            if packed_path is not None:
                _, _, packed, _ = captures[1]
                packed_digest = hash_exact_image(packed, lengths[1])
            for label, path, descriptor, original in captures:
                if (stable_metadata(os.fstat(descriptor)) != original
                        or stable_metadata(os.stat(path, follow_symlinks=False)) != original):
                    return f"{label}-changed", None
            if scan is None:
                return "raw-capacity", None
            raw_digest, projected_digest, page_counts = scan
            if raw_digest != digests[0]:
                return "raw-digest", None
            if packed_path is not None:
                if packed_digest is None:
                    return "packed-capacity", None
                if packed_digest != digests[1]:
                    return "packed-digest", None
                if projected_digest != packed_digest:
                    return "packed-projection-mismatch", None
            return None, page_counts
    except OSError:
        return "unavailable", None


def partition_evidence(bootloader_map, linux_map, role, geometry):
    report, ranges = compare_maps(bootloader_map, linux_map,
                                  geometry["chip_bytes"], geometry["erase_bytes"])
    if ranges is None:
        return report, "partition-map-unverified"
    if ranges.get(role) != (geometry["offset_bytes"], geometry["window_bytes"]):
        return report, "partition-window-mismatch"
    report["role"] = role
    return report, None


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("capture", help="existing, quiesced regular file")
    parser.add_argument("--representation", required=True,
                        choices=("raw-page-oob", "packed-data"))
    parser.add_argument("--sha256", required=True,
                        help="independently retained capture SHA-256")
    parser.add_argument("--reference-ecc", choices=("linux-hamming-256",),
                        help="compare every raw page with the source-derived Linux ECC layout")
    parser.add_argument("--packed-projection", help="existing uncorrected data-only capture to compare")
    parser.add_argument("--packed-sha256", help="independently retained packed capture SHA-256")
    parser.add_argument("--skip-block-offset", type=int, action="append", default=[],
                        help="absolute offset of a recorded omitted block; repeat in ascending order")
    parser.add_argument("--bootloader-map", help="independently reviewed bootloader map")
    parser.add_argument("--linux-map", help="independently reviewed Linux map")
    parser.add_argument("--partition-role", help="role that must match the capture's exact window")
    for field in ("chip-bytes", "offset-bytes", "window-bytes", "page-bytes",
                  "oob-bytes", "erase-bytes", "omitted-blocks"):
        parser.add_argument("--" + field, type=int, required=True)
    args = vars(parser.parse_args())
    representation = args.pop("representation")
    capture = args.pop("capture")
    expected_hash = args.pop("sha256")
    packed = args.pop("packed_projection")
    packed_hash = args.pop("packed_sha256")
    omitted = args.pop("skip_block_offset")
    reference = args.pop("reference_ecc")
    map_inputs = tuple(args.pop(field) for field in ("bootloader_map", "linux_map", "partition_role"))
    maps = None
    page_counts = None
    try:
        length = expected_size(representation, **args)
        if any(value is not None for value in map_inputs) and not all(map_inputs):
            raise ValueError("partition binding requires both maps and one partition role")
        if packed is None and (packed_hash is not None or omitted):
            raise ValueError("projection options require a packed capture")
        if reference and (args["page_bytes"], args["oob_bytes"]) != (PAGE_BYTES, OOB_BYTES):
            raise ValueError("the Linux ECC reference requires 2048 data and 64 spare bytes")
        if (packed is not None or reference is not None) and representation != "raw-page-oob":
            raise ValueError("projection and ECC checks require a complete raw page-and-OOB capture")
        digests = (expected_hash,) if packed is None else (expected_hash, packed_hash)
        if not all(re.fullmatch(r"[0-9a-f]{64}", digest or "") for digest in digests):
            raise ValueError("independent lowercase SHA-256 values are required for the captures")
        packed_length = None
        if packed is not None:
            validate_omissions(omitted, args)
            packed_length = expected_size(
                "packed-data", **(args | {"omitted_blocks": len(omitted)}))
        failure = None
        if all(map_inputs):
            maps, failure = partition_evidence(*map_inputs, args)
        if failure is None:
            if packed is None and reference is None:
                failure = verify_image(
                    capture, length, expected_hash, require_allocation=False)
            else:
                failure, page_counts = verify_raw_capture(
                    capture, packed, (length, packed_length), (expected_hash, packed_hash),
                    args, omitted, reference is not None)
    except ValueError as error:
        parser.error(str(error))

    if page_counts is not None and page_counts["different_pages"]:
        failure = "reference-ecc-mismatch"
    report = {
        "format": "phantowd-ex4-nand-capture-check-v1",
        "representation": representation,
        "expected_file_bytes": length,
        "verified": failure is None,
        "recovery_qualified": False,
    }
    if maps is not None:
        report["partition_maps"] = maps
    if page_counts is not None:
        report["reference_ecc"] = {"profile": reference, **page_counts}
        report["sha256"] = expected_hash
    if failure is None:
        report.update(sha256=expected_hash, geometry=args)
        if packed is not None:
            block_record = "".join(f"{offset}\n" for offset in omitted).encode("ascii")
            report.update(packed_projection="matched", packed_file_bytes=packed_length,
                          packed_sha256=packed_hash, skipped_blocks=len(omitted),
                          skipped_blocks_sha256=hashlib.sha256(block_record).hexdigest())
    else:
        report["reason"] = failure
    print(json.dumps(report, sort_keys=True))
    return 0 if failure is None else 1


if __name__ == "__main__":
    sys.exit(main())
