#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

"""Check an offline EX4 NAND capture and optional repeat and packed views."""

import argparse
from contextlib import ExitStack, contextmanager
import hashlib
import json
import os
import re
import stat
import sys

from ex4_hamming_ecc import OOB_BYTES, PAGE_BYTES, page_status
from ex4_partition_maps import retained_map_comparison, validate_map_digests
from lun_restore_evidence import hash_exact_image, verify_image
from share_restore_evidence import opened, retained_input_file, stable_metadata


BAD_BLOCK_SCAN_LIMIT = 65536
BAD_BLOCK_GEOMETRY = ("chip_bytes", "offset_bytes", "window_bytes", "page_bytes", "oob_bytes", "erase_bytes")


class BadBlockScanError(ValueError):
    pass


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


def bad_block_offsets(data, geometry):
    fields = "".join(f"{field}={geometry[field]}\n" for field in BAD_BLOCK_GEOMETRY)
    header = f"format=phantowd-ex4-nand-bad-block-scan-v1\n{fields}bad_block_offsets=\n".encode("ascii")
    if not data.startswith(header) or not data.endswith(b"\n"):
        raise ValueError("scan format or geometry differs")
    body = data[len(header):]
    rows = body[:-1].split(b"\n") if body else []
    if any(re.fullmatch(rb"0|[1-9][0-9]{0,18}", row) is None for row in rows):
        raise ValueError("scan offsets must be canonical decimal bytes")
    offsets = [int(row) for row in rows]
    validate_omissions(offsets, geometry)
    return offsets


@contextmanager
def retained_bad_block_scan(path, digest, geometry, role):
    try:
        with retained_input_file(path, role, max_bytes=BAD_BLOCK_SCAN_LIMIT) as (pinned, size, recheck):
            with opened(f"/proc/self/fd/{pinned}", os.O_RDONLY) as descriptor:
                with os.fdopen(descriptor, "rb", closefd=False) as stream:
                    data = stream.read(size + 1)
            recheck()
            if len(data) != size or hashlib.sha256(data).hexdigest() != digest:
                raise BadBlockScanError(f"{role}-digest")
            try:
                offsets = bad_block_offsets(data, geometry)
            except ValueError as error:
                raise BadBlockScanError(f"{role}-format") from error
            yield offsets, os.fstat(pinned)
    except BadBlockScanError:
        raise
    except (OSError, ValueError, RuntimeError) as error:
        raise BadBlockScanError(f"{role}-unavailable-or-changed") from error


def compare_bad_block_scans(held, scans, geometry, omitted):
    first, first_hash, repeat, repeat_hash = scans
    left, first_stat = held.enter_context(retained_bad_block_scan(first, first_hash, geometry, "bad-block-scan"))
    right, repeat_stat = held.enter_context(retained_bad_block_scan(repeat, repeat_hash, geometry, "repeat-bad-block-scan"))
    if os.path.samestat(first_stat, repeat_stat):
        raise BadBlockScanError("shared-bad-block-scan-input")
    agreed = left == right
    matched = agreed and left == omitted
    report = {
        "scope": "recorded-scan-offsets-only",
        "first_sha256": first_hash,
        "repeat_sha256": repeat_hash,
        "first_bad_blocks": len(left),
        "repeat_bad_blocks": len(right),
        "scans_agree": agreed,
        "packed_omissions_match": matched,
    }
    if not agreed:
        return report, "bad-block-scan-disagreement"
    if not matched:
        return report, "bad-block-scan-omissions-mismatch"
    return report, None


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


def compare_capture_region(first, second, length, first_hash, second_hash):
    differs = False
    while length:
        size = min(length, 1 << 20)
        left, right = first.read(size), second.read(size)
        if len(left) != size or len(right) != size:
            return None
        first_hash.update(left)
        second_hash.update(right)
        differs |= left != right
        length -= size
    return differs


def compare_repeat_pages(first, second, geometry, expected_hashes):
    counts = {
        "matching_pages": 0,
        "data_only_pages": 0,
        "oob_only_pages": 0,
        "data_and_oob_pages": 0,
        "affected_erase_blocks": 0,
    }
    categories = {
        (False, False): "matching_pages",
        (True, False): "data_only_pages",
        (False, True): "oob_only_pages",
        (True, True): "data_and_oob_pages",
    }
    hashes = (hashlib.sha256(), hashlib.sha256())
    page, oob = geometry["page_bytes"], geometry["oob_bytes"]
    erase = geometry["erase_bytes"]
    for _ in range(geometry["window_bytes"] // erase):
        affected = False
        for _ in range(erase // page):
            data_differs = compare_capture_region(first, second, page, *hashes)
            oob_differs = compare_capture_region(first, second, oob, *hashes)
            if data_differs is None or oob_differs is None:
                return None
            counts[categories[data_differs, oob_differs]] += 1
            affected |= data_differs or oob_differs
        counts["affected_erase_blocks"] += affected
    if first.read(1) or second.read(1) or tuple(hasher.hexdigest() for hasher in hashes) != expected_hashes:
        return None
    return counts


def changed_capture(inputs, captures):
    for label, (descriptor, original) in captures.items():
        if (stable_metadata(os.fstat(descriptor)) != original
                or stable_metadata(os.stat(inputs[label][0], follow_symlinks=False)) != original):
            return label
    return None


def verify_raw_capture(inputs, geometry, omitted, scan_reference):
    try:
        with ExitStack() as stack:
            captures = {}
            identities = set()
            for label, (path, length, _) in inputs.items():
                pinned = stack.enter_context(opened(path, os.O_PATH | os.O_NOFOLLOW))
                info = os.fstat(pinned)
                if not stat.S_ISREG(info.st_mode):
                    return f"{label}-input-type", None
                if info.st_size != length:
                    return f"{label}-capacity", None
                identity = (info.st_dev, info.st_ino)
                if identity in identities:
                    return "shared-capture-input", None
                identities.add(identity)
                descriptor = stack.enter_context(opened(f"/proc/self/fd/{pinned}", os.O_RDONLY))
                captures[label] = (descriptor, stable_metadata(info))
            observed = {}
            projected_digest = page_counts = None
            for label, (descriptor, _) in captures.items():
                if label == "raw" and ("packed" in inputs or scan_reference):
                    with os.fdopen(descriptor, "rb", closefd=False) as stream:
                        scan = scan_raw_capture(stream, geometry, set(omitted), scan_reference)
                    if scan is None:
                        observed[label] = None
                    else:
                        observed[label], projected_digest, page_counts = scan
                else:
                    observed[label] = hash_exact_image(descriptor, inputs[label][1])
            if label := changed_capture(inputs, captures):
                return f"{label}-changed", None
            for label, (_, _, expected) in inputs.items():
                if observed[label] is None:
                    return f"{label}-capacity", None
                if observed[label] != expected:
                    return f"{label}-digest", None
            if "repeat-raw" in inputs and observed["raw"] != observed["repeat-raw"]:
                raw_fd, repeat_fd = captures["raw"][0], captures["repeat-raw"][0]
                os.lseek(raw_fd, 0, os.SEEK_SET)
                os.lseek(repeat_fd, 0, os.SEEK_SET)
                with os.fdopen(raw_fd, "rb", closefd=False) as first, os.fdopen(repeat_fd, "rb", closefd=False) as second:
                    expected = (observed["raw"], observed["repeat-raw"])
                    differences = compare_repeat_pages(first, second, geometry, expected)
                if label := changed_capture(inputs, captures):
                    return f"{label}-changed", None
                if differences is None:
                    return "repeat-raw-comparison-changed", None
                return "repeat-raw-disagreement", {"repeat_raw_differences": {
                    "raw_sha256": expected[0], "repeat_raw_sha256": expected[1], **differences,
                }}
            if "packed" in inputs and projected_digest != observed["packed"]:
                return "packed-projection-mismatch", None
            return None, {"reference_ecc": page_counts} if page_counts is not None else None
    except OSError:
        return "unavailable", None


def partition_evidence(held, bootloader_map, linux_map, role, geometry, digests):
    report, ranges = held.enter_context(retained_map_comparison(
        bootloader_map, linux_map, geometry["chip_bytes"], geometry["erase_bytes"], digests=digests))
    if ranges is None:
        return report, "partition-map-unverified"
    if ranges.get(role) != (geometry["offset_bytes"], geometry["window_bytes"]):
        return report, "partition-window-mismatch"
    report["role"] = role
    return report, None


def stream_capacity(stream_bytes, stream_sha256, reserve, packed_bytes, erase_bytes):
    required = (stream_bytes + erase_bytes - 1) // erase_bytes
    available = packed_bytes // erase_bytes
    remaining = available - required - reserve
    return {
        "scope": "observed-packed-data-only",
        "stream_bytes": stream_bytes,
        "stream_sha256": stream_sha256,
        "stream_erase_blocks": required,
        "packed_erase_blocks": available,
        "reserve_erase_blocks": reserve,
        "remaining_erase_blocks": remaining,
        "fits": remaining >= 0,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("capture", help="existing, quiesced regular file")
    parser.add_argument("--representation", required=True,
                        choices=("raw-page-oob", "packed-data"))
    parser.add_argument("--sha256", required=True,
                        help="independently retained capture SHA-256")
    parser.add_argument("--reference-ecc", choices=("linux-hamming-256",),
                        help="compare every raw page with the source-derived Linux ECC layout")
    parser.add_argument("--repeat-raw", help="second independently acquired raw page-and-OOB capture")
    parser.add_argument("--repeat-raw-sha256", help="independently retained SHA-256 of the repeat capture")
    parser.add_argument("--packed-projection", help="existing uncorrected data-only capture to compare")
    parser.add_argument("--packed-sha256", help="independently retained packed capture SHA-256")
    parser.add_argument("--skip-block-offset", type=int, action="append", default=[],
                        help="absolute offset of a recorded omitted block; repeat in ascending order")
    parser.add_argument("--bad-block-scan", help="independently recorded bad blocks in the capture window")
    parser.add_argument("--bad-block-scan-sha256", help="independently retained SHA-256 of the scan record")
    parser.add_argument("--repeat-bad-block-scan", help="second independently recorded bad-block scan")
    parser.add_argument("--repeat-bad-block-scan-sha256", help="independently retained SHA-256 of the second scan")
    parser.add_argument("--bootloader-map", help="independently reviewed bootloader map")
    parser.add_argument("--linux-map", help="independently reviewed Linux map")
    parser.add_argument("--bootloader-map-sha256", help="independently retained bootloader map SHA-256")
    parser.add_argument("--linux-map-sha256", help="independently retained Linux map SHA-256")
    parser.add_argument("--partition-role", help="role that must match the capture's exact window")
    parser.add_argument("--stream-file", help="existing regular file of the proposed packed data stream")
    parser.add_argument("--stream-bytes", type=int, help="independently recorded length of that stream")
    parser.add_argument("--stream-sha256", help="independently retained SHA-256 of that stream")
    parser.add_argument("--reserve-erase-blocks", type=int, help="positive reserve in physical erase blocks")
    for field in ("chip-bytes", "offset-bytes", "window-bytes", "page-bytes",
                  "oob-bytes", "erase-bytes", "omitted-blocks"):
        parser.add_argument("--" + field, type=int, required=True)
    args = vars(parser.parse_args())
    representation = args.pop("representation")
    capture = args.pop("capture")
    expected_hash = args.pop("sha256")
    repeat_raw = args.pop("repeat_raw")
    repeat_hash = args.pop("repeat_raw_sha256")
    packed = args.pop("packed_projection")
    packed_hash = args.pop("packed_sha256")
    omitted = args.pop("skip_block_offset")
    reference = args.pop("reference_ecc")
    scans = tuple(args.pop(field) for field in (
        "bad_block_scan", "bad_block_scan_sha256", "repeat_bad_block_scan", "repeat_bad_block_scan_sha256"))
    map_inputs = tuple(args.pop(field) for field in ("bootloader_map", "linux_map", "partition_role"))
    map_digests = (args.pop("bootloader_map_sha256"), args.pop("linux_map_sha256"))
    stream, stream_bytes, stream_hash, reserve = (
        args.pop(field) for field in ("stream_file", "stream_bytes", "stream_sha256", "reserve_erase_blocks")
    )
    budget_inputs = (stream, stream_bytes, stream_hash, reserve)
    budget = None
    maps = None
    raw_diagnostics = None
    bad_block_evidence = None
    try:
        length = expected_size(representation, **args)
        if any(value is not None for value in map_inputs) and not all(map_inputs):
            raise ValueError("partition binding requires both maps and one partition role")
        validate_map_digests(map_digests)
        if map_digests[0] is not None and not all(map_inputs):
            raise ValueError("partition map digests require both maps and one partition role")
        if packed is None and (packed_hash is not None or omitted):
            raise ValueError("projection options require a packed capture")
        if any(value is not None for value in scans):
            if not all(scans) or packed is None:
                raise ValueError("bad-block scan comparison requires both scans, their digests and a packed projection")
            if any(re.fullmatch(r"[0-9a-f]{64}", digest) is None for digest in scans[1::2]):
                raise ValueError("independent lowercase SHA-256 values are required for both bad-block scans")
        if (repeat_raw is None) != (repeat_hash is None):
            raise ValueError("repeat-raw verification requires a file and its retained SHA-256")
        if reference and (args["page_bytes"], args["oob_bytes"]) != (PAGE_BYTES, OOB_BYTES):
            raise ValueError("the Linux ECC reference requires 2048 data and 64 spare bytes")
        if representation != "raw-page-oob" and any(
                value is not None for value in (repeat_raw, packed, reference)):
            raise ValueError(
                "repeat-raw, projection and ECC checks require a complete raw page-and-OOB capture")
        if any(value is not None for value in budget_inputs):
            if not all(value is not None for value in budget_inputs) or not all(map_inputs) or (
                    repeat_raw is None or packed is None):
                raise ValueError("stream capacity requires a file, size, digest, reserve, repeat raw read, "
                                 "packed projection and complete partition binding")
            if not 0 < stream_bytes < (1 << 63):
                raise ValueError("stream file size must be positive and within the host file-size range")
            if not 0 < reserve <= args["chip_bytes"] // args["erase_bytes"]:
                raise ValueError("the reserve must be a positive number of erase blocks within the chip")
        inputs = {"raw": (capture, length, expected_hash)}
        if repeat_raw is not None:
            inputs["repeat-raw"] = (repeat_raw, length, repeat_hash)
        packed_length = None
        if packed is not None:
            validate_omissions(omitted, args)
            packed_length = expected_size(
                "packed-data", **(args | {"omitted_blocks": len(omitted)}))
            inputs["packed"] = (packed, packed_length, packed_hash)
        if stream is not None:
            inputs["stream"] = (stream, stream_bytes, stream_hash)
        if not all(re.fullmatch(r"[0-9a-f]{64}", digest or "") for _, _, digest in inputs.values()):
            raise ValueError("independent lowercase SHA-256 values are required for the captures")
        failure = None
        with ExitStack() as held:
            if all(map_inputs):
                maps, failure = partition_evidence(held, *map_inputs, args, map_digests)
            if failure is None and all(scans):
                bad_block_evidence, failure = compare_bad_block_scans(held, scans, args, omitted)
            if failure is None:
                if len(inputs) == 1 and reference is None:
                    failure = verify_image(
                        capture, length, expected_hash, require_allocation=False)
                else:
                    failure, raw_diagnostics = verify_raw_capture(inputs, args, omitted, reference is not None)
    except BadBlockScanError as error:
        failure = str(error)
        bad_block_evidence = raw_diagnostics = None
    except ValueError as error:
        parser.error(str(error))

    if maps is not None and not maps["maps_agree"]:
        maps.pop("role", None)
        raw_diagnostics = None
        failure = "partition-map-unverified"
    page_counts = (raw_diagnostics or {}).get("reference_ecc")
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
    if bad_block_evidence is not None:
        report["bad_block_scans"] = bad_block_evidence
    if raw_diagnostics is not None and "repeat_raw_differences" in raw_diagnostics:
        report["repeat_raw_differences"] = raw_diagnostics["repeat_raw_differences"]
    if page_counts is not None:
        report["reference_ecc"] = {"profile": reference, **page_counts}
        report["sha256"] = expected_hash
    if failure is None:
        report.update(sha256=expected_hash, geometry=args)
        if repeat_raw is not None:
            report.update(repeat_raw="matched", repeat_raw_sha256=repeat_hash)
        if packed is not None:
            block_record = "".join(f"{offset}\n" for offset in omitted).encode("ascii")
            report.update(packed_projection="matched", packed_file_bytes=packed_length,
                          packed_sha256=packed_hash, skipped_blocks=len(omitted),
                          skipped_blocks_sha256=hashlib.sha256(block_record).hexdigest())
        if stream is not None:
            budget = stream_capacity(stream_bytes, stream_hash, reserve, packed_length, args["erase_bytes"])
            report["capacity_assessment"] = budget
    else:
        report["reason"] = failure
    print(json.dumps(report, sort_keys=True))
    return 0 if failure is None and (budget is None or budget["fits"]) else 1


if __name__ == "__main__":
    sys.exit(main())
