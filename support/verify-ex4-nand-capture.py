#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

"""Check the size and digest of an existing offline EX4 NAND capture."""

import argparse
import json
import sys

from lun_restore_evidence import verify_image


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


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("capture", help="existing, quiesced regular file")
    parser.add_argument("--representation", required=True,
                        choices=("raw-page-oob", "packed-data"))
    parser.add_argument("--sha256", required=True,
                        help="independently retained capture SHA-256")
    for field in ("chip-bytes", "offset-bytes", "window-bytes", "page-bytes",
                  "oob-bytes", "erase-bytes", "omitted-blocks"):
        parser.add_argument("--" + field, type=int, required=True)
    args = vars(parser.parse_args())
    representation = args.pop("representation")
    capture = args.pop("capture")
    expected_hash = args.pop("sha256")
    try:
        length = expected_size(representation, **args)
        failure = verify_image(
            capture, length, expected_hash, require_allocation=False)
    except ValueError as error:
        parser.error(str(error))

    report = {
        "format": "phantowd-ex4-nand-capture-check-v1",
        "representation": representation,
        "expected_file_bytes": length,
        "verified": failure is None,
        "recovery_qualified": False,
    }
    if failure is None:
        report.update(sha256=expected_hash, geometry=args)
    else:
        report["reason"] = failure
    print(json.dumps(report, sort_keys=True))
    return 0 if failure is None else 1


if __name__ == "__main__":
    sys.exit(main())
