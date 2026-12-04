#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

"""Compare existing EX4 NAND range observations on a Linux host."""

import argparse
import json
import sys

from ex4_partition_maps import compare_maps, validate_map_digests


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("bootloader_map", help="reviewed bootloader ranges")
    parser.add_argument("linux_map", help="reviewed Linux ranges")
    parser.add_argument("--bootloader-map-sha256", help="independently retained bootloader map SHA-256")
    parser.add_argument("--linux-map-sha256", help="independently retained Linux map SHA-256")
    parser.add_argument("--chip-bytes", type=int, required=True)
    parser.add_argument("--erase-bytes", type=int, required=True)
    args = parser.parse_args()
    chip, erase = args.chip_bytes, args.erase_bytes
    if not 0 < erase <= chip < (1 << 63) or chip % erase:
        parser.error("chip size must be a positive multiple of erase size")
    digests = (args.bootloader_map_sha256, args.linux_map_sha256)
    try:
        validate_map_digests(digests)
    except ValueError as error:
        parser.error(str(error))
    report, _ = compare_maps(args.bootloader_map, args.linux_map, chip, erase, digests=digests)
    print(json.dumps(report, sort_keys=True))
    return 0 if report["maps_agree"] else 1


if __name__ == "__main__":
    sys.exit(main())
