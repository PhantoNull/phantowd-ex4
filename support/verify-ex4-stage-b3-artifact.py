#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

"""Verify Stage B3 compile-only packaging and its optional checkout receipt."""

import argparse
import hashlib
from pathlib import Path
import re
import struct
import subprocess
import sys
import zlib


DTB = "kirkwood-wd-mycloud-ex4-stage-b3.dtb"
APPENDED = "zImage-with-appended-dtb.compile-only"
WRAPPED = "uImage-stage-b3.compile-only"
MANIFEST = "UIMAGE-RESEARCH-MANIFEST.txt"
PAYLOADS = ("zImage", DTB, APPENDED, WRAPPED, "linux.config", "rootfs.cpio", "COMPILE-ONLY.txt", MANIFEST)
MAX_IMAGE = 5242880  # The limit in the Stage B3 builder.
HEADER = struct.Struct(">7I4B32s")


def open_regular(path):
    if path.is_symlink() or not path.is_file():
        raise ValueError(f"expected regular {path.name}")
    return path.open("rb")


def read_bounded(path, limit):
    with open_regular(path) as stream:
        data = stream.read(limit + 1)
    if len(data) > limit:
        raise ValueError(f"{path.name} exceeds its size bound")
    return data


def audit_package(directory, has_source=False):
    if directory.is_symlink() or not directory.is_dir():
        raise ValueError("expected a Stage B3 artifact directory")
    names = set(PAYLOADS) | {"SHA256SUMS"}
    if has_source:
        names.add("source.txt")
    if {entry.name for entry in directory.iterdir()} != names:
        raise ValueError("unexpected Stage B3 artifact roster")

    images = {name: read_bounded(directory / name, MAX_IMAGE) for name in PAYLOADS[:4]}
    manifest_data = read_bounded(directory / MANIFEST, 4096)
    hashes = {name: hashlib.sha256(data).hexdigest() for name, data in images.items()}
    hashes[MANIFEST] = hashlib.sha256(manifest_data).hexdigest()
    for name in PAYLOADS:
        if name not in hashes:
            with open_regular(directory / name) as payload:
                hashes[name] = hashlib.file_digest(payload, "sha256").hexdigest()
    checksums = "".join(f"{hashes[name]}  {name}\n" for name in PAYLOADS).encode("ascii")
    if read_bounded(directory / "SHA256SUMS", len(checksums)) != checksums:
        raise ValueError("Stage B3 payload inventory or checksums differ")

    kernel, dtb, appended, wrapped = (images[name] for name in PAYLOADS[:4])
    if (len(dtb) < 40 or struct.unpack_from(">2I", dtb) != (0xD00DFEED, len(dtb))
            or not kernel or appended != kernel + dtb):
        raise ValueError("Stage B3 payload must append exactly one complete device tree to the kernel")

    header = wrapped[:HEADER.size]
    if len(header) != HEADER.size or wrapped[HEADER.size:] != appended:
        raise ValueError("Stage B3 wrapper payload differs from the appended image")
    magic, hcrc, stamp, size, load, entry, dcrc, os_id, arch, image_type, comp, name = HEADER.unpack(header)
    if ((magic, stamp, size, load, entry) != (0x27051956, 0, len(appended), 0x8000, 0x8000)
            or (os_id, arch, image_type, comp) != (5, 2, 2, 0)
            or name != b"PhantoWD EX4 Stage B3".ljust(32, b"\x00")):
        raise ValueError("Stage B3 wrapper header differs from the compile-only profile")
    if hcrc != zlib.crc32(header[:4] + bytes(4) + header[8:]) or dcrc != zlib.crc32(appended):
        raise ValueError("Stage B3 wrapper checksum failed")

    manifest = "\n".join(("format=legacy-uimage", "status=compile-only", "flashable=no", "hardware_validated=no",
                          "target=wd-my-cloud-ex4", "stage=b3-dual-link-mac-and-thermal-observation",
                          "network_mode=dual-link-and-internal-thermal-observation-only", "storage_enabled=no",
                          f"payload_bytes={len(appended)}", f"payload_sha256={hashes[APPENDED]}",
                          f"wrapped_bytes={len(wrapped)}", f"wrapped_sha256={hashes[WRAPPED]}",
                          "timestamp_unix=0", "load_address=0x00008000", "entry_point=0x00008000",
                          "approved_boot_command=no", "")).encode("ascii")
    if manifest_data != manifest:
        raise ValueError("Stage B3 manifest differs from the observed compile-only payload and wrapper")
    return hashlib.sha256(checksums).hexdigest()


def source_receipt(run_id, attempt, inventory):
    if any(re.fullmatch(r"[1-9][0-9]{0,19}", value) is None for value in (run_id, attempt)):
        raise ValueError("expected positive decimal workflow ID and attempt")
    # Call from the exact checkout. Ignore untracked build outputs.
    git = ["git", "--no-replace-objects"]
    if subprocess.check_output(git + ["status", "--porcelain", "--untracked-files=no"]):
        raise ValueError("Stage B3 source has tracked changes")
    commit, tree = subprocess.check_output(git + ["rev-parse", "HEAD^{commit}", "HEAD^{tree}"], text=True).splitlines()
    if any(re.fullmatch(r"[0-9a-f]{40}", value) is None for value in (commit, tree)):
        raise ValueError("expected full checkout commit and tree IDs")
    return "\n".join(("format=phantowd-ex4-stage-b3-source-v1", f"commit={commit}", f"tree={tree}",
                      f"run_id={run_id}", f"run_attempt={attempt}", f"artifact_checksums_sha256={inventory}",
                      "status=compile-only", "flashable=no", "hardware_validated=no", "")).encode("ascii")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("artifact", type=Path)
    source = parser.add_mutually_exclusive_group()
    source.add_argument("--record-source", nargs=2, metavar=("RUN_ID", "ATTEMPT"))
    source.add_argument("--require-source", nargs=2, metavar=("RUN_ID", "ATTEMPT"))
    args = parser.parse_args()
    try:
        inventory = audit_package(args.artifact, has_source=args.require_source is not None)
        identity = args.record_source or args.require_source
        if identity:
            expected = source_receipt(*identity, inventory)
            receipt_path = args.artifact / "source.txt"
            if args.record_source:
                with receipt_path.open("xb") as output:
                    output.write(expected)
            elif read_bounded(receipt_path, len(expected)) != expected:
                raise ValueError("Stage B3 checkout or workflow receipt differs")
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        parser.exit(1, f"Stage B3 artifact check failed: {error}\n")
    print(f"Stage B3 package verified checksums_sha256={inventory} scope=compile-only")


if __name__ == "__main__":
    main()
