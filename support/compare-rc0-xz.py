#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

"""Check both native XZ artifacts against an already verified RC0 image pair."""

import argparse
import hashlib
import json
from pathlib import Path
import runpy
import subprocess
import sys


FILES = {"source.txt", "rootfs.squashfs", "packing.json", "boot.json", "serial.log"}


def regular(path):
    if path.is_symlink() or not path.is_file() or not path.stat().st_size:
        raise ValueError(f"a regular nonempty {path.name} is required")
    return path


def read(path, limit=8192):
    with regular(path).open("rb") as stream:
        data = stream.read(limit + 1)
    if len(data) > limit:
        raise ValueError(f"{path.name} exceeds its size limit")
    return data


def digest(path):
    with regular(path).open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def check_lane(archive, directory, boot_checks):
    if directory.is_symlink() or not directory.is_dir() or {entry.name for entry in directory.iterdir()} != FILES:
        raise ValueError("the native XZ artifact inventory differs")
    source = read(directory / "source.txt")
    if source != read(archive / "source.txt"):
        raise ValueError("the XZ source differs from its verified RC0 archive")
    images = archive / "rc0-armv5"
    ext = regular(images / "rootfs.ext2")
    root = regular(directory / "rootfs.squashfs")
    packing_bytes = read(directory / "packing.json")
    packing = json.loads(packing_bytes)
    if not isinstance(packing, dict):
        raise ValueError("a native XZ packing report is required")
    count = packing.get("verified_paths")
    expected_packing = {
        "format": "phantowd-rc0-squashfs-evaluation-v1", "producer": "buildroot",
        "ext2_sha256": digest(ext), "ext2_bytes": ext.stat().st_size,
        "squashfs_sha256": digest(root), "squashfs_bytes": root.stat().st_size,
        "codec": "xz", "block_bytes": 131072, "verified_paths": count,
        "flashable": False, "installable": False,
    }
    if (type(count) is not int or count < 1 or packing != expected_packing
            or packing["flashable"] is not False or packing["installable"] is not False):
        raise ValueError("the native XZ packing report differs from the verified inputs")
    boot_checks["check_superblock"](root, packing)
    serial = read(directory / "serial.log", boot_checks["MAX_LOG_BYTES"])
    if not all(marker in serial for marker in boot_checks["REQUIRED"]) or any(
            marker in serial for marker in boot_checks["FAILED"]):
        raise ValueError("the XZ serial log lacks a clean read-only RC0 boot")
    boot = json.loads(read(directory / "boot.json"))
    expected_boot = {
        "format": "phantowd-rc0-compressed-boot-v1", "scope": "qemu-armv5", "codec": "xz",
        "squashfs_sha256": packing["squashfs_sha256"],
        "packing_report_sha256": hashlib.sha256(packing_bytes).hexdigest(),
        "evaluation_kernel_sha256": digest(images / "zImage"),
        "dtb_sha256": digest(images / "versatile-pb.dtb"),
        "serial_log_sha256": hashlib.sha256(serial).hexdigest(),
        "root_read_only": True, "login_reached": True, "management_waiting_for_state": True,
        "flashable": False, "installable": False,
    }
    if boot != expected_boot or any(boot[name] is not expected_boot[name] for name in (
            "root_read_only", "login_reached", "management_waiting_for_state", "flashable", "installable")):
        raise ValueError("the XZ boot report differs from the verified inputs or serial log")
    return root, expected_packing, expected_boot, hashlib.sha256(source).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--verify-filesystem", action="store_true",
                        help="independently compare the packed contents and metadata with ext2")
    for name in ("archive_one", "xz_one", "archive_two", "xz_two"):
        parser.add_argument(name, type=Path)
    args = parser.parse_args()
    boot_checks = runpy.run_path(str(Path(__file__).with_name("qemu-rc0-compressed-boot.py")))
    try:
        left, left_report, left_boot, left_source = check_lane(args.archive_one, args.xz_one, boot_checks)
        right, right_report, right_boot, right_source = check_lane(args.archive_two, args.xz_two, boot_checks)
        boot_fields = ("evaluation_kernel_sha256", "dtb_sha256", "packing_report_sha256")
        if (left.samefile(right) or left_report != right_report
                or any(left_boot[name] != right_boot[name] for name in boot_fields)
                or subprocess.run(["cmp", "-s", "--", left, right], check=False).returncode):
            raise ValueError("the independent XZ results differ or share a file")
        if args.verify_filesystem:
            packer = runpy.run_path(str(Path(__file__).with_name("build-rc0-squashfs.py")))
            # The two ext2 digests and both XZ files have already been compared.
            if packer["check_native"](args.archive_one / "rc0-armv5/rootfs.ext2", left) != left_report:
                raise ValueError("the independently verified filesystem differs from the packing reports")
    except (OSError, ValueError) as error:
        parser.exit(1, f"RC0 XZ comparison: {error}\n")
    print("format=phantowd-rc0-native-xz-comparison-v1")
    print(f"squashfs_sha256={left_report['squashfs_sha256']}")
    print(f"squashfs_bytes={left_report['squashfs_bytes']}")
    print(f"ext2_sha256={left_report['ext2_sha256']}")
    print(f"kernel_sha256={left_boot['evaluation_kernel_sha256']}")
    print(f"dtb_sha256={left_boot['dtb_sha256']}")
    print(f"packing_report_sha256={left_boot['packing_report_sha256']}")
    print(f"verified_paths={left_report['verified_paths']}")
    for lane, boot, source in (("one", left_boot, left_source), ("two", right_boot, right_source)):
        print(f"lane_{lane}_source_sha256={source}")
        print(f"lane_{lane}_serial_sha256={boot['serial_log_sha256']}")
    print("comparison=byte-for-byte\nread_only_qemu_boots=2\nflashable=no\ninstallable=no")


if __name__ == "__main__":
    main()
