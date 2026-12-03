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
PERSISTENCE_PHASES = ("seed", "verify", "rotated")
MIXED_ROLES = ("server", "client")
READ_ONLY_ROOT = b"VFS: Mounted root (squashfs filesystem) readonly on device 8:0."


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


def check_persistence(directory, boot_checks):
    log_files = []
    digests = {}
    for phase in PERSISTENCE_PHASES:
        log_file = directory / f"persistence.{phase}.log"
        log = read(log_file, boot_checks["MAX_LOG_BYTES"])
        lines = log.splitlines()
        seed_check = f"PHANTOWD_RC0_SEED_CONTROL phase={phase} verified=true".encode()
        if lines.count(READ_ONLY_ROOT) != 1 or lines.count(seed_check) != 1:
            raise ValueError(f"the {phase} log lacks read-only boot or persistent seed evidence")
        log_files.append(log_file)
        digests[phase] = hashlib.sha256(log).hexdigest()
    checker = Path(__file__).with_name("qemu-rc0-check-tls-persistence.sh")
    result = subprocess.run(["sh", checker, "--full-media-boot-resumption", *log_files],
                            capture_output=True, check=False)
    if result.returncode:
        raise ValueError("the native XZ management logs lack consistent TLS and boot resumption evidence")
    return digests


def check_mixed(directory, boot_checks, mixed_checks):
    digests = {}
    for role in MIXED_ROLES:
        log_file = directory / f"network.mixed-{role}.log"
        log = read(log_file, boot_checks["MAX_LOG_BYTES"])
        lines = log.decode("utf-8", errors="replace").splitlines()
        if (lines.count(mixed_checks["SQUASHFS_ROOT"]) != 1
                or not mixed_checks["has_clean_guest_markers"]("mixed", role, lines)):
            raise ValueError(f"the mixed {role} lacks read-only boot or completed service evidence")
        if role == "server" and mixed_checks["mixed_observation"](lines) is None:
            raise ValueError("the mixed server resource observation is missing or invalid")
        digests[role] = hashlib.sha256(log).hexdigest()
    return digests


def check_lane(archive, directory, boot_checks, require_persistence, mixed_checks):
    expected_files = FILES.copy()
    if require_persistence:
        expected_files |= {f"persistence.{phase}.log" for phase in PERSISTENCE_PHASES}
    if mixed_checks is not None:
        expected_files |= {f"network.mixed-{role}.log" for role in MIXED_ROLES}
    if (directory.is_symlink() or not directory.is_dir()
            or {entry.name for entry in directory.iterdir()} != expected_files):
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
    persistence = check_persistence(directory, boot_checks) if require_persistence else {}
    mixed = check_mixed(directory, boot_checks, mixed_checks) if mixed_checks is not None else {}
    return root, expected_packing, expected_boot, hashlib.sha256(source).hexdigest(), persistence, mixed


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--require-mixed", action="store_true",
                        help="verify the retained mixed SMB, NFS and iSCSI service logs on each lane")
    parser.add_argument("--require-persistence", action="store_true",
                        help="verify the retained three-boot management and seed sequence on each lane")
    parser.add_argument("--verify-filesystem", action="store_true",
                        help="independently compare the packed contents and metadata with ext2")
    for name in ("archive_one", "xz_one", "archive_two", "xz_two"):
        parser.add_argument(name, type=Path)
    args = parser.parse_args()
    if args.require_mixed and not args.require_persistence:
        parser.error("--require-mixed requires --require-persistence")
    boot_checks = runpy.run_path(str(Path(__file__).with_name("qemu-rc0-compressed-boot.py")))
    mixed_checks = runpy.run_path(str(Path(__file__).with_name("qemu-rc0-pair.py"))) if args.require_mixed else None
    try:
        left, left_report, left_boot, left_source, left_persistence, left_mixed = check_lane(
            args.archive_one, args.xz_one, boot_checks, args.require_persistence, mixed_checks)
        right, right_report, right_boot, right_source, right_persistence, right_mixed = check_lane(
            args.archive_two, args.xz_two, boot_checks, args.require_persistence, mixed_checks)
        boot_fields = ("evaluation_kernel_sha256", "dtb_sha256", "packing_report_sha256")
        if (left.samefile(right) or left_report != right_report
                or any(left_boot[name] != right_boot[name] for name in boot_fields)
                or subprocess.run(["cmp", "-s", "--", left, right], check=False).returncode):
            raise ValueError("the independent XZ results differ or share a file")
        if args.require_mixed and left_mixed["server"] == right_mixed["server"]:
            raise ValueError("the XZ lanes share a mixed server log")
        if args.verify_filesystem:
            packer = runpy.run_path(str(Path(__file__).with_name("build-rc0-squashfs.py")))
            # The two ext2 digests and both XZ files have already been compared.
            if packer["check_native"](args.archive_one / "rc0-armv5/rootfs.ext2", left) != left_report:
                raise ValueError("the independently verified filesystem differs from the packing reports")
    except (OSError, ValueError) as error:
        parser.exit(1, f"RC0 XZ comparison: {error}\n")
    version = 1 + args.require_persistence + args.require_mixed
    print(f"format=phantowd-rc0-native-xz-comparison-v{version}")
    print(f"squashfs_sha256={left_report['squashfs_sha256']}")
    print(f"squashfs_bytes={left_report['squashfs_bytes']}")
    print(f"ext2_sha256={left_report['ext2_sha256']}")
    print(f"kernel_sha256={left_boot['evaluation_kernel_sha256']}")
    print(f"dtb_sha256={left_boot['dtb_sha256']}")
    print(f"packing_report_sha256={left_boot['packing_report_sha256']}")
    print(f"verified_paths={left_report['verified_paths']}")
    lanes = (("one", left_boot, left_source, left_persistence, left_mixed),
             ("two", right_boot, right_source, right_persistence, right_mixed))
    for lane, boot, source, persistence, mixed in lanes:
        print(f"lane_{lane}_source_sha256={source}")
        print(f"lane_{lane}_serial_sha256={boot['serial_log_sha256']}")
        for phase, digest in persistence.items():
            print(f"lane_{lane}_persistence_{phase}_sha256={digest}")
        for role, digest in mixed.items():
            print(f"lane_{lane}_mixed_{role}_sha256={digest}")
    print("comparison=byte-for-byte\nread_only_qemu_boots=2")
    if args.require_persistence:
        print("management_qemu_boots=6")
    if args.require_mixed:
        print("mixed_qemu_boots=4")
    print("flashable=no\ninstallable=no")


if __name__ == "__main__":
    main()
