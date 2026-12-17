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


def check_inventory(directory, require_persistence, require_mixed, with_image=True):
    expected_files = FILES.copy()
    if not with_image:
        expected_files.remove("rootfs.squashfs")
    if require_persistence:
        expected_files |= {f"persistence.{phase}.log" for phase in PERSISTENCE_PHASES}
    if require_mixed:
        expected_files |= {f"network.mixed-{role}.log" for role in MIXED_ROLES}
    if (directory.is_symlink() or not directory.is_dir()
            or {entry.name for entry in directory.iterdir()} != expected_files):
        raise ValueError("the native XZ artifact inventory differs")


def check_boot(directory, boot_checks, packing_sha256, squashfs_sha256, kernel_sha256, dtb_sha256):
    serial = read(directory / "serial.log", boot_checks["MAX_LOG_BYTES"])
    if not all(marker in serial for marker in boot_checks["REQUIRED"]) or any(
            marker in serial for marker in boot_checks["FAILED"]):
        raise ValueError("the XZ serial log lacks a clean read-only RC0 boot")
    boot = json.loads(read(directory / "boot.json"))
    expected_boot = {
        "format": "phantowd-rc0-compressed-boot-v1", "scope": "qemu-armv5", "codec": "xz",
        "squashfs_sha256": squashfs_sha256, "packing_report_sha256": packing_sha256,
        "evaluation_kernel_sha256": kernel_sha256, "dtb_sha256": dtb_sha256,
        "serial_log_sha256": hashlib.sha256(serial).hexdigest(),
        "root_read_only": True, "login_reached": True, "management_waiting_for_state": True,
        "flashable": False, "installable": False,
    }
    if boot != expected_boot or any(boot[name] is not expected_boot[name] for name in (
            "root_read_only", "login_reached", "management_waiting_for_state", "flashable", "installable")):
        raise ValueError("the XZ boot report differs from the verified inputs or serial log")
    return expected_boot


def check_packing(data, ext2_sha256, squashfs_sha256, squashfs_bytes):
    packing = json.loads(data)
    if not isinstance(packing, dict):
        raise ValueError("a native XZ packing report is required")
    expected = {
        "format": "phantowd-rc0-squashfs-evaluation-v1", "producer": "buildroot",
        "ext2_sha256": ext2_sha256, "ext2_bytes": packing.get("ext2_bytes"),
        "squashfs_sha256": squashfs_sha256, "squashfs_bytes": squashfs_bytes,
        "codec": "xz", "block_bytes": 131072, "verified_paths": packing.get("verified_paths"),
        "flashable": False, "installable": False,
    }
    if (packing != expected
            or any(type(packing[name]) is not int or packing[name] < 1
                   for name in ("ext2_bytes", "squashfs_bytes", "verified_paths", "block_bytes"))
            or packing["flashable"] is not False or packing["installable"] is not False):
        raise ValueError("the native XZ packing report differs from the verified inputs")
    return expected


def check_lane(archive, directory, boot_checks, require_persistence, mixed_checks):
    check_inventory(directory, require_persistence, mixed_checks is not None)
    source = read(directory / "source.txt")
    if source != read(archive / "source.txt"):
        raise ValueError("the XZ source differs from its verified RC0 archive")
    images = archive / "rc0-armv5"
    ext = regular(images / "rootfs.ext2")
    root = regular(directory / "rootfs.squashfs")
    packing_bytes = read(directory / "packing.json")
    packing = check_packing(packing_bytes, digest(ext), digest(root), root.stat().st_size)
    if packing["ext2_bytes"] != ext.stat().st_size:
        raise ValueError("the native XZ packing report differs from the verified inputs")
    boot_checks["check_superblock"](root, packing)
    boot = check_boot(directory, boot_checks, hashlib.sha256(packing_bytes).hexdigest(),
                      packing["squashfs_sha256"], digest(images / "zImage"), digest(images / "versatile-pb.dtb"))
    persistence = check_persistence(directory, boot_checks) if require_persistence else {}
    mixed = check_mixed(directory, boot_checks, mixed_checks) if mixed_checks is not None else {}
    return root, packing, boot, hashlib.sha256(source).hexdigest(), persistence, mixed


def verify_retained_evidence(arguments):
    parser = argparse.ArgumentParser(description="Recheck the retained XZ reports and guest logs against an approved comparison.")
    for name in ("rc0_receipt", "xz_comparison", "evidence_one", "evidence_two"):
        parser.add_argument(name, type=Path)
    parser.add_argument("approved_xz_sha256")
    args = parser.parse_args(arguments)
    try:
        comparison = read(args.xz_comparison)
        if hashlib.sha256(comparison).hexdigest() != args.approved_xz_sha256:
            raise ValueError("the XZ comparison differs from its approved digest")
        verifier = runpy.run_path(str(Path(__file__).with_name("verify-rc0-release-preview.py")))
        base = read(args.rc0_receipt)
        _, embedded = verifier["split_native_release"](base)
        if embedded and embedded != comparison:
            raise ValueError("the XZ comparison differs from the native release receipt")
        image, *_ = verifier["parse_receipt"](base)
        fields = verifier["native_comparison_fields"](comparison, image, verifier["IMAGE_HEADER"].match(image))
        comparison_version = fields[b"format"]
        require_persistence = comparison_version != b"phantowd-rc0-native-xz-comparison-v1"
        require_mixed = comparison_version == b"phantowd-rc0-native-xz-comparison-v3"
        boot_checks = runpy.run_path(str(Path(__file__).with_name("qemu-rc0-compressed-boot.py")))
        mixed_checks = runpy.run_path(str(Path(__file__).with_name("qemu-rc0-pair.py"))) if require_mixed else None
        for lane, directory in (("one", args.evidence_one), ("two", args.evidence_two)):
            check_inventory(directory, require_persistence, require_mixed, with_image=False)
            packing_bytes = read(directory / "packing.json")
            packing_sha256 = hashlib.sha256(packing_bytes).hexdigest()
            if packing_sha256.encode() != fields[b"packing_report_sha256"]:
                raise ValueError(f"lane {lane} packing report differs from the approved comparison")
            packing = check_packing(packing_bytes, fields[b"ext2_sha256"].decode(),
                                    fields[b"squashfs_sha256"].decode(), int(fields[b"squashfs_bytes"]))
            if packing["verified_paths"] != int(fields[b"verified_paths"]):
                raise ValueError(f"lane {lane} packing path count differs from the approved comparison")
            boot = check_boot(directory, boot_checks, packing_sha256, fields[b"squashfs_sha256"].decode(),
                              fields[b"kernel_sha256"].decode(), fields[b"dtb_sha256"].decode())
            checks = {"source": hashlib.sha256(read(directory / "source.txt")).hexdigest(),
                      "serial": boot["serial_log_sha256"]}
            if require_persistence:
                checks.update({f"persistence_{phase}": sha256
                               for phase, sha256 in check_persistence(directory, boot_checks).items()})
            if require_mixed:
                checks.update({f"mixed_{role}": sha256
                               for role, sha256 in check_mixed(directory, boot_checks, mixed_checks).items()})
            if any(sha256.encode() != fields[f"lane_{lane}_{name}_sha256".encode()] for name, sha256 in checks.items()):
                raise ValueError(f"lane {lane} source record or guest logs differ from the approved comparison")
    except (OSError, ValueError, KeyError, TypeError, RecursionError, subprocess.SubprocessError) as error:
        parser.exit(1, f"RC0 XZ retained evidence: {error}\n")
    print("format=phantowd-rc0-native-xz-retained-evidence-v1")
    print(f"xz_comparison_sha256={args.approved_xz_sha256}")
    print("lanes=one,two reports_and_guest_logs=verified image_bytes=recheck-required scope=qemu-armv5")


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
        left_logs = {"serial": left_boot["serial_log_sha256"], **left_persistence, **left_mixed}
        right_logs = {"serial": right_boot["serial_log_sha256"], **right_persistence, **right_mixed}
        for log, sha256 in left_logs.items():
            if sha256 == right_logs[log]:
                raise ValueError(f"the native XZ comparison shares a guest log between lanes ({log})")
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
    if sys.argv[1:2] == ["--verify-retained-evidence"]:
        verify_retained_evidence(sys.argv[2:])
    else:
        main()
