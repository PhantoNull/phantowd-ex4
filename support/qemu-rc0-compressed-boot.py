#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors
"""Check normal RC0 startup using a verified SquashFS evaluation image."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import time


REQUIRED = (
    b"VFS: Mounted root (squashfs filesystem) readonly",
    b"PhantoWD RC0 research image",
    b"PhantoWD management waiting for admitted boot state",
    b"phantowd-rc0 login:",
)
FAILED = (b"Kernel panic", b"PHANTOWD_QEMU_ERROR", b"PHANTOWD_API_READY")
MAX_LOG_BYTES = 2 * 1024**2
BOOT_SECONDS = 120
SQUASHFS_SUPERBLOCK_BYTES = 96
CODEC_IDS = {"gzip": 1, "xz": 4, "zstd": 6}


def sha256(path):
    with path.open("rb") as source:
        return hashlib.file_digest(source, "sha256").hexdigest()


def check_superblock(image, report):
    with image.open("rb") as source:
        header = source.read(SQUASHFS_SUPERBLOCK_BYTES)
    # SquashFS stores its version, compression and extent in little-endian order.
    if len(header) != SQUASHFS_SUPERBLOCK_BYTES or header[:4] != b"hsqs" or header[28:32] != b"\x04\x00\x00\x00":
        raise ValueError("the compressed image must have a SquashFS 4.0 superblock")
    block_size = int.from_bytes(header[12:16], "little")
    compression = int.from_bytes(header[20:22], "little")
    bytes_used = int.from_bytes(header[40:48], "little")
    if (compression != CODEC_IDS[report["codec"]] or block_size != report.get("block_bytes")
            or not SQUASHFS_SUPERBLOCK_BYTES < bytes_used <= report["squashfs_bytes"]):
        raise ValueError("the SquashFS superblock differs from the packing report")


def check_inputs(args):
    for path in (args.pack_report, args.image, args.kernel, args.dtb):
        if path.is_symlink() or not path.is_file() or path.stat().st_size == 0:
            raise ValueError(f"expected a nonempty regular file for {path.name}")
    with args.pack_report.open("rb") as source:
        data = source.read(8193)
    if len(data) > 8192:
        raise ValueError("the packing report is too large")
    report = json.loads(data)
    if (not isinstance(report, dict) or report.get("format") != "phantowd-rc0-squashfs-evaluation-v1"
            or report.get("flashable") is not False or report.get("installable") is not False
            or not isinstance(report.get("codec"), str) or report["codec"] not in CODEC_IDS
            or report.get("squashfs_bytes") != args.image.stat().st_size):
        raise ValueError("a matching SquashFS evaluation report is required")
    hashes = {name: sha256(getattr(args, name)) for name in ("image", "kernel", "dtb")}
    if report.get("squashfs_sha256") != hashes["image"]:
        raise ValueError("the compressed image differs from the packing report")
    check_superblock(args.image, report)
    return report["codec"], hashlib.sha256(data).hexdigest(), hashes


def wait_for_login(process, log):
    deadline = time.monotonic() + BOOT_SECONDS
    while time.monotonic() < deadline:
        running = process.poll() is None
        with log.open("rb") as reader:
            text = reader.read(MAX_LOG_BYTES + 1)
        if len(text) > MAX_LOG_BYTES:
            raise ValueError("QEMU serial output exceeded the boot limit")
        if any(marker in text for marker in FAILED):
            raise ValueError("the guest reported a boot failure or an unexpected service")
        if all(marker in text for marker in REQUIRED):
            return
        if not running:
            raise ValueError("QEMU exited before the read-only RC0 login")
        time.sleep(0.1)
    raise ValueError("the guest did not reach the read-only RC0 login before the deadline")


def run_guest(args):
    codec, pack_digest, hashes = check_inputs(args)
    block_device = json.dumps({
        "driver": "raw", "node-name": "rootdisk", "read-only": True,
        "file": {"driver": "file", "filename": str(args.image.resolve()), "read-only": True},
    })
    command = [
        os.environ.get("QEMU_SYSTEM_ARM", "qemu-system-arm"), "-M", "versatilepb", "-cpu", "arm926", "-m", "256M",
        "-kernel", str(args.kernel.resolve()), "-dtb", str(args.dtb.resolve()), "-blockdev", block_device,
        "-device", "lsi53c895a,id=scsi0", "-device", "scsi-hd,bus=scsi0.0,drive=rootdisk",
        "-append", "rootwait root=/dev/sda rootfstype=squashfs ro console=ttyAMA0,115200",
        "-display", "none", "-serial", "stdio", "-monitor", "none", "-nic", "none", "-no-reboot",
    ]
    with args.log.open("xb") as output:
        process = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=output, stderr=subprocess.STDOUT)
        try:
            wait_for_login(process, args.log)
        finally:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()
    for name, digest in hashes.items():
        if sha256(getattr(args, name)) != digest:
            raise ValueError(f"the {name} changed during QEMU startup")
    return {
        "format": "phantowd-rc0-compressed-boot-v1", "scope": "qemu-armv5", "codec": codec,
        "packing_report_sha256": pack_digest, "squashfs_sha256": hashes["image"],
        "evaluation_kernel_sha256": hashes["kernel"], "dtb_sha256": hashes["dtb"],
        "serial_log_sha256": sha256(args.log), "root_read_only": True,
        "login_reached": True, "management_waiting_for_state": True, "flashable": False, "installable": False,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("pack_report", "image", "kernel", "dtb", "log"):
        parser.add_argument(name, type=Path)
    try:
        report = run_guest(parser.parse_args())
    except (OSError, ValueError) as error:
        print(f"RC0 compressed boot: {error}", file=sys.stderr)
        return 1
    print(json.dumps(report, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
