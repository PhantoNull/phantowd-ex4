#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

"""Verify Stage B3 compile-only packaging and its optional checkout receipt."""

import argparse
import hashlib
from itertools import islice
from pathlib import Path
import re
import stat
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
ARM_ZIMAGE = struct.Struct("<3I")
MAX_KERNEL_BYTES = 32 * 1024 * 1024
MAX_INITRAMFS_BYTES = 8 * 1024 * 1024
MAX_KERNEL_CONFIG_BYTES = 256 * 1024
MAX_GZIP_MARKERS = 128
OVERLAY = "board/wd/ex4/stage-b3/rootfs-overlay"
OVERLAY_FILES = {
    b"init": 0o755,
    b"etc/phantowd-release": 0o644,
    b"usr/lib/phantowd/stage-b3/mac-policy.sh": 0o644,
}
CPIO_HEADER = re.compile(rb"070701" + rb"([0-9a-fA-F]{8})" * 13)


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


def gzip_members(data, limit):
    source = memoryview(data)
    markers = member_end = 0
    for magic in re.finditer(rb"\x1f\x8b\x08", data):
        if magic.start() < member_end:
            continue
        markers += 1
        if markers > MAX_GZIP_MARKERS:
            raise ValueError("too many gzip markers in the Stage B3 image")
        decoder = zlib.decompressobj(31)
        try:
            plain = decoder.decompress(source[magic.start():], limit + 1)
        except zlib.error:
            continue
        if len(plain) > limit:
            raise ValueError("Stage B3 gzip member exceeds its expanded size bound")
        if decoder.eof:
            member_end = len(data) - len(decoder.unused_data)
            yield plain


def align_cpio(offset):
    return (offset + 3) & ~3


def cpio_files(archive):
    position = 0
    entries = {}
    while position < len(archive):
        header = CPIO_HEADER.fullmatch(archive[position:position + 110])
        if header is None:
            raise ValueError("invalid Stage B3 newc header")
        _, mode, uid, gid, links, _, size, _, _, _, _, name_size, check = (
            int(field, 16) for field in header.groups()
        )
        name_start = position + 110
        name_end = name_start + name_size
        data_start = align_cpio(name_end)
        data_end = data_start + size
        position = align_cpio(data_end)
        name = archive[name_start:name_end]
        if not name or name[-1:] != b"\0" or b"\0" in name[:-1] or position > len(archive) or check != 0:
            raise ValueError("invalid Stage B3 newc name or size")
        name = name[:-1]
        if name == b"TRAILER!!!":
            if size or archive[position:].strip(b"\0"):
                raise ValueError("unexpected data after Stage B3 newc trailer")
            return entries
        if name != b"." and any(part in (b"", b".", b"..") for part in name.split(b"/")):
            raise ValueError("noncanonical Stage B3 newc pathname")
        if name in entries:
            raise ValueError("duplicate Stage B3 newc entry")
        entries[name] = (mode, uid, gid, links, archive[data_start:data_end])
    raise ValueError("missing Stage B3 newc trailer")


def audit_kernel_config(image, config):
    start, end = b"IKCFG_ST", b"IKCFG_ED"
    if image.count(start) != 1 or image.count(end) != 1:
        raise ValueError("expected one embedded Stage B3 kernel configuration")
    offset = image.index(start) + len(start)
    finish = image.index(end)
    if finish <= offset:
        raise ValueError("invalid embedded Stage B3 kernel configuration bounds")
    decoder = zlib.decompressobj(31)
    try:
        embedded = decoder.decompress(memoryview(image)[offset:finish], MAX_KERNEL_CONFIG_BYTES + 1)
    except zlib.error as error:
        raise ValueError("invalid embedded Stage B3 kernel configuration gzip member") from error
    if not decoder.eof or decoder.unused_data or embedded != config:
        raise ValueError("embedded Stage B3 kernel configuration differs from linux.config")


def audit_initramfs(directory, package_hashes, verify_kernel_config=False):
    def checked_bytes(name, bound):
        data = read_bounded(directory / name, bound)
        if hashlib.sha256(data).hexdigest() != package_hashes[name]:
            raise ValueError(f"{name} changed after the Stage B3 package check")
        return data

    kernel = checked_bytes("zImage", MAX_IMAGE)
    if len(kernel) < 48 or ARM_ZIMAGE.unpack_from(kernel, 36) != (0x016F2818, 0, len(kernel)):
        raise ValueError("unexpected ARM zImage bounds")
    config = checked_bytes("linux.config", MAX_KERNEL_CONFIG_BYTES)
    config_lines = config.splitlines()
    required = (b"CONFIG_KERNEL_GZIP=y", b"CONFIG_BLK_DEV_INITRD=y",
                b"CONFIG_INITRAMFS_COMPRESSION_GZIP=y",
                b'CONFIG_INITRAMFS_SOURCE="${BR_BINARIES_DIR}/rootfs.cpio"')
    if any(config_lines.count(line) != 1 for line in required):
        raise ValueError("Stage B3 kernel configuration differs from the gzip initramfs profile")
    if verify_kernel_config and config_lines.count(b"CONFIG_IKCONFIG=y") != 1:
        raise ValueError("Stage B3 kernel configuration must enable CONFIG_IKCONFIG")
    rootfs = checked_bytes("rootfs.cpio", MAX_INITRAMFS_BYTES)
    images = list(islice(gzip_members(kernel, MAX_KERNEL_BYTES), 2))
    if len(images) != 1:
        raise ValueError("expected one gzipped ARM kernel image")
    if verify_kernel_config:
        audit_kernel_config(images[0], config)
    archives = (member for member in gzip_members(images[0], MAX_INITRAMFS_BYTES) if member.startswith(b"070701"))
    embedded = list(islice(archives, 2))
    if len(embedded) != 1 or embedded[0] != rootfs:
        raise ValueError("embedded Stage B3 initramfs differs from the exported root filesystem")

    entries = cpio_files(rootfs)
    for path, permissions in OVERLAY_FILES.items():
        tracked = subprocess.check_output(
            ["git", "--no-replace-objects", "show", f"HEAD:{OVERLAY}/{path.decode('ascii')}"],
            stderr=subprocess.DEVNULL,
        )
        if entries.get(path) != (stat.S_IFREG | permissions, 0, 0, 1, tracked):
            raise ValueError(f"Stage B3 initramfs differs from tracked overlay: {path.decode('ascii')}")
    return hashlib.sha256(rootfs).hexdigest()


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
    return hashlib.sha256(checksums).hexdigest(), hashes, len(wrapped)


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
    parser.add_argument("--verify-initramfs", action="store_true",
                        help="match the kernel's embedded root filesystem and tracked overlay from the exact checkout")
    parser.add_argument("--verify-kernel-config", action="store_true",
                        help="also match the embedded kernel configuration to linux.config")
    args = parser.parse_args()
    if args.verify_kernel_config and not args.verify_initramfs:
        parser.error("--verify-kernel-config requires --verify-initramfs")
    try:
        inventory, package_hashes, wrapped_bytes = audit_package(
            args.artifact, has_source=args.require_source is not None)
        initramfs = (audit_initramfs(args.artifact, package_hashes, args.verify_kernel_config)
                     if args.verify_initramfs else None)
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
    print(f"Stage B3 wrapper verified bytes={wrapped_bytes} sha256={package_hashes[WRAPPED]}")
    if initramfs is not None:
        print(f"Stage B3 initramfs verified sha256={initramfs} overlay_files={len(OVERLAY_FILES)}")
    if args.verify_kernel_config:
        print(f"Stage B3 embedded kernel configuration verified sha256={package_hashes['linux.config']}")


if __name__ == "__main__":
    main()
