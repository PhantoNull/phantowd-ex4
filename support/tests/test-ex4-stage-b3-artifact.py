#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

import gzip
import hashlib
from pathlib import Path
import stat
import struct
import subprocess
import sys
import tempfile
import unittest
import zlib


SCRIPT = Path(__file__).resolve().parents[1] / "verify-ex4-stage-b3-artifact.py"
DTB = "kirkwood-wd-mycloud-ex4-stage-b3.dtb"
APPENDED = "zImage-with-appended-dtb.compile-only"
WRAPPED = "uImage-stage-b3.compile-only"
MANIFEST = "UIMAGE-RESEARCH-MANIFEST.txt"
OVERLAY = Path("board/wd/ex4/stage-b3/rootfs-overlay")


def sha(data):
    return hashlib.sha256(data).hexdigest()


def newc(entries):
    archive = bytearray()
    for inode, (name, mode, data) in enumerate((*entries, ("TRAILER!!!", 0, b"")), 1):
        stored_name = name.encode("ascii") + b"\0"
        fields = (inode, mode, 0, 0, 1, 0, len(data), 0, 0, 0, 0, len(stored_name), 0)
        archive.extend(b"070701" + "".join(f"{field:08x}" for field in fields).encode("ascii") + stored_name)
        archive.extend(bytes(-len(archive) % 4))
        archive.extend(data)
        archive.extend(bytes(-len(archive) % 4))
    return bytes(archive)


class StageB3ArtifactTests(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name)
        self.artifact = self.root / "archive"
        self.artifact.mkdir()
        self.tracked = self.root / "tracked"
        self.tracked.write_text("source\n")
        self.git = ["git", "-c", "user.name=Stage B3 fixture", "-c", "user.email=fixture@example.invalid"]
        for args in (["init", "-q"], ["add", "tracked"], ["commit", "-qm", "fixture", "--no-gpg-sign"]):
            subprocess.run(self.git + args, cwd=self.root, check=True)
        kernel = b"synthetic kernel bytes"
        dtb = struct.pack(">10I", 0xD00DFEED, 40, 0, 0, 0, 0, 0, 0, 0, 0)
        self.payloads = {"zImage": kernel, DTB: dtb, APPENDED: b"", WRAPPED: b"",
                         "linux.config": b"fixture config\n", "rootfs.cpio": b"fixture bytes",
                         "COMPILE-ONLY.txt": b"fixture notice\n", MANIFEST: b""}
        self.wrap_kernel(kernel)

    def wrap_kernel(self, kernel):
        dtb = self.payloads[DTB]
        self.appended = kernel + dtb
        header = struct.pack(">7I4B32s", 0x27051956, 0, 0, len(self.appended), 0x8000, 0x8000,
                             zlib.crc32(self.appended), 5, 2, 2, 0, b"PhantoWD EX4 Stage B3")
        wrapped = header[:4] + struct.pack(">I", zlib.crc32(header)) + header[8:] + self.appended
        manifest = ("format=legacy-uimage\nstatus=compile-only\nflashable=no\nhardware_validated=no\n"
                    "target=wd-my-cloud-ex4\nstage=b3-dual-link-mac-and-thermal-observation\n"
                    "network_mode=dual-link-and-internal-thermal-observation-only\nstorage_enabled=no\n"
                    f"payload_bytes={len(self.appended)}\npayload_sha256={sha(self.appended)}\n"
                    f"wrapped_bytes={len(wrapped)}\nwrapped_sha256={sha(wrapped)}\ntimestamp_unix=0\n"
                    "load_address=0x00008000\nentry_point=0x00008000\napproved_boot_command=no\n")
        self.payloads.update({"zImage": kernel, APPENDED: self.appended, WRAPPED: wrapped,
                              MANIFEST: manifest.encode("ascii")})
        self.write_archive()

    def runtime_fixture(self):
        entries = [
            ("init", stat.S_IFREG | 0o755, b"#!/bin/sh\nexit 0\n"),
            ("etc/phantowd-release", stat.S_IFREG | 0o644, b"fixture release\n"),
            ("usr/lib/phantowd/stage-b3/mac-policy.sh", stat.S_IFREG | 0o644, b"fixture policy\n"),
        ]
        for name, mode, data in entries:
            path = self.root / OVERLAY / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
            path.chmod(stat.S_IMODE(mode))
        subprocess.run(self.git + ["add", str(OVERLAY)], cwd=self.root, check=True)
        subprocess.run(self.git + ["commit", "-qm", "fixture overlay", "--no-gpg-sign"], cwd=self.root, check=True)
        self.payloads["linux.config"] = (
            b"CONFIG_KERNEL_GZIP=y\nCONFIG_BLK_DEV_INITRD=y\nCONFIG_INITRAMFS_COMPRESSION_GZIP=y\n"
            b'CONFIG_INITRAMFS_SOURCE="${BR_BINARIES_DIR}/rootfs.cpio"\n'
        )
        return entries

    def pack_runtime(self, rootfs, kernel_config=b""):
        self.payloads["rootfs.cpio"] = rootfs
        member = gzip.compress(b"synthetic inflated kernel" + kernel_config + gzip.compress(rootfs, mtime=0), mtime=0)
        header = bytes(36) + struct.pack("<3I", 0x016F2818, 0, 48 + len(member))
        self.wrap_kernel(header + member)

    def write_archive(self):
        for name, data in self.payloads.items():
            (self.artifact / name).write_bytes(data)
        (self.artifact / "SHA256SUMS").write_text("".join(f"{sha(data)}  {name}\n" for name, data in self.payloads.items()))

    def run_check(self, *args, status=0, message=""):
        result = subprocess.run([sys.executable, "-B", str(SCRIPT), str(self.artifact), *args],
                                cwd=self.root, capture_output=True, text=True, check=False)
        self.assertEqual(result.returncode, status, result.stderr)
        self.assertIn(message, result.stderr)
        return result.stdout

    def test_legacy_and_source_checks(self):
        wrapped = self.payloads[WRAPPED]
        measurement = f"Stage B3 wrapper verified bytes={len(wrapped)} sha256={sha(wrapped)}"
        self.assertIn(measurement, self.run_check().splitlines())
        receipt = self.artifact / "source.txt"
        self.assertFalse(receipt.exists())
        self.run_check("--record-source", "1234", "2")
        original = receipt.read_bytes()
        self.run_check("--require-source", "1234", "2")
        self.assertEqual(self.run_check("--require-source", "1234", "1", status=1,
                                        message="receipt differs"), "")
        self.run_check("--record-source", "1234", "2", status=1, message="artifact roster")
        self.tracked.write_text("modified\n")
        self.run_check("--require-source", "1234", "2", status=1, message="tracked changes")
        self.assertEqual(receipt.read_bytes(), original)

    def test_rehashed_bad_header_is_refused(self):
        wrapper = bytearray(self.payloads[WRAPPED])
        wrapper[7] ^= 1
        self.payloads[MANIFEST] = self.payloads[MANIFEST].replace(sha(self.payloads[WRAPPED]).encode(), sha(wrapper).encode())
        self.payloads[WRAPPED] = wrapper
        self.write_archive()
        self.run_check(status=1, message="wrapper checksum failed")

    def test_rehashed_detached_dtb_is_refused(self):
        self.payloads[DTB] = self.payloads[DTB] + b"bytes outside the declared FDT"
        self.write_archive()
        self.run_check(status=1, message="complete device tree")

    def test_initramfs_matches_the_exact_checkout_and_embedded_kernel_member(self):
        entries = self.runtime_fixture()
        self.pack_runtime(newc(entries))
        self.run_check("--verify-initramfs", "--record-source", "1234", "1")
        self.run_check("--verify-initramfs", "--require-source", "1234", "1")
        (self.artifact / "source.txt").unlink()
        self.payloads["rootfs.cpio"] = newc([*entries, ("additional", stat.S_IFREG | 0o644, b"changed")])
        self.write_archive()
        self.run_check("--verify-initramfs", status=1, message="embedded Stage B3 initramfs differs")

    def test_kernel_config_must_match_the_compiled_image(self):
        rootfs = newc(self.runtime_fixture())
        self.payloads["linux.config"] += b"CONFIG_IKCONFIG=y\n# CONFIG_IKCONFIG_PROC is not set\n"
        compressed = gzip.compress(self.payloads["linux.config"], mtime=0)
        encoded = b"IKCFG_ST" + compressed + b"IKCFG_ED"
        flags = ("--verify-initramfs", "--verify-kernel-config")
        self.pack_runtime(rootfs, encoded)
        self.run_check(*flags)

        self.payloads["linux.config"] += b"# Replaced after building the kernel\n"
        self.write_archive()
        self.run_check(*flags, status=1, message="configuration differs from linux.config")
        self.payloads["linux.config"] = gzip.decompress(compressed)

        self.pack_runtime(rootfs, encoded * 2)
        self.run_check(*flags, status=1, message="expected one embedded")
        self.pack_runtime(rootfs, b"IKCFG_ST" + compressed + b"extra" + b"IKCFG_ED")
        self.run_check(*flags, status=1, message="configuration differs from linux.config")
        self.pack_runtime(rootfs)
        self.run_check(*flags, status=1, message="expected one embedded")
        self.run_check("--verify-initramfs")

    def test_rehashed_repacked_or_duplicate_init_is_refused(self):
        entries = self.runtime_fixture()
        self.pack_runtime(newc([("init", stat.S_IFREG | 0o755, b"changed\n"), *entries[1:]]))
        self.run_check("--verify-initramfs", status=1, message="differs from tracked overlay: init")
        self.pack_runtime(newc([*entries, entries[0]]))
        self.run_check("--verify-initramfs", status=1, message="duplicate Stage B3 newc entry")

    def test_unexpected_and_symlinked_payloads_refused(self):
        extra = self.artifact / "extra"
        extra.touch()
        self.run_check(status=1, message="artifact roster")
        extra.unlink()
        config = self.artifact / "linux.config"
        config.unlink()
        config.symlink_to(self.tracked)
        self.run_check(status=1, message="expected regular linux.config")


if __name__ == "__main__":
    unittest.main()
