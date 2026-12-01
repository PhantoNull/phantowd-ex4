#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

import hashlib
from pathlib import Path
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


def sha(data):
    return hashlib.sha256(data).hexdigest()


class StageB3ArtifactTests(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name)
        self.artifact = self.root / "archive"
        self.artifact.mkdir()
        self.tracked = self.root / "tracked"
        self.tracked.write_text("source\n")
        git = ["git", "-c", "user.name=Stage B3 fixture", "-c", "user.email=fixture@example.invalid"]
        for args in (["init", "-q"], ["add", "tracked"], ["commit", "-qm", "fixture", "--no-gpg-sign"]):
            subprocess.run(git + args, cwd=self.root, check=True)
        kernel = b"synthetic kernel bytes"
        dtb = struct.pack(">10I", 0xD00DFEED, 40, 0, 0, 0, 0, 0, 0, 0, 0)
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
        self.payloads = {"zImage": kernel, DTB: dtb, APPENDED: self.appended, WRAPPED: wrapped,
                         "linux.config": b"fixture config\n", "rootfs.cpio": b"fixture bytes",
                         "COMPILE-ONLY.txt": b"fixture notice\n", MANIFEST: manifest.encode("ascii")}
        self.write_archive()

    def write_archive(self):
        for name, data in self.payloads.items():
            (self.artifact / name).write_bytes(data)
        (self.artifact / "SHA256SUMS").write_text("".join(f"{sha(data)}  {name}\n" for name, data in self.payloads.items()))

    def run_check(self, *args, status=0, message=""):
        result = subprocess.run([sys.executable, "-B", str(SCRIPT), str(self.artifact), *args],
                                cwd=self.root, capture_output=True, text=True, check=False)
        self.assertEqual(result.returncode, status, result.stderr)
        self.assertIn(message, result.stderr)

    def test_legacy_and_source_checks(self):
        self.run_check()
        receipt = self.artifact / "source.txt"
        self.assertFalse(receipt.exists())
        self.run_check("--record-source", "1234", "2")
        original = receipt.read_bytes()
        self.run_check("--require-source", "1234", "2")
        self.run_check("--require-source", "1234", "1", status=1, message="receipt differs")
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
