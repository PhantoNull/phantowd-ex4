#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest


ROOT = Path(__file__).resolve().parents[2]
IMAGE_FILES = (
    "zImage", "versatile-pb.dtb", "rootfs.ext2", "buildroot.config", "linux.config",
    "buildroot-show-info.json", "sbom.cdx.json", "license-manifest.csv",
    "host-license-manifest.csv", "legal-files.sha256",
)


class RootPackingTests(unittest.TestCase):
    def setUp(self):
        scratch = TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.scratch = Path(scratch.name)
        self.checkout = self.scratch / "checkout"
        subprocess.run(["git", "init", "-q", self.checkout], check=True)
        subprocess.run(["git", "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
                        "-c", "core.hooksPath=/dev/null", "commit", "-q", "--allow-empty", "--no-gpg-sign",
                        "-m", "Fixture"], cwd=self.checkout, check=True)
        commit, tree = subprocess.check_output(
            ["git", "show", "-s", "--format=%H%n%T", "HEAD"], cwd=self.checkout, text=True,
        ).splitlines()
        self.identity = f"commit={commit}\ntree={tree}\nrun_id=42\nrun_attempt=1\n"
        self.archive = self.scratch / "archive"
        self.images = self.archive / "rc0-armv5"
        self.images.mkdir(parents=True)
        (self.archive / "source-commit.txt").write_text(f"{commit}\n")
        (self.archive / "source.txt").write_text("format=phantowd-rc0-research-source-v2\n" + self.identity
                                                  + "lane=one\nflashable=no\ninstallable=no\n")
        for name in IMAGE_FILES:
            (self.images / name).write_bytes(name.encode("ascii"))
        fixture = self.scratch / "fixture"
        fixture.mkdir()
        (fixture / "payload").write_bytes(b"checked logical content\x00")
        os.link(fixture / "payload", fixture / "hard-link")
        (fixture / "nested").mkdir()
        (fixture / "nested/link").symlink_to("../payload")
        for path in (*fixture.rglob("*"), fixture):
            os.utime(path, (1700000000, 1700000000), follow_symlinks=False)
        self.ext = self.images / "rootfs.ext2"
        with self.ext.open("wb") as image:
            image.truncate(8 * 1024**2)
        subprocess.run(["mke2fs", "-q", "-F", "-t", "ext2", "-I", "256", "-d", fixture, self.ext],
                       env={**os.environ, "E2FSPROGS_FAKE_TIME": "1700000000"}, check=True)
        self.receipt = self.scratch / "comparison.txt"
        self.record_archive()

    def record_archive(self):
        checksums = subprocess.check_output(["sha256sum", *IMAGE_FILES], cwd=self.images, text=True)
        (self.images / "SHA256SUMS").write_text(checksums)
        self.receipt.write_text("format=phantowd-rc0-reproducibility-v2\n" + self.identity
                                + "lanes=one,two\nflashable=no\ninstallable=no\ncomparison=byte-for-byte\n"
                                + "sha256sums=\n" + checksums)

    def pack(self, output):
        return subprocess.run(
            [sys.executable, "-B", ROOT / "support/build-rc0-squashfs.py", self.checkout, self.archive,
             self.receipt, output, "--run", "42", "--attempt", "1", "--lane", "one", "--codec", "gzip"],
            capture_output=True, check=False,
        )

    def test_round_trip_with_symbolic_and_hard_links(self):
        images = [self.scratch / name for name in ("first.squashfs", "second.squashfs")]
        reports = []
        for image in images:
            result = self.pack(image)
            self.assertEqual(result.returncode, 0, result.stderr)
            reports.append(json.loads(result.stdout))
        self.assertEqual(reports[0], reports[1])
        self.assertEqual(images[0].read_bytes(), images[1].read_bytes())
        self.assertEqual(reports[0]["squashfs_sha256"], hashlib.sha256(images[0].read_bytes()).hexdigest())
        self.assertEqual(reports[0]["verified_paths"], 6)
        self.assertFalse(reports[0]["installable"])

    def test_unsupported_metadata_refuses_without_publishing(self):
        subprocess.run(["debugfs", "-w", "-R", "ea_set /payload user.probe present", self.ext],
                       capture_output=True, check=True)
        self.record_archive()
        image = self.scratch / "refused.squashfs"
        result = self.pack(image)
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn(b"source extended attributes", result.stderr)
        self.assertEqual(result.stdout, b"")
        self.assertFalse(image.exists())
        self.assertEqual(list(self.scratch.glob("phantowd-squashfs-*")), [])


if __name__ == "__main__":
    unittest.main()
