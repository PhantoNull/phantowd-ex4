#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

"""Exercise the offline capture command with synthetic page and block data."""

import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


TOOL = Path(__file__).resolve().parents[1] / "verify-ex4-nand-capture.py"
PAGE = 2048
OOB = 64
ERASE = 131072
WINDOW = 3 * ERASE
CHIP = 5 * ERASE


class NANDCapture(unittest.TestCase):
    def invoke(self, path, digest, representation, omitted, extra=(), **overrides):
        geometry = {
            "chip-bytes": CHIP, "offset-bytes": ERASE, "window-bytes": WINDOW,
            "page-bytes": PAGE, "oob-bytes": OOB, "erase-bytes": ERASE,
            "omitted-blocks": omitted,
        }
        geometry.update(overrides)
        command = [sys.executable, "-B", str(TOOL), str(path),
                   "--sha256", digest, "--representation", representation]
        for field, value in geometry.items():
            command.extend(("--" + field, str(value)))
        command.extend(extra)
        return subprocess.run(command, capture_output=True, timeout=5)

    def test_raw_and_packed_byte_layouts_and_integrity(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "capture"
            for name, length, omitted in (
                    ("raw-page-oob", 405504, 0), ("packed-data", 262144, 1)):
                with self.subTest(representation=name):
                    # The expected lengths are independent of the command.
                    sample = bytes(range(256)) * (length // 256)
                    digest = hashlib.sha256(sample).hexdigest()
                    path.write_bytes(sample)
                    result = self.invoke(path, digest, name, omitted)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    report = json.loads(result.stdout)
                    self.assertEqual(report["expected_file_bytes"], length)
                    self.assertEqual(report["sha256"], digest)
                    self.assertTrue(report["verified"])
                    self.assertFalse(report["recovery_qualified"])
                    for data, reason in (
                            (sample[:-1], "capacity"),
                            (sample + b"x", "capacity"),
                            (b"x" + sample[1:], "digest")):
                        path.write_bytes(data)
                        result = self.invoke(path, digest, name, omitted)
                        self.assertEqual(result.returncode, 1, result.stderr)
                        report = json.loads(result.stdout)
                        self.assertEqual(report["reason"], reason)
                        self.assertFalse(report["verified"])

    def test_independent_packed_view_matches_recorded_physical_omissions(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            raw = root / "raw"
            packed = root / "packed"
            pages = [bytes([index]) * PAGE for index in range(WINDOW // PAGE)]
            raw_data = b"".join(page + bytes([255 - index]) * OOB
                                for index, page in enumerate(pages))
            pages_per_block = ERASE // PAGE
            packed_data = b"".join(pages[:pages_per_block] + pages[2 * pages_per_block:])
            raw.write_bytes(raw_data)
            packed.write_bytes(packed_data)
            raw_digest = hashlib.sha256(raw_data).hexdigest()
            packed_digest = hashlib.sha256(packed_data).hexdigest()
            base = ["--packed-projection", str(packed), "--packed-sha256", packed_digest]
            correct = base + ["--skip-block-offset", str(2 * ERASE)]
            result = self.invoke(raw, raw_digest, "raw-page-oob", 0, correct)
            self.assertEqual(result.returncode, 0, result.stderr)
            report = json.loads(result.stdout)
            self.assertEqual(report["packed_projection"], "matched")
            self.assertEqual(report["packed_file_bytes"], 2 * ERASE)
            self.assertEqual(report["packed_sha256"], packed_digest)
            self.assertEqual(report["skipped_blocks"], 1)
            self.assertEqual(report["skipped_blocks_sha256"],
                             hashlib.sha256(f"{2 * ERASE}\n".encode()).hexdigest())
            self.assertFalse(report["recovery_qualified"])

            wrong = base + ["--skip-block-offset", str(ERASE)]
            result = self.invoke(raw, raw_digest, "raw-page-oob", 0, wrong)
            self.assertEqual(result.returncode, 1, result.stderr)
            self.assertEqual(json.loads(result.stdout)["reason"], "packed-projection-mismatch")

            raw.write_bytes(raw_data[:PAGE] + b"!" + raw_data[PAGE + 1:])
            result = self.invoke(raw, raw_digest, "raw-page-oob", 0, correct)
            self.assertEqual(result.returncode, 1, result.stderr)
            self.assertEqual(json.loads(result.stdout)["reason"], "raw-digest")
            raw.write_bytes(raw_data)
            packed.write_bytes(packed_data[:-1])
            result = self.invoke(raw, raw_digest, "raw-page-oob", 0, correct)
            self.assertEqual(result.returncode, 1, result.stderr)
            self.assertEqual(json.loads(result.stdout)["reason"], "packed-capacity")
            packed.write_bytes(packed_data)
            self.assertEqual(raw.read_bytes(), raw_data)
            self.assertEqual(packed.read_bytes(), packed_data)

    def test_invalid_projection_options_before_opening_files(self):
        raw_hash = "a" * 64
        base = ["--packed-projection", "absent", "--packed-sha256", "b" * 64]
        for representation, extra in (
                ("packed-data", base), ("raw-page-oob", base[:2]),
                ("raw-page-oob", ["--skip-block-offset", str(ERASE)]),
                ("raw-page-oob", base + ["--skip-block-offset", str(4 * ERASE)]),
                ("raw-page-oob", base + ["--skip-block-offset", str(ERASE + 1)]),
                ("raw-page-oob", base + ["--skip-block-offset", str(2 * ERASE)] * 2),
                ("raw-page-oob", base + ["--skip-block-offset", str(2 * ERASE),
                                         "--skip-block-offset", str(ERASE)])):
            with self.subTest(representation=representation, extra=extra):
                result = self.invoke("absent", raw_hash, representation, 0, extra)
                self.assertEqual(result.returncode, 2, result.stderr)
                self.assertEqual(result.stdout, b"")

    def test_invalid_geometry_and_omissions_are_refused(self):
        for name, omitted, overrides in (
                ("raw-page-oob", 1, {}),
                ("packed-data", 3, {}),
                ("packed-data", -1, {}),
                ("packed-data", 1, {"offset-bytes": 1}),
                ("packed-data", 1, {"offset-bytes": 3 * ERASE}),
                ("packed-data", 1, {"window-bytes": WINDOW - PAGE}),
                ("packed-data", 1, {"page-bytes": 2049}),
                ("packed-data", 1, {"oob-bytes": 0}),
                ("raw-page-oob", 0, {"oob-bytes": (1 << 63) - 1})):
            with self.subTest(representation=name, omitted=omitted, overrides=overrides):
                result = self.invoke(
                    "absent", "a" * 64, name, omitted, **overrides)
                self.assertEqual(result.returncode, 2, result.stderr)
                self.assertEqual(result.stdout, b"")

    def test_regular_sparse_file_and_special_files(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            path = root / "capture"
            with path.open("wb") as file:
                file.truncate(2 * ERASE)
            digest = hashlib.sha256(bytes(2 * ERASE)).hexdigest()
            result = self.invoke(path, digest, "packed-data", 1)
            self.assertEqual(result.returncode, 0, result.stderr)
            link = root / "link"
            link.symlink_to(path)
            pipe = root / "pipe"
            os.mkfifo(pipe)
            for invalid_input in (link, pipe, root):
                with self.subTest(file=invalid_input.name):
                    result = self.invoke(invalid_input, digest, "packed-data", 1)
                    self.assertEqual(result.returncode, 1, result.stderr)
                    self.assertEqual(json.loads(result.stdout)["reason"],
                                     "input-type")


if __name__ == "__main__":
    unittest.main()
