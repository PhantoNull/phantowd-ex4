#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

"""Exercise the host-only EX4 NAND range comparison."""

import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


TOOL = Path(__file__).resolve().parents[1] / "compare-ex4-partition-maps.py"
MAP = b"bootloader 0 131072\nkernel 131072 262144\nroot 524288 524288\n"


class EX4PartitionMaps(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.directory = Path(scratch.name)
        self.boot = self.directory / "bootloader"
        self.kernel = self.directory / "linux"
        self.boot.write_bytes(MAP)
        self.kernel.write_bytes(MAP)

    def invoke(self, chip=1048576, erase=131072, extra=()):
        return subprocess.run(
            [sys.executable, "-B", str(TOOL), self.boot, self.kernel,
             "--chip-bytes", str(chip), "--erase-bytes", str(erase), *extra],
            capture_output=True, timeout=5,
        )

    def report(self, code):
        result = self.invoke()
        self.assertEqual(result.returncode, code, result.stderr)
        report = json.loads(result.stdout)
        self.assertFalse(report["recovery_qualified"])
        return report

    def test_comparison_uses_physical_ranges_against_each_role(self):
        reordered = b"\n".join(reversed(MAP.splitlines())) + b"\n"
        self.kernel.write_bytes(reordered)
        report = self.report(0)
        self.assertTrue(report["maps_agree"])
        self.assertEqual(report["bootloader_sha256"],
                         hashlib.sha256(MAP).hexdigest())
        self.assertEqual(report["linux_sha256"],
                         hashlib.sha256(reordered).hexdigest())
        disagreements = reordered.replace(b"kernel 131072 262144",
                                            b"kernel 262144 262144")
        self.kernel.write_bytes(disagreements.replace(b"root", b"rootfs"))
        report = self.report(1)
        self.assertFalse(report["maps_agree"])
        self.assertEqual(
            report["differing_roles"], ["kernel", "root", "rootfs"])

    def test_incomplete_or_ambiguous_ranges_are_refused(self):
        for data, reason in (
                (b"", "input-size"),
                (b"\n", "invalid-row"),
                (b"kernel +0 131072\n", "invalid-row"),
                (b"kernel 0 0\n", "invalid-row"),
                (b"kernel 0 131072\nkernel 131072 131072\n", "duplicate-role"),
                (b"kernel 1 131072\n", "range-outside-geometry"),
                (b"kernel 0 131071\n", "range-outside-geometry"),
                (b"kernel 1048576 131072\n", "range-outside-geometry"),
                (b"kernel 0 262144\nroot 131072 262144\n",
                 "overlapping-ranges"),
                (b"x" * 16385, "input-size")):
            with self.subTest(reason=reason, data=data[:40]):
                self.kernel.write_bytes(data)
                report = self.report(1)
                self.assertEqual(report["source"], "linux")
                self.assertEqual(report["reason"], reason)
        self.assertEqual(self.invoke(erase=0).returncode, 2)
        self.assertEqual(self.invoke(chip=1048577).returncode, 2)

    def test_pins_distinguish_equivalent_ranges_from_reviewed_map_bytes(self):
        digest = hashlib.sha256(MAP).hexdigest()
        pins = ("--bootloader-map-sha256", digest, "--linux-map-sha256", digest)
        accepted = self.invoke(extra=pins)
        self.assertEqual(accepted.returncode, 0, accepted.stderr)
        self.assertTrue(json.loads(accepted.stdout)["map_digests_verified"])

        self.kernel.write_bytes(b"\n".join(reversed(MAP.splitlines())) + b"\n")
        self.assertTrue(self.report(0)["maps_agree"])
        refused = self.invoke(extra=pins)
        self.assertEqual(refused.returncode, 1, refused.stderr)
        report = json.loads(refused.stdout)
        self.assertFalse(report["maps_agree"])
        self.assertEqual(report["source"], "linux")
        self.assertEqual(report["reason"], "input-digest-mismatch")
        self.assertNotIn("map_digests_verified", report)
        self.assertEqual(self.invoke(extra=pins[:2]).returncode, 2)
        self.assertEqual(self.invoke(extra=(*pins[:-1], digest.upper())).returncode, 2)

    def test_requires_separate_regular_files(self):
        self.kernel.unlink()
        os.link(self.boot, self.kernel)
        self.assertEqual(self.report(1)["reason"], "shared-input")
        self.kernel.unlink()
        self.kernel.symlink_to(self.boot)
        self.assertEqual(self.report(1)["reason"], "input-type")
        self.kernel.unlink()
        os.mkfifo(self.kernel)
        self.assertEqual(self.report(1)["reason"], "input-type")


if __name__ == "__main__":
    unittest.main()
