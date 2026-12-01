# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

import copy
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

CHECKER = Path(__file__).resolve().parents[1] / "verify-rc0-release-preview.py"


class ReleasePreviewTests(unittest.TestCase):
    def setUp(self):
        scope = tempfile.TemporaryDirectory()
        self.addCleanup(scope.cleanup)
        root = Path(scope.name)
        self.preview = root / "preview.json"
        self.candidate, candidate = self.make_release(root, "candidate", "a", "v0.2.0")
        self.fallback, fallback = self.make_release(root, "fallback", "b", "v0.1.0")
        candidate["upgrade_prerequisite"] = {
            "evaluated": True, "strictly_newer": True,
            "current_version": "v0.1.0", "release_version": "v0.2.0",
        }
        self.plan = {
            "format": "phantowd-installation-preview", "schema_version": 1,
            "mode": "verify-only", "status": "refused", "staging_verified": True,
            "installation_authorized": False, "write_operations": [],
            "verification": candidate,
            "fallback": {"expected_manifest_sha256": fallback["manifest_sha256"], "verification": fallback},
        }

    def make_release(self, directory, role, seed, version):
        # The archive wrapper checks the full receipt. This fixture varies
        # only the source and receipt digest compared to the preview.
        commit = seed * 40
        receipt = directory / role
        receipt.write_bytes(f"format=fixture\ncommit={commit}\n".encode("ascii"))
        report = dict.fromkeys((
            "valid", "signature_valid", "target_matched", "channel_matched",
            "artifacts_checked", "artifacts_valid",
        ), True)
        report.update(
            installation_authorized=False, hardware_qualified=False,
            model_id="phantowd-ex4-research", requested_hardware_revision="qemu-armv5-only",
            channel="nightly", release_version=version, source_commit=commit,
            expected_source_commit=commit, source_commit_status="matched",
            artifact_checksums_status="matched", manifest_sha256=seed * 64,
            expected_rc0_comparison_sha256=hashlib.sha256(receipt.read_bytes()).hexdigest(),
        )
        return receipt, report

    def check_preview(self, payload, expected, receipts=None):
        self.preview.write_bytes(payload)
        if receipts is None:
            receipts = (self.candidate, self.fallback)
        result = subprocess.run(
            [sys.executable, "-B", str(CHECKER), str(self.preview), *map(str, receipts)],
            capture_output=True, check=False,
        )
        self.assertEqual(result.returncode, expected, result.stderr)
        self.assertEqual(result.stdout, b"")

    def test_exact_paired_receipts_required(self):
        payload = json.dumps(self.plan).encode()
        self.check_preview(payload, 0)
        self.check_preview(payload, 1, (self.fallback, self.candidate))
        self.fallback.write_bytes(self.fallback.read_bytes() + b"\n")
        self.check_preview(payload, 1)

    def test_refused_or_ambiguous_evidence(self):
        for path, replacement in (
            (("staging_verified",), False),
            (("staging_verified",), 1),
            (("installation_authorized",), True),
            (("fallback", "expected_manifest_sha256"), "c" * 64),
            (("fallback", "verification", "artifacts_checked"), False),
            (("verification", "expected_source_commit"), "b" * 40),
            (("verification", "upgrade_prerequisite", "current_version"), "v0.0.9"),
        ):
            with self.subTest(path=path, replacement=replacement):
                altered = copy.deepcopy(self.plan)
                target = altered
                for key in path[:-1]:
                    target = target[key]
                target[path[-1]] = replacement
                self.check_preview(json.dumps(altered).encode(), 1)
        payload = json.dumps(self.plan).encode()
        self.check_preview(b'{"staging_verified": false,' + payload[1:], 1)
        self.check_preview(payload + b" " * 65536, 1)


if __name__ == "__main__":
    unittest.main()
