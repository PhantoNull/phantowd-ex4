#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors
"""Declarative regression guards for the two release workflow entry points."""
from fnmatch import fnmatchcase
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[2]

class RoutingTests(unittest.TestCase):
    def test_weekly_repro_and_build_input_pushes(self):
        text = (ROOT / '.github/workflows/reproducibility.yml').read_text()
        self.assertIn("cron: '17 3 * * 1'", text)
        push = text.split('  push:\n', 1)[1].split('  workflow_dispatch:', 1)[0]
        self.assertIn('branches: [develop]', push)
        paths = re.findall(r"^      - '([^']+)'$", push, re.M)
        for path in (
            '.github/workflows/reproducibility.yml', 'versions.env', 'configs/**',
            'package/**', 'support/docker/**', 'support/container/build-qemu*',
            'external.*', 'support/qemu-smoke.sh', 'support/qemu-state-reboot.sh',
            'support/qemu-md-v10-fixture.sh',
        ):
            self.assertIn(path, paths)
        for path in ('support/verify-hosted-rc0-run.py', 'support/verify-rc0-run.sh'):
            self.assertFalse(any(fnmatchcase(path, pattern) for pattern in paths if not pattern.startswith('!')), path)
        self.assertIn('  workflow_dispatch:', text)
        self.assertIn('timeout-minutes: 150', text)
        self.assertIn('PHANTOWD_REPRO_COMPARE_FAILED', text)

    def test_rc0_pr_and_develop_builds_share_the_firmware_input_paths(self):
        text = (ROOT / ".github/workflows/rc0-reproducibility.yml").read_text()
        _, events = text.split("\non:\n", 1)
        push, pull = events.split("  pull_request:\n", 1)
        pull, _ = pull.split("  workflow_dispatch:\n", 1)
        self.assertIn("    branches: [develop]\n", push)
        self.assertIn("    paths: *rc0_build_paths\n", pull)
        paths = push.split("    paths: &rc0_build_paths\n", 1)[1]
        entries = re.findall(r"^      - '([^']+)'$", paths, re.M)
        self.assertEqual(len(entries), len(set(entries)))
        self.assertEqual([path for path in entries if path.startswith("!")], ["!**/*.md"])
        self.assertEqual(entries[-1], "!**/*.md")
        for path in (
            ".github/workflows/rc0-reproducibility.yml", "versions.env", "Config.in", "external.*", "LICENSE",
            "configs/phantowd_rc0_armv5_defconfig", "board/rc0/**", "board/qemu/armv5/linux-qemu-rng.fragment",
            "package/phantowd-api/**", "package/phantowd-code-hash/**",
            "src/phantowd-api/**", "src/phantowd-code-hash/**", "support/buildroot-patches/**",
            "support/container/**", "support/docker/**", "support/qemu-rc0-pair.py", "support/qemu-rc0-*.sh",
            "support/tests/test-revisionstore-media-qemu.sh", "support/tests/revisionstore-media-init.sh",
            "support/tests/verify-revisionstore-media-log.awk", "support/tests/test-revisionstore-media-log.sh",
            "support/rc0-reproducibility-receipt.sh", "support/tests/test-qemu-build-feedback.py",
        ):
            self.assertIn(path, entries)
        for path in (
            "support/verify-hosted-rc0-run.py", "support/verify-rc0-run.sh", "support/tests/test-qemu-artifact-evidence.py",
        ):
            self.assertNotIn(path, entries)

    def test_rc0_comparison_carries_lane_identity_in_both_paths(self):
        text = (ROOT / ".github/workflows/rc0-reproducibility.yml").read_text()
        build, compare = text.split("  compare-compiled:\n", 1)
        self.assertIn("instance: [one, two]", build)
        self.assertIn("RC0_LANE: ${{ matrix.instance }}", build)
        self.assertIn("--lane-source", build)
        self.assertIn('"$GITHUB_RUN_ID" "$GITHUB_RUN_ATTEMPT" "$RC0_LANE" > "$reports/source.txt"', build)
        self.assertIn('cp "$reports/source.txt" "$comparison/source.txt"', build)
        self.assertIn("${{ runner.temp }}/phantowd-rc0/source.txt", build)
        self.assertIn('phantowd-rc0-logs-${{ github.run_attempt }}-*', compare)
        self.assertIn('phantowd-rc0-images-${{ github.run_attempt }}-one', compare)
        self.assertIn('phantowd-rc0-images-${{ github.run_attempt }}-two', compare)
        self.assertIn('--compiled "$logs-one" "$logs-two"', compare)
        self.assertIn('"$RUNNER_TEMP/rc0-one" "$RUNNER_TEMP/rc0-two"', compare)

    def test_rc0_recovery_archive_checks_match_the_collected_evidence(self):
        workflow = (ROOT / ".github/workflows/rc0-reproducibility.yml").read_text()
        build, compare = workflow.split("  compare-compiled:\n", 1)
        self.assertIn("--files state-block-save)", build)
        self.assertIn('"$GITHUB_RUN_ATTEMPT" "$lane" state-block-save', compare)
        self.assertIn("--verify-nas-restore-repeated-unpublished ", compare)
        replay = (ROOT / "support/verify-rc0-run.sh").read_text()
        self.assertIn("--files state-block-save)", replay)
        self.assertIn("--files stopped-nas-review)", replay)
        self.assertIn("--files state-inode-save)", replay)
        self.assertIn("--files stopped-network-review)", replay)
        self.assertIn("--files file-services-staged-chap)", replay)
        self.assertIn("--files file-services-read-only-save)", replay)
        self.assertIn("--files read-only-save)", replay)
        self.assertIn("--verify-nas-restore-repeated-unpublished ", replay)

    def test_samba_rotation_evidence_is_required_in_both_current_replays(self):
        workflow = (ROOT / ".github/workflows/rc0-reproducibility.yml").read_text()
        build, compare = workflow.split("  compare-compiled:\n", 1)
        self.assertIn("name: phantowd-rc0-smb-${{ github.run_attempt }}-${{ matrix.instance }}", build)
        self.assertIn("pattern: phantowd-rc0-smb-${{ github.run_attempt }}-*", compare)
        self.assertIn("--verify-smb-with-read-only ", compare)
        self.assertLess(compare.index("--verify-smb-with-read-only "), compare.index("Keep the successful comparison receipt"))
        replay = (ROOT / "support/verify-rc0-run.sh").read_text()
        self.assertIn("*'--verify-smb '*)", replay)
        self.assertIn("smb:smb ;;", replay)
        self.assertIn("smb-with-read-only:smb ;;", replay)

    def test_mixed_samba_disable_evidence_is_required_in_both_current_replays(self):
        workflow = (ROOT / ".github/workflows/rc0-reproducibility.yml").read_text()
        build, compare = workflow.split("  compare-compiled:\n", 1)
        self.assertIn("name: phantowd-rc0-mixed-samba-disable-${{ github.run_attempt }}-${{ matrix.instance }}", build)
        self.assertIn("pattern: phantowd-rc0-mixed-samba-disable-${{ github.run_attempt }}-*", compare)
        self.assertLess(compare.index("--verify-mixed-samba-disable "),
                        compare.index("Keep the successful comparison receipt"))
        replay = (ROOT / "support/verify-rc0-run.sh").read_text()
        self.assertIn("mixed-samba-disable:mixed-samba-disable ;;", replay)

    def test_iscsi_rotation_evidence_is_required_in_both_current_replays(self):
        workflow = (ROOT / ".github/workflows/rc0-reproducibility.yml").read_text()
        build, compare = workflow.split("  compare-compiled:\n", 1)
        self.assertIn("name: phantowd-rc0-iscsi-${{ github.run_attempt }}-${{ matrix.instance }}", build)
        self.assertIn("set -- rc0-management.iscsi-server.log rc0-management.iscsi-client.log", build)
        self.assertIn("pattern: phantowd-rc0-iscsi-${{ github.run_attempt }}-*", compare)
        self.assertIn("--verify-iscsi ", compare)
        self.assertLess(compare.index("--verify-iscsi "), compare.index("Keep the successful comparison receipt"))
        replay = (ROOT / "support/verify-rc0-run.sh").read_text()
        self.assertIn("*'--verify-iscsi '*)", replay)
        self.assertIn("iscsi:iscsi ;;", replay)

    def test_volume_capacity_evidence_is_required_in_both_current_replays(self):
        workflow = (ROOT / ".github/workflows/rc0-reproducibility.yml").read_text()
        compare = workflow.split("  compare-compiled:\n", 1)[1]
        self.assertIn("--verify-volume-registry-capacity ", compare)
        self.assertLess(compare.index("--verify-volume-registry-capacity "),
                        compare.index("Keep the successful comparison receipt"))
        replay = (ROOT / "support/verify-rc0-run.sh").read_text()
        self.assertIn("volume-registry-capacity:volume-registry ;;", replay)
        self.assertIn("volume-registry-resume:volume-registry ;;", replay)

    def test_mixed_read_only_storage_evidence_is_required_in_both_current_replays(self):
        workflow = (ROOT / ".github/workflows/rc0-reproducibility.yml").read_text()
        build, compare = workflow.split("  compare-compiled:\n", 1)
        self.assertIn("name: phantowd-rc0-storage-read-only-${{ github.run_attempt }}-${{ matrix.instance }}", build)
        self.assertIn("pattern: phantowd-rc0-storage-read-only-${{ github.run_attempt }}-*", compare)
        self.assertIn("--verify-storage-read-only ", compare)
        receipt = compare.index("Keep the successful comparison receipt")
        self.assertLess(compare.index("--verify-storage-read-only "), receipt)
        replay = (ROOT / "support/verify-rc0-run.sh").read_text()
        self.assertIn("*'--verify-storage-read-only '*)", replay)
        self.assertIn("storage-read-only:storage-read-only ;;", replay)

    def test_disk_detach_evidence_is_required_in_both_current_replays(self):
        workflow = (ROOT / ".github/workflows/rc0-reproducibility.yml").read_text()
        build, compare = workflow.split("  compare-compiled:\n", 1)
        self.assertIn("name: phantowd-rc0-storage-detach-${{ github.run_attempt }}-${{ matrix.instance }}", build)
        self.assertIn("pattern: phantowd-rc0-storage-detach-${{ github.run_attempt }}-*", compare)
        self.assertLess(compare.index("--verify-storage-detach "),
                        compare.index("Keep the successful comparison receipt"))
        replay = (ROOT / "support/verify-rc0-run.sh").read_text()
        self.assertIn("*'--verify-storage-detach '*) set -- \"$@\" storage-detach:storage-detach ;;", replay)

    def test_light_promotion_check_covers_pr_and_main_push(self):
        text = (ROOT / '.github/workflows/promotion-tree.yml').read_text()
        self.assertIn('  pull_request:\n    branches: [main]', text)
        self.assertIn('  push:\n    branches: [main]', text)
        self.assertIn('    name: Promotion tree identity', text)
        self.assertIn('fetch-depth: 0', text)
        self.assertIn('persist-credentials: false', text)
        self.assertIn('python3 support/verify-promotion-tree.py', text)
        qemu = (ROOT / '.github/workflows/qemu-armv5.yml').read_text()
        self.assertRegex(qemu, r'  qemu-and-dtb:\n    if:.*chore/promote-')
        self.assertIn('name: phantowd-qemu-research-source', qemu)
        self.assertIn('tree=$(git rev-parse', qemu)
        host = (ROOT / '.github/workflows/host-tools.yml').read_text()
        for name in ('test-promotion-tree.py', 'test-release-gate-routing.py'):
            self.assertIn('python3 support/tests/'+name, host)

if __name__ == '__main__':
    unittest.main()
