# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

import copy
import hashlib
import json
import os
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile
import unittest

CHECKER = Path(__file__).resolve().parents[1] / "verify-rc0-release-preview.py"
RECOVERY_CHECKER = CHECKER.with_name("verify-rc0-recovery-evidence.py")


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
            "logical_payloads": [{"name": item["name"], "role": item["role"],
                                  "size_bytes": item["expected_size_bytes"], "destination": "unassigned"}
                                 for item in candidate["artifacts"]],
        }

    def make_release(self, directory, role, seed, version):
        commit = seed * 40
        receipt = directory / role
        names = ["zImage", "versatile-pb.dtb", "rootfs.ext2", "buildroot.config", "linux.config",
                 "buildroot-show-info.json", "sbom.cdx.json", "license-manifest.csv",
                 "host-license-manifest.csv", "legal-files.sha256"]
        checksums = "".join(f"{seed * 64}  {name}\n" for name in names).encode("ascii")
        header = (f"format=phantowd-rc0-reproducibility-v2\ncommit={commit}\ntree={commit}\n"
                  "run_id=1234\nrun_attempt=1\nlanes=one,two\nflashable=no\ninstallable=no\n"
                  "comparison=byte-for-byte\nsha256sums=\n")
        receipt.write_bytes(header.encode("ascii") + checksums)
        report = dict.fromkeys((
            "valid", "signature_valid", "target_matched", "channel_matched",
            "artifacts_checked", "artifacts_valid",
        ), True)
        report.update(
            installation_authorized=False, hardware_qualified=False,
            model_id="phantowd-ex4-research", requested_model_id="phantowd-ex4-research",
            requested_hardware_revision="qemu-armv5-only", hardware_revisions=["qemu-armv5-only"],
            channel="nightly", requested_channel="nightly", release_version=version, source_commit=commit,
            expected_source_commit=commit, source_commit_status="matched",
            artifact_checksums_status="matched", manifest_sha256=seed * 64,
            expected_rc0_comparison_sha256=hashlib.sha256(receipt.read_bytes()).hexdigest(),
            expected_artifact_checksums_sha256=hashlib.sha256(checksums).hexdigest(),
            artifacts=[{"name": name, "role": "research", "expected_size_bytes": 1,
                        "actual_size_bytes": 1, "sha256_match": True, "valid": True} for name in names],
        )
        return receipt, report

    def check_preview(self, payload, expected, receipts=None, approved_manifests=None, native_trial=False):
        self.preview.write_bytes(payload)
        if receipts is None:
            receipts = (self.candidate, self.fallback)
        command = [sys.executable, "-B", str(CHECKER), str(self.preview), *map(str, receipts)]
        if approved_manifests is not None:
            command.extend(("--approved-manifests", *map(str, approved_manifests)))
        if native_trial:
            command.append("--native-trial")
        result = subprocess.run(command, capture_output=True, check=False)
        self.assertEqual(result.returncode, expected, result.stderr)
        self.assertEqual(result.stdout, b"")

    def test_exact_paired_receipts_required(self):
        payload = json.dumps(self.plan).encode()
        self.check_preview(payload, 0)
        self.check_preview(payload, 1, (self.fallback, self.candidate))
        self.fallback.write_bytes(self.fallback.read_bytes() + b"\n")
        self.check_preview(payload, 1)

    @unittest.skipUnless(hasattr(os, "mkfifo"), "FIFO support is required")
    def test_receipt_fifo_is_refused_without_waiting_for_a_writer(self):
        fifo = self.preview.with_name("candidate.fifo")
        os.mkfifo(fifo)
        result = subprocess.run([sys.executable, "-B", CHECKER, "--image-receipt", fifo],
                                capture_output=True, timeout=2, check=False)
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertEqual(result.stdout, b"")
        self.assertIn(b"evidence must be a regular file", result.stderr)

    def test_samba_version_requires_one_package_in_the_approved_inventory(self):
        checker = runpy.run_path(str(RECOVERY_CHECKER))
        preview = runpy.run_path(str(CHECKER))
        receipt = self.candidate.read_bytes()
        header = b'"PACKAGE","VERSION","LICENSE","LICENSE FILES","SOURCE ARCHIVE"\n'
        samba = b'"samba4","4.25.3","GPL-3.0+","COPYING","samba-4.25.3.tar.gz"\n'
        fallback = b'"samba4","4.25.1","GPL-3.0+","COPYING","samba-4.25.1.tar.gz"\n'

        def bind(data):
            return receipt.replace(b"a" * 64 + b"  license-manifest.csv",
                                   hashlib.sha256(data).hexdigest().encode() + b"  license-manifest.csv")

        self.assertEqual(checker["signed_samba_version"](bind(header + samba), header + samba, preview), "4.25.3")
        self.assertEqual(checker["signed_samba_version"](bind(header + fallback), header + fallback, preview), "4.25.1")
        with self.assertRaisesRegex(ValueError, "differs from the approved release"):
            checker["signed_samba_version"](bind(header + samba), header + fallback, preview)
        for payload in (header, header + samba + samba, header + samba + fallback,
                        header + samba.replace(b"tar.gz", b"tar.xz")):
            with self.assertRaisesRegex(ValueError, "one canonical Samba package"):
                checker["signed_samba_version"](bind(payload), payload, preview)

    def test_samba_recovery_logs_bind_the_observed_version_to_its_role(self):
        pair = runpy.run_path(str(CHECKER.with_name("qemu-rc0-pair.py")))
        prefix = pair["SMB_PACKAGE_VERSION"]
        seed = "smb-upgrade-seed"
        interruption = pair["SMB_INTERRUPTION"]
        boot = pair["SQUASHFS_ROOT"]
        fallback = [line.replace(" version=4.22.11 ", " version=4.25.3 ") for line in pair["PAIRS"][seed]["server"]]
        fallback += [pair["REBOOT"]]
        checkpoint = "\n".join([boot, prefix + "4.25.3", *pair["PAIRS"][interruption]["server"], ""])
        self.assertTrue(pair["has_clean_guest_markers"](seed, "server", fallback + [prefix + "4.25.3"],
                                                        archive_rollback=True, samba_version="4.25.3"))
        self.assertFalse(pair["has_clean_guest_markers"](seed, "server", fallback + [prefix + "4.25.1"],
                                                         archive_rollback=True, samba_version="4.25.3"))
        self.assertFalse(pair["has_clean_guest_markers"](seed, "server", fallback + [prefix + "4.25.3"] * 2,
                                                         archive_rollback=True, samba_version="4.25.3"))
        self.assertTrue(pair["has_interruption_checkpoint"](interruption, "server", checkpoint, squashfs=True,
                                                            samba_version="4.25.3"))
        self.assertFalse(pair["has_interruption_checkpoint"](interruption, "server", checkpoint, squashfs=True,
                                                             samba_version="4.25.1"))
        self.assertFalse(pair["has_interruption_checkpoint"](interruption, "server", checkpoint, squashfs=True))
        later = checkpoint.replace("version=4.25.3", "version=4.25.4")
        self.assertTrue(pair["has_interruption_checkpoint"](interruption, "server", later, squashfs=True,
                                                            samba_version="4.25.4"))
        self.assertFalse(pair["has_interruption_checkpoint"](interruption, "server",
                                                             later.replace("SERVER version=4.25.4", "SERVER version=4.25.3"),
                                                             squashfs=True, samba_version="4.25.4"))
        historical = [line.replace(" version=4.25.3 ", " version=4.25.1 ") for line in fallback]
        self.assertTrue(pair["has_clean_guest_markers"](seed, "server", historical, archive_rollback=True))

    def test_native_xz_boot_pin_matches_the_approved_source_and_boot_files(self):
        source = self.candidate.parent / "source.txt"
        source.write_text(
            "format=phantowd-rc0-research-source-v2\n"
            f"commit={'a' * 40}\ntree={'a' * 40}\nrun_id=1234\nrun_attempt=1\n"
            "lane=one\nflashable=no\ninstallable=no\n"
        )
        boot = self.candidate.parent / "boot.sha256"
        checksums = self.candidate.read_bytes().split(b"sha256sums=\n", 1)[1]
        boot.write_bytes(b"".join(checksums.splitlines(keepends=True)[:3]))
        comparison = self.candidate.parent / "xz-comparison.txt"
        approved = (
            "format=phantowd-rc0-native-xz-comparison-v1\n"
            f"kernel_sha256={'a' * 64}\ndtb_sha256={'a' * 64}\next2_sha256={'a' * 64}\n"
            f"squashfs_sha256={'b' * 64}\n"
            f"lane_one_source_sha256={hashlib.sha256(source.read_bytes()).hexdigest()}\n"
            "comparison=byte-for-byte\nread_only_qemu_boots=2\nflashable=no\ninstallable=no\n"
        )

        def verify(receipt, pin=None):
            comparison.write_text(receipt)
            approved_pin = pin or hashlib.sha256(comparison.read_bytes()).hexdigest()
            return subprocess.run(
                [sys.executable, "-B", RECOVERY_CHECKER, "--native-xz-input", comparison,
                 approved_pin, source, boot], capture_output=True, check=False,
            )

        result = verify(approved)
        self.assertEqual(result.returncode, 0, result.stderr)
        expected = b"".join(boot.read_bytes().splitlines(keepends=True)[:2])
        self.assertEqual(result.stdout, expected + b"b" * 64 + b"  rootfs.squashfs\n")
        for result in (
            verify(approved, pin="0" * 64),
            verify(approved.replace("lane_one_source_", "lane_two_source_")),
            verify(approved.replace(f"kernel_sha256={'a' * 64}", f"kernel_sha256={'c' * 64}")),
            verify(approved + f"squashfs_sha256={'c' * 64}\n"),
        ):
            self.assertEqual(result.returncode, 1)
            self.assertEqual(result.stdout, b"")

    def test_native_release_roster_binds_both_lanes_and_preserves_base_receipt(self):
        image = self.candidate.read_bytes()
        identity = b"".join(image.splitlines(keepends=True)[1:5])
        rows = [b"format=phantowd-rc0-native-xz-comparison-v3", b"squashfs_bytes=1", b"verified_paths=42",
                b"comparison=byte-for-byte", b"read_only_qemu_boots=2", b"management_qemu_boots=6",
                b"mixed_qemu_boots=4", b"flashable=no", b"installable=no"]
        rows += [field + b"=" + b"a" * 64 for field in
                 (b"ext2_sha256", b"kernel_sha256", b"dtb_sha256", b"squashfs_sha256", b"packing_report_sha256")]
        for lane in (b"one", b"two"):
            source = b"format=phantowd-rc0-research-source-v2\n" + identity + b"lane=" + lane
            source += b"\nflashable=no\ninstallable=no\n"
            rows.extend((b"lane_" + lane + b"_source_sha256=" + hashlib.sha256(source).hexdigest().encode(),
                         b"lane_" + lane + b"_serial_sha256=" + hashlib.sha256(lane).hexdigest().encode()))
            for kind, names in ((b"persistence", (b"seed", b"verify", b"rotated")),
                                (b"mixed", (b"server", b"client"))):
                for name in names:
                    prefix = b"lane_" + lane + b"_" + kind + b"_" + name
                    rows.append(prefix + b"_sha256=" + hashlib.sha256(prefix).hexdigest().encode())
        compare = self.candidate.parent / "xz-comparison.txt"
        compare.write_bytes(b"\n".join(rows) + b"\n")
        command = [sys.executable, "-B", CHECKER, "--native-release", self.candidate, compare]
        result = subprocess.run(command, capture_output=True, check=True)
        parse = runpy.run_path(str(CHECKER))["parse_receipt"]
        inner, _, checksums, names, _, sizes = parse(result.stdout)
        self.assertEqual(inner, image)
        self.assertEqual(names[-2:], ("rootfs.squashfs", "rc0-xz-comparison.txt"))
        self.assertEqual(sizes, {"rootfs.squashfs": 1, "rc0-xz-comparison.txt": len(compare.read_bytes())})
        self.assertTrue(checksums.endswith(hashlib.sha256(compare.read_bytes()).hexdigest().encode()
                                           + b"  rc0-xz-comparison.txt\n"))
        signed = self.candidate.with_name("native-release.txt")
        signed.write_bytes(result.stdout)
        candidate = self.plan["verification"]
        candidate["expected_rc0_comparison_sha256"] = hashlib.sha256(result.stdout).hexdigest()
        candidate["expected_artifact_checksums_sha256"] = hashlib.sha256(checksums).hexdigest()
        for name in names[-2:]:
            candidate["artifacts"].append(dict(candidate["artifacts"][0], name=name,
                                               expected_size_bytes=sizes[name], actual_size_bytes=sizes[name]))
            self.plan["logical_payloads"].append(dict(self.plan["logical_payloads"][0], name=name,
                                                      size_bytes=sizes[name]))
        pair = (signed, self.fallback)
        self.bind_trial_images(self.plan, image, self.fallback.read_bytes())
        self.check_preview(json.dumps(self.plan).encode(), 0, pair)
        for offset, name in enumerate(names[-2:], start=-2):
            artifact = candidate["artifacts"][offset]
            logical = self.plan["logical_payloads"][offset]
            artifact["expected_size_bytes"] = artifact["actual_size_bytes"] = logical["size_bytes"] = sizes[name] + 1
            self.check_preview(json.dumps(self.plan).encode(), 1, pair)
            artifact["expected_size_bytes"] = artifact["actual_size_bytes"] = logical["size_bytes"] = sizes[name]
        self.check_preview(json.dumps(self.plan).encode(), 1, pair, native_trial=True)
        self.plan["schema_version"] = 3
        self.check_preview(json.dumps(self.plan).encode(), 1, pair, native_trial=True)
        native_rows = [checksums.splitlines(keepends=True)[i] for i in (0, 1, -2)]
        native_trial = dict(self.plan["rc0_trial_images"],
                            candidate_sha256=hashlib.sha256(b"".join(native_rows)).hexdigest())
        self.plan["rc0_native_trial_images"] = native_trial
        self.check_preview(json.dumps(self.plan).encode(), 0, pair, native_trial=True)
        self.plan["rc0_native_trial_images"] = self.plan["rc0_trial_images"]
        self.check_preview(json.dumps(self.plan).encode(), 1, pair, native_trial=True)
        self.plan["rc0_native_trial_images"] = dict(native_trial, fallback_sha256="0" * 64)
        self.check_preview(json.dumps(self.plan).encode(), 1, pair, native_trial=True)
        with self.assertRaisesRegex(ValueError, "embedded native XZ release digest"):
            parse(result.stdout.replace(b"squashfs_bytes=1", b"squashfs_bytes=2"))
        good_comparison = compare.read_bytes()
        fields = dict(row.split(b"=", 1) for row in good_comparison.splitlines())
        for log in (b"serial", b"persistence_seed", b"persistence_verify", b"persistence_rotated",
                    b"mixed_server", b"mixed_client"):
            with self.subTest(shared_log=log):
                left, right = (b"lane_" + lane + b"_" + log + b"_sha256" for lane in (b"one", b"two"))
                compare.write_bytes(good_comparison.replace(right + b"=" + fields[right] + b"\n",
                                                            right + b"=" + fields[left] + b"\n"))
                result = subprocess.run(command, capture_output=True, check=False)
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertEqual(result.stdout, b"")
                self.assertIn(b"shares a guest log between lanes", result.stderr)
        compare.write_bytes(good_comparison.replace(b"squashfs_bytes=1\n", b"squashfs_bytes=1073741825\n"))
        result = subprocess.run(command, capture_output=True)
        self.assertEqual(result.returncode, 1)
        self.assertIn(b"exceeds the release payload limit", result.stderr)
        compare.write_bytes(good_comparison)
        compare.write_bytes(compare.read_bytes().replace(b"lane_two_source_", b"wrong_lane_source_"))
        result = subprocess.run(command, capture_output=True)
        self.assertEqual(result.returncode, 1)
        self.assertIn(b"differs from the RC0 source lanes", result.stderr)

    def test_retained_native_evidence_uses_the_approved_receipt_without_images(self):
        root = self.candidate.parent
        comparison = root / "xz-comparison.txt"
        image = self.candidate.read_bytes()
        identity = b"".join(image.splitlines(keepends=True)[1:5])
        squashfs_pin = "b" * 64
        packing = json.dumps({
            "format": "phantowd-rc0-squashfs-evaluation-v1", "producer": "buildroot",
            "ext2_sha256": "a" * 64, "ext2_bytes": 200,
            "squashfs_sha256": squashfs_pin, "squashfs_bytes": 100,
            "codec": "xz", "block_bytes": 131072, "verified_paths": 1,
            "flashable": False, "installable": False,
        }).encode()
        packing_pin = hashlib.sha256(packing).hexdigest()
        fields = {
            "format": "phantowd-rc0-native-xz-comparison-v1", "comparison": "byte-for-byte",
            "read_only_qemu_boots": 2, "flashable": "no", "installable": "no", "verified_paths": 1,
            "squashfs_bytes": 100, "squashfs_sha256": squashfs_pin, "packing_report_sha256": packing_pin,
            "ext2_sha256": "a" * 64, "kernel_sha256": "a" * 64, "dtb_sha256": "a" * 64,
        }
        for lane in ("one", "two"):
            directory = root / lane
            directory.mkdir()
            source = (b"format=phantowd-rc0-research-source-v2\n" + identity
                      + f"lane={lane}\nflashable=no\ninstallable=no\n".encode())
            serial = (b"VFS: Mounted root (squashfs filesystem) readonly on device 8:0.\n"
                      b"PhantoWD RC0 research image\nPhantoWD management waiting for admitted boot state\n"
                      b"phantowd-rc0 login:\n" + f"fixture lane {lane}\n".encode())
            serial_pin = hashlib.sha256(serial).hexdigest()
            fields[f"lane_{lane}_source_sha256"] = hashlib.sha256(source).hexdigest()
            fields[f"lane_{lane}_serial_sha256"] = serial_pin
            boot = {
                "format": "phantowd-rc0-compressed-boot-v1", "scope": "qemu-armv5", "codec": "xz",
                "squashfs_sha256": squashfs_pin, "packing_report_sha256": packing_pin,
                "evaluation_kernel_sha256": "a" * 64, "dtb_sha256": "a" * 64,
                "serial_log_sha256": serial_pin, "root_read_only": True, "login_reached": True,
                "management_waiting_for_state": True, "flashable": False, "installable": False,
            }
            (directory / "source.txt").write_bytes(source)
            (directory / "packing.json").write_bytes(packing)
            (directory / "boot.json").write_text(json.dumps(boot))
            (directory / "serial.log").write_bytes(serial)
        comparison.write_text("".join(f"{key}={value}\n" for key, value in fields.items()))
        approved_pin = hashlib.sha256(comparison.read_bytes()).hexdigest()
        command = [sys.executable, "-B", CHECKER.with_name("compare-rc0-xz.py"), "--verify-retained-evidence",
                   self.candidate, comparison, root / "one", root / "two"]
        result = subprocess.run([*command, approved_pin], capture_output=True, check=True)
        self.assertIn(b"image_bytes=recheck-required", result.stdout)
        result = subprocess.run([*command, "0" * 64], capture_output=True, check=False)
        self.assertEqual(result.returncode, 1)
        self.assertIn(b"approved digest", result.stderr)
        result = subprocess.run([*command[:-2], root / "two", root / "one", approved_pin],
                                capture_output=True, check=False)
        self.assertEqual(result.returncode, 1)
        self.assertIn(b"lane one source record or guest logs", result.stderr)
        (root / "two" / "packing.json").write_bytes(b"{}\n")
        result = subprocess.run([*command, approved_pin], capture_output=True, check=False)
        self.assertEqual(result.returncode, 1)
        self.assertIn(b"lane two packing report", result.stderr)

    def bind_trial_images(self, plan, candidate_image, fallback_image):
        def boot_set(image):
            rows = image.split(b"\nsha256sums=\n", 1)[1].splitlines(keepends=True)
            return hashlib.sha256(b"".join(rows[:3])).hexdigest()

        plan["schema_version"] = 2
        plan["rc0_trial_images"] = {
            "candidate_sha256": boot_set(candidate_image),
            "fallback_sha256": boot_set(fallback_image),
        }

    def test_trial_images_require_both_roles_in_order(self):
        self.bind_trial_images(self.plan, self.candidate.read_bytes(), self.fallback.read_bytes())
        self.check_preview(json.dumps(self.plan).encode(), 0)
        candidate = self.plan["rc0_trial_images"]["candidate_sha256"]
        fallback = self.plan["rc0_trial_images"]["fallback_sha256"]
        for replacement in (None, {}, {"candidate_sha256": candidate},
                            {"candidate_sha256": fallback, "fallback_sha256": candidate},
                            {"candidate_sha256": candidate, "fallback_sha256": "0" * 64}):
            with self.subTest(replacement=replacement):
                altered = {**self.plan, "rc0_trial_images": replacement}
                self.check_preview(json.dumps(altered).encode(), 1)
        altered = {**self.plan, "schema_version": 1}
        self.check_preview(json.dumps(altered).encode(), 1)
        del self.plan["rc0_trial_images"]
        self.check_preview(json.dumps(self.plan).encode(), 1)

    def test_native_fallback_uses_distinct_squashfs_boot_sets(self):
        image_candidate = self.candidate.read_bytes()
        image_fallback = self.fallback.read_bytes()
        self.bind_trial_images(self.plan, image_candidate, image_fallback)
        candidate_boot = image_candidate.split(b"\nsha256sums=\n", 1)[1]
        fallback_boot = image_fallback.split(b"\nsha256sums=\n", 1)[1]
        candidate_native = b"c" * 64 + b"  rootfs.squashfs\n"
        fallback_native = b"d" * 64 + b"  rootfs.squashfs\n"
        candidate_digest = hashlib.sha256(b"".join(candidate_boot.splitlines(keepends=True)[:2]) + candidate_native)
        fallback_digest = hashlib.sha256(b"".join(fallback_boot.splitlines(keepends=True)[:2]) + fallback_native)
        self.plan["schema_version"] = 4
        self.plan["rc0_native_trial_images"] = {
            "candidate_sha256": candidate_digest.hexdigest(),
            "fallback_sha256": fallback_digest.hexdigest(),
        }
        check = runpy.run_path(str(CHECKER))["matches_trial_images"]
        self.assertTrue(check(self.plan, candidate_boot + candidate_native, fallback_boot + fallback_native))
        self.assertFalse(check(self.plan, candidate_boot + candidate_native, fallback_boot))
        self.assertFalse(check(self.plan, candidate_boot + candidate_native, fallback_boot + candidate_native))
        self.plan["rc0_native_trial_images"]["fallback_sha256"] = self.plan["rc0_trial_images"]["fallback_sha256"]
        self.assertFalse(check(self.plan, candidate_boot + candidate_native, fallback_boot + fallback_native))

    def add_source_payloads(self, receipt, report, version_header=True):
        image = receipt.read_bytes()
        header = (b"format=phantowd-rc0-research-release-v2\n" if version_header else
                  b"format=phantowd-rc0-research-release-v1\n")
        header += b"image_comparison_sha256=" + hashlib.sha256(image).hexdigest().encode() + b"\n"
        if version_header:
            header += b"buildroot_version=2025.02.18\nkernel_version=6.18.55\n"
            versions = {"buildroot": "2025.02.18", "kernel": "6.18.55"}
            report.update(component_versions=versions, expected_component_versions=versions,
                          component_versions_status="matched")
        names = ("rc0-source.tar.gz", "spdx.schema.json")
        source_rows = "".join(f"{'d' * 64}  {name}\n" for name in names).encode()
        receipt.write_bytes(header + image + b"source_sha256sums=\n" + source_rows)
        report["expected_rc0_comparison_sha256"] = hashlib.sha256(receipt.read_bytes()).hexdigest()
        checksums = image.split(b"\nsha256sums=\n", 1)[1] + source_rows
        report["expected_artifact_checksums_sha256"] = hashlib.sha256(checksums).hexdigest()
        report["artifacts"].extend(
            {"name": name, "role": "research", "expected_size_bytes": 1,
             "actual_size_bytes": 1, "sha256_match": True, "valid": True} for name in names
        )
        return image

    def test_source_inclusive_pair_keeps_exact_boot_comparison(self):
        image = self.add_source_payloads(self.candidate, self.plan["verification"])
        fallback = self.add_source_payloads(self.fallback, self.plan["fallback"]["verification"], version_header=False)
        self.bind_trial_images(self.plan, image, fallback)
        self.plan["logical_payloads"].extend(
            {"name": name, "role": "research", "size_bytes": 1, "destination": "unassigned"}
            for name in ("rc0-source.tar.gz", "spdx.schema.json")
        )
        payload = json.dumps(self.plan).encode()
        self.check_preview(payload, 0)
        extraction = subprocess.run(
            [sys.executable, "-B", str(CHECKER), "--image-receipt", str(self.candidate)],
            capture_output=True, check=True,
        )
        self.assertEqual(extraction.stdout, image)
        self.check_preview(payload, 1, (self.fallback, self.candidate))
        full = self.candidate.read_bytes()
        broken = full.replace(image, image.replace(b"  rootfs.ext2", b"  wrong.img"))
        self.candidate.write_bytes(broken)
        self.check_preview(payload, 1)
        self.candidate.write_bytes(full)
        invalid_version = copy.deepcopy(self.plan)
        invalid_version["verification"]["expected_component_versions"] = {"buildroot": "2025.02.18", "kernel": "6.18.54"}
        self.check_preview(json.dumps(invalid_version).encode(), 1)
        self.candidate.write_bytes(image)
        self.check_preview(payload, 1)

    def test_source_inclusive_fallback_with_image_only_candidate(self):
        self.add_source_payloads(self.fallback, self.plan["fallback"]["verification"])
        self.check_preview(json.dumps(self.plan).encode(), 0)

    def test_hosted_replays_require_exact_native_source_and_both_sbom_lanes(self):
        verifier = runpy.run_path(str(RECOVERY_CHECKER))["verify_hosted_replays"]
        pins, receipts = [], []
        for base, plan in (
            (self.candidate, self.plan["verification"]),
            (self.fallback, self.plan["fallback"]["verification"]),
        ):
            image = self.add_source_payloads(base, plan)
            research = base.read_bytes()
            identity = b"".join(image.splitlines(keepends=True)[1:5])
            boot_hash = plan["source_commit"][0] * 64
            xz = (b"format=phantowd-rc0-native-xz-comparison-v1\ncomparison=byte-for-byte\n"
                  b"read_only_qemu_boots=2\nflashable=no\ninstallable=no\nsquashfs_bytes=1\nverified_paths=1\n")
            for name in ("kernel", "dtb", "ext2", "squashfs", "packing_report"):
                xz += f"{name}_sha256={boot_hash}\n".encode()
            for lane, serial in (("one", "1" * 64), ("two", "2" * 64)):
                source = (b"format=phantowd-rc0-research-source-v2\n" + identity
                          + f"lane={lane}\nflashable=no\ninstallable=no\n".encode())
                xz += (f"lane_{lane}_source_sha256={hashlib.sha256(source).hexdigest()}\n"
                       f"lane_{lane}_serial_sha256={serial}\n").encode()
            native = (b"format=phantowd-rc0-native-release-v1\n"
                      + f"base_receipt_sha256={hashlib.sha256(research).hexdigest()}\n"
                        f"xz_comparison_sha256={hashlib.sha256(xz).hexdigest()}\n".encode()
                      + b"base_receipt=\n" + research + b"xz_comparison=\n" + xz)
            replay = base.with_suffix(".hosted")
            replay.write_bytes(b"format=phantowd-rc0-verified-run-v1\n" + identity + (
                "lanes=one,two\nflashable=no\ninstallable=no\nguest_reports_verified=26\n"
                "hosted_archives_verified=36\nsbom_lanes_verified=one,two\n"
                f"comparison_sha256={hashlib.sha256(image).hexdigest()}\n"
                f"xz_comparison_sha256={hashlib.sha256(xz).hexdigest()}\n"
                f"research_release_sha256={hashlib.sha256(research).hexdigest()}\n"
                f"native_release_sha256={hashlib.sha256(native).hexdigest()}\n"
                f"spdx_schema_sha256={'d' * 64}\nhosted_archive_inventory_sha256={'3' * 64}\n"
            ).encode())
            receipts.append(native)
            pins.append((replay, hashlib.sha256(replay.read_bytes()).hexdigest()))
        self.assertIn("source_and_sbom_replays=matched", verifier(pins, receipts))
        with self.assertRaisesRegex(ValueError, "candidate hosted replay does not verify the exact signed build"):
            verifier(pins[::-1], receipts)
        path, _ = pins[1]
        original = path.read_bytes()
        for label, changed in (
            ("missing SBOM lane", original.replace(b"sbom_lanes_verified=one,two", b"sbom_lanes_verified=one")),
            ("duplicate digest", original + f"spdx_schema_sha256={'d' * 64}\n".encode()),
        ):
            with self.subTest(label=label):
                path.write_bytes(changed)
                with self.assertRaisesRegex(ValueError, "fallback hosted replay"):
                    verifier((pins[0], (path, hashlib.sha256(changed).hexdigest())), receipts)
        with self.assertRaisesRegex(ValueError, "independently approved digest"):
            verifier(pins, receipts)

    def test_hosted_archive_inventory_matches_attempt_lanes_and_counts(self):
        verifier = runpy.run_path(str(RECOVERY_CHECKER))["verify_hosted_archive_inventory"]
        path = self.candidate.with_suffix(".archives")
        singleton = ("reproducibility", "xz-comparison", "source-evidence", "research-release",
                     "research-release-checksums", "native-release")
        paired = ("images", "xz", "mixed-resources", "update-trial", "network-trial", "cooling-hold",
                  "initial-recovery", "tls-persistence", "nas-restore")
        names = [f"{kind}-2" for kind in singleton] + [
            f"{kind}-2-{lane}" for lane in ("one", "two") for kind in paired
        ]
        rows = [f"{hashlib.sha256(name.encode()).hexdigest()}  phantowd-rc0-{name}.zip\n".encode() for name in names]
        fields = {"run_attempt": "2", "guest_reports_verified": "14", "hosted_archives_verified": "24"}

        def verify(rows_to_check, **overrides):
            payload = b"".join(rows_to_check)
            path.write_bytes(payload)
            pinned = {**fields, "hosted_archive_inventory_sha256": hashlib.sha256(payload).hexdigest(), **overrides}
            return verifier(path, pinned, "fallback")

        self.assertIn("fallback_hosted_archive_inventory_sha256=", verify(rows))
        for label, changed, expected in (
            ("duplicate entry", [*rows, rows[0]], "malformed or duplicate row"),
            ("alternate attempt", [rows[0].replace(b"-2.zip", b"-1.zip"), *rows[1:]], "malformed or duplicate row"),
            ("unpaired guest record", [*rows[:-1], rows[-1].replace(b"nas-restore", b"volume-registry")],
             "roster differs"),
            ("copied lane archive", [*rows[:-1], rows[-1 - len(paired)][:64] + rows[-1][64:]], "roster differs"),
            ("different source archive", [*rows[:2], rows[2].replace(b"source-evidence", b"other-evidence"), *rows[3:]],
             "roster differs"),
        ):
            with self.subTest(label=label), self.assertRaisesRegex(ValueError, expected):
                verify(changed)
        with self.assertRaisesRegex(ValueError, "roster differs"):
            verify(rows, guest_reports_verified="16")
        with self.assertRaisesRegex(ValueError, "roster differs"):
            verify(rows, hosted_archives_verified="23")
        with self.assertRaisesRegex(ValueError, "approved replay digest"):
            verify(rows, hosted_archive_inventory_sha256="e" * 64)

    def test_staging_budget_matches_both_verified_payload_sets(self):
        candidate = self.plan["verification"]["artifacts"][0]
        candidate["expected_size_bytes"] = candidate["actual_size_bytes"] = 5
        self.plan["logical_payloads"][0]["size_bytes"] = 5
        budget = {
            "candidate_payload_bytes": 14, "fallback_payload_bytes": 10,
            "required_payload_bytes": 24, "limit_bytes": 24, "fits": True,
        }
        for limit in (24, 25, (1 << 63) - 1):
            self.plan["staging_budget"] = {**budget, "limit_bytes": limit}
            self.check_preview(json.dumps(self.plan).encode(), 0)
        for changes in (
            {"candidate_payload_bytes": 10, "fallback_payload_bytes": 14},
            {"required_payload_bytes": 23},
            {"limit_bytes": 23},
            {"limit_bytes": 24.0},
            {"limit_bytes": 1 << 63},
            {"fits": False},
            {"fits": 1},
            {"unexpected": True},
        ):
            with self.subTest(changes=changes):
                self.plan["staging_budget"] = {**budget, **changes}
                self.check_preview(json.dumps(self.plan).encode(), 1)
        for invalid in (None, {}, []):
            self.plan["staging_budget"] = invalid
            self.check_preview(json.dumps(self.plan).encode(), 1)

    def test_payload_lengths_respect_the_signed_manifest_limits(self):
        for role in ("candidate", "fallback"):
            for sizes, expected in (
                (((1 << 30) + 1,), 1),
                ((1 << 30, 1 << 30), 1),
                ((1 << 30, (1 << 30) - 8), 0),
            ):
                with self.subTest(role=role, sizes=sizes):
                    altered = copy.deepcopy(self.plan)
                    report = (altered["verification"] if role == "candidate"
                              else altered["fallback"]["verification"])
                    for i, size in enumerate(sizes):
                        artifact = report["artifacts"][i]
                        artifact["expected_size_bytes"] = artifact["actual_size_bytes"] = size
                        if role == "candidate":
                            altered["logical_payloads"][i]["size_bytes"] = size
                    self.check_preview(json.dumps(altered).encode(), expected)

    def test_preview_binds_payload_lengths_and_roles_to_approved_manifest_bytes(self):
        paths = []
        reports = (self.plan["verification"], self.plan["fallback"]["verification"])
        for report, receipt, digit in zip(reports, (self.candidate, self.fallback), ("a", "b"), strict=True):
            path = receipt.with_suffix(".approved.json")
            fields = ("source_commit", "model_id", "hardware_revisions", "channel", "release_version")
            report["signing_key_id"] = "sha256:" + digit * 64
            report["installer_policy"] = {
                "minimum_installer": "v0.1.0", "compatible": True, "evaluated": True,
                "installation_authorized": False,
            }
            manifest = {
                "format": "phantowd-release-manifest", "schema_version": 1, "product": "phantowd",
                **{field: report[field] for field in fields},
                "signing_key_id": report["signing_key_id"], "minimum_installer": "v0.1.0",
                "artifacts": [
                    {"name": item["name"], "role": item["role"],
                     "size_bytes": item["expected_size_bytes"], "sha256": digit * 64}
                    for item in report["artifacts"]
                ],
            }
            if digit == "a":
                report["signed_rc0_comparison_sha256"] = report["expected_rc0_comparison_sha256"]
                report["rc0_comparison_status"] = "matched"
                manifest["schema_version"] = 2
                manifest["rc0_comparison_sha256"] = report["expected_rc0_comparison_sha256"]
            path.write_text(json.dumps(manifest), encoding="utf-8")
            report["manifest_sha256"] = hashlib.sha256(path.read_bytes()).hexdigest()
            paths.append(path)
        self.plan["fallback"]["expected_manifest_sha256"] = reports[1]["manifest_sha256"]
        self.check_preview(json.dumps(self.plan).encode(), 0, approved_manifests=paths)
        self.check_preview(json.dumps(self.plan).encode(), 1, approved_manifests=paths[::-1])

        altered = copy.deepcopy(self.plan)
        changed = json.loads(paths[0].read_text())
        changed["rc0_comparison_sha256"] = "c" * 64
        paths[0].write_text(json.dumps(changed))
        altered["verification"]["manifest_sha256"] = hashlib.sha256(paths[0].read_bytes()).hexdigest()
        self.check_preview(json.dumps(altered).encode(), 1, approved_manifests=paths)
        changed["rc0_comparison_sha256"] = reports[0]["expected_rc0_comparison_sha256"]
        paths[0].write_text(json.dumps(changed))
        self.assertEqual(hashlib.sha256(paths[0].read_bytes()).hexdigest(), reports[0]["manifest_sha256"])

        altered = copy.deepcopy(self.plan)
        del altered["verification"]["signed_rc0_comparison_sha256"]
        self.check_preview(json.dumps(altered).encode(), 1)

        for edit in ("length", "role", "fallback digest", "signing key", "minimum installer"):
            altered = copy.deepcopy(self.plan)
            candidate = altered["verification"]
            payload = candidate["artifacts"][0]
            logical = altered["logical_payloads"][0]
            if edit == "length":
                payload["actual_size_bytes"] = payload["expected_size_bytes"] = logical["size_bytes"] = 2
            elif edit == "role":
                payload["role"] = logical["role"] = "other"
            elif edit == "fallback digest":
                altered["fallback"]["verification"]["manifest_sha256"] = "c" * 64
                altered["fallback"]["expected_manifest_sha256"] = "c" * 64
            elif edit == "signing key":
                candidate["signing_key_id"] = "sha256:" + "d" * 64
            else:
                candidate["installer_policy"]["minimum_installer"] = "v0.0.1"
            with self.subTest(edit=edit):
                changed = json.dumps(altered).encode()
                self.check_preview(changed, 0)
                self.check_preview(changed, 1, approved_manifests=paths)

    def test_refused_or_ambiguous_evidence(self):
        for path, replacement in (
            (("staging_verified",), False),
            (("staging_verified",), 1),
            (("installation_authorized",), True),
            (("fallback", "expected_manifest_sha256"), "c" * 64),
            (("fallback", "verification", "artifacts_checked"), False),
            (("fallback", "verification", "hardware_revisions"), ["qemu-armv5-only", "board-r1"]),
            (("fallback", "verification", "artifacts", 0, "name"), "versatile-pb.dtb"),
            (("fallback", "verification", "artifacts", 0, "sha256_match"), False),
            (("verification", "expected_artifact_checksums_sha256"), "c" * 64),
            (("verification", "artifacts", 0, "actual_size_bytes"), 2),
            (("verification", "artifacts", 0, "valid"), 1),
            (("verification", "artifacts"), []),
            (("logical_payloads", 0, "destination"), "assigned"),
            (("logical_payloads", 0, "size_bytes"), True),
            (("logical_payloads", 0, "role"), "other"),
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
