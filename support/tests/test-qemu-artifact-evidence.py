#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

import hashlib
import os
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile
import unittest
from unittest import mock
import zipfile


ROOT = Path(__file__).resolve().parents[2]
TOOL = ROOT / 'support/qemu-artifact-evidence.py'
QEMU = (
    'zImage', 'versatile-pb.dtb', 'rootfs.ext2', 'phantowd-api',
    'buildroot-show-info.json', 'sbom.cdx.json', 'license-manifest.csv',
)
EX4 = ('kirkwood-wd-mycloud-ex4.dtb',)
LOGS = (
    'qemu-smoke.log', 'qemu-state-reboot.log', 'qemu-md-v10.log',
    'qemu-pending-client-inputs.log', 'qemu-samba-persistent.log',
)


def sha256(data):
    return hashlib.sha256(data).hexdigest()


class EvidenceTests(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        root = Path(scratch.name)
        self.qemu, self.ex4, self.source = (root / name for name in ('qemu', 'ex4', 'source'))
        for path in (self.qemu, self.ex4, self.source):
            path.mkdir()
        for directory, names in ((self.qemu, QEMU), (self.ex4, EX4)):
            rows = []
            for name in names:
                data = name.encode('ascii')
                (directory / name).write_bytes(data)
                rows.append(f'{sha256(data)}  {name}\n')
            (directory / 'SHA256SUMS').write_text(''.join(rows), encoding='ascii')
        for name in LOGS:
            (self.qemu / name).write_text(f'checked {name}\n', encoding='ascii')
        (self.ex4 / 'NON-FLASHABLE.txt').write_text('Research only\n', encoding='ascii')
        self.commit, self.tree = subprocess.check_output(
            ['git', 'show', '-s', '--format=%H%n%T', 'HEAD'], cwd=ROOT, text=True,
        ).splitlines()
        self.source_bytes = (
            f'format=phantowd-qemu-research-source-v1\nrun=42\n'
            f'checkout={self.commit}\ntree={self.tree}\nflashable=no\n'
        ).encode('ascii')
        (self.source / 'source.txt').write_bytes(self.source_bytes)

    def run_tool(self, run='42', attempt='2'):
        return subprocess.run(
            [sys.executable, '-B', str(TOOL), str(ROOT), str(self.qemu), str(self.ex4),
             str(self.source), run, attempt], capture_output=True, check=False,
        )

    def accepted(self, **args):
        result = self.run_tool(**args)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stderr, b'')
        return result.stdout.decode('ascii')

    def test_exact_attempt_source_inventories_and_logs(self):
        result = self.accepted()
        self.assertEqual(result, self.accepted())
        fields, logs = result.split('qemu_logs_sha256=\n', 1)
        self.assertEqual(dict(line.split('=', 1) for line in fields.splitlines()), {
            'format': 'phantowd-qemu-artifact-evidence-v1', 'run': '42', 'run_attempt': '2',
            'checkout': self.commit, 'tree': self.tree, 'flashable': 'no',
            'source_sha256': sha256(self.source_bytes),
            'qemu_inventory_sha256': sha256((self.qemu / 'SHA256SUMS').read_bytes()),
            'ex4_dtb_inventory_sha256': sha256((self.ex4 / 'SHA256SUMS').read_bytes()),
            'ex4_scope_sha256': sha256((self.ex4 / 'NON-FLASHABLE.txt').read_bytes()),
        })
        self.assertEqual(logs, ''.join(f'{sha256((self.qemu / name).read_bytes())}  {name}\n' for name in LOGS))
        self.assertNotEqual(result, self.accepted(attempt='1'))
        (self.qemu / LOGS[-1]).write_bytes(b'different guest log')
        self.assertNotEqual(result, self.accepted())

    def refused(self, **args):
        result = self.run_tool(**args)
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertEqual(result.stdout, b'')

    def test_refuses_foreign_run_and_missing_or_changed_artifacts(self):
        self.refused(run='43')
        self.refused(attempt='0')
        for path in (self.qemu / 'rootfs.ext2', self.ex4 / EX4[0], self.ex4 / 'SHA256SUMS',
                     self.qemu / LOGS[0], self.source / 'source.txt'):
            with self.subTest(path=path.name):
                original = path.read_bytes()
                path.unlink()
                self.refused()
                path.write_bytes(original)
        (self.qemu / 'rootfs.ext2').write_bytes(b'changed payload')
        self.refused()


class HostedReplayTests(unittest.TestCase):
    def test_hosted_replay_stops_before_download_when_xz_tool_cannot_start(self):
        verifier = runpy.run_path(str(ROOT / "support/verify-hosted-rc0-run.py"))["verify_run"]
        args = mock.Mock(checkout=ROOT, run=42, attempt=1, with_source=False, with_sbom=None,
                         export_native_release=None, guest_reports_only=False)
        replies = ["a" * 40 + "\n", "phantowd-rc0-xz-comparison-1\n"]
        failure = subprocess.CalledProcessError(127, ["unsquashfs", "-help"])
        with mock.patch("subprocess.check_output", side_effect=replies), \
                mock.patch("subprocess.run", side_effect=failure) as start:
            with self.assertRaisesRegex(ValueError, "unsquashfs must be runnable"):
                verifier(args)
        start.assert_called_once_with(["unsquashfs", "-help"], stdout=subprocess.DEVNULL,
                                      stderr=subprocess.DEVNULL, timeout=10, check=True)

    def test_guest_report_replay_excludes_payload_and_native_archives(self):
        verifier = runpy.run_path(str(ROOT / "support/verify-hosted-rc0-run.py"))["verify_run"]
        args = mock.Mock(checkout=ROOT, run=42, attempt=1, with_source=False, with_sbom=None,
                         export_native_release=None, guest_reports_only=True)
        comparison = "phantowd-rc0-reproducibility-1"
        guest = "phantowd-rc0-state-recovery-1-one"
        planner = ROOT / "support/verify-rc0-run.sh"
        replies = ["a" * 40 + "\n", f"{comparison}\n{guest}\n",
                   "format=phantowd-rc0-verified-guest-reports-v1\nimage_payloads_verified=no\n"]
        download = mock.Mock(return_value="")
        with mock.patch.dict(verifier.__globals__, {
            "github_json": mock.Mock(),
            "match_attempt": mock.Mock(),
            "artifact_pages": mock.Mock(),
            "select_artifacts": mock.Mock(return_value={}),
            "download_artifacts": download,
        }), mock.patch("subprocess.check_output", side_effect=replies) as run, \
                mock.patch("subprocess.run") as start:
            report = verifier(args)
        self.assertEqual(download.call_args.args[1], [comparison, guest])
        self.assertIn("image_payloads_verified=no\n", report)
        self.assertIn("hosted_archives_verified=2\n", report)
        self.assertEqual(run.call_args_list[1].args[0][:4],
                         ["sh", planner, "--list-artifacts", "--guest-reports-only"])
        self.assertEqual(run.call_args_list[2].args[0][:3], ["sh", planner, "--guest-reports-only"])
        start.assert_not_called()

    def test_guest_report_replay_rejects_full_image_options(self):
        python_cli = [sys.executable, "-B", ROOT / "support/verify-hosted-rc0-run.py", ROOT, "42", "1"]
        for option in (["--with-source"], ["--with-sbom", "go", "schema"],
                       ["--export-native-release", "output"], ["--profile", "qemu-baseline"]):
            with self.subTest(option=option):
                result = subprocess.run([*python_cli, "--guest-reports-only", *option],
                                        check=False, text=True, capture_output=True)
                self.assertEqual(result.returncode, 2)
                self.assertIn("apply only to the rc0 profile" if option[0] == "--profile"
                              else "requires a separate run", result.stderr)

    def test_native_export_keeps_verified_payloads_and_never_replaces_output(self):
        verifier = runpy.run_path(str(ROOT / "support/verify-hosted-rc0-run.py"))
        export = verifier["export_native_release"]
        native = b"fixture receipt\n"
        report = f"native_release_sha256={hashlib.sha256(native).hexdigest()}\n"
        inventory = "a" * 64 + "  sample.zip\n"
        locations = {
            "rootfs.ext2": "images-1-one/rc0-armv5",
            "spdx.schema.json": "source-evidence-1",
            "rootfs.squashfs": "xz-1-one",
            "rc0-xz-comparison.txt": "xz-comparison-1",
        }
        rows = "".join(f"{hashlib.sha256(name.encode()).hexdigest()}  {name}\n" for name in locations)
        names = tuple(locations)
        checker = {
            "IMAGE_FILES": ("rootfs.ext2",), "SOURCE_FILES": ("spdx.schema.json",),
            "MAX_ARTIFACT_BYTES": 1024, "read_bounded": lambda path, _: path.read_bytes(),
            "parse_receipt": lambda _: (b"", "", rows.encode(), names, None, {"rootfs.squashfs": len("rootfs.squashfs")}),
        }
        with tempfile.TemporaryDirectory() as temporary, mock.patch.object(runpy, "run_path", return_value=checker):
            folder = Path(temporary)
            for case in ("match", "changed-payload", "existing-destination"):
                with self.subTest(case=case):
                    root = folder / case
                    for name, location in locations.items():
                        path = root / f"phantowd-rc0-{location}" / name
                        path.parent.mkdir(parents=True, exist_ok=True)
                        path.write_text(name)
                    for name in ("source.txt", "source-commit.txt", "rc0-armv5/SHA256SUMS"):
                        (root / "phantowd-rc0-images-1-one" / name).write_text(name)
                    receipt = root / "phantowd-rc0-native-release-1/rc0-native-release.txt"
                    receipt.parent.mkdir()
                    receipt.write_bytes(native)
                    destination = folder / f"{case}-output"
                    if case == "changed-payload":
                        changed = root / "phantowd-rc0-source-evidence-1/spdx.schema.json"
                        changed.write_text("changed")
                        with self.assertRaisesRegex(ValueError, "differs from the verified receipt"):
                            export(root, destination, 1, report, inventory)
                        self.assertFalse(destination.exists())
                    elif case == "existing-destination":
                        destination.mkdir()
                        with self.assertRaises(FileExistsError):
                            export(root, destination, 1, report, inventory)
                        self.assertEqual(list(destination.iterdir()), [])
                    else:
                        export(root, destination, 1, report, inventory)
                        self.assertEqual({path.name for path in (destination / "payloads").iterdir()}, set(names))
                        self.assertEqual((destination / "verified-run.txt").read_text(), report)
                        self.assertEqual((destination / "archives.sha256").read_text(), inventory)
                        self.assertTrue(os.path.samefile(destination / "payloads/rootfs.ext2",
                                                         destination / "archive/rc0-armv5/rootfs.ext2"))

    def test_hosted_replay_requires_exact_attempt_and_archive_identity(self):
        verifier = runpy.run_path(str(ROOT / "support/verify-hosted-rc0-run.py"))
        head, merge = "a" * 40, "b" * 40
        attempt = {"id": 42, "run_attempt": 2, "path": verifier["WORKFLOW"],
                   "status": "completed", "conclusion": "success", "head_sha": head, "event": "pull_request"}
        graph = f"tree {'c' * 40}\nparent {'d' * 40}\nparent {head}\n\nmerge\n"
        with mock.patch("subprocess.check_output", return_value=graph) as parents:
            self.assertEqual(verifier["match_attempt"](attempt, ROOT, merge, 42, 2), head)
            parents.assert_called_once()
            with self.assertRaisesRegex(ValueError, "source"):
                verifier["match_attempt"]({**attempt, "event": "push"}, ROOT, merge, 42, 2)
        with self.assertRaisesRegex(ValueError, "successful RC0"):
            verifier["match_attempt"]({**attempt, "status": "in_progress"}, ROOT, head, 42, 2)
        with self.assertRaisesRegex(ValueError, "successful EX4 Stage B3"):
            verifier["match_attempt"](attempt, ROOT, head, 42, 2, verifier["STAGE_B3"])
        baseline_path, _ = verifier["WORKFLOWS"][verifier["BASELINE"]]
        self.assertEqual(verifier["match_attempt"](
            {**attempt, "path": baseline_path, "event": "push"}, ROOT, head, 42, 2, verifier["BASELINE"]), head)

        name = "phantowd-rc0-images-2-one"
        item = {"id": 11, "name": name, "size_in_bytes": 64, "digest": "sha256:" + "e" * 64,
                "expired": False, "workflow_run": {"id": 42, "head_sha": head}}
        select = verifier["select_artifacts"]
        self.assertEqual(select([{"artifacts": [item]}], [name], 42, head), {name: (11, 64, "e" * 64)})
        for records in (
            [item, item], [{**item, "expired": True}], [{**item, "digest": None}],
            [{**item, "workflow_run": {"id": 43, "head_sha": head}}],
        ):
            with self.assertRaisesRegex(ValueError, "archive metadata"):
                select([{"artifacts": records}], [name], 42, head)
        with self.assertRaisesRegex(ValueError, "required workflow archives"):
            select([{"artifacts": [{**item, "name": "phantowd-rc0-images-1-one"}]}], [name], 42, head)

    def test_hosted_baseline_requires_a_byte_identical_reconstructed_receipt(self):
        verifier = runpy.run_path(str(ROOT / "support/verify-hosted-rc0-run.py"))
        with tempfile.TemporaryDirectory() as temporary, mock.patch("subprocess.check_output", return_value=b"receipt\n"):
            root = Path(temporary)
            directory = root / verifier["BASELINE_ARTIFACTS"][-1]
            directory.mkdir()
            receipt = directory / "qemu-artifact-evidence.txt"
            receipt.write_bytes(b"receipt\n")
            self.assertEqual(verifier["replay_baseline"](ROOT, root, 42, 2), "receipt\n")
            receipt.write_bytes(b"receipt\nextra")
            with self.assertRaisesRegex(ValueError, "differs from the hosted receipt"):
                verifier["replay_baseline"](ROOT, root, 42, 2)

    def test_hosted_replay_download_refuses_wrong_size_or_digest(self):
        verifier = runpy.run_path(str(ROOT / "support/verify-hosted-rc0-run.py"))
        read = verifier["download_archive"]
        with tempfile.TemporaryDirectory() as temporary:
            folder = Path(temporary)
            payload = folder / "payload"
            body = b"bounded archive fixture"
            payload.write_bytes(body)
            digest = hashlib.sha256(body).hexdigest()
            with mock.patch.dict(read.__globals__, {"gh_api": lambda *_: ["cat", payload]}):
                read(folder / "exact.zip", 11, len(body), digest)
                self.assertEqual((folder / "exact.zip").read_bytes(), body)
                for i, (size, pin) in enumerate(((len(body) - 1, digest), (len(body) + 1, digest),
                                                 (len(body), "a" * 64))):
                    with self.assertRaisesRegex(ValueError, "size or SHA-256"):
                        read(folder / f"refused-{i}.zip", 11, size, pin)

    def test_hosted_replay_extracts_only_regular_archive_members(self):
        verifier = runpy.run_path(str(ROOT / "support/verify-hosted-rc0-run.py"))
        extract = verifier["extract_archive"]
        with tempfile.TemporaryDirectory() as temporary:
            folder = Path(temporary)
            path = folder / "artifact.zip"
            with zipfile.ZipFile(path, "w") as archive:
                archive.writestr("rc0-armv5/", "")
                archive.writestr("rc0-armv5/SHA256SUMS", "sample")
            extract(path, folder / "valid")
            self.assertEqual((folder / "valid/rc0-armv5/SHA256SUMS").read_text(), "sample")
            symlink = zipfile.ZipInfo("rc0-armv5/rootfs.ext2")
            symlink.create_system = 3
            symlink.external_attr = 0o120777 << 16
            for name in ("rc0-armv5//source.txt", "rc0-armv5/./source.txt", symlink):
                with zipfile.ZipFile(path, "w") as archive:
                    archive.writestr(name, "sample")
                with self.assertRaisesRegex(ValueError, "unsafe"):
                    extract(path, folder / "refused")
                self.assertFalse((folder / "refused").exists())

if __name__ == '__main__':
    unittest.main()
