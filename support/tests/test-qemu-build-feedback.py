#!/usr/bin/env python3
"""Regression contracts for early feedback and failed-guest diagnostics."""

import contextlib
import hashlib
import importlib.util
import io
import json
import os
import pathlib
import re
import runpy
import shlex
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock
import zipfile

ROOT = pathlib.Path(__file__).resolve().parents[2]
LOG_HELPER = ROOT / "support/container/save-qemu-failure-log.sh"


def workflow_step(name, filename="qemu-armv5.yml"):
    workflow = (ROOT / ".github/workflows" / filename).read_text()
    step = workflow.split(f"      - name: {name}\n")[1]
    return step.split("      - name:")[0]


def save_log(destination, source):
    return subprocess.run(
        ["sh", str(LOG_HELPER), str(destination), str(source)],
        text=True, capture_output=True, check=True,
    )


def make_target_position(script, target):
    """Find a target in a real multiline make command, not a literal roster."""
    for command in re.finditer(
            r"(?m)^make -C (?:[^\n]*\\\n)*[^\n]*(?:\n|$)", script):
        words = shlex.split(command.group().replace("\\\n", " "))
        if target in words:
            return command.start()
    raise AssertionError(f"No make invocation builds {target}")


class BuildFeedbackTests(unittest.TestCase):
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
            folder = pathlib.Path(temporary)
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
            root = pathlib.Path(temporary)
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
            folder = pathlib.Path(temporary)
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
            folder = pathlib.Path(temporary)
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

    def test_partial_nfs_recovery_logs_are_readable_by_the_host_runner(self):
        manager = (ROOT / "support/qemu-rc0-management.sh").read_text()
        pair = ROOT / "support/qemu-rc0-pair.py"
        capture_start = manager.index('    (\n        umask 022\n        case "$protocol" in',
                                      manager.index("run_pair()"))
        capture_end = manager.index('    set -- "$qemu"', capture_start)
        capture = manager[capture_start:capture_end]
        logs = subprocess.check_output(["python3", "-B", pair, "--nfs-recovery-files"], text=True).splitlines()
        with tempfile.TemporaryDirectory() as directory:
            for protocol in ("nfs-lock-recovery-boot", "nfs-lock-recovery-unreachable"):
                with self.subTest(protocol=protocol):
                    prefix = pathlib.Path(directory) / protocol
                    subprocess.run(["sh", "-ec", "umask 077\n" + capture], check=True,
                                   env={**os.environ, "protocol": protocol, "log_prefix": str(prefix)})
                    for name in logs:
                        beginning = "rc0-management." + protocol + "."
                        if name.startswith(beginning) and not name.endswith(".driver.log"):
                            suffix = name.removeprefix(beginning)
                            self.assertEqual(prefix.with_suffix("." + suffix).stat().st_mode & 0o777, 0o644)

    def test_nfs_retry_must_deliver_the_successor_of_the_fenced_counter(self):
        verifier = runpy.run_path(str(ROOT / "support/qemu-rc0-pair.py"))
        with tempfile.TemporaryDirectory() as directory:
            server = pathlib.Path(directory) / "server.log"
            client = pathlib.Path(directory) / "client.log"
            result = ("PHANTOWD_RC0_NFS_RETRY_COMPLETE abandoned=5 delivered=7 "
                      "reclaim=verified archives=verified republish=verified\n")
            delivery = "rpc.statd: Received SM_NOTIFY from rc0-nfs-server, state: 7\n"
            server.write_text(result)
            client.write_text(delivery)
            check = verifier["verify_nfs_retry_delivery"]
            self.assertEqual(check(server, client, "5"), "7")
            with self.assertRaisesRegex(RuntimeError, "exactly one later state"):
                check(server, client, "3")
            client.write_text(delivery.replace(": 7", ": 5") + delivery)
            with self.assertRaisesRegex(RuntimeError, "receive exactly the approved counter"):
                check(server, client, "5")

    def test_native_xz_artifact_collection_uses_a_runner_owned_directory(self):
        workflow = "rc0-reproducibility.yml"
        build = workflow_step("Build RC0 and boot the image in QEMU", workflow)
        staging = build[build.index('          comparison="$RUNNER_TEMP/phantowd-rc0-comparison"'):]
        upload = workflow_step("Upload the XZ research image and boot evidence", workflow)
        self.assertIn("path: ${{ runner.temp }}/phantowd-rc0-xz/", upload)
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            reports = root / "reports"
            files = reports / "xz"
            files.mkdir(parents=True)
            (reports / "comparison" / "rc0-armv5").mkdir(parents=True)
            (reports / "source.txt").write_text("approved lane source\n")
            (files / "rootfs.squashfs").write_bytes(b"native image")
            (files / "network.mixed-server.log").write_text("guest log\n")
            files.chmod(0o555)
            try:
                subprocess.run(
                    ["sh", "-ec", staging],
                    env={**os.environ, "RUNNER_TEMP": directory, "reports": str(reports), "commit": "fixture"},
                    capture_output=True, check=True,
                )
                self.assertFalse((files / "source.txt").exists())
            finally:
                files.chmod(0o755)
            artifact = root / "phantowd-rc0-xz"
            self.assertEqual((artifact / "source.txt").read_text(), "approved lane source\n")
            self.assertEqual((artifact / "rootfs.squashfs").read_bytes(), b"native image")
            self.assertEqual((artifact / "network.mixed-server.log").read_text(), "guest log\n")

    def test_management_rollback_binds_boot_roles_and_rotated_certificate(self):
        verifier = runpy.run_path(str(ROOT / "support/verify-rc0-recovery-evidence.py"))
        boot = (b"candidate boot checksums\n", b"fallback boot checksums\n")
        original, replacement = "1" * 64, "2" * 64
        content, runner = {}, []
        for phase, role, boot_index in (
            ("seed", "fallback", 1), ("verify", "candidate", 0), ("rotated", "fallback", 1),
        ):
            ready = (
                f"PHANTOWD_RC0_SUPERVISOR_READY phase={phase} https_login=true tls=local_provisioned "
                "policy=confirmed same_file=refused wrong_bytes=refused synthetic_state=true clean_stop=true"
            )
            fingerprint = replacement if phase == "rotated" else original
            lines = [f"PHANTOWD_RC0_TLS_CERTIFICATE phase={phase} sha256={fingerprint}"]
            if phase == "verify":
                lines.extend((
                    "PHANTOWD_RC0_TLS_ROTATION live=refused wrong_fingerprint=refused stale=refused replacement=published",
                    f"PHANTOWD_RC0_TLS_CERTIFICATE phase=replacement sha256={replacement}",
                ))
            lines.extend((ready, f"PHANTOWD_RC0_STATE_UNMOUNTED phase={phase}", "reboot: Restarting system"))
            content[f"rc0-management.{phase}.log"] = ("\r\n".join(lines) + "\r\n").encode()
            checksum = hashlib.sha256(boot[boot_index]).hexdigest()
            runner.extend((f"PHANTOWD_RC0_TLS_ARCHIVE_BOOT phase={phase} role={role} boot_set_sha256={checksum}", ready))
        runner.append("PHANTOWD_RC0_TLS_PERSISTENCE initial=verified replacement=verified")
        check = verifier["check_management_rollback"]
        check(content, boot, runner)
        with self.assertRaisesRegex(ValueError, "fallback, candidate and fallback boot order"):
            check(content, boot[::-1], runner)
        rotated = "rc0-management.rotated.log"
        stale = content.copy()
        stale[rotated] = content[rotated].replace(replacement.encode(), original.encode())
        with self.assertRaisesRegex(ValueError, "ordered authenticated TLS persistence"):
            check(stale, boot, runner)

        with self.assertRaisesRegex(ValueError, "seed rollback evidence"):
            check(content, boot, runner, require_seed_rollback=True)
        seeded = content.copy()
        for phase in ("seed", "verify", "rotated"):
            name = f"rc0-management.{phase}.log"
            unmount = f"PHANTOWD_RC0_STATE_UNMOUNTED phase={phase}\r\n".encode()
            marker = f"PHANTOWD_RC0_SEED_ROLLBACK phase={phase} verified=true\r\n".encode()
            seeded[name] = content[name].replace(unmount, marker + unmount)
        check(seeded, boot, runner, require_seed_rollback=True)
        expected = b"PHANTOWD_RC0_SEED_ROLLBACK phase=rotated verified=true\r\n"
        for replacement_marker in (b"", expected * 2, expected.replace(b"rotated", b"seed")):
            broken = seeded.copy()
            broken[rotated] = seeded[rotated].replace(expected, replacement_marker)
            with self.assertRaisesRegex(ValueError, "seed rollback evidence"):
                check(broken, boot, runner, require_seed_rollback=True)
        out_of_order = seeded.copy()
        out_of_order[rotated] = b"\r\n".join((expected.rstrip(), content[rotated]))
        with self.assertRaisesRegex(ValueError, "seed rollback evidence"):
            check(out_of_order, boot, runner, require_seed_rollback=True)

        candidate = "rc0-management.verify.log"
        checkpoint = "PHANTOWD_RC0_TLS_INTERRUPT_READY replacement=authenticated synced=true supervisor=live"
        interrupted = "PHANTOWD_RC0_TLS_GUEST_INTERRUPTED guest=armv5 signal=SIGKILL synced=true"
        cut = content.copy()
        cut[candidate] = b"\r\n".join((
            *content[candidate].splitlines()[:3], checkpoint.encode(), interrupted.encode(), b"",
        ))
        recovery = b"EXT4-fs (sdb): recovery complete\r\n"
        cut[rotated] = recovery + cut[rotated]
        cut_runner = runner.copy()
        cut_runner[3] = interrupted
        cut_runner[-1] += " interruption=verified"
        cut_mode = "management-interruption"
        check(cut, boot, cut_runner, cut_mode)
        with self.assertRaisesRegex(ValueError, "ordered authenticated TLS persistence"):
            check(content, boot, cut_runner, cut_mode)
        with self.assertRaisesRegex(ValueError, "ordered authenticated TLS persistence"):
            check(cut, boot, cut_runner)
        without_recovery = cut.copy()
        without_recovery[rotated] = content[rotated]
        with self.assertRaisesRegex(ValueError, "ordered authenticated TLS persistence"):
            check(without_recovery, boot, cut_runner, cut_mode)

        pending = cut.copy()
        staged = f"PHANTOWD_RC0_TLS_CERTIFICATE phase=staged sha256={replacement}".encode()
        checkpoint = b"PHANTOWD_RC0_TLS_STAGE_READY previous=authenticated approved=separate-volume stage=synced publication=pending"
        recovery_review = b"PHANTOWD_RC0_TLS_STAGE_RECOVERY startup=refused wrong_approval=refused resume=verified original_inode=retained retry=verified"
        pending[candidate] = b"\r\n".join((
            content[candidate].splitlines()[0], staged, checkpoint, interrupted.encode(), b"",
        ))
        pending[rotated] = recovery + recovery_review + b"\r\n" + content[rotated]
        pending_runner = [*cut_runner[:-1], cut_runner[-1] + " publication=reviewed"]
        pending_mode = "management-staged-interruption"
        check(pending, boot, pending_runner, pending_mode)
        native_pending = pending.copy()
        with self.assertRaisesRegex(ValueError, "ordered authenticated TLS persistence"):
            check(cut, boot, pending_runner, pending_mode)
        pending[rotated] = pending[rotated].replace(recovery_review + b"\r\n", b"")
        with self.assertRaisesRegex(ValueError, "ordered authenticated TLS persistence"):
            check(pending, boot, pending_runner, pending_mode)

        partial = cut.copy()
        partial_ready = b"PHANTOWD_RC0_TLS_PARTIAL_READY previous=authenticated approved=separate-volume stage=synced publication=incomplete"
        retained = b"PHANTOWD_RC0_TLS_PARTIAL_RECOVERY startup=refused resume=refused wrong_approval=refused retained=verified original_inode=true retry=verified"
        partial[candidate] = b"\r\n".join((
            content[candidate].splitlines()[0], partial_ready, interrupted.encode(), b"",
        ))
        partial[rotated] = recovery + retained + b"\r\n" + stale[rotated]
        partial_runner = [*cut_runner[:-1], verifier["TLS_INCOMPLETE"]]
        partial_mode = "management-partial-interruption"
        check(partial, boot, partial_runner, partial_mode)
        native_partial = partial.copy()
        switched = partial.copy()
        switched[rotated] = partial[rotated].replace(original.encode(), replacement.encode())
        with self.assertRaisesRegex(ValueError, "ordered authenticated TLS persistence"):
            check(switched, boot, partial_runner, partial_mode)
        partial[rotated] = partial[rotated].replace(retained + b"\r\n", b"")
        with self.assertRaisesRegex(ValueError, "ordered authenticated TLS persistence"):
            check(partial, boot, partial_runner, partial_mode)

        root = b"VFS: Mounted root (squashfs filesystem) readonly on device 8:0.\r\n"
        seed = "rc0-management.seed.log"
        uuid = b"513d803b-fb6b-4a58-b723-08bc7a510939"
        mount = b"EXT4-fs (sdb): mounted filesystem " + uuid + b" r/w with ordered data mode.\r\n"
        for mode, logs, events in zip(verifier["NATIVE_FALLBACK_TLS_PUBLICATION_MODES"],
                                       (native_pending, native_partial), (pending_runner, partial_runner), strict=True):
            with self.subTest(mode=mode):
                logs[seed] = root + mount + logs[seed]
                logs[candidate] = root + mount + logs[candidate]
                logs[rotated] = root + logs[rotated].replace(recovery, recovery + mount, 1)
                check(logs, boot, events, mode)
                for phase, old, new in ((seed, b"squashfs", b"ext2"), (rotated, b"squashfs", b"ext2"),
                                        (rotated, uuid, b"613d803b-fb6b-4a58-b723-08bc7a510939"),
                                        (rotated, recovery, b"")):
                    changed = {**logs, phase: logs[phase].replace(old, new, 1)}
                    with self.subTest(phase=phase, old=old), self.assertRaisesRegex(
                            ValueError, "ordered authenticated TLS persistence"):
                        check(changed, boot, events, mode)

        cut[candidate] = cut[candidate].replace(interrupted.encode(), b"")
        with self.assertRaisesRegex(ValueError, "ordered authenticated TLS persistence"):
            check(cut, boot, cut_runner, cut_mode)

    def test_password_rollback_requires_signed_boot_order_and_unchanged_tls(self):
        verifier = runpy.run_path(str(ROOT / "support/verify-rc0-recovery-evidence.py"))
        pair = runpy.run_path(str(ROOT / "support/qemu-rc0-pair.py"))
        boot = (b"signed native boot set\n", b"signed fallback boot set\n")
        seed, candidate, fallback = (f"rc0-management.{phase}.log" for phase in ("seed", "verify", "rotated"))
        fingerprint = "a" * 64
        cert = "PHANTOWD_RC0_TLS_CERTIFICATE phase="
        unmount = "PHANTOWD_RC0_STATE_UNMOUNTED phase="
        reboot = "reboot: Restarting system"
        recovery = "EXT4-fs (sdb): recovery complete"
        disk_uuid = "513d803b-fb6b-4a58-b723-08bc7a510939"
        state_mount = f"EXT4-fs (sdb): mounted filesystem {disk_uuid} r/w with ordered data mode."
        outcome = "PHANTOWD_RC0_ADMIN_PASSWORD_FALLBACK old=refused new=authenticated policy=observed"
        root, native = pair["EXT2_ROOT"], pair["SQUASHFS_ROOT"]

        def lines(*rows):
            return ("\r\n".join(rows) + "\r\n").encode()

        content = {
            seed: lines(root, state_mount, cert + f"seed sha256={fingerprint}", unmount + "seed", reboot),
            candidate: lines(native, state_mount, verifier["PASSWORD_READY"], verifier["PASSWORD_CUT"]),
            fallback: lines(root, recovery, state_mount, cert + f"admin-password-reopen sha256={fingerprint}",
                            outcome, unmount + "rotated", reboot),
        }
        runner = []
        for phase, role, index in (("seed", "fallback", 1), ("verify", "candidate", 0), ("rotated", "fallback", 1)):
            checksum = hashlib.sha256(boot[index]).hexdigest()
            runner.append(f"PHANTOWD_RC0_ADMIN_PASSWORD_ARCHIVE_BOOT phase={phase} role={role} boot_set_sha256={checksum}")
            if phase == "verify":
                runner.append(verifier["PASSWORD_CUT"])
        runner.append("PHANTOWD_RC0_ADMIN_PASSWORD_RECOVERY cut=verified rollback=verified tls=retained scope=qemu-armv5")
        content["runner.log"] = lines(*runner)
        check = verifier["check_runner"]
        for mode, fallback_root in ((verifier["NATIVE_PASSWORD_MODE"], root),
                                    (verifier["NATIVE_FALLBACK_PASSWORD_MODE"], native)):
            with self.subTest(mode=mode):
                logs = {**content, **{name: content[name].replace(root.encode(), fallback_root.encode())
                                     for name in (seed, fallback)}}
                check(mode, logs, boot, pair)
                with self.assertRaisesRegex(ValueError, "wrong fallback, candidate and fallback boot order"):
                    check(mode, logs, boot[::-1], pair)
                other_root = root if fallback_root == native else native
                for name, old, new in ((seed, fallback_root, other_root), (candidate, native, root),
                                       (fallback, fallback_root, other_root), (fallback, recovery, ""),
                                       (fallback, disk_uuid, "613d803b-fb6b-4a58-b723-08bc7a510939"),
                                       (fallback, fingerprint, "b" * 64), (fallback, outcome, outcome + "\n" + outcome),
                                       (fallback, "old=refused", "old=authenticated")):
                    broken = {**logs, name: logs[name].replace(old.encode(), new.encode())}
                    with self.subTest(name=name, old=old), self.assertRaises(ValueError):
                        check(mode, broken, boot, pair)

    def test_service_recovery_binds_each_phase_to_the_expected_boot_set(self):
        verifier = runpy.run_path(str(ROOT / "support/verify-rc0-recovery-evidence.py"))
        check = verifier["check_runner"]
        real_pair = runpy.run_path(str(ROOT / "support/qemu-rc0-pair.py"))
        pair = {
            **real_pair,
            "has_clean_guest_markers": lambda *_, **__: True,
        }
        candidate, fallback = b"candidate boot checksums\n", b"fallback boot checksums\n"
        boot = (candidate, fallback)
        for mode, phases in verifier["PHASES"].items():
            seed, interrupted, restored = phases
            ready = "guests=2 normal_init=true nftables=true host_network=none"
            results = (
                f"PHANTOWD_RC0_{seed.replace('-', '_').upper()}_READY {ready}",
                f"PHANTOWD_RC0_{pair['INTERRUPTIONS'][interrupted]}_INTERRUPTED "
                "signal=SIGKILL guests=2 synced=true clean_shutdown=false",
                f"PHANTOWD_RC0_{restored.replace('-', '_').upper()}_READY {ready}",
            )
            logs = {f"rc0-management.{phase}-{role}.log": b""
                    for phase in phases for role in ("server", "client")}
            for role in ("server", "client"):
                name = verifier["guest_log_name"](interrupted, role)
                logs[name] = ("\n".join(pair["PAIRS"][interrupted][role]) + "\n").encode()

            def run(lines, strict=False, selected=boot, selected_mode=mode, guest_logs=logs, require_remap=False):
                evidence = {**guest_logs, "runner.log": ("\n".join(lines) + "\n").encode()}
                check(selected_mode, evidence, selected, pair, require_service_boot_sets=strict,
                      require_share_remap=require_remap)

            stamps = [
                f"PHANTOWD_RC0_SERVICE_ARCHIVE_BOOT phase={phase} role={role} "
                f"boot_set_sha256={hashlib.sha256(checksums).hexdigest()}"
                for phase, role, checksums in zip(
                    phases, ("fallback", "candidate", "fallback"), (fallback, candidate, fallback), strict=True,
                )
            ]
            ordered = [line for pair_lines in zip(stamps, results, strict=True) for line in pair_lines]
            with self.subTest(mode=mode):
                run(results)
                run(ordered, strict=True)
                for changed, strict, selected in (
                    (results, True, boot),
                    (ordered[:2] + ordered[3:], False, boot),
                    ([ordered[1], ordered[0], *ordered[2:]], True, boot),
                    (ordered, True, boot[::-1]),
                ):
                    with self.assertRaisesRegex(ValueError, "ordered service boot sets"):
                        run(changed, strict=strict, selected=selected)

            native_mode = f"native-xz-{mode}"
            ext2_mount = (pair["EXT2_ROOT"] + "\n").encode()
            xz_mount = (pair["SQUASHFS_ROOT"] + "\n").encode()
            native_logs = {
                verifier["guest_log_name"](phase, role):
                    (xz_mount if phase == interrupted else ext2_mount)
                    + logs[verifier["guest_log_name"](phase, role)]
                for phase in phases for role in ("server", "client")
            }
            with self.subTest(mode=native_mode):
                run(ordered, selected_mode=native_mode, guest_logs=native_logs)
                with self.assertRaisesRegex(ValueError, "ordered service boot sets"):
                    run(results, selected_mode=native_mode, guest_logs=native_logs)
                name = verifier["guest_log_name"](interrupted, "client")
                without_native_boot = {**native_logs, name: ext2_mount + logs[name]}
                with self.assertRaisesRegex(ValueError, "interruption checkpoint"):
                    run(ordered, selected_mode=native_mode, guest_logs=without_native_boot)
                name = verifier["guest_log_name"](restored, "server")
                without_ext2_boot = {**native_logs, name: xz_mount}
                with self.assertRaisesRegex(ValueError, "read-only ext2 fallback mount"):
                    run(ordered, selected_mode=native_mode, guest_logs=without_ext2_boot)
                remap = ("PHANTOWD_RC0_SHARE_REMAP protocol=nfs "
                         "identity_map=verified tree=verified archive=verified")
                if mode == "nfs-interruption":
                    run([remap, *ordered], selected_mode=native_mode, guest_logs=native_logs, require_remap=True)
                    run([remap, *ordered], selected_mode=native_mode, guest_logs=native_logs)
                    for changed in (ordered, [*ordered, remap], [remap, remap, *ordered],
                                    [remap.replace("protocol=nfs", "protocol=smb"), *ordered],
                                    [remap.replace("tree=verified", "tree=unchecked"), *ordered]):
                        with self.assertRaisesRegex(ValueError, "share remap"):
                            run(changed, selected_mode=native_mode, guest_logs=native_logs, require_remap=True)
                else:
                    with self.assertRaisesRegex(ValueError, "share remap"):
                        run([remap, *ordered], selected_mode=native_mode, guest_logs=native_logs)

    def test_native_trial_requires_the_deadline_between_reset_and_fallback(self):
        verifier = runpy.run_path(str(ROOT / "support/verify-rc0-recovery-evidence.py"))
        pair = runpy.run_path(str(ROOT / "support/qemu-rc0-pair.py"))
        check = verifier["check_runner"]
        boot = (b"candidate boot checksums\n", b"fallback boot checksums\n")
        candidate, fallback = (hashlib.sha256(checksums).hexdigest() for checksums in boot)
        ext4, seed, reset, reopen, audit, complete = verifier["TRIAL_MARKERS"]
        prefix = "    journal_reboot_qemu_linux_test.go:225: Unobserved candidate: "
        deadline = prefix + "the later kernel recorded deadline review without a candidate boot."
        before = [f"RC0 trial boot sets candidate_sha256={candidate} fallback_sha256={fallback}",
                  pair["SQUASHFS_ROOT"], ext4, pair["SQUASHFS_ROOT"],
                  prefix + "fallback reader verified the preparation format before trial staging.",
                  prefix + "review distinguished the running preparation boot from an unrecorded candidate.",
                  seed, reset, pair["EXT2_ROOT"]]
        after = [prefix + "fallback confirmed on a distinct boot after rejecting stale health.",
                 reopen, pair["EXT2_ROOT"],
                 prefix + "read-only reboot preserved the fallback confirmation and required review.", audit, complete]

        def replay(lines, strict=False, approval=False):
            content = {"runner.log": ("\r\n".join(lines) + "\r\n").encode()}
            check(verifier["NATIVE_TRIAL_MODE"], content, boot, pair, require_first_boot_deadline=strict,
                  require_fallback_approval=approval)

        replay([*before, *after], False)
        replay([*before, deadline, *after], True)
        for rows in ([*before, *after], [*before, deadline, deadline, *after],
                     [*before, after[0], deadline, *after[1:]],
                     [*before[:-1], pair["SQUASHFS_ROOT"], deadline, *after]):
            with self.assertRaisesRegex(ValueError, "ordered first-boot deadline proof"):
                replay(rows, True)
        test = "    journal_reboot_qemu_linux_test.go:250: "
        interrupted = test + "Fallback publication interrupted after rename retained its intent and withheld confirmation."
        recovered = test + "Fallback publication recovered from an independent receipt and fresh readiness on the same boot."
        retained = test + "Read-only reboot retained the interrupted fallback publication and still refused confirmation."
        refused = test + "A new boot could not reuse the previous fallback publication receipt."
        complete_rows = [*before, interrupted, recovered, deadline, *after[:3], retained, refused, *after[3:]]
        replay(complete_rows, approval=True)
        for rows in ([*before, deadline, *after],
                     [line for line in complete_rows if line != refused],
                     [*before, recovered, interrupted, deadline, *after[:3], retained, refused, *after[3:]],
                     [*before, interrupted, recovered, deadline, *after[:3], retained, refused, refused, *after[3:]]):
            with self.assertRaisesRegex(ValueError, "ordered fallback approval recovery and reboot proof"):
                replay(rows, approval=True)

    def test_recovery_evidence_checks_the_independent_pin_before_logs(self):
        script = ROOT / "support/verify-rc0-recovery-evidence.py"
        mode = "trial-interruption"
        names = runpy.run_path(str(script))["expected_files"](mode)
        with tempfile.TemporaryDirectory() as temporary:
            evidence = pathlib.Path(temporary)
            for name in (names - {"runner.log"}) | {"rehearsal.txt"}:
                (evidence / name).touch()
            (evidence / "runner.log").mkdir()
            replacement = b"replacement checksum inventory\n"
            (evidence / "evidence.sha256").write_bytes(replacement)
            args = [sys.executable, "-B", str(script), mode, evidence, evidence / "candidate",
                    evidence / "fallback", "a" * 64, "--expected-evidence-sha256"]

            rejected = subprocess.run([*args, "b" * 64], capture_output=True, text=True)
            self.assertEqual(rejected.returncode, 1, rejected.stderr)
            self.assertIn("differs from the independently pinned inventory", rejected.stderr)
            matched = subprocess.run([*args, hashlib.sha256(replacement).hexdigest()], capture_output=True, text=True)
            self.assertEqual(matched.returncode, 1, matched.stderr)
            self.assertIn("a regular runner.log is required", matched.stderr)

    def test_recovery_campaign_requires_an_exact_set_of_independent_pins(self):
        script = ROOT / "support/verify-rc0-recovery-evidence.py"
        modes = ("trial-interruption", "management-rollback", "management-interruption",
                 "management-staged-interruption", "management-partial-interruption",
                 "nfs-interruption", "smb-interruption", "iscsi-interruption")
        rows = [f"{mode} {'a' * 64}\n" for mode in modes]
        with tempfile.TemporaryDirectory() as temporary:
            root = pathlib.Path(temporary)
            approvals = root / "approved.txt"
            args = [sys.executable, "-B", str(script), "campaign", root / "absent",
                    root / "candidate", root / "fallback", "b" * 64, "--approved-inventories", approvals]
            cases = (
                (rows[:-1], "campaign inventory approvals are incomplete"),
                ([*rows, rows[0]], "unknown or duplicate campaign inventory approval"),
                ([*rows, f"extra-mode {'a' * 64}\n"], "unknown or duplicate campaign inventory approval"),
                ([*rows[:-1], rows[-1].removesuffix("\n")], "invalid campaign inventory approval row"),
                (rows, "a recovery campaign evidence directory is required"),
            )
            for content, diagnostic in cases:
                with self.subTest(diagnostic=diagnostic):
                    approvals.write_text("".join(content))
                    result = subprocess.run(args, capture_output=True, text=True)
                    self.assertEqual(result.returncode, 1, result.stderr)
                    self.assertEqual(result.stdout, "")
                    self.assertIn(diagnostic, result.stderr)

    def test_native_recovery_campaign_requires_bound_inputs_and_exact_roster(self):
        script = ROOT / "support/verify-rc0-recovery-evidence.py"
        modes = ("native-xz-trial-interruption", "native-xz-rollback", "native-xz-interruption",
                 "native-xz-nfs-interruption", "native-xz-smb-interruption", "native-xz-iscsi-interruption")
        rows = [f"{mode} {'a' * 64}\n" for mode in modes]
        with tempfile.TemporaryDirectory() as temporary:
            root = pathlib.Path(temporary)
            approvals = root / "approved.txt"
            evidence = root / "evidence"
            evidence.mkdir()
            approvals.write_text("".join(rows))
            command = [sys.executable, "-B", str(script)]
            inputs = [evidence, root / "candidate", root / "fallback", "b" * 64, "--approved-inventories", approvals]
            args = [*command, "native-xz-campaign", *inputs]
            xz = [*args, "--approved-xz-sha256", "d" * 64]
            candidate_manifest, fallback_manifest = root / "candidate.json", root / "fallback.json"
            candidate_manifest.write_text("{}\n")
            fallback_manifest.write_text("{}\n")
            complete = [*xz, "--approved-manifests", candidate_manifest, fallback_manifest]

            def refuse(command, code, message):
                result = subprocess.run(command, capture_output=True, text=True, check=False)
                self.assertEqual(result.returncode, code, result.stderr)
                self.assertEqual(result.stdout, "")
                self.assertIn(message, result.stderr)

            refuse(args, 2, "--approved-xz-sha256 is required")
            refuse(xz, 2, "--approved-manifests is required")
            approvals.write_text("".join(rows[:-1]))
            refuse(complete, 1, "campaign inventory approvals are incomplete")
            approvals.write_text("".join([*rows[:-1], f"iscsi-interruption {'a' * 64}\n"]))
            refuse(complete, 1, "unknown or duplicate campaign inventory approval")
            approvals.write_text("".join(rows))
            for mode in modes:
                (evidence / mode).mkdir()
            password_mode = "native-xz-password-interruption"
            password_row = f"{password_mode} {'c' * 64}\n"
            strict = [*complete, "--require-password-interruption"]
            refuse(strict, 1, "campaign inventory approvals are incomplete")
            approvals.write_text("".join([*rows, password_row]))
            refuse(complete, 1, "unknown or duplicate campaign inventory approval")
            refuse(strict, 1, "unexpected recovery campaign evidence roster")
            (evidence / password_mode).mkdir()
            refuse(strict, 1, "a regular candidate is required")
            approvals.write_text("".join(rows))
            refuse(complete, 1, "unexpected recovery campaign evidence roster")
            refuse([*command, "campaign", *inputs, "--require-password-interruption"], 2,
                   "--require-password-interruption applies only to the native XZ campaign")

    def test_initial_recovery_console_evidence_requires_the_ordered_actions(self):
        script = ROOT / "support/qemu-rc0-check-initial-recovery.sh"
        console = "PHANTOWD_RC0_CONSOLE_ENROLLMENT action="
        provision = f"{console}provision-rc0-state echo_restored=true"
        resume = f"{console}resume-rc0-state echo_restored=true"
        staged = "PHANTOWD_RC0_INITIAL_RECOVERY_STAGE roles=complete synced=true shutdown=awaited"
        interrupted = "PHANTOWD_RC0_INITIAL_RECOVERY_INTERRUPTED guest=armv5 signal=SIGKILL synced=true"
        replay = "EXT4-fs (sdb): recovery complete"
        retained = ("PHANTOWD_RC0_INITIAL_RETENTION_READY original_inode=retained partial_bytes=unchanged "
                    "no_replace=verified retry=verified renewed_provisioning=verified published_state=protected")
        repeated = ("PHANTOWD_RC0_INITIAL_REPEATED_RETENTION retained=3 slots=contiguous originals=matched "
                    "unavailable=refused full=refused renewed=verified")
        reviewed = ("PHANTOWD_RC0_INITIAL_REVIEW_READY busy=refused empty=verified incomplete=verified fifo=refused "
                    "conflict=flagged unknown=flagged published=verified")
        recovered = ("PHANTOWD_RC0_INITIAL_RECOVERY_READY mismatch=refused aliases=refused unknown=retained "
                     "roles=unchanged retry=verified https_admin=verified unmounted=true")
        reboot = "reboot: Restarting system"
        stage_rows = (provision, staged, interrupted)
        recovery_rows = (replay, resume, resume, retained, reviewed, recovered, reboot)
        with tempfile.TemporaryDirectory() as temporary:
            stage_log = pathlib.Path(temporary) / "stage.log"
            recovery_log = pathlib.Path(temporary) / "recover.log"

            def check(stage, recovery, expected, strict=True, repeats=False):
                stage_log.write_text("\n".join(stage) + "\n")
                recovery_log.write_text("\n".join(recovery) + "\n")
                arguments = ["--require-console"] if strict else []
                if repeats:
                    arguments.append("--require-repeated-retention")
                result = subprocess.run(["sh", script, *arguments, stage_log, recovery_log],
                                        check=False, capture_output=True, text=True)
                self.assertEqual(result.returncode, expected, result.stderr)

            check(stage_rows, recovery_rows, 0)
            check(stage_rows[1:], (replay, retained, reviewed, recovered, reboot), 0, strict=False)
            check(stage_rows[1:], recovery_rows, 1)
            check((staged, provision, interrupted), recovery_rows, 1)
            check(stage_rows, (replay, resume, retained, reviewed, recovered, reboot), 1)
            check(stage_rows, (resume, replay, resume, retained, reviewed, recovered, reboot), 1)
            check(stage_rows, (replay, resume, resume, resume, retained, reviewed, recovered, reboot), 1)
            ext2 = "VFS: Mounted root (ext2 filesystem) readonly on device 8:0."
            mount = "EXT4-fs (sdb): mounted filesystem 11111111-2222-3333-4444-555555555555 r/w with ordered data mode."
            stage_with_media = (ext2, mount, *stage_rows)
            recovery_with_media = (ext2, replay, mount, resume, resume, retained, repeated, reviewed, recovered, reboot)
            check(stage_with_media, recovery_with_media, 0, repeats=True)
            check(stage_with_media, tuple(line for line in recovery_with_media if line != repeated), 1, repeats=True)
            check(stage_with_media, (*recovery_with_media[:5], repeated, retained, reviewed, recovered, reboot), 1, repeats=True)
            check(stage_with_media, (*recovery_with_media[:7], repeated, reviewed, recovered, reboot), 1, repeats=True)
            check(stage_with_media, (ext2, replay, mount.replace("11111111", "22222222"), *recovery_with_media[3:]), 1, repeats=True)

    def test_archive_rehearsal_checks_preview_before_opening_images(self):
        script = ROOT / "support/qemu-rc0-archive-rollback.sh"
        with tempfile.TemporaryDirectory() as temporary:
            root = pathlib.Path(temporary)
            metadata = root / "metadata"
            metadata.write_text("{}\n")
            output = root / "uncreated-evidence"
            for approval in ([], ["--approved-manifests", metadata, metadata]):
                with self.subTest(approval=bool(approval)):
                    result = subprocess.run(
                        ["sh", script, "management-rollback", "/bin/true", output,
                         root / "unopened-candidate-checkout", root / "unopened-candidate-image", metadata,
                         root / "unopened-fallback-checkout", root / "unopened-fallback-image", metadata,
                         "--release-preview", metadata, *approval],
                        env=dict(os.environ, TMPDIR=temporary), capture_output=True, text=True, timeout=10,
                    )
                    self.assertEqual(result.returncode, 1, result.stderr)
                    self.assertIn("The paired host release preview does not match", result.stderr)
                    self.assertEqual(result.stdout, "")
                    self.assertFalse(output.exists())

    def test_archive_rehearsal_checks_the_boot_copies_and_records_evidence(self):
        names = ("zImage", "versatile-pb.dtb", "rootfs.ext2", "buildroot.config", "linux.config",
                 "buildroot-show-info.json", "sbom.cdx.json", "license-manifest.csv",
                 "host-license-manifest.csv", "legal-files.sha256")
        with tempfile.TemporaryDirectory() as temporary:
            root = pathlib.Path(temporary)
            scripts = root / "scripts"
            scripts.mkdir()
            for name in ("qemu-rc0-archive-rollback.sh", "rc0-reproducibility-receipt.sh", "compare-build-artifacts.sh",
                         "verify-rc0-release-preview.py"):
                shutil.copyfile(ROOT / "support" / name, scripts / name)
            (scripts / "qemu-rc0-management.sh").write_text(
                'set -eu\n'
                'test "$(cat "$1/rootfs.ext2")" = "candidate rootfs.ext2"\n'
                'case "$4" in\n'
                '    management-rollback|management-interruption|management-staged-interruption|management-partial-interruption) fallback=$PHANTOWD_RC0_MANAGEMENT_ROLLBACK_FROM ;;\n'
                '    nfs-interruption) fallback=$PHANTOWD_RC0_NFS_ROLLBACK_FROM ;;\n'
                '    smb-interruption) fallback=$PHANTOWD_RC0_SMB_UPGRADE_FROM; test "$PHANTOWD_RC0_SMB_ARCHIVE_ROLLBACK" = 1 ;;\n'
                '    iscsi-interruption) fallback=$PHANTOWD_RC0_ISCSI_ROLLBACK_FROM; test "$(cat "$PHANTOWD_RC0_ISCSI_CLIENT")" = "test initiator" ;;\n'
                '    *) exit 2 ;;\n'
                'esac\n'
                'test "$(cat "$fallback/rootfs.ext2")" = "fallback rootfs.ext2"\n'
                'printf "fixture log\\n" > "$3.example.log"\n'
                'if [ "$FIXTURE_TEST_CHANGE" = yes ]; then printf "changed\\n" > "$1/rootfs.ext2"; fi\n'
            )
            trial = scripts / "tests" / "test-revisionstore-media-qemu.sh"
            trial.parent.mkdir()
            checker = "verify-rc0-update-trial-log.awk"
            shutil.copyfile(ROOT / "support/tests" / checker, trial.parent / checker)
            trial.write_text(
                'set -eu\n'
                'test "$4" = trial\n'
                'test "$(cat "$1/rootfs.ext2")" = "candidate rootfs.ext2"\n'
                'test "$(cat "$5/rootfs.ext2")" = "fallback rootfs.ext2"\n'
                'test "$(cat "$PHANTOWD_UPDATE_TRIAL_REVIEW_API")" = "packaged fallback API"\n'
                '(cd "$1" && sha256sum --strict -c SHA256SUMS)\n'
                '(cd "$5" && sha256sum --strict -c SHA256SUMS)\n'
                'candidate=$(sha256sum < "$1/SHA256SUMS")\n'
                'fallback=$(sha256sum < "$5/SHA256SUMS")\n'
                'if [ "$FIXTURE_TEST_CHANGE" = swap-binding ]; then candidate=$fallback; fi\n'
                'printf "RC0 trial boot sets candidate_sha256=%s fallback_sha256=%s\\n" "${candidate%% *}" "${fallback%% *}"\n'
                'echo "PHANTOWD_UPDATE_TRIAL_EXT4 status=verified short_write=verified enospc=verified intent=verified diagnostic=verified normal_unmount=true"\n'
                'if [ "$FIXTURE_TEST_CHANGE" != missing-preflight ]; then\n'
                '    echo "    journal_reboot_qemu_linux_test.go:92: Unobserved candidate: fallback reader verified the preparation format before trial staging."\n'
                'fi\n'
                'cat <<\'LOG\'\n'
                '    journal_reboot_qemu_linux_test.go:136: Unobserved candidate: review distinguished the running preparation boot from an unrecorded candidate.\n'
                'PHANTOWD_UPDATE_TRIAL_BOOT_SEED persisted=boot-observed reset=awaited\n'
                'PHANTOWD_UPDATE_TRIAL_GUEST_RESET kill=SIGKILL same_ext4=true\n'
                'LOG\n'
                '    echo "    journal_reboot_qemu_linux_test.go:208: Fallback publication interrupted after rename retained its intent and withheld confirmation."\n'
                'if [ "$FIXTURE_TEST_CHANGE" != missing-approval ]; then\n'
                '    echo "    journal_reboot_qemu_linux_test.go:209: Fallback publication recovered from an independent receipt and fresh readiness on the same boot."\n'
                'fi\n'
                'if [ "$FIXTURE_TEST_CHANGE" != missing-deadline ]; then\n'
                '    echo "    journal_reboot_qemu_linux_test.go:225: Unobserved candidate: the later kernel recorded deadline review without a candidate boot."\n'
                'fi\n'
                'cat <<\'LOG\'\n'
                '    journal_reboot_qemu_linux_test.go:217: Unobserved candidate: fallback confirmed on a distinct boot after rejecting stale health.\n'
                'PHANTOWD_UPDATE_TRIAL_BOOT_REOPEN original_boot=retained replay=refused review=boot-mismatch fallback=confirmed normal_unmount=true\n'
                '    journal_reboot_qemu_linux_test.go:263: Read-only reboot retained the interrupted fallback publication and still refused confirmation.\n'
                '    journal_reboot_qemu_linux_test.go:281: A new boot could not reuse the previous fallback publication receipt.\n'
                '    journal_reboot_qemu_linux_test.go:255: Unobserved candidate: read-only reboot preserved the fallback confirmation and required review.\n'
                'PHANTOWD_UPDATE_TRIAL_BOOT_AUDIT fallback=retained current_boot=different review=required normal_unmount=true\n'
                'PHANTOWD_REVISIONSTORE_MEDIA_COMPLETE base_unchanged=true authority=false scope=qemu-only\n'
                'LOG\n'
            )
            host = root / "build-output" / "host"
            host_go = host / "bin" / "go"
            host_go.parent.mkdir(parents=True)
            host_go.symlink_to("/bin/true")
            standalone_go = root / "standalone-go"
            standalone_go.write_text('#!/bin/sh\ntest "$*" = "env GOVERSION" && echo go1.26.11\n')
            standalone_go.chmod(0o755)
            sbin = host / "sbin"
            sbin.mkdir()
            for name in ("resize2fs", "mke2fs"):
                tool = sbin / name
                tool.write_text(f'#!/bin/sh\ntest "$1" = -V && echo "{name} 1.47.2"\n')
                tool.chmod(0o755)
            debugfs = sbin / "debugfs"
            debugfs.write_text(
                '#!/bin/sh\nset -eu\n'
                'if [ "$1" = -V ]; then echo "debugfs 1.47.2"; exit 0; fi\n'
                'test "$1" = -R\n'
                'test "${2% *}" = "dump /usr/bin/phantowd-api"\n'
                'test "$(cat "$3")" = "fallback rootfs.ext2"\n'
                'printf "packaged fallback API\\n" > "${2##* }"\n'
            )
            debugfs.chmod(0o755)
            inputs = []
            for role, run in (("candidate", 10), ("fallback", 20)):
                checkout = root / f"{role}-checkout"
                subprocess.run(["git", "init", "-q", "--initial-branch=fixture", checkout], check=True)
                (checkout / "versions.env").write_text("GO_VERSION=1.26.11\n")
                subprocess.run(["git", "add", "versions.env"], cwd=checkout, check=True)
                subprocess.run(
                    ["git", "-c", "user.name=PhantoWD fixture", "-c", "user.email=fixture@example.invalid",
                     "-c", "core.hooksPath=/dev/null", "commit", "-q", "--allow-empty", "--no-gpg-sign",
                     "-m", f"RC0 {role} fixture"],
                    cwd=checkout, check=True,
                )
                commit, tree = subprocess.check_output(
                    ["git", "rev-parse", "HEAD", "HEAD^{tree}"], cwd=checkout, text=True,
                ).splitlines()
                archive = root / role
                images = archive / "rc0-armv5"
                images.mkdir(parents=True)
                identity = f"commit={commit}\ntree={tree}\nrun_id={run}\nrun_attempt=1\n"
                boundary = "flashable=no\ninstallable=no\n"
                (archive / "source-commit.txt").write_text(commit + "\n")
                (archive / "source.txt").write_text(
                    "format=phantowd-rc0-research-source-v2\n" + identity + "lane=one\n" + boundary,
                )
                for name in names:
                    (images / name).write_text(f"{role} {name}\n")
                (images / "host-license-manifest.csv").write_text('"e2fsprogs","1.47.2"\n')
                checksums = subprocess.check_output(["sha256sum", *names], cwd=images, text=True)
                (images / "SHA256SUMS").write_text(checksums)
                receipt = root / f"{role}-receipt"
                receipt.write_text("format=phantowd-rc0-reproducibility-v2\n" + identity + "lanes=one,two\n" +
                                   boundary + "comparison=byte-for-byte\nsha256sums=\n" + checksums)
                inputs.extend([checkout, archive, receipt])

            initiator = root / "fixture-client"
            initiator.write_text("test initiator\n")

            def rehearse(output, change="no", receipts=inputs, mode="nfs-interruption", go=host_go, e2fs=""):
                return subprocess.run(
                    ["sh", scripts / "qemu-rc0-archive-rollback.sh", mode, go, output, *receipts],
                    env=dict(os.environ, TMPDIR=temporary, FIXTURE_TEST_CHANGE=change,
                             PHANTOWD_RC0_ISCSI_CLIENT=str(initiator),
                             PHANTOWD_RC0_TRIAL_E2FS_DIR=str(e2fs)), capture_output=True, text=True,
                )

            standalone_trial = root / "standalone-trial"
            result = rehearse(standalone_trial, mode="trial-interruption", go=standalone_go, e2fs=sbin)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertTrue((standalone_trial / "runner.log").read_text().startswith(
                "trial_host_tools=standalone go=1.26.11 e2fsprogs=1.47.2\n",
            ))
            subprocess.run(["sha256sum", "--quiet", "-c", "evidence.sha256"], cwd=standalone_trial, check=True)
            for go, e2fs, diagnostic in (
                (host_go, sbin, "must match the candidate Go and e2fsprogs versions"),
                (standalone_go, root / "missing-e2fs", "debugfs must match candidate e2fsprogs"),
            ):
                with self.subTest(diagnostic=diagnostic):
                    refused_trial = root / "refused-trial"
                    result = rehearse(refused_trial, mode="trial-interruption", go=go, e2fs=e2fs)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn(diagnostic, result.stderr)
                    self.assertFalse(refused_trial.exists())

            refused = root / "refused"
            result = rehearse(refused, receipts=[*inputs[:-1], inputs[2]])
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("does not match the full comparison receipt", result.stderr)
            self.assertFalse(refused.exists())
            altered = root / "altered"
            result = rehearse(altered, "yes")
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("rootfs.ext2: FAILED", result.stdout)
            self.assertTrue((altered / "rc0-management.example.log").is_file())
            self.assertFalse((altered / "rehearsal.txt").exists())
            for change in ("swap-binding", "missing-preflight", "missing-deadline", "missing-approval"):
                with self.subTest(change=change):
                    changed_trial = root / change
                    result = rehearse(changed_trial, change=change, mode="trial-interruption")
                    self.assertNotEqual(result.returncode, 0, result.stderr)
                    self.assertIn("lacks verified boot sets or ordered deadline and fallback approval evidence", result.stderr)
                    self.assertFalse((changed_trial / "rehearsal.txt").exists())
            for mode in ("management-rollback", "management-interruption", "management-staged-interruption",
                         "management-partial-interruption", "nfs-interruption", "smb-interruption",
                         "iscsi-interruption", "trial-interruption"):
                with self.subTest(mode=mode):
                    verified = root / mode
                    result = rehearse(verified, mode=mode)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    manifest = verified / "evidence.sha256"
                    subprocess.run(["sha256sum", "--quiet", "-c", manifest], cwd=verified, check=True)
                    if mode == "trial-interruption":
                        self.assertIn("fallback-review-api.sha256", manifest.read_text())
                    self.assertIn("evidence_sha256=" + hashlib.sha256(manifest.read_bytes()).hexdigest(),
                                  (verified / "rehearsal.txt").read_text())
                    self.assertEqual((verified / "fallback-comparison.txt").read_bytes(), inputs[-1].read_bytes())
                    if mode == "iscsi-interruption":
                        self.assertEqual((verified / "initiator.sha256").read_text(),
                                         f"{hashlib.sha256(initiator.read_bytes()).hexdigest()}  iscsi-initiator\n")

    def test_interruption_requires_complete_live_session_evidence(self):
        path = ROOT / "support/qemu-rc0-pair.py"
        spec = importlib.util.spec_from_file_location("rc0_pair", path)
        pair = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(pair)
        with tempfile.TemporaryDirectory() as temporary:
            log = pathlib.Path(temporary) / "serial"
            for protocol in pair.INTERRUPTIONS:
                for role, markers in pair.PAIRS[protocol].items():
                    with self.subTest(protocol=protocol, role=role):
                        proof = "\r\n".join(markers)
                        log.write_bytes(proof.encode())
                        self.assertFalse(pair.interruption_ready(protocol, role, log))
                        log.write_bytes((proof + "\r\n").encode())
                        self.assertTrue(pair.interruption_ready(protocol, role, log))
                        for after in (markers[-1], "reboot: Restarting system",
                                      "PHANTOWD_RC0_NFS_CLIENT transport=nfs3-tcp",
                                      "PHANTOWD_LIO_NETWORK_CLIENT unlisted=dropped",
                                      "PHANTOWD_RC0_STATE_UNMOUNTED phase=unexpected"):
                            log.write_bytes((proof + "\r\n" + after + "\r\n").encode())
                            with self.assertRaises(RuntimeError):
                                pair.interruption_ready(protocol, role, log)

    def test_mixed_resource_receipt_requires_complete_guest_evidence(self):
        path = ROOT / "support/qemu-rc0-pair.py"
        spec = importlib.util.spec_from_file_location("rc0_pair", path)
        pair = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(pair)
        observation = (
            "PHANTOWD_RC0_MIXED_OBSERVATION scope=qemu-armv5 init_us=31903751 "
            "transfer_window_us=1353447 system_request_us=42740 "
            "memory_total_bytes=257101824 memory_before_bytes=206204928 "
            "memory_round1_bytes=206233600 memory_round2_bytes=206258176 "
            "cpu_active_ticks=104 cpu_total_ticks=136"
        )
        with tempfile.TemporaryDirectory() as temporary:
            root = pathlib.Path(temporary)
            server, client, source, roster = (
                root / name for name in ("server", "client", "source", "SHA256SUMS")
            )
            server_markers = pair.PAIRS["mixed"]["server"]
            client_markers = pair.PAIRS["mixed"]["client"]
            reboot = "reboot: Restarting system"
            original_source = (
                "format=phantowd-rc0-research-source-v2\ncommit=" + "a" * 40
                + "\ntree=" + "b" * 40 + "\nrun_id=1234\nrun_attempt=2\nlane=one\n"
                "flashable=no\ninstallable=no\n"
            )
            source.write_text(original_source)
            manifest = ("c" * 64 + "  zImage\n").encode()
            roster.write_bytes(manifest)
            command = [sys.executable, "-B", str(path), "--mixed-evidence",
                       server, client, source, roster]
            for label, rows, client_rows in (
                    ("valid", (observation,), (*client_markers, reboot)),
                    ("duplicate", (observation, observation), (*client_markers, reboot)),
                    ("CPU", (observation.replace("104 cpu", "400 cpu"),), (*client_markers, reboot)),
                    ("memory", (observation.replace("206258176", "999999999"),), (*client_markers, reboot)),
                    ("missing client", (observation,), (reboot,)),
                    ("panic", (observation,), (*client_markers, reboot, "Kernel panic"))):
                with self.subTest(label=label):
                    server.write_bytes(
                        ("\r\n".join((*server_markers, *rows, reboot)) + "\r\n").encode()
                    )
                    client.write_text("\n".join(client_rows) + "\n")
                    result = subprocess.run(command, capture_output=True, timeout=5)
                    if label != "valid":
                        self.assertEqual(result.returncode, 1, result.stderr)
                        self.assertEqual(result.stdout, b"")
                        continue
                    self.assertEqual(result.returncode, 0, result.stderr)
                    report = json.loads(result.stdout)
                    self.assertEqual(report["scope"], "qemu-armv5")
                    self.assertEqual(report["observations"]["cpu_active_ticks"], 104)
                    self.assertEqual(report["source"]["lane"], "one")
                    self.assertEqual(report["source"]["run_attempt"], "2")
                    self.assertEqual(report["image_checksums_sha256"],
                                     hashlib.sha256(manifest).hexdigest())
                    self.assertFalse(report["installable"])
                    with self.assertRaisesRegex(RuntimeError, "lacks the socket drain result"):
                        pair.check_guest("mixed", "server", 0, server, require_socket_drain=True)
                    for drain in (pair.MIXED_SOCKET_DRAIN, pair.MIXED_SOCKET_DRAIN + " extra"):
                        server.write_text("\n".join((drain, *server_markers, observation, reboot)) + "\n")
                        if drain == pair.MIXED_SOCKET_DRAIN:
                            pair.check_guest("mixed", "server", 0, server, require_socket_drain=True)
                        else:
                            with self.assertRaisesRegex(RuntimeError, "lacks the socket drain result"):
                                pair.check_guest("mixed", "server", 0, server)
                    for misplaced in ((*server_markers, pair.MIXED_SOCKET_DRAIN),
                                      (pair.MIXED_SOCKET_DRAIN, pair.MIXED_SOCKET_DRAIN, *server_markers)):
                        server.write_text("\n".join((*misplaced, observation, reboot)) + "\n")
                        with self.assertRaisesRegex(RuntimeError, "lacks the socket drain result"):
                            pair.check_guest("mixed", "server", 0, server)
                    server.write_text("\n".join((*server_markers, observation, reboot)) + "\n")
                    with self.assertRaisesRegex(RuntimeError, "lacks the guest memory pressure result"):
                        pair.check_guest("mixed", "server", 0, server, require_memory_pressure=True)
                    pressure = pair.MIXED_PRESSURE_PREFIX + (
                        "allocated_bytes=134217728 before_bytes=205000000 released_bytes=204000000"
                    )
                    under_pressure = observation.replace("memory_round2_bytes=206258176",
                                                         "memory_round2_bytes=71000000")
                    pressure_rows = (*server_markers, under_pressure, pressure, reboot)
                    server.write_text("\n".join(pressure_rows) + "\n")
                    measured = pair.check_guest("mixed", "server", 0, server, require_memory_pressure=True)
                    self.assertEqual(measured["memory_pressure"]["allocated_bytes"], 128 << 20)
                    for bad in (
                            (*pressure_rows, pressure),
                            tuple(row.replace("204000000", "71000000") for row in pressure_rows),
                            tuple(row.replace("71000000", "171000000") for row in pressure_rows)):
                        self.assertIsNone(pair.mixed_observation(bad))
                    with self.assertRaisesRegex(RuntimeError, "lacks the full data volume result"):
                        pair.check_guest("mixed", "client", 0, client, require_full_volume=True)
                    full_volume = pair.MIXED_FULL_VOLUME["client"]
                    client.write_text("\n".join((*client_rows, full_volume)) + "\n")
                    with self.assertRaisesRegex(RuntimeError, "lacks the full-volume iSCSI result"):
                        pair.check_guest("mixed", "client", 0, client, require_full_volume=True)
                    client.write_text("\n".join((*client_rows, full_volume, pair.MIXED_FULL_ISCSI["client"])) + "\n")
                    pair.check_guest("mixed", "client", 0, client, require_full_volume=True)
                    incomplete = subprocess.run(command, capture_output=True, timeout=5)
                    self.assertEqual(incomplete.returncode, 1, incomplete.stderr)
                    self.assertIn(b"lacks a matching full-volume iSCSI result", incomplete.stderr)
                    server.write_text("\n".join((*pressure_rows, pair.MIXED_FULL_ISCSI["server"])) + "\n")
                    completed = subprocess.run(command, capture_output=True, timeout=5)
                    self.assertEqual(completed.returncode, 0, completed.stderr)
                    self.assertEqual(json.loads(completed.stdout)["full_volume_iscsi_luns"], 2)
                    oom = pair.MIXED_OOM_MARKER
                    server_log = server.read_text()
                    client_log = client.read_text()
                    server.write_text(server_log.replace(server_markers[-2], oom + "\n" + server_markers[-2]))
                    incomplete_oom = subprocess.run(command, capture_output=True, timeout=5)
                    self.assertEqual(incomplete_oom.returncode, 1, incomplete_oom.stderr)
                    self.assertIn(b"lacks a matching guest OOM counter", incomplete_oom.stderr)
                    client.write_text(oom + "\n" + client_log)
                    for role, log in (("server", server), ("client", client)):
                        pair.check_guest("mixed", role, 0, log, require_no_oom=True)
                    complete_oom = subprocess.run(command, capture_output=True, timeout=5)
                    self.assertEqual(complete_oom.returncode, 0, complete_oom.stderr)
                    self.assertEqual(json.loads(complete_oom.stdout)["guest_oom_kills"], {"server": 0, "client": 0})
                    server.write_text(server_log)
                    client.write_text(client_log)
                    with client.open("a") as log:
                        log.write(full_volume + "\n")
                    with self.assertRaisesRegex(RuntimeError, "lacks the full data volume result"):
                        pair.check_guest("mixed", "client", 0, client, require_full_volume=True)
                    with self.assertRaisesRegex(RuntimeError, "read-only SquashFS root"):
                        pair.check_guest("mixed", "client", 0, client, squashfs=True)
                    client.write_text("\n".join((pair.SQUASHFS_ROOT, *client_rows)) + "\n")
                    pair.check_guest("mixed", "client", 0, client, squashfs=True)
                    result = subprocess.run(command, capture_output=True, timeout=5)
                    self.assertEqual(result.returncode, 1, result.stderr)
                    self.assertIn(b"ext2 mixed fixture", result.stderr)
                    self.assertEqual(result.stdout, b"")
            client.write_text("\n".join((*client_markers, reboot)) + "\n")
            source.write_text(original_source.replace("lane=one", "lane=three"))
            invalid = subprocess.run(command, capture_output=True, timeout=5)
            self.assertEqual(invalid.returncode, 1, invalid.stderr)
            self.assertEqual(invalid.stdout, b"")

    def test_mixed_oom_receipt_requires_both_guests_to_report_zero(self):
        path = ROOT / "support/qemu-rc0-pair.py"
        spec = importlib.util.spec_from_file_location("rc0_pair", path)
        pair = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(pair)
        valid = pair.MIXED_OOM_MARKER
        server_terminal = pair.PAIRS["mixed"]["server"][-2]
        client_terminal = pair.PAIRS["mixed"]["client"][0]
        for marker in (server_terminal, client_terminal):
            with self.subTest(role_marker=marker):
                self.assertFalse(pair.check_mixed_oom([marker], marker, required=False))
                self.assertTrue(pair.check_mixed_oom([valid, marker], marker, required=True))
                for rows in ([marker], [marker, valid], [valid, valid, marker],
                             [valid.replace("=0", "=1"), marker], [valid + " extra", marker]):
                    with self.assertRaisesRegex(RuntimeError, "guest OOM counter"):
                        pair.check_mixed_oom(rows, marker, required=True)

    def test_client_waits_for_one_complete_live_listener_marker(self):
        path = ROOT / "support/qemu-rc0-pair.py"
        spec = importlib.util.spec_from_file_location("rc0_pair", path)
        pair = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(pair)
        for protocol, readiness in {"mixed": pair.MIXED_LISTENING, "mixed-cooling-loss": pair.MIXED_LISTENING,
                                    "smb": pair.SMB_LISTENING}.items():
            with self.subTest(protocol=protocol):
                self.check_peer_listener(pair, protocol, readiness.encode())

    def check_peer_listener(self, pair, protocol, marker):
        cases = [
            (marker + b"\n", True),
            (marker + b"\r\n", True),
            (marker, False),
            (marker + b" extra\n", False),
            (b"unrelated " + marker + b"\n", False),
            (marker + b"\r\n" + marker + b"\n", False),
        ]
        with tempfile.TemporaryDirectory() as temporary:
            log = pathlib.Path(temporary) / "server.log"
            for contents, accepted in cases:
                with self.subTest(contents=contents):
                    log.write_bytes(contents)
                    worker = mock.Mock()
                    worker.poll.return_value = None
                    with mock.patch.object(pair.time, "monotonic", side_effect=[0, 2]), \
                            mock.patch.object(pair.time, "sleep"):
                        if accepted:
                            pair.wait_for_peer_listener(worker, log, 1, protocol)
                        else:
                            with self.assertRaisesRegex(RuntimeError, "listener deadline expired"):
                                pair.wait_for_peer_listener(worker, log, 1, protocol)
            log.write_bytes(marker + b"\n")
            worker.poll.return_value = 1
            with mock.patch.object(pair.time, "monotonic", return_value=0), \
                    contextlib.redirect_stderr(io.StringIO()):
                with self.assertRaisesRegex(RuntimeError, f"{protocol} server fixture failed"):
                    pair.wait_for_peer_listener(worker, log, 1, protocol)

    def test_nfs_reboot_gate_accepts_crlf_and_requires_one_exact_row(self):
        script = (ROOT / "support/qemu-state-reboot.sh").read_text()
        gate = script[script.index("nfs_reboot="):]
        marker = re.search(r"nfs_reboot='([^']+)'", gate).group(1).encode()
        cases = [(b"", False), (marker + b"\n", True),
                 (marker + b"\r\n", True),
                 (marker + b"\n" + marker + b"\r\n", False),
                 (marker + b" extra\n", False), (marker[:-1] + b"\n", False),
                 (marker[:20] + b"\r" + marker[20:] + b"\n", False)]
        with tempfile.TemporaryDirectory() as temporary:
            log = pathlib.Path(temporary) / "serial.log"
            for data, accepted in cases:
                with self.subTest(data=data):
                    log.write_bytes(data)
                    result = subprocess.run(
                        ["sh", "-eu", "-c", "log=$1\n" + gate,
                         "nfs-proof-gate", str(log)],
                        capture_output=True, text=True)
                    self.assertEqual(result.returncode == 0, accepted)
                    if accepted:
                        self.assertIn("PHANTOWD_STATE_REBOOT_READY", result.stdout)
                    else:
                        self.assertIn("NFS two-kernel controller/policy proof missing or repeated",
                                      result.stderr)

    def test_reproducibility_full_builder_receives_fixture_scratch(self):
        step = workflow_step(
            "Boot and original integration fixtures (45 minute ceiling)",
            "reproducibility.yml")
        self.assertIn('run: sh support/container/run-repro-phase.sh boot ',
                      step)
        driver = ROOT / "support/container/run-repro-phase.sh"
        # Capture the real shell-expanded Docker argv at its external boundary;
        # do not launch Docker, run the builder, or claim a full workflow pass.
        result = subprocess.run(
            ["sh", "-eu", "-c",
             "docker() { printf 'ARG:%s\\n' \"$@\"; }\n"
             "set -- boot fixture-builder fixture-volume\n"
             f". {shlex.quote(str(driver))}"],
            cwd=ROOT, text=True, capture_output=True,
            env=dict(os.environ, BUILD_VOLUME="fixture-volume",
                     BUILD_IMAGE="fixture-builder"), check=True,
        )
        arguments = [line[4:] for line in result.stdout.splitlines()
                     if line.startswith("ARG:")]
        self.assertEqual(arguments[:2], ["run", "--rm"])
        self.assertEqual(arguments[-1],
                         "/external/support/container/build-qemu.sh")
        mounts = []
        for index, argument in enumerate(arguments):
            if argument == "--tmpfs":
                mounts.append(arguments[index + 1])
            elif argument.startswith("--tmpfs="):
                mounts.append(argument.split("=", 1)[1])
        self.assertEqual(
            [mount for mount in mounts
             if mount.split(":", 1)[0] == "/phantowd-qemu-fixture-tmp"],
            ["/phantowd-qemu-fixture-tmp:rw,exec,nosuid,nodev,size=512m"],
        )

    def test_qemu_running_and_single_pending_configuration_contract(self):
        workflow = (ROOT / ".github/workflows/qemu-armv5.yml").read_text()
        concurrency = re.search(r"(?m)^concurrency:\n((?:[ \t]+[^\n]*\n)+)",
                                workflow)
        self.assertIsNotNone(concurrency)
        self.assertEqual(
            concurrency.group(1).splitlines(),
            ["  group: qemu-armv5-${{ github.ref }}",
             "  cancel-in-progress: false"],
        )

    def test_runtime_owner_staging_qualifies_supplied_physical_tmpfs(self):
        tests = ROOT / "support/tests"
        staging = (tests / "test-samba-root-staging.sh").read_text()
        driver = (tests / "test-qemu-runtime-owner.sh").read_text()
        environment = tests / "test-samba-root-staging-environment.sh"
        controls = environment.read_text()
        self.assertIn('tmpdir=${TMPDIR:-/tmp}', staging)
        self.assertIn('cd -P "$tmpdir" && pwd -P', staging)
        qualification = staging.index('awk -v target=')
        self.assertLess(staging.index('cd -P'), qualification)
        self.assertLess(qualification, staging.index('mktemp'))
        self.assertIn('test-samba-root-staging-environment.sh', driver)
        self.assertIn('TMPDIR="$scratch/nested"', controls)
        self.assertIn('"$scratch/proc-link" "$scratch/../../proc"', controls)

    def test_go_recipe_and_installed_sdk_are_checked_before_heavy_tests(self):
        script = (ROOT / "support/container/build-qemu.sh").read_text()
        patch_fixture = script.index(
            '"$external_dir/support/tests/test-buildroot-go-maintenance.sh" '
            '"$buildroot_source"')
        patch_apply = script.index(
            'sh "$external_dir/support/container/'
            'apply-buildroot-go-maintenance.sh" \\\n')
        sdk_build = make_target_position(script, "host-go-bin")
        sdk_check = script.index(
            'sh "$external_dir/support/container/'
            'check-buildroot-go-sdk.sh" \\\n')
        host_test = script.index(
            'sh "$external_dir/support/container/test-api.sh"')
        target_build = script.index("\tphantowd-api-dirclean")
        self.assertLess(patch_fixture, patch_apply)
        self.assertLess(patch_apply, sdk_build)
        self.assertLess(sdk_build, sdk_check)
        self.assertLess(sdk_check, host_test)
        self.assertLess(host_test, target_build)

    def test_make_target_lookup_allows_multiple_targets_not_mentions(self):
        script = ('# host-go-bin\n'
                  'echo host-go-bin\n'
                  'make -C "$source" \\\n'
                  '    O="$output" host-libopenssl host-go-bin\n')
        expected = script.index('make -C')
        self.assertEqual(make_target_position(script, "host-go-bin"), expected)
        self.assertEqual(make_target_position(script, "host-libopenssl"),
                         expected)
        for missing in ("host-go", "libopenssl", "host-go-bin-dirclean"):
            with self.subTest(target=missing):
                with self.assertRaises(AssertionError):
                    make_target_position(script, missing)

    def test_openssl_selection_precedes_board_only_return_and_heavy_work(self):
        script = (ROOT / "support/container/build-qemu.sh").read_text()
        apply = script.index(
            'sh "$external_dir/support/container/'
            'apply-buildroot-openssl-maintenance.sh" \\\n')
        prepare_return = script.index(
            'if [ "${PHANTOWD_PREPARE_ONLY:-0}" = 1 ]; then')
        host_build = make_target_position(script, "host-libopenssl")
        check = ('sh "$external_dir/support/container/'
                 'check-buildroot-openssl-tool.sh" \\\n')
        checks = [
            match.start() for match in re.finditer(re.escape(check), script)
        ]
        full_build = script.index('\n    PARALLEL_JOBS="$build_jobs" '
                                  '-j"$build_jobs"\n')
        self.assertLess(apply, prepare_return)
        self.assertLess(prepare_return, host_build)
        self.assertEqual(len(checks), 2)
        self.assertLess(host_build, checks[0])
        self.assertLess(checks[0], script.index(
            'sh "$external_dir/support/container/test-api.sh"'))
        self.assertLess(full_build, checks[1])
        for name in ("a", "b", "b2"):
            with self.subTest(stage=name):
                board = (ROOT / f"support/container/"
                         f"build-ex4-stage-{name}.sh").read_text()
                self.assertLess(make_target_position(board, "host-libopenssl"),
                                board.index(check))
        board = (ROOT / "support/container/build-ex4-stage-b2.sh").read_text()
        self.assertLess(board.index(check),
                        make_target_position(board, "linux-configure"))

    def test_leased_nas_plan_requires_exact_quiet_receipt(self):
        marker = (
            "PHANTOWD_NFS_LEASED_PLAN_READY policy=original_lease identity=original_lease "
            "storage=mounted_owner complete_candidate=true mutation_blocked=true "
            "released_refused=true planner_writes=false root_capture=false activation=false "
            "scope=disposable-qemu-only"
        )
        source = (ROOT / "support/qemu-smoke.sh").read_text()
        line = next(line.strip() for line in source.splitlines()
                    if line.strip().startswith("if ! ") and marker in line)
        command = line[len("if ! "):-len("; then")]
        cases = [("LF", marker + "\n", True), ("CRLF", marker + "\r\n", True),
                 ("missing", "", False), ("duplicate", (marker + "\n") * 2, False),
                 ("prefixed", "prefix " + marker + "\n", False)]
        cases += [(field, marker.replace(field, replacement) + "\n", False)
                  for field, replacement in (
                      ("policy=original_lease", "policy=caller_snapshot"),
                      ("identity=original_lease", "identity=caller_snapshot"),
                      ("complete_candidate=true", "complete_candidate=false"),
                      ("mutation_blocked=true", "mutation_blocked=false"),
                      ("released_refused=true", "released_refused=false"),
                      ("planner_writes=false", "planner_writes=true"),
                      ("root_capture=false", "root_capture=true"),
                      ("activation=false", "activation=true"),
                      ("scope=disposable-qemu-only", "scope=product"))]
        with tempfile.TemporaryDirectory() as temporary:
            log = pathlib.Path(temporary) / "serial.log"
            for label, payload, accepted in cases:
                with self.subTest(label=label):
                    log.write_bytes(payload.encode("ascii"))
                    result = subprocess.run(["sh", "-c", command], capture_output=True,
                        env={**os.environ, "log_file": str(log)}, timeout=3)
                    self.assertEqual(result.returncode == 0, accepted)
                    self.assertEqual(result.stdout, b"")

    def test_nfs_source_roots_require_exact_quiet_receipt(self):
        marker = (
            "PHANTOWD_NFS_SOURCE_ROOTS_READY roots=2 roster=original_lease "
            "mixed_roles=true whole_volume=true absent_refused=true symlink_refused=true "
            "replacement_review=true restored_refused=true parent_close_blocked=true "
            "capture_writes=false kernel_backend=false service=false scope=disposable-qemu-only"
        )
        source = (ROOT / "support/qemu-smoke.sh").read_text()
        line = next(line.strip() for line in source.splitlines()
                    if line.strip().startswith("if ! ") and marker in line)
        command = line[len("if ! "):-len("; then")]
        cases = [("LF", marker + "\n", True),
                 ("CRLF", marker + "\r\n", True), ("missing", "", False),
                 ("duplicate", (marker + "\n") * 2, False),
                 ("prefixed", "prefix " + marker + "\n", False)]
        cases += [(field, marker.replace(field, replacement) + "\n", False)
                  for field, replacement in (
                      ("roots=2", "roots=1"),
                      ("replacement_review=true", "replacement_review=false"),
                      ("parent_close_blocked=true", "parent_close_blocked=false"),
                      ("capture_writes=false", "capture_writes=true"),
                      ("kernel_backend=false", "kernel_backend=true"),
                      ("service=false", "service=true"),
                      ("scope=disposable-qemu-only", "scope=product"))]
        with tempfile.TemporaryDirectory() as temporary:
            log = pathlib.Path(temporary) / "serial.log"
            for label, payload, accepted in cases:
                with self.subTest(label=label):
                    log.write_bytes(payload.encode("ascii"))
                    result = subprocess.run(
                        ["sh", "-c", command], capture_output=True,
                        env={**os.environ, "log_file": str(log)}, timeout=3,
                    )
                    self.assertEqual(result.returncode == 0, accepted)
                    self.assertEqual(result.stdout, b"")

    def test_nfs_source_prerequisites_require_exact_quiet_receipt(self):
        marker = (
            "PHANTOWD_NFS_SOURCE_PREREQUISITES_READY original_roster=true "
            "fresh_storage=true changed_owner_refused=true constructor_review=model "
            "cleanup_not_called=true lease_retained=true root_capture=false "
            "kernel_backend=false activation=false scope=disposable-qemu-only"
        )
        source = (ROOT / "support/qemu-smoke.sh").read_text()
        line = next(line.strip() for line in source.splitlines()
                    if line.strip().startswith("if ! ") and marker in line)
        command = line[len("if ! "):-len("; then")]
        cases = [("LF", marker + "\n", True),
                 ("CRLF", marker + "\r\n", True), ("missing", "", False),
                 ("duplicate", (marker + "\n") * 2, False),
                 ("prefixed", "prefix " + marker + "\n", False)]
        cases += [(field, marker.replace(field, replacement) + "\n", False)
                  for field, replacement in (
                      ("fresh_storage=true", "fresh_storage=false"),
                      ("constructor_review=model", "constructor_review=actual"),
                      ("lease_retained=true", "lease_retained=false"),
                      ("root_capture=false", "root_capture=true"),
                      ("activation=false", "activation=true"),
                      ("scope=disposable-qemu-only", "scope=product"))]
        with tempfile.TemporaryDirectory() as temporary:
            log = pathlib.Path(temporary) / "serial.log"
            for label, payload, accepted in cases:
                with self.subTest(label=label):
                    log.write_bytes(payload.encode("ascii"))
                    result = subprocess.run(
                        ["sh", "-c", command], capture_output=True,
                        env={**os.environ, "log_file": str(log)}, timeout=3,
                    )
                    self.assertEqual(result.returncode == 0, accepted)
                    self.assertEqual(result.stdout, b"")

    def test_nfs_kernel_activation_requires_actual_io_and_clean_teardown(self):
        marker = (
            "PHANTOWD_NFS_KERNEL_READY kernel_backend=true activation=true "
            "protocol=nfs3 transport=tcp read=true write=true teardown=clean "
            "scope=qemu-loopback-only"
        )
        source = (ROOT / "support/qemu-smoke.sh").read_text()
        line = next(line.strip() for line in source.splitlines()
                    if line.strip().startswith("if ! ") and marker in line)
        command = line[len("if ! "):-len("; then")]
        cases = [("LF", marker + "\n", True),
                 ("CRLF", marker + "\r\n", True), ("missing", "", False),
                 ("duplicate", (marker + "\n") * 2, False),
                 ("prefixed", "prefix " + marker + "\n", False)]
        cases += [(field, marker.replace(field, replacement) + "\n", False)
                  for field, replacement in (
                      ("kernel_backend=true", "kernel_backend=false"),
                      ("activation=true", "activation=false"),
                      ("write=true", "write=false"),
                      ("teardown=clean", "teardown=uncertain"),
                      ("scope=qemu-loopback-only", "scope=product"))]
        with tempfile.TemporaryDirectory() as temporary:
            log = pathlib.Path(temporary) / "serial.log"
            for label, payload, accepted in cases:
                with self.subTest(label=label):
                    log.write_bytes(payload.encode("ascii"))
                    result = subprocess.run(
                        ["sh", "-c", command], capture_output=True,
                        env={**os.environ, "log_file": str(log)}, timeout=3,
                    )
                    self.assertEqual(result.returncode == 0, accepted)
                    self.assertEqual(result.stdout, b"", "receipt check must not relay serial data")

    def test_nfs_restart_requires_persisted_bytes_and_inert_handles(self):
        marker = (
            "PHANTOWD_NFS_KERNEL_RESTART_READY cycles=2 kernel_backend=true "
            "activation=true persisted_bytes=true closed_handles=inert "
            "teardown=clean scope=qemu-loopback-only"
        )
        source = (ROOT / "support/qemu-smoke.sh").read_text()
        line = next(line.strip() for line in source.splitlines()
                    if line.strip().startswith("if ! ") and marker in line)
        command = line[len("if ! "):-len("; then")]
        cases = [(marker + "\n", True), (marker + "\r\n", True),
                 ("", False), ((marker + "\n") * 2, False)]
        cases += [(marker.replace(field, replacement) + "\n", False)
                  for field, replacement in (
                      ("cycles=2", "cycles=1"),
                      ("persisted_bytes=true", "persisted_bytes=false"),
                      ("closed_handles=inert", "closed_handles=unknown"),
                      ("teardown=clean", "teardown=uncertain"))]
        with tempfile.TemporaryDirectory() as temporary:
            log = pathlib.Path(temporary) / "serial.log"
            for payload, accepted in cases:
                log.write_text(payload, encoding="ascii", newline="")
                result = subprocess.run(
                    ["sh", "-c", command], capture_output=True,
                    env={**os.environ, "log_file": str(log)}, timeout=3)
                self.assertEqual(result.returncode == 0, accepted)
                self.assertEqual(result.stdout, b"")

    def test_inherited_admin_directory_requires_exact_unique_receipt(self):
        marker = ("PHANTOWD_ADMIN_STATE_GRANT_READY standard_main=true "
                  "modes=directory-fd,path api_uid=65534 private_parent=denied "
                  "credentials_retained=true original_directory=true "
                  "scope=disposable-qemu-only")
        source = (ROOT / "support/qemu-smoke.sh").read_text()
        line = next(row.strip() for row in source.splitlines()
                    if row.strip().startswith("if ! ") and marker in row)
        command = line[len("if ! "):-len("; then")]
        cases = [(marker + "\n", True), (marker + "\r\n", True), ("", False),
                 ((marker + "\n") * 2, False), ("prefix " + marker + "\n", False),
                 (marker + " suffix\n", False), (marker[:-1] + "\n", False),
                 (marker.replace("private_parent=denied", "private_parent=allowed") + "\n", False)]
        with tempfile.TemporaryDirectory() as temporary:
            log = pathlib.Path(temporary) / "serial.log"
            for payload, accepted in cases:
                log.write_bytes(payload.encode("ascii"))
                result = subprocess.run(["sh", "-c", command], capture_output=True,
                                        env={**os.environ, "log_file": str(log)}, timeout=3)
                self.assertEqual(result.returncode == 0, accepted)
                self.assertEqual(result.stdout, b"")

    def test_ordered_nfs_activation_requires_exact_unique_receipt(self):
        marker = (
            "PHANTOWD_NFS_ORDERED_POLICY_READY original_owner=true "
            "ordered_writer=true receipt=verified reactivation=verified "
            "kernel_backend=true activation=true scope=qemu-loopback-only"
        )
        source = (ROOT / "support/qemu-smoke.sh").read_text()
        line = next(line.strip() for line in source.splitlines()
                    if line.strip().startswith("if ! ") and marker in line)
        command = line[len("if ! "):-len("; then")]
        cases = [("LF", marker + "\n", True),
                 ("CRLF", marker + "\r\n", True), ("missing", "", False),
                 ("duplicate", (marker + "\n") * 2, False),
                 ("prefixed", "prefix " + marker + "\n", False)]
        cases += [(field, marker.replace(field, replacement) + "\n", False)
                  for field, replacement in (
                      ("original_owner=true", "original_owner=false"),
                      ("ordered_writer=true", "ordered_writer=false"),
                      ("receipt=verified", "receipt=uncertain"),
                      ("reactivation=verified", "reactivation=unknown"),
                      ("kernel_backend=true", "kernel_backend=false"),
                      ("activation=true", "activation=false"),
                      ("scope=qemu-loopback-only", "scope=product"))]
        with tempfile.TemporaryDirectory() as temporary:
            log = pathlib.Path(temporary) / "serial.log"
            for label, payload, accepted in cases:
                with self.subTest(label=label):
                    log.write_bytes(payload.encode("ascii"))
                    result = subprocess.run(
                        ["sh", "-c", command], capture_output=True,
                        env={**os.environ, "log_file": str(log)}, timeout=3)
                    self.assertEqual(result.returncode == 0, accepted)
                    self.assertEqual(result.stdout, b"")

    def test_nfs_fresh_check_requires_exact_unique_serial_evidence(self):
        marker = (
            "PHANTOWD_NFS_CHECKED_LIFETIME_READY fresh_check=true "
            "input_loss_review=true stop_before_release=true memory_only=true "
            "kernel_backend=false restart=false activation=false "
            "scope=disposable-qemu-only"
        )
        source = (ROOT / "support/qemu-smoke.sh").read_text()
        line = next(line.strip() for line in source.splitlines()
                    if line.strip().startswith("if ! ") and marker in line)
        command = line[len("if ! "):-len("; then")]
        cases = [("LF", marker + "\n", True),
                 ("CRLF", marker + "\r\n", True), ("missing", "", False),
                 ("duplicate", (marker + "\n") * 2, False),
                 ("prefixed", "prefix " + marker + "\n", False)]
        cases += [(field, marker.replace(field, replacement) + "\n", False)
                  for field, replacement in (
                      ("input_loss_review=true", "input_loss_review=false"),
                      ("stop_before_release=true", "stop_before_release=false"),
                      ("kernel_backend=false", "kernel_backend=true"),
                      ("activation=false", "activation=true"),
                      ("scope=disposable-qemu-only", "scope=product"))]
        with tempfile.TemporaryDirectory() as temporary:
            log = pathlib.Path(temporary) / "serial.log"
            for label, payload, accepted in cases:
                with self.subTest(label=label):
                    log.write_bytes(payload.encode("ascii"))
                    result = subprocess.run(
                        ["sh", "-c", command], capture_output=True,
                        env={**os.environ, "log_file": str(log)}, timeout=3,
                    )
                    self.assertEqual(result.returncode == 0, accepted)
                    self.assertEqual(result.stdout, b"", "receipt check must not relay serial data")

    def test_enrollment_lookup_requires_exact_unique_serial_evidence(self):
        marker = (
            "PHANTOWD_M24_NATIVE_ENROLLMENT_LOOKUP_READY accounts=2 "
            "before_enrollment=true private_groups=true files_only=true "
            "foreign_omitted=true journals_unchanged=true json_refused=true "
            "installed=false activation=false scope=disposable-qemu-only"
        )
        source = (ROOT / "support/qemu-smoke.sh").read_text()
        line = next(line.strip() for line in source.splitlines()
                    if line.strip().startswith("if ! ") and marker in line)
        command = line[len("if ! "):-len("; then")]
        with tempfile.TemporaryDirectory() as temporary:
            log = pathlib.Path(temporary) / "serial.log"
            cases = [("LF", marker + "\n", True),
                     ("CRLF", marker + "\r\n", True),
                     ("absent", "", False),
                     ("duplicate", (marker + "\n") * 2, False),
                     ("prefixed", "prefix " + marker + "\n", False)]
            cases += [(field, marker.replace(field, replacement) + "\n",
                       False) for field, replacement in (
                           ("accounts=2", "accounts=1"),
                           ("scope=disposable-qemu-only", "scope=product"),
                           ("installed=false", "installed=true"),
                           ("activation=false", "activation=true"),
                           ("private_groups=true", "private_groups=false"),
                           ("before_enrollment=true",
                            "before_enrollment=false"),
                           ("journals_unchanged=true",
                            "journals_unchanged=false"),
                           ("files_only=true", "files_only=false"),
                           ("foreign_omitted=true", "foreign_omitted=false"),
                           ("json_refused=true", "json_refused=false"))]
            for label, payload, accepted in cases:
                with self.subTest(label=label):
                    log.write_bytes(payload.encode("ascii"))
                    result = subprocess.run(
                        ["sh", "-c", command], capture_output=True,
                        env={**os.environ, "log_file": str(log)}, timeout=3,
                    )
                    self.assertEqual(result.returncode == 0, accepted)

    def test_owner_nss_marker_accepts_crlf_but_not_altered_evidence(self):
        marker = (
            "PHANTOWD_M41_OWNER_SAMBA_NSS_READY identity=owner_passdb "
            "storage=mounted_roster locks=ordered native_private_groups=true "
            "files_only=true census_refusals=2 desired_roundtrip=true "
            "journals_unchanged=true stale_refused=true installed=false "
            "activation=false scope=disposable-qemu-only"
        )
        source = (ROOT / "support/qemu-smoke.sh").read_text()
        # Execute the driver's real check against synthetic serial logs;
        # this proves command-boundary behavior, not a QEMU guest pass.
        line = next(line.strip() for line in source.splitlines()
                    if line.strip().startswith("if ! ") and marker in line)
        command = line[len("if ! "):-len("; then")]
        with tempfile.TemporaryDirectory() as temporary:
            log = pathlib.Path(temporary) / "serial.log"
            for label, payload, accepted in (
                    ("LF", marker + "\n", True),
                    ("serial CRLF", marker + "\r\n", True),
                    ("wrong scope", marker.replace(
                        "scope=disposable-qemu-only", "scope=product")
                     + "\r\n", False),
                    ("prefixed", "prefix " + marker + "\r\n", False),
                    ("partial", marker.replace("census_refusals=2 ", "")
                     + "\r\n", False),
                    ("embedded CR", marker.replace("identity=", "iden\rtity=")
                     + "\r\n", False)):
                with self.subTest(label=label):
                    log.write_bytes(payload.encode("ascii"))
                    result = subprocess.run(
                        ["sh", "-c", command], capture_output=True,
                        env={**os.environ, "log_file": str(log)}, timeout=3,
                    )
                    self.assertEqual(result.returncode == 0, accepted)

    def test_identity_consumer_marker_requires_exact_serial_evidence(self):
        marker = (
            "PHANTOWD_M44_IDENTITY_CONSUMER_READY owner_close=busy "
            "unchanged_verified=true credential_disable=true "
            "new_login_denied=true reenable_verified=true review_sticky=true "
            "stale_acquire_refused=true release_no_mutation=true "
            "service_owner=false scope=disposable-qemu-only"
        )
        source = (ROOT / "support/qemu-smoke.sh").read_text()
        line = next(line.strip() for line in source.splitlines()
                    if line.strip().startswith("if ! ") and marker in line)
        command = line[len("if ! "):-len("; then")]
        with tempfile.TemporaryDirectory() as temporary:
            log = pathlib.Path(temporary) / "serial.log"
            for label, payload, accepted in (
                    ("LF", marker + "\n", True),
                    ("serial CRLF", marker + "\r\n", True),
                    ("wrong scope", marker.replace(
                        "scope=disposable-qemu-only", "scope=product")
                     + "\r\n", False),
                    ("false service claim", marker.replace(
                        "service_owner=false", "service_owner=true")
                     + "\r\n", False),
                    ("partial", marker.replace("review_sticky=true ", "")
                     + "\r\n", False),
                    ("prefixed", "prefix " + marker + "\r\n", False)):
                with self.subTest(label=label):
                    log.write_bytes(payload.encode("ascii"))
                    result = subprocess.run(
                        ["sh", "-c", command], capture_output=True,
                        env={**os.environ, "log_file": str(log)}, timeout=3,
                    )
                    self.assertEqual(result.returncode == 0, accepted)

    def test_pinned_container_avoids_unnecessary_cmake_bootstrap(self):
        # The archived PR78 build spent ~11 minutes building host-cmake,
        # which cannot itself use ccache. Buildroot's ordinary host-tool
        # suitability check must remain responsible for selecting/fallback.
        dockerfile = (ROOT / "support/docker/Dockerfile").read_text()
        self.assertIn("        cmake \\\n", dockerfile)
        self.assertIn("COPY support/docker/debian-snapshot.sources",
                      dockerfile)
        self.assertNotIn("pip install", dockerfile)
        script = (ROOT / "support/container/build-qemu.sh").read_text()
        self.assertNotIn("BR2_CMAKE=", script)
        self.assertNotIn("BR2_CMAKE_HOST_DEPENDENCY=", script)
        probe = script.index('"$external_dir/support/tests/'
                             'test-buildroot-system-cmake.sh" \\\n')
        self.assertLess(probe, make_target_position(script, "host-go-bin"))
        fixture = (ROOT / "support/tests/test-buildroot-system-cmake.sh")
        fixture = fixture.read_text()
        self.assertIn("O=\"$scratch/output\"", fixture)
        self.assertIn("check-host-cmake.sh", fixture)
        self.assertIn("HOST_CCACHE_DEPENDENCIES", fixture)
        self.assertNotIn("BR2_CMAKE=", fixture.replace(
            "'BR2_CMAKE=/usr/bin/cmake'", ""))

    def test_system_cmake_fixture_refuses_missing_host_tool(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = pathlib.Path(temporary)
            source = directory / "source"
            external = directory / "external"
            source.mkdir()
            (source / ".phantowd-source-ready").touch()
            (external / "configs").mkdir(parents=True)
            (external / "configs/phantowd_qemu_armv5_defconfig").touch()
            result = subprocess.run(
                ["sh", str(ROOT / "support/tests/"
                           "test-buildroot-system-cmake.sh"),
                 str(source), str(external)],
                text=True, capture_output=True, timeout=3,
                env={**os.environ, "PATH": str(directory / "empty")},
                executable="/bin/sh",
            )
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("must provide /usr/bin/cmake", result.stderr)
            self.assertNotIn("PHANTOWD_SYSTEM_CMAKE_READY", result.stdout)

    def test_local_full_lane_checks_exact_fuzz_roster_before_build(self):
        runner = (ROOT / "support/container/test-api.sh").read_text()
        checker = (ROOT / "support/"
                   "test-firmware-workflow-paths.sh").read_text()
        declarations = re.findall(
            r'^require_fixed_fuzz_campaigns '
            r'"\$repo_root/support/container/test-api.sh" ([1-9][0-9]*)$',
            checker, re.MULTILINE,
        )
        campaigns = [line for line in runner.splitlines()
                     if "-fuzztime=" in line]
        self.assertEqual(declarations, [str(len(campaigns))])
        for target, package in (
                ("FuzzDecode", "networkpolicy"),
                ("FuzzWireConsume", "networkinventory"),
                ("FuzzRoute", "networkinventory"),
                ("FuzzRule", "networkinventory"),
                ("FuzzNextHopObject", "networkinventory")):
            expected = (
                '"$go_binary" test -run \'^$\' '
                f"-fuzz '^{target}$' -fuzztime=25000x -parallel=2 "
                f"./internal/{package}")
            self.assertEqual(campaigns.count(expected), 1)
        full = (ROOT / "support/container/build-qemu.sh").read_text()
        invocation = ('sh "$external_dir/support/'
                      'test-firmware-workflow-paths.sh"')
        self.assertIn(invocation, full)
        self.assertLess(full.index(invocation), full.index("shellcheck -s sh"))
        broker = (ROOT / "support/tests/"
                  "test-storage-broker-buildroot.sh").read_text()
        self.assertIn('git -c safe.directory="$repo_root" -C "$repo_root"',
                      broker)

    def test_network_inventory_requires_actual_kernel_assertion(self):
        smoke = (ROOT / "support/qemu-smoke.sh").read_text()
        selftest = (ROOT / "src/phantowd-api/selftest.go").read_text()
        fixture = (ROOT / "src/phantowd-api/"
                   "network_inventory_qemu_linux.go").read_text()
        for claim in ("PHANTOWD_NETWORK_INVENTORY_READY", "kernel=true",
                      "repeated=true", "routes=true", "fib_only=true",
                      "rules=true", "nexthops=true", "object_fixture=true",
                      "address_fixture=true", "counts_redacted=true",
                      "json_refused=true"):
            self.assertIn(claim, smoke)
            self.assertIn(claim, selftest)
        self.assertIn("exerciseQEMUNetworkInventory()", selftest)
        self.assertIn("networkinventory.Collect(context.Background())",
                      fixture)
        self.assertIn("networkinventory.Recheck(context.Background(),o)",
                      fixture.replace(" ", ""))
        self.assertIn("summary.Routes < 1", fixture)
        self.assertIn("summary.Rules < 1", fixture)
        self.assertIn("networkinventory.QEMUObjectFixture()", fixture)
        self.assertIn("networkinventory.QEMUAddressFixture()", fixture)
        collector = (ROOT / "src/phantowd-api/internal/networkinventory/"
                     "collect_linux.go").read_text()
        self.assertIn("r.query(ctx, unix.RTM_GETNEXTHOP, "
                      "unix.RTM_NEWNEXTHOP, unix.AF_UNSPEC)", collector)
        runner = (ROOT / "support/container/test-api.sh").read_text()
        for gate in ("TestQEMUNetworkPolicy", "TestQEMUNetworkInventory",
                     "FuzzWireConsume", "FuzzRoute", "FuzzRule",
                     "FuzzNextHopObject"):
            self.assertIn(gate, runner)

    def test_network_policy_requires_same_boot_guest_assertion(self):
        smoke = (ROOT / "support/qemu-smoke.sh").read_text()
        selftest = (ROOT / "src/phantowd-api/selftest.go").read_text()
        fixture = (ROOT / "src/phantowd-api/"
                   "networkpolicy_selftest.go").read_text()
        for claim in ("PHANTOWD_NETWORK_POLICY_READY", "dual_stack=true",
                      "conflict_refused=true", "strict_json=true",
                      "apply=false"):
            self.assertIn(claim, smoke)
            self.assertIn(claim, selftest)
        self.assertIn("exerciseQEMUNetworkPolicy()", selftest)
        self.assertIn('networkpolicy.Decode(strings.NewReader(input))',
                      fixture)
        self.assertIn('"192.0.2.10/16"', fixture)

    def test_smart_census_witness_set_requires_actual_guest_assertion(self):
        smoke = (ROOT / "support/qemu-smoke.sh").read_text()
        md = (ROOT / "src/phantowd-api/md_stack_qemu_linux.go").read_text()
        fixture = (ROOT / "src/phantowd-api/"
                   "smart_census_witness_set_qemu_linux.go").read_text()
        marker = "PHANTOWD_SMART_CENSUS_WITNESS_SET_READY"
        self.assertIn(marker, smoke)
        self.assertIn(marker, md)
        self.assertIn("exerciseQEMUSMARTCensusWitnessSet()", md)
        for claim in ("leaves=7", "rollback_no_leak=true",
                      "review_pins_retained=true",
                      "reader_failure_sticky=true", "explicit_release=true"):
            self.assertIn(claim, smoke)
            self.assertIn(claim, md)
        self.assertIn("fs.ReadLinkFS = (*qemuSMARTWitnessSetFS)(nil)", fixture)
        self.assertIn("Readdirnames(129)", fixture)

    def test_smart_generation_witness_requires_actual_md_guest_assertion(self):
        marker = "PHANTOWD_SMART_FD_WITNESS_READY"
        smoke = (ROOT / "support/qemu-smoke.sh").read_text()
        md = (ROOT / "src/phantowd-api/md_stack_qemu_linux.go").read_text()
        fixture = (ROOT / "src/phantowd-api/"
                   "smart_witness_qemu_linux.go").read_text()
        self.assertIn(marker, smoke)
        self.assertIn(marker, md)
        self.assertIn("metadata_ioctl=BLKGETDISKSEQ", smoke)
        self.assertIn("smart_command=false", smoke)
        self.assertIn("VerifyQEMUStickyReview", fixture)
        self.assertIn('[]string{"sde", "sdf"}', fixture)
        self.assertIn("sameSMARTDiskCensus(before, after)", fixture)

    def test_smart_census_requires_both_actual_guest_assertions(self):
        smoke = (ROOT / "support/qemu-smoke.sh").read_text()
        census = (ROOT / "src/phantowd-api/selftest.go").read_text()
        md = (ROOT / "src/phantowd-api/md_stack_qemu_linux.go").read_text()
        for marker, producer in (
            ("PHANTOWD_SMART_SYSFS_CENSUS_READY", census),
            ("PHANTOWD_SMART_MD_CENSUS_READY", md),
        ):
            self.assertIn(marker, smoke)
            self.assertIn(marker, producer)
        self.assertIn("active_md_members=2", smoke)
        self.assertIn("command_admitted=false", smoke)
        self.assertIn("device_opened=false", smoke)

    def test_runtime_code_owner_disposable_lane_is_bounded(self):
        init = (ROOT / "support/tests/runtime-owner-init.sh").read_text()
        self.assertLess(init.index('mount -t tmpfs'),
                        init.index('export TMPDIR=/run'))
        self.assertLess(init.index('export TMPDIR=/run'),
                        init.index('-test.run'))
        self.assertIn('-test.count=3 -test.cpu=1', init)
        script = (ROOT / "support/container/build-qemu.sh").read_text()
        self.assertIn('support/tests/test-qemu-runtime-owner.sh', script)
        self.assertIn('qemu-runtime-owner-failure.log', script)
        fixture = (ROOT / "support/tests/test-qemu-runtime-owner.sh")
        fixture = fixture.read_text()
        self.assertIn('format=raw,if=scsi,snapshot=on', fixture)
        self.assertIn('rootwait ro panic=-1', fixture)
        self.assertIn('timeout --signal=TERM --kill-after=5 120', fixture)
        self.assertEqual(fixture.count('qemu-system-arm \\\n'), 1)
        self.assertIn('PHANTOWD_CODE_OWNER_BASE_UNCHANGED', fixture)
        self.assertIn('PHANTOWD_CODE_OWNER_FORCED_REVIEW_READY', fixture)
        self.assertIn(
            "supervised='PHANTOWD_CODE_OWNER_SUPERVISION_READY "
            "canceled=true drift=true unexpected_exit=true forced_review=true "
            "group_reaped=true pins_retained=true concurrent_refused=true "
            "scope=qemu-only'", fixture
        )
        self.assertIn(
            '"$expected" "$supervised" "$scan" "$review" "$forced" '
            'PHANTOWD_CODE_OWNER_DONE', fixture
        )
        scan_source = (ROOT / "src/phantowd-api/cmd/"
                       "qemu-runtime-bundle/scan_drift.go").read_text()
        scan_marker = re.search(
            r'fmt.Println\("(PHANTOWD_CODE_OWNER_SCAN_READY[^\"]*)"\)',
            scan_source)
        self.assertIsNotNone(scan_marker)
        self.assertIn("scan='" + scan_marker.group(1) + "'", fixture)
        self.assertIn('//go:build qemu && linux', scan_source)
        release = fixture.index('rm -rf "$scratch/go-cache"',
                                fixture.index('"$go_binary" build'))
        self.assertLess(release, fixture.index('cp "$base/rootfs.ext2"'))

    def test_perl_regression_precedes_build_and_scoped_refresh(self):
        script = (ROOT / "support/container/build-qemu.sh").read_text()
        regression = script.index(
            '"$external_dir/support/tests/test-perl-configure-date.py" \\\n'
        )
        full_build = script.index('\n    PARALLEL_JOBS="$build_jobs" '
                                  '-j"$build_jobs"\n')
        self.assertLess(regression, full_build)
        self.assertIn('PARALLEL_JOBS="$build_jobs" host-perl-dirclean', script)
        self.assertIn('"$perl_inputs_previous" != "$perl_patch_digest"',
                      script)
        self.assertIn('Perl patch changed during the build', script)
        audited_source = script.index(
            '"$output_dir/build/host-perl-5.40.5/Configure" >/dev/null'
        )
        stamp = script.index(
            'mv "$perl_inputs_stamp.part" "$perl_inputs_stamp"')
        self.assertLess(full_build, audited_source)
        self.assertLess(audited_source, stamp)

    def test_smoke_budget_is_explicit_finite_and_not_a_retry(self):
        script = (ROOT / "support/qemu-smoke.sh").read_text()
        self.assertIn(
            'smoke_timeout=${PHANTOWD_QEMU_SMOKE_TIMEOUT_SECONDS:-240}', script
        )
        self.assertIn('while [ "$attempt" -lt "$smoke_timeout" ]', script)
        self.assertIn('timeout_seconds=$smoke_timeout', script)
        self.assertEqual(script.count('"$qemu_binary" \\\n'), 1)

    def test_invalid_smoke_budget_fails_before_fixture_or_qemu(self):
        for value in ("0", "301", "-1", "+120", "001", "2.5", "x", " ",
                      "9" * 30):
            with self.subTest(value=value):
                result = subprocess.run(
                    ["sh", str(ROOT / "support/qemu-smoke.sh"),
                     "/nonexistent-budget-test"], capture_output=True,
                    text=True, timeout=3,
                    env={**os.environ,
                         "PHANTOWD_QEMU_SMOKE_TIMEOUT_SECONDS": value},
                )
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("QEMU smoke timeout must", result.stderr)
                self.assertNotIn("Missing QEMU artifact", result.stderr)

    def test_valid_smoke_budget_does_not_bypass_artifact_validation(self):
        for value in ("1", "120", "240", "300"):
            with self.subTest(value=value):
                result = subprocess.run(
                    ["sh", str(ROOT / "support/qemu-smoke.sh"),
                     "/nonexistent-budget-test"], capture_output=True,
                    text=True, timeout=3,
                    env={**os.environ,
                         "PHANTOWD_QEMU_SMOKE_TIMEOUT_SECONDS": value},
                )
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("Missing QEMU artifact", result.stderr)
                self.assertNotIn("QEMU smoke timeout must", result.stderr)

    def test_local_and_ci_fixture_tmpfs_fit_native_owner_compilation(self):
        # A real cold owner-fixture compile exhausted the former 128 MiB.
        # The final native/Go probe passes with this bounded 512 MiB budget.
        mount = "/phantowd-qemu-fixture-tmp:rw,exec,nosuid,nodev,size=512m"
        for file in ("support/build-qemu.ps1",
                     ".github/workflows/qemu-armv5.yml"):
            with self.subTest(file=file):
                self.assertIn(mount, (ROOT / file).read_text())
        fixture = ROOT / "support/tests/test-qemu-service-launcher.sh"
        script = fixture.read_text()
        build = script.index('"$go_binary" build -tags=qemu')
        release = script.index('rm -rf "$scratch/go-cache" "$scratch/go-path"',
                               build)
        image_copy = script.index('cp "$base/rootfs.ext2"')
        self.assertLess(build, release)
        self.assertLess(release, image_copy)

    def test_direct_guest_entrypoints_have_executable_source_mode(self):
        # Docker Desktop bind mounts can mask a non-executable Git mode.
        # Check the index when available, not the Windows-host file mode.
        paths = [
            "board/qemu/armv5/rootfs-overlay/usr/lib/phantowd/"
            + filename for filename in (
                "qemu-md-v10-init.sh", "qemu-state-init.sh",
                "qemu-selftest-once.sh",
            )
        ]
        for path in paths:
            with self.subTest(path=path):
                if (ROOT / ".git").exists():
                    result = subprocess.run(
                        ["git", "-c", f"safe.directory={ROOT}",
                         "-C", str(ROOT), "ls-files", "--stage",
                         "--", path], check=True, text=True,
                        capture_output=True,
                    )
                    self.assertTrue(result.stdout.startswith("100755 "))
                else:
                    # Source archives have no index; check their Unix mode.
                    self.assertTrue((ROOT / path).is_file())
                    self.assertTrue(os.access(ROOT / path, os.X_OK))

    def test_pinned_host_tests_precede_full_build(self):
        script = (ROOT / "support/container/build-qemu.sh").read_text()
        toolchain = make_target_position(script, "host-go-bin")
        api = script.index('sh "$external_dir/support/container/test-api.sh"')
        lab = script.index(
            'sh "$external_dir/support/container/test-lab-tools.sh"'
        )
        full_build = script.index('\n    PARALLEL_JOBS="$build_jobs" '
                                  '-j"$build_jobs"\n')
        self.assertLess(toolchain, api)
        self.assertLess(api, full_build)
        self.assertLess(lab, full_build)
        self.assertEqual(script.count(
            'sh "$external_dir/support/container/test-api.sh"'
        ), 1)

    def test_compile_checkpoint_is_fresh_and_precedes_guest_tests(self):
        script = (ROOT / "support/container/build-qemu.sh").read_text()
        reset = script.index('rm -f "$compile_checkpoint"')
        full_build = script.index('\n    PARALLEL_JOBS="$build_jobs" '
                                  '-j"$build_jobs"\n')
        checkpoint = script.index(
            "printf 'complete\\n' > \"$compile_checkpoint\""
        )
        smoke = script.index('if ! "$external_dir/support/qemu-smoke.sh"')
        self.assertLess(reset, full_build)
        self.assertLess(full_build, checkpoint)
        self.assertLess(checkpoint, smoke)

    def test_sbom_tool_lint_and_unit_checks_precede_source_fetch(self):
        script = (ROOT / "support/container/build-qemu.sh").read_text()
        container = '"$external_dir/support/container/'
        augment = container + 'augment-cyclonedx.py"'
        lint = script.index(
            "python3 -B -m flake8 \\\n    " + augment
        )
        unit = script.index(
            "python3 -B " + container + 'test_augment_cyclonedx.py"'
        )
        fetch = script.index('sh "$source_fetch" "$buildroot_url.sign"')
        generate = script.index("python3 " + augment)
        self.assertLess(lint, unit)
        self.assertLess(unit, fetch)
        self.assertLess(fetch, generate)
        command = script[generate:script.index('rm -f "$raw_sbom"', generate)]
        self.assertIn('--expected-go-version "$GO_VERSION"', command)

    def test_source_only_preparation_preserves_compile_checkpoint(self):
        script = (ROOT / "support/container/build-qemu.sh").read_text()
        self.assertIn(
            'if [ "${PHANTOWD_PREPARE_ONLY:-0}" != 1 ]; then\n'
            '    rm -f "$compile_checkpoint"\nfi', script
        )

    def test_workflow_preserves_diagnostics_on_failure(self):
        step = workflow_step("Upload failed QEMU diagnostics")
        self.assertIn("if: failure()", step)
        self.assertIn("artifacts/qemu-armv5/*-failure.log", step)
        self.assertNotIn("rootfs", step)
        self.assertIn("retention-days: 7", step)

    def test_failed_guest_can_seed_only_trusted_completed_compile_cache(self):
        detector = workflow_step("Observe completed compiler checkpoint")
        self.assertIn("if: ${{ !cancelled() }}", detector)
        self.assertIn('= "complete"', detector)
        save = workflow_step("Save bounded Buildroot compiler cache")
        self.assertIn("!cancelled()", save)
        self.assertIn(
            "steps.compiler_checkpoint.outputs.ready == 'true'", save
        )
        self.assertIn(
            "github.event_name == 'push' && "
            "github.ref == 'refs/heads/develop'", save
        )
        self.assertNotIn("if: success()", save)

    def test_restore_prefers_exact_inputs_before_qemu_only_fallback(self):
        restore = workflow_step("Restore Buildroot compiler cache")
        self.assertIn(
            "restore-keys: |\n"
            "            ${{ steps.ccache_key.outputs.base }}-\n"
            "            qemu-ccache-linux-", restore
        )
        self.assertNotIn("ex4", restore)
        self.assertIn("${{ steps.ccache_namespace.outputs.week }}", restore)

    def test_log_copy_and_bounded_console_tail(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = pathlib.Path(temporary)
            source = directory / "guest.log"
            destination = directory / "artifacts/guest-failure.log"
            source.write_text("".join(f"line-{i}\n" for i in range(200)))
            result = save_log(destination, source)
            self.assertEqual(destination.read_bytes(), source.read_bytes())
            self.assertIn("line-199", result.stderr)
            self.assertNotIn("line-79\n", result.stderr)
            self.assertIn("line-80\n", result.stderr)
            self.assertEqual(result.stdout, "")

    def test_missing_log_is_explicit(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = pathlib.Path(temporary)
            destination = directory / "artifacts/guest-failure.log"
            result = save_log(destination, directory / "missing.log")
            self.assertIn("did not create its log", destination.read_text())
            self.assertIn("did not create its log", result.stderr)


if __name__ == "__main__":
    unittest.main()
