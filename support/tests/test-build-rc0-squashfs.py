#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

import hashlib
import json
import os
from pathlib import Path
import runpy
import shutil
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

    def build_native(self, name, content=None):
        packer = runpy.run_path(str(ROOT / "support/build-rc0-squashfs.py"))
        work = self.scratch / name
        tree = work / "target"
        tree.mkdir(parents=True)
        entries, groups = packer["read_ext_metadata"](self.ext, work)
        packer["run"]("debugfs", "-R", "rdump / target", self.ext, cwd=work)
        owners = work / "owners.pseudo"
        packer["restore_metadata"](tree, entries, groups, owners)
        (tree / "lost+found").rmdir()
        epoch = entries[Path(".")].mtime
        os.utime(tree, (epoch, epoch))
        if content is not None:
            path = tree / "payload"
            path.write_bytes(content)
            os.utime(path, (epoch, epoch))
        native = work / "rootfs.squashfs"
        packer["run"]("mksquashfs", tree, native, "-noappend", "-comp", "xz", "-b", "131072",
                      "-mkfs-time", str(epoch), "-processors", "1", "-all-root",
                      "-pseudo-override", "-pf", owners)
        return native

    def test_native_image_omits_only_empty_lost_found(self):
        helper = ROOT / "support/build-rc0-squashfs.py"
        packer = runpy.run_path(str(helper))
        native = self.build_native("native")
        command = [sys.executable, "-B", helper, "--check-native", self.ext, native]
        result = subprocess.run(command, capture_output=True, check=True)
        report = json.loads(result.stdout)
        self.assertEqual(report["producer"], "buildroot")
        self.assertEqual(report["verified_paths"], 5)
        payload = self.scratch / "fixture/payload"
        packer["run"]("debugfs", "-w", "-R", f"write {payload} /lost+found/fixture", self.ext)
        result = subprocess.run(command, capture_output=True)
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn(b"does not match the empty mke2fs directory", result.stderr)
        self.assertEqual(result.stdout, b"")

    def record_native_pair(self, native, paths):
        boot = runpy.run_path(str(ROOT / "support/qemu-rc0-compressed-boot.py"))
        boot_markers = b"\n".join(boot["REQUIRED"]) + b"\n"
        digest = boot["sha256"]
        packing = json.dumps({
            "format": "phantowd-rc0-squashfs-evaluation-v1", "producer": "buildroot",
            "ext2_sha256": digest(self.ext), "ext2_bytes": self.ext.stat().st_size,
            "squashfs_sha256": digest(native), "squashfs_bytes": native.stat().st_size,
            "codec": "xz", "block_bytes": 131072, "verified_paths": paths,
            "flashable": False, "installable": False,
        }).encode()
        report = {
            "format": "phantowd-rc0-compressed-boot-v1", "scope": "qemu-armv5", "codec": "xz",
            "squashfs_sha256": digest(native), "packing_report_sha256": hashlib.sha256(packing).hexdigest(),
            "evaluation_kernel_sha256": digest(self.images / "zImage"),
            "dtb_sha256": digest(self.images / "versatile-pb.dtb"),
            "root_read_only": True, "login_reached": True, "management_waiting_for_state": True,
            "flashable": False, "installable": False,
        }
        comparison = ROOT / "support/compare-rc0-xz.py"
        command = [sys.executable, "-B", comparison]
        for lane in ("one", "two"):
            archive = native.parent / f"archive-{lane}"
            shutil.copytree(self.archive, archive)
            source = (archive / "source.txt").read_bytes().replace(b"lane=one", f"lane={lane}".encode())
            (archive / "source.txt").write_bytes(source)
            artifact = native.parent / f"xz-{lane}"
            artifact.mkdir()
            shutil.copyfile(native, artifact / "rootfs.squashfs")
            serial = boot_markers + f"fixture lane {lane}\n".encode()
            boot_report = json.dumps(dict(report, serial_log_sha256=hashlib.sha256(serial).hexdigest())).encode()
            for name, data in (("source.txt", source), ("packing.json", packing),
                               ("boot.json", boot_report), ("serial.log", serial)):
                (artifact / name).write_bytes(data)
            command.extend((archive, artifact))
        return command

    def test_comparison_refuses_a_boot_log_copied_between_lanes(self):
        command = self.record_native_pair(self.build_native("native"), paths=5)
        lane_one, lane_two = command[-3], command[-1]
        subprocess.run(command, capture_output=True, check=True)
        for filename in ("serial.log", "boot.json"):
            shutil.copyfile(lane_one / filename, lane_two / filename)
        result = subprocess.run(command, capture_output=True, check=False)
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertEqual(result.stdout, b"")
        self.assertIn(b"shares a guest log between lanes", result.stderr)

    def test_offline_comparison_reads_the_native_filesystem(self):
        native = self.build_native("native")
        command = self.record_native_pair(native, paths=5)
        comparison = subprocess.run(command, capture_output=True, check=True).stdout
        readback = subprocess.run([*command, "--verify-filesystem"], capture_output=True, check=True).stdout
        self.assertEqual(readback, comparison)

        stale = self.build_native("stale", content=b"stale!! logical content\x00")
        command = self.record_native_pair(stale, paths=5)
        subprocess.run(command, capture_output=True, check=True)
        result = subprocess.run([*command, "--verify-filesystem"], capture_output=True)
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn(b"SquashFS readback content differs", result.stderr)
        self.assertEqual(result.stdout, b"")

    def test_offline_comparison_recounts_the_verified_paths(self):
        command = self.record_native_pair(self.build_native("native"), paths=4)
        subprocess.run(command, capture_output=True, check=True)
        result = subprocess.run([*command, "--verify-filesystem"], capture_output=True)
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn(b"filesystem differs from the packing reports", result.stderr)
        self.assertEqual(result.stdout, b"")


class CompressedBootTests(unittest.TestCase):
    def setUp(self):
        scratch = TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.scratch = Path(scratch.name)
        self.image = self.scratch / "rootfs.squashfs"
        self.kernel = self.scratch / "kernel"
        self.dtb = self.scratch / "board.dtb"
        for path in (self.kernel, self.dtb):
            path.write_bytes(path.name.encode("ascii"))
        root = self.scratch / "root"
        root.mkdir()
        (root / "payload").write_text("RC0 boot fixture content\n")
        subprocess.run(["mksquashfs", root, self.image, "-noappend", "-comp", "xz", "-b", "131072",
                        "-processors", "1", "-no-progress"], capture_output=True, check=True)
        self.report = self.scratch / "packing.json"
        self.report.write_text(json.dumps({
            "format": "phantowd-rc0-squashfs-evaluation-v1", "codec": "xz",
            "block_bytes": 131072,
            "flashable": False, "installable": False, "squashfs_bytes": self.image.stat().st_size,
            "squashfs_sha256": hashlib.sha256(self.image.read_bytes()).hexdigest(),
        }))
        self.log = self.scratch / "serial.log"
        self.qemu = self.scratch / "qemu-fixture"
        self.qemu.write_text(
            f"#!{sys.executable}\n"
            "import json, os, sys\n"
            "args = sys.argv\n"
            "root = json.loads(args[args.index('-blockdev') + 1])\n"
            "assert args[args.index('-nic') + 1] == 'none'\n"
            "assert root['read-only'] and root['file']['read-only']\n"
            "assert 'rootfstype=squashfs ro ' in args[args.index('-append') + 1]\n"
            "if os.environ['FIXTURE_MODE'] != 'missing-mount':\n"
            "    print('VFS: Mounted root (squashfs filesystem) readonly')\n"
            "print('PhantoWD management waiting for admitted boot state')\n"
            "print('PhantoWD RC0 research image')\n"
            "print('phantowd-rc0 login:')\n"
        )
        self.qemu.chmod(0o700)

    def boot(self, mode):
        return subprocess.run(
            [sys.executable, "-B", ROOT / "support/qemu-rc0-compressed-boot.py",
             self.report, self.image, self.kernel, self.dtb, self.log],
            env={**os.environ, "QEMU_SYSTEM_ARM": str(self.qemu), "FIXTURE_MODE": mode},
            capture_output=True, check=False,
        )

    def test_guest_requires_read_only_root_and_login(self):
        result = self.boot("normal")
        self.assertEqual(result.returncode, 0, result.stderr)
        report = json.loads(result.stdout)
        self.assertTrue(report["root_read_only"] and report["login_reached"])
        self.assertEqual(report["serial_log_sha256"], hashlib.sha256(self.log.read_bytes()).hexdigest())
        self.log.unlink()
        result = self.boot("missing-mount")
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn(b"before the read-only RC0 login", result.stderr)
        self.assertEqual(result.stdout, b"")

    def test_changed_image_refuses_before_creating_a_log(self):
        with self.image.open("r+b") as image:
            image.write(b"_")
        result = self.boot("normal")
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn(b"differs from the packing report", result.stderr)
        self.assertEqual(result.stdout, b"")
        self.assertFalse(self.log.exists())

    def test_report_must_match_the_actual_squashfs_superblock(self):
        valid = json.loads(self.report.read_text())
        for edit in ({"codec": "gzip"}, {"block_bytes": 65536}):
            with self.subTest(edit=edit):
                self.report.write_text(json.dumps({**valid, **edit}))
                result = self.boot("normal")
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertIn(b"superblock differs from the packing report", result.stderr)
                self.assertEqual(result.stdout, b"")
                self.assertFalse(self.log.exists())


if __name__ == "__main__":
    unittest.main()
