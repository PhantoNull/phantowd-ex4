#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors
"""Use generated Buildroot records and a real, tiny Git source archive."""

from contextlib import redirect_stderr, redirect_stdout
import gzip
import hashlib
import io
import os
from pathlib import Path
import runpy
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[2]
COLLECT = ROOT / "support/container/rc0-source-evidence.py"
REPRODUCIBILITY = ROOT / "support/rc0-reproducibility-receipt.sh"
LICENSE_COVERAGE = ROOT / "support/container/rc0-license-coverage.py"
BUILDROOT_ARCHIVE = "buildroot-2025.02.18.tar.xz"
SUPPLEMENT = f"phantowd-build-inputs/{BUILDROOT_ARCHIVE}"
WARNING = b"Original Buildroot warning remains visible.\n"
SPDX_SCHEMA = b'{"enum":["Apache-2.0"]}\n'
IMAGE_ROSTER = (
    "zImage", "versatile-pb.dtb", "rootfs.ext2", "buildroot.config",
    "linux.config", "buildroot-show-info.json", "sbom.cdx.json",
    "license-manifest.csv", "host-license-manifest.csv", "legal-files.sha256",
)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def git(root, *args):
    return subprocess.check_output(["git", "-C", str(root), *args], timeout=10)


class DownloadPlanTests(unittest.TestCase):
    def test_shared_download_requires_matching_bytes(self):
        record_downloads = runpy.run_path(str(LICENSE_COVERAGE))["record_downloads"]
        package = {"dl_dir": "example", "downloads": [{"source": "example.tar.xz"}]}
        host = "host-sources/example-1/example.tar.xz"
        target = "sources/example-1/example.tar.xz"
        archives = {"example.tar.xz"}
        plan = {}
        record_downloads(plan, "host-example", package, "host-sources/example-1", archives, {host: "a" * 64})
        record_downloads(plan, "example", package, "sources/example-1", archives, {target: "a" * 64})
        self.assertEqual(plan, {"example/example.tar.xz": {
            "package": "host-example", "member": f"legal-info/{host}", "sha256": "a" * 64,
        }})
        with self.assertRaisesRegex(ValueError, "conflicting sources"):
            record_downloads(plan, "example", package, "sources/example-1", archives, {target: "b" * 64})
        with self.assertRaisesRegex(ValueError, "missing collected download"):
            record_downloads({}, "example", package, "sources/example-1", archives, {})

    def test_go_sdk_is_separate_and_local_sources_have_no_cache_entry(self):
        record_downloads = runpy.run_path(str(LICENSE_COVERAGE))["record_downloads"]
        plan = {}
        package = {"dl_dir": "go", "downloads": [{"source": "go1.26.11.linux-amd64.tar.gz"}]}
        source_dir = "host-sources/go-bin-1.26.11"
        archive = "go1.26.11.src.tar.gz"
        source = f"{source_dir}/{archive}"
        record_downloads(plan, "host-go-bin", package, source_dir, {archive}, {source: "a" * 64})
        record_downloads(plan, "phantowd-api", {}, "sources/phantowd-api-0.1.0", set(), {})
        self.assertEqual(plan, {
            "go/go1.26.11.linux-amd64.tar.gz": {"package": "host-go-bin", "member": None, "sha256": None},
            f"go/{archive}": {"package": "host-go-bin", "member": f"legal-info/{source}", "sha256": "a" * 64},
        })
        package["dl_dir"] = "../cache"
        with self.assertRaisesRegex(ValueError, "unsupported download directory"):
            record_downloads({}, "host-go-bin", package, source_dir, {archive}, {})

    def test_verify_staged_download_cache_against_source_and_sdk_pins(self):
        verify_cache = runpy.run_path(str(LICENSE_COVERAGE))["verify_download_cache"]
        sdk = "go1.26.11.linux-amd64.tar.gz"
        source = "go1.26.11.src.tar.gz"
        cache_files = {f"go/{sdk}": b"binary", f"go/{source}": b"source", "other/item.tar.gz": b"package"}
        plan = {name: {"package": "host-go-bin" if name.startswith("go/") else "other",
                       "member": None if name == f"go/{sdk}" else f"legal-info/{name}",
                       "sha256": None if name == f"go/{sdk}" else digest(data)}
                for name, data in cache_files.items()}
        pin_rows = (f"sha256 {digest(b'binary')} {sdk}\n"
                    f"sha256 {digest(b'source')} {source}\n")
        expected = "".join(f"{digest(data)}  {name}\n" for name, data in sorted(cache_files.items()))
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            cache = root / "cache"
            pins = root / "go.hash"
            pins.write_text(pin_rows)
            for name, data in cache_files.items():
                path = cache / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(data)
            self.assertEqual(verify_cache(cache, plan, pins), digest(expected.encode()))

            path = cache / "go" / sdk
            path.write_bytes(b"incorrect SDK")
            with self.assertRaisesRegex(ValueError, "file differs from its pin: go/go"):
                verify_cache(cache, plan, pins)
            path.unlink()
            with self.assertRaisesRegex(ValueError, "unexpected download cache file roster: go"):
                verify_cache(cache, plan, pins)
            (root / "sdk").write_bytes(b"binary")
            path.symlink_to(root / "sdk")
            with self.assertRaisesRegex(ValueError, "expected a regular download cache file"):
                verify_cache(cache, plan, pins)
            path.unlink()
            path.write_bytes(b"binary")

            archive = cache / "other/item.tar.gz"
            archive.write_bytes(b"incorrect retained source")
            with self.assertRaisesRegex(ValueError, "file differs from its pin: other/item.tar.gz"):
                verify_cache(cache, plan, pins)
            archive.write_bytes(cache_files["other/item.tar.gz"])
            extra = cache / "other" / "unexpected"
            extra.touch()
            with self.assertRaisesRegex(ValueError, "unexpected download cache file roster: other"):
                verify_cache(cache, plan, pins)
            extra.unlink()
            pins.write_text(pin_rows + pin_rows)
            with self.assertRaisesRegex(ValueError, "invalid or duplicate Go archive pin"):
                verify_cache(cache, plan, pins)
            pins.write_text(pin_rows.replace(digest(b"source"), "0" * 64))
            with self.assertRaisesRegex(ValueError, "pins differ from the retained Go source"):
                verify_cache(cache, plan, pins)


class SourceEvidenceTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="rc0-source-evidence-")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.legal = self.root / "legal-info"
        self.build_archive = self.root / "build-archive"
        self.comparison = self.build_archive / "rc0-armv5"
        self.comparison.mkdir(parents=True)
        self.bundle = self.root / "source"
        self.inputs = {
            "README": WARNING,
            "buildroot.config": (
                b"#\n# Automatically generated file; DO NOT EDIT.\n"
                b"# Buildroot 2025.02.18 Configuration\n#\n"
                b'BR2_LINUX_KERNEL_CUSTOM_VERSION_VALUE="6.18.55"\n'
            ),
            "manifest.csv": b"target inventory\n",
            "host-manifest.csv": b"host inventory\n",
            "sources/busybox/busybox.tar.bz2": b"package source\n",
            "sources/busybox/series": b"package.patch\n",
            "sources/busybox/package.patch": b"patch content\n",
            "host-sources/tool/tool.tar.xz": b"host tool source\n",
            "licenses/busybox/COPYING": b"target license\n",
            "host-licenses/buildroot/COPYING": b"host license\n",
        }
        for name, data in {**self.inputs, SUPPLEMENT: b"authenticated Buildroot archive"}.items():
            path = self.legal / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
        self.write_legal_manifest()
        (self.comparison / "buildroot.config").write_bytes(self.inputs["buildroot.config"])
        (self.comparison / "linux.config").write_bytes(
            b"#\n# Automatically generated file; DO NOT EDIT.\n"
            b"# Linux/arm 6.18.55 Kernel Configuration\n#\n"
        )
        (self.comparison / "license-manifest.csv").write_bytes(self.inputs["manifest.csv"])
        (self.comparison / "host-license-manifest.csv").write_bytes(self.inputs["host-manifest.csv"])

    def write_legal_manifest(self):
        manifest = "".join(f"{digest(data)}  {name}\n"
                           for name, data in sorted(self.inputs.items()))
        (self.legal / "legal-info.sha256").write_text(manifest, encoding="ascii")

    def prepare_git(self, local_sources=False):
        project = self.root / "git"
        project.mkdir()
        git(project, "init", "--quiet")
        (project / "external.mk").write_bytes(b"exact tracked recipe\n")
        (project / ".git/info/exclude").write_text("/untracked\n")
        (project / "untracked").write_bytes(b"should not be archived\n")
        pin = digest((self.legal / SUPPLEMENT).read_bytes())
        (project / "versions.env").write_text(
            f"BUILDROOT_VERSION=2025.02.18\nBUILDROOT_ARCHIVE_SHA256={pin}\n"
            "LINUX_VERSION=6.18.55\n"
            f"CYCLONEDX_SPDX_SCHEMA_SHA256={digest(SPDX_SCHEMA)}\n",
        )
        tracked = ["external.mk", "versions.env"]
        if local_sources:
            for package in ("phantowd-api", "phantowd-code-hash"):
                path = project / "src" / package / "script" / "run"
                path.parent.mkdir(parents=True)
                path.write_bytes(b"tracked package source\n")
                path.chmod(0o755)
                (path.parent / "link").symlink_to("run")
            tracked.append("src")
        git(project, "add", *tracked)
        git(project, "-c", "user.name=RC0 Fixture", "-c", "user.email=rc0@example.invalid",
            "commit", "--quiet", "--no-gpg-sign", "-m", "Fixture")
        commit = git(project, "rev-parse", "HEAD").decode().strip()
        tree = git(project, "rev-parse", "HEAD^{tree}").decode().strip()
        (self.build_archive / "source-commit.txt").write_text(commit + "\n")
        return ["--project-git", str(project), "--commit", commit, "--tree", tree]

    def collect(self, *args, legal=None, comparison=None):
        return subprocess.run(
            [sys.executable, "-B", str(COLLECT), str(legal or self.legal),
             BUILDROOT_ARCHIVE, str(comparison or self.comparison), *args],
            capture_output=True, text=True, timeout=10, check=False,
        )

    def test_receipt_covers_every_collected_file(self):
        result = self.collect()
        self.assertEqual(result.returncode, 0, result.stderr)
        receipt = (self.comparison / "legal-files.sha256").read_text()
        expected = {f"{digest(path.read_bytes())}  {path.relative_to(self.legal).as_posix()}"
                    for path in self.legal.rglob("*") if path.is_file()}
        self.assertEqual(set(receipt.splitlines()), expected)
        self.assertFalse(self.bundle.exists())

    def test_rejects_tampered_or_missing_files_and_extra_entries(self):
        path = self.legal / "sources/busybox/package.patch"
        path.write_bytes(b"changed")
        self.assertNotEqual(self.collect().returncode, 0)
        path.unlink()
        self.assertNotEqual(self.collect().returncode, 0)
        path.write_bytes(self.inputs["sources/busybox/package.patch"])
        extra = self.legal / "licenses/busybox/extra"
        extra.write_bytes(b"not in the upstream manifest")
        self.assertNotEqual(self.collect().returncode, 0)
        extra.unlink()
        extra.symlink_to(self.legal / "README")
        self.assertNotEqual(self.collect().returncode, 0)
        self.assertFalse((self.comparison / "legal-files.sha256").exists())

    def test_rejects_a_different_build_config(self):
        (self.comparison / "buildroot.config").write_bytes(b"different config")
        self.assertNotEqual(self.collect().returncode, 0)
        self.assertFalse((self.comparison / "legal-files.sha256").exists())

    def test_archive_contains_evidence_and_is_reproducible(self):
        git_args = self.prepare_git()
        result = self.collect("--bundle", str(self.bundle), *git_args)
        self.assertEqual(result.returncode, 0, result.stderr)
        bundle = self.bundle / "rc0-source.tar.gz"
        self.assertEqual((self.bundle / "SHA256SUMS").read_text(),
                         f"{digest(bundle.read_bytes())}  {bundle.name}\n")
        with tarfile.open(bundle) as tar:
            self.assertEqual(tar.extractfile("legal-info/README").read(), WARNING)
            self.assertEqual(tar.extractfile("legal-info/" + SUPPLEMENT).read(),
                             b"authenticated Buildroot archive")
            self.assertEqual(tar.extractfile("legal-files.sha256").read(),
                             (self.comparison / "legal-files.sha256").read_bytes())
            identity = tar.extractfile("source.txt").read().decode()
            self.assertIn(f"commit={git_args[3]}\n", identity)
            self.assertIn(f"tree={git_args[5]}\n", identity)
            self.assertIn("flashable=no\ninstallable=no\n", identity)
            with tarfile.open(fileobj=tar.extractfile("phantowd-ex4.tar"), mode="r|") as project:
                self.assertEqual([item.name for item in project],
                                 ["phantowd-ex4", "phantowd-ex4/external.mk", "phantowd-ex4/versions.env"])
            project_tar = tar.extractfile("phantowd-ex4.tar").read()
            embedded = subprocess.check_output(
                ["git", "get-tar-commit-id"], input=project_tar, timeout=10,
            ).decode().strip()
            self.assertEqual(embedded, git_args[3])
            self.assertIn(f"project_tar_sha256={digest(project_tar)}\n", identity)

        other_legal = self.root / "other-legal"
        other_comparison = self.root / "other-comparison"
        other_bundle = self.root / "other-source"
        shutil.copytree(self.legal, other_legal)
        shutil.copytree(self.comparison, other_comparison)
        (other_comparison / "legal-files.sha256").unlink()
        os.utime(other_legal / "README", (12345, 67890))
        result = self.collect("--bundle", str(other_bundle), *git_args,
                              legal=other_legal, comparison=other_comparison)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(bundle.read_bytes(), (other_bundle / bundle.name).read_bytes())

    def retain_release_fixture(self, with_schema=False):
        git_args = self.prepare_git()
        if with_schema:
            schema = self.root / "input-spdx.schema.json"
            schema.write_bytes(SPDX_SCHEMA)
            git_args += ["--spdx-schema", str(schema)]
        result = self.collect("--bundle", str(self.bundle), *git_args)
        self.assertEqual(result.returncode, 0, result.stderr)
        return Path(git_args[1])

    def verify(self, checkout, *args):
        return subprocess.run(
            [sys.executable, "-B", str(COLLECT), "--verify-bundle", str(self.bundle),
             str(self.build_archive), str(checkout), *args],
            capture_output=True, text=True, timeout=10, check=False,
        )

    def test_rechecks_bundle_against_independent_build(self):
        checkout = self.retain_release_fixture()
        before = {path.name: path.read_bytes() for path in self.bundle.iterdir()}
        result = self.verify(checkout)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("PHANTOWD_RC0_SOURCE_BUNDLE_VERIFIED", result.stdout)
        self.assertIn("PHANTOWD_RC0_RETAINED_PATCH_SERIES_VERIFIED patches=1 series=1", result.stdout)
        self.assertIn("installable=no", result.stdout)
        self.assertEqual({path.name: path.read_bytes() for path in self.bundle.iterdir()}, before)
        (self.comparison / "host-license-manifest.csv").write_bytes(b"changed metadata")
        mismatch = self.verify(checkout)
        self.assertNotEqual(mismatch.returncode, 0)
        self.assertEqual(mismatch.stdout, "")
        self.assertIn("differs from the retained image metadata", mismatch.stderr)

    def test_archive_rechecks_patch_series_and_inner_buildroot_inventory(self):
        verifier = runpy.run_path(str(COLLECT))["verify_archive_members"]
        series = "sources/busybox/series"
        patch_path = "sources/busybox/package.patch"

        def replay(legal_inputs, manifest_inputs):
            manifest = "".join(f"{digest(data)}  {name}\n"
                               for name, data in sorted(manifest_inputs.items())).encode()
            files = {**legal_inputs, "legal-info.sha256": manifest}
            legal = {name: digest(data) for name, data in files.items()}
            expected = {f"legal-info/{name}": checksum for name, checksum in legal.items()}
            bundle = io.BytesIO()
            with tarfile.open(fileobj=bundle, mode="w:gz") as archive:
                for name, data in files.items():
                    member = tarfile.TarInfo(f"legal-info/{name}")
                    member.size = len(data)
                    archive.addfile(member, io.BytesIO(data))
            bundle.seek(0)
            return verifier(bundle, expected, set(), legal, {})

        self.assertEqual(replay(self.inputs, self.inputs), (1, 1))
        invalid_manifests = {**self.inputs, patch_path: b"another patch"}
        with self.assertRaisesRegex(ValueError, "Buildroot legal-info manifest differs"):
            replay(self.inputs, invalid_manifests)
        for invalid_series in (b"other.patch\n", b"package.patch\npackage.patch\n", b"package.patch"):
            with self.subTest(series=invalid_series):
                inputs = {**self.inputs, series: invalid_series}
                with self.assertRaisesRegex(ValueError, "collected patch series differs"):
                    replay(inputs, inputs)
        with self.assertRaisesRegex(ValueError, "collected patch series differs"):
            inputs = {**self.inputs, "sources/busybox/extra.patch": b"retained but absent from series"}
            replay(inputs, inputs)
        with self.assertRaisesRegex(ValueError, "missing series"):
            inputs = {name: data for name, data in self.inputs.items() if name != series}
            replay(inputs, inputs)

    def test_strict_verification_checks_nested_local_sources_against_git(self):
        git_args = self.prepare_git(local_sources=True)
        checkout = Path(git_args[1])
        build_sources = self.root / "build-sources"
        shutil.copytree(checkout / "src", build_sources, symlinks=True)
        for package in ("phantowd-api", "phantowd-code-hash"):
            prefix = f"{package}-0.1.0"
            name = f"sources/{prefix}/{prefix}.tar.gz"
            path = self.legal / name
            path.parent.mkdir(parents=True)
            tree = build_sources / package
            self.write_local_archive(tree, path, prefix)
            self.inputs[name] = path.read_bytes()
        self.write_legal_manifest()
        result = self.collect("--bundle", str(self.bundle), *git_args)
        self.assertEqual(result.returncode, 0, result.stderr)
        verified = self.verify(checkout, "--require-local-sources")
        self.assertEqual(verified.returncode, 0, verified.stderr)
        self.assertIn("PHANTOWD_RC0_LOCAL_SOURCE_VERIFIED package=phantowd-api-0.1.0 entries=2", verified.stdout)
        self.assertIn("PHANTOWD_RC0_LOCAL_SOURCE_VERIFIED package=phantowd-code-hash-0.1.0 entries=2", verified.stdout)

        # Recompute the outer evidence around a changed source member. Its
        # checksum alone still matches the lane's legal inventory.
        (tree / "script" / "run").write_bytes(b"changed package source\n")
        self.write_local_archive(tree, path, prefix)
        self.inputs[name] = path.read_bytes()
        self.write_legal_manifest()
        self.bundle = self.root / "altered-source"
        (self.comparison / "legal-files.sha256").unlink()
        result = self.collect("--bundle", str(self.bundle), *git_args)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.verify(checkout).returncode, 0)
        rejected = self.verify(checkout, "--require-local-sources")
        self.assertNotEqual(rejected.returncode, 0)
        self.assertIn("local source member differs from Git for phantowd-code-hash-0.1.0: script/run", rejected.stderr)

    @staticmethod
    def write_local_archive(tree, path, prefix):
        with tarfile.open(path, "w:gz") as archive:
            for name in ("script/link", "script/run"):
                archive.add(tree / name, arcname=f"{prefix}/{name}", recursive=False)

    def test_pinned_spdx_schema_survives_export_and_is_required_when_selected(self):
        git_args = self.prepare_git()
        checkout = Path(git_args[1])
        schema = self.root / "input-spdx.schema.json"
        args = ("--bundle", str(self.bundle), *git_args, "--spdx-schema", str(schema))
        schema.write_bytes(b"incorrect schema\n")
        rejected = self.collect(*args)
        self.assertNotEqual(rejected.returncode, 0)
        self.assertIn("SPDX schema differs", rejected.stderr)
        self.assertFalse(self.bundle.exists())
        self.assertFalse((self.comparison / "legal-files.sha256").exists())

        schema.write_bytes(SPDX_SCHEMA)
        result = self.collect(*args)
        self.assertEqual(result.returncode, 0, result.stderr)
        published = self.bundle / "spdx.schema.json"
        archive = self.bundle / "rc0-source.tar.gz"
        sums = self.bundle / "SHA256SUMS"
        archive_sum = f"{digest(archive.read_bytes())}  {archive.name}\n"
        self.assertEqual(published.read_bytes(), SPDX_SCHEMA)
        self.assertEqual(sums.read_text(), archive_sum + f"{digest(SPDX_SCHEMA)}  {published.name}\n")
        result = self.verify(checkout, "--require-spdx-schema")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(f"spdx_schema_sha256={digest(SPDX_SCHEMA)}", result.stdout)

        published.write_bytes(b"locally substituted schema\n")
        sums.write_text(archive_sum + f"{digest(published.read_bytes())}  {published.name}\n")
        result = self.verify(checkout)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("SPDX schema differs", result.stderr)
        published.unlink()
        sums.write_text(archive_sum)
        result = self.verify(checkout, "--require-spdx-schema")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("missing the pinned SPDX schema", result.stderr)
        self.assertEqual(self.verify(checkout).returncode, 0)

    def write_image_checksums(self):
        lines = [
            f"{digest((self.comparison / name).read_bytes())}  {name}\n"
            for name in IMAGE_ROSTER
        ]
        (self.comparison / "SHA256SUMS").write_text("".join(lines))

    def test_source_bundle_must_match_the_selected_two_lane_receipt(self):
        checkout = self.retain_release_fixture(with_schema=True)
        for name in IMAGE_ROSTER:
            artifact = self.comparison / name
            if not artifact.exists():
                artifact.write_text(f"synthetic {name}\n")
        self.write_image_checksums()
        run = ["123456789", "2"]
        lane_two = self.root / "other-lane"
        shutil.copytree(self.build_archive, lane_two)

        def receipt_command(*arguments):
            return subprocess.check_output(
                ["sh", str(REPRODUCIBILITY), *arguments], cwd=checkout,
                timeout=10,
            )

        for name, lane in (("one", self.build_archive), ("two", lane_two)):
            (lane / "source.txt").write_bytes(
                receipt_command("--lane-source", *run, name)
            )
        receipt = self.root / "two-lane-receipt.txt"
        receipt.write_bytes(receipt_command(
            str(self.build_archive), str(lane_two), *run,
        ))
        flags = ["--comparison-receipt", str(receipt), "--run-id", run[0],
                 "--run-attempt", run[1], "--lane", "one"]
        result = self.verify(checkout, *flags)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(f"comparison_receipt_sha256={digest(receipt.read_bytes())}",
                      result.stdout)
        result = self.verify(checkout, *flags, "--release-checksums")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, (self.comparison / "SHA256SUMS").read_text()
                         + (self.bundle / "SHA256SUMS").read_text())
        self.assertIn("PHANTOWD_RC0_SOURCE_BUNDLE_VERIFIED", result.stderr)
        full = self.verify(checkout, *flags, "--release-receipt")
        self.assertEqual(full.returncode, 0, full.stderr)
        self.assertEqual(
            full.stdout,
            "format=phantowd-rc0-research-release-v2\n"
            f"image_comparison_sha256={digest(receipt.read_bytes())}\n"
            "buildroot_version=2025.02.18\nkernel_version=6.18.55\n"
            + receipt.read_text() + "source_sha256sums=\n"
            + (self.bundle / "SHA256SUMS").read_text(),
        )
        self.assertIn("PHANTOWD_RC0_SOURCE_BUNDLE_VERIFIED", full.stderr)
        kernel = self.comparison / "linux.config"
        other_kernel = lane_two / "rc0-armv5" / kernel.name
        image_sums = self.comparison / "SHA256SUMS"
        other_sums = lane_two / "rc0-armv5" / image_sums.name
        original_config, original_sums, original_receipt = (
            kernel.read_bytes(), image_sums.read_bytes(), receipt.read_bytes()
        )
        # The source verifier reads metadata after the full-image check. A
        # later, internally consistent copy must still match the approved receipt.
        alternate_config = original_config + b"# alternate local configuration\n"
        alternate_bundle = self.root / "alternate-source"
        alternate_comparison = self.root / "alternate-comparison"
        alternate_comparison.mkdir()
        (alternate_comparison / kernel.name).write_bytes(alternate_config)
        (alternate_comparison / "buildroot.config").write_bytes(self.inputs["buildroot.config"])
        alternate = self.collect("--bundle", str(alternate_bundle), "--project-git", str(checkout),
                                 "--commit", git(checkout, "rev-parse", "HEAD").decode().strip(),
                                 "--tree", git(checkout, "rev-parse", "HEAD^{tree}").decode().strip(),
                                 "--spdx-schema", str(self.bundle / "spdx.schema.json"),
                                 comparison=alternate_comparison)
        self.assertEqual(alternate.returncode, 0, alternate.stderr)
        verify_source = runpy.run_path(str(COLLECT))["verify_retained_source"]
        run_command = subprocess.run

        def verify_then_change(command, *args, **kwargs):
            result = run_command(command, *args, **kwargs)
            if "--verify-candidate" in command and result.returncode == 0:
                kernel.write_bytes(alternate_config)
            return result

        output, error = io.StringIO(), io.StringIO()
        try:
            with patch.object(subprocess, "run", side_effect=verify_then_change), redirect_stdout(output), redirect_stderr(error):
                result = verify_source([str(alternate_bundle), str(self.build_archive), str(checkout), *flags])
        finally:
            kernel.write_bytes(original_config)
        self.assertEqual(result, 1, output.getvalue())
        self.assertEqual(output.getvalue(), "")
        self.assertIn("linux.config differs from the verified comparison receipt", error.getvalue())

        kernel.write_bytes(original_config.replace(b"6.18.55", b"6.18.56"))
        other_kernel.write_bytes(kernel.read_bytes())
        self.write_image_checksums()
        other_sums.write_bytes(image_sums.read_bytes())
        receipt.write_bytes(receipt_command(str(self.build_archive), str(lane_two), *run))
        mismatched_config = self.verify(checkout, *flags, "--release-receipt")
        self.assertEqual(mismatched_config.returncode, 1, mismatched_config.stderr)
        self.assertEqual(mismatched_config.stdout, "")
        self.assertIn("resolved kernel version differs", mismatched_config.stderr)
        for path in (kernel, other_kernel):
            path.write_bytes(original_config)
        for path in (image_sums, other_sums):
            path.write_bytes(original_sums)
        receipt.write_bytes(original_receipt)
        missing_receipt = self.verify(checkout, "--release-receipt")
        self.assertEqual(missing_receipt.returncode, 2, missing_receipt.stderr)
        self.assertEqual(missing_receipt.stdout, "")
        ambiguous = self.verify(checkout, *flags, "--release-receipt", "--release-checksums")
        self.assertEqual(ambiguous.returncode, 2, ambiguous.stderr)
        self.assertEqual(ambiguous.stdout, "")
        missing_receipt = self.verify(checkout, "--release-checksums")
        self.assertEqual(missing_receipt.returncode, 2, missing_receipt.stderr)
        self.assertEqual(missing_receipt.stdout, "")
        schema = self.bundle / "spdx.schema.json"
        complete_sums = (self.bundle / "SHA256SUMS").read_bytes()
        schema.unlink()
        (self.bundle / "SHA256SUMS").write_bytes(complete_sums.splitlines(keepends=True)[0])
        incomplete = self.verify(checkout, *flags, "--release-checksums")
        self.assertEqual(incomplete.returncode, 1, incomplete.stderr)
        self.assertEqual(incomplete.stdout, "")
        self.assertIn("missing the pinned SPDX schema", incomplete.stderr)
        incomplete = self.verify(checkout, *flags, "--release-receipt")
        self.assertEqual(incomplete.returncode, 1, incomplete.stderr)
        self.assertEqual(incomplete.stdout, "")
        self.assertIn("missing the pinned SPDX schema", incomplete.stderr)
        schema.write_bytes(SPDX_SCHEMA)
        (self.bundle / "SHA256SUMS").write_bytes(complete_sums)
        wrong_attempt = flags.copy()
        wrong_attempt[5] = "3"
        result = self.verify(checkout, *wrong_attempt, "--release-checksums")
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertEqual(result.stdout, "")
        self.assertEqual(self.verify(checkout, *flags[:-2]).returncode, 2)

        # A local self-consistent set with modified image bytes still matches
        # the source metadata. The independent build receipt must refuse it.
        (self.comparison / "zImage").write_bytes(b"locally changed image")
        self.write_image_checksums()
        self.assertEqual(self.verify(checkout).returncode, 0)
        self.bundle.rename(self.root / "source-moved")
        result = self.verify(checkout, *flags)
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertEqual(result.stdout, "")
        self.assertIn("image archive does not match the full comparison receipt",
                      result.stderr)

    def test_checksum_covers_the_compressed_archive_bytes(self):
        checkout = self.retain_release_fixture()
        bundle = self.bundle / "rc0-source.tar.gz"
        original = bundle.read_bytes()
        # The gzip modification time changes the compressed bytes only.
        changed = original[:4] + (1).to_bytes(4, "little") + original[8:]
        self.assertNotEqual(changed, original)
        self.assertEqual(gzip.decompress(changed), gzip.decompress(original))
        bundle.write_bytes(changed)

        result = self.verify(checkout)
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stdout, "")
        self.assertIn("outer source archive checksum differs", result.stderr)

        (self.bundle / "SHA256SUMS").write_text(f"{digest(changed)}  {bundle.name}\n")
        result = self.verify(checkout)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(f"archive_sha256={digest(changed)} ", result.stdout)

    def test_refuses_repacked_archive_even_with_a_current_outer_checksum(self):
        checkout = self.retain_release_fixture()
        bundle = self.bundle / "rc0-source.tar.gz"
        payload = bundle.read_bytes()
        for fault in ("config", "new-member", "duplicate-member", "missing-file", "truncated", "trailing-data"):
            with self.subTest(fault=fault):
                with tarfile.open(fileobj=io.BytesIO(payload)) as original, tarfile.open(bundle, "w:gz") as changed:
                    for entry in original:
                        if fault == "missing-file" and entry.name == "legal-info/README":
                            continue
                        if fault == "config" and entry.name == "linux.config":
                            data = b"repacked config"
                            entry.size = len(data)
                            changed.addfile(entry, io.BytesIO(data))
                        elif entry.isfile():
                            with original.extractfile(entry) as content:
                                data = content.read()
                            changed.addfile(entry, io.BytesIO(data))
                            if fault == "duplicate-member" and entry.name == "linux.config":
                                changed.addfile(entry, io.BytesIO(data))
                        else:
                            changed.addfile(entry)
                    if fault == "new-member":
                        changed.addfile(tarfile.TarInfo("untracked"))
                if fault == "truncated":
                    bundle.write_bytes(bundle.read_bytes()[:-12])
                if fault == "trailing-data":
                    with bundle.open("ab") as outer:
                        outer.write(gzip.compress(b"unexpected data"))
                (self.bundle / "SHA256SUMS").write_text(f"{digest(bundle.read_bytes())}  {bundle.name}\n")
                result = self.verify(checkout)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(result.stdout, "")

    def test_refuses_wrong_revision_and_existing_output(self):
        git_args = self.prepare_git()
        git_args[3] = "9" * 40
        result = self.collect("--bundle", str(self.bundle), *git_args)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("does not match the requested commit and tree", result.stderr)
        self.assertFalse(self.bundle.exists())
        receipt = self.comparison / "legal-files.sha256"
        self.assertFalse(receipt.exists())
        receipt.write_bytes(b"previous receipt")
        result = self.collect()
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(receipt.read_bytes(), b"previous receipt")

    def test_refuses_valid_commit_with_the_wrong_tree(self):
        git_args = self.prepare_git()
        git_args[5] = "f" * 40
        result = self.collect("--bundle", str(self.bundle), *git_args)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("does not match the requested commit and tree", result.stderr)
        self.assertFalse(self.bundle.exists())
        self.assertFalse((self.comparison / "legal-files.sha256").exists())

    def test_refuses_tracked_or_untracked_source_changes(self):
        git_args = self.prepare_git()
        project = Path(git_args[1])
        tracked = project / "external.mk"
        original = tracked.read_bytes()
        tracked.write_bytes(original + b"uncommitted\n")
        result = self.collect("--bundle", str(self.bundle), *git_args)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("source checkout contains uncommitted files", result.stderr)
        tracked.write_bytes(original)
        (project / "new-source").write_bytes(b"uncommitted\n")
        result = self.collect("--bundle", str(self.bundle), *git_args)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("source checkout contains uncommitted files", result.stderr)
        self.assertFalse(self.bundle.exists())
        self.assertFalse((self.comparison / "legal-files.sha256").exists())


if __name__ == "__main__":
    unittest.main()
