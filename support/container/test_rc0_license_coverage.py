#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors
"""Exercise RC0's independent license and SBOM metadata inputs."""

import csv
import hashlib
import io
import json
from pathlib import Path
import runpy
import subprocess
import sys
import tarfile
import tempfile
import unittest


CHECKER = Path(__file__).with_name("rc0-license-coverage.py")
COLUMNS = [
    "PACKAGE", "VERSION", "LICENSE", "LICENSE FILES", "SOURCE ARCHIVE",
    "SOURCE SITE", "DEPENDENCIES WITH LICENSES",
]
VERSION = "2025.02.18"
SPDX = ["MIT", "BSD-3-Clause", "GPL-2.0+"]
SCOPED_LICENSE = "BSD-3-Clause (tool, adapter)"
GO_REF = "pkg:golang/golang.org/x/sys@v0.48.0"
ROOT = "PhantoWD EX4 RC0 ARMv5"


class LicenseCoverageTests(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name)
        self.spdx = {"enum": SPDX}
        self.target = [
            ["tool", "1.2", f"MIT,{SCOPED_LICENSE}", "LICENSE",
             "tool-1.2.tar.xz", "https://example.invalid/tool", ""],
        ]
        self.host = [
            ["buildroot", VERSION, "GPL-2.0+", "COPYING",
             "not saved", "not saved", ""],
            ["tool", "1.1", "MIT", "LICENSE",
             "tool-1.1.tar.xz", "https://example.invalid/tool", ""],
        ]
        self.packages = {
            "tool": self.package(
                "target", "tool", "1.2", f"MIT , {SCOPED_LICENSE}"
            ),
            "host-tool": self.package("host", "tool", "1.1", "MIT"),
            "skeleton": self.package("target", "skeleton", "", "GPL-2.0+"),
            "virtual": {"type": "target", "name": "virtual", "virtual": True},
            "rootfs-ext2": {"type": "rootfs", "image_name": "rootfs.ext2"},
        }
        self.components = [
            {
                "bom-ref": reference, "name": package["name"],
                "version": package["version"],
                "properties": [{"name": "BR_TYPE", "value": package["type"]}],
                "licenses": [{"license": {"id": "MIT"}}],
            }
            for reference, package in self.packages.items()
            if "version" in package
        ]
        self.packages["tool"]["dependencies"] = ["skeleton", "virtual"]
        self.packages["host-tool"]["provides"] = ["virtual"]
        self.components.append({
            "bom-ref": GO_REF, "name": "golang.org/x/sys", "version": "v0.48.0",
        })
        self.components[0]["licenses"].append({"license": {"name": SCOPED_LICENSE}})
        self.components[2]["licenses"] = [{"license": {"id": "GPL-2.0+"}}]
        self.dependencies = {
            ROOT: ["tool", "host-tool"],
            "tool": [GO_REF, "skeleton", "host-tool"],
            "host-tool": [],
            "skeleton": [],
            GO_REF: [],
        }

    @staticmethod
    def package(kind, name, version, licenses):
        return {
            "type": kind, "name": name, "version": version, "virtual": False,
            "licenses": licenses, "redistributable": True,
            "package_dir": f"package/{name}", "dl_dir": name, "dependencies": [],
            "license_files": ["LICENSE"] if version else [],
            "downloads": [{"source": f"{name}-{version}.tar.xz"}]
            if version else [],
        }

    def check(self, *arguments):
        for name, rows in (
            ("license-manifest.csv", self.target),
            ("host-license-manifest.csv", self.host),
        ):
            path = self.root / name
            with path.open("w", encoding="utf-8", newline="") as file:
                csv.writer(file).writerows([COLUMNS, *rows])
        (self.root / "buildroot-show-info.json").write_text(
            json.dumps(self.packages), encoding="utf-8"
        )
        bom = {
            "bomFormat": "CycloneDX",
            "metadata": {"component": {"bom-ref": ROOT}},
            "components": self.components,
            "dependencies": [
                {"ref": ref, "dependsOn": edges}
                for ref, edges in self.dependencies.items()
            ],
        }
        (self.root / "sbom.cdx.json").write_text(
            json.dumps(bom), encoding="utf-8"
        )
        schema = self.root / "spdx.schema.json"
        schema.write_text(json.dumps(self.spdx), encoding="utf-8")
        return subprocess.run(
            [sys.executable, "-B", str(CHECKER), str(self.root), VERSION, str(schema),
             *arguments],
            capture_output=True, text=True, check=False, timeout=10,
        )

    def assert_refused(self, expected, *arguments):
        result = self.check(*arguments)
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertIn(expected, result.stderr)
        self.assertEqual(result.stdout, "")

    def test_reconciles_same_name_host_and_target_with_distinct_versions(self):
        result = self.check()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(
            result.stdout,
            "PHANTOWD_RC0_LICENSE_METADATA "
            "target=1 host=1 buildroot_only=skeleton\n",
        )

    def test_collected_files_match_host_and_target_declarations(self):
        self.packages["host-tool"]["downloads"].append({"source": "tables.tar.xz"})
        paths = {
            "licenses/tool-1.2/LICENSE",
            "host-licenses/tool-1.1/LICENSE",
            "host-licenses/buildroot/COPYING",
            "sources/tool-1.2/tool-1.2.tar.xz",
            "host-sources/tool-1.1/tool-1.1.tar.xz",
            "host-sources/tool-1.1/tables.tar.xz",
            f"phantowd-build-inputs/buildroot-{VERSION}.tar.xz",
        }
        receipt = self.root / "legal-files.sha256"

        def write_inventory(names):
            receipt.write_text("".join(
                f"{'0' * 64}  {name}\n" for name in sorted(names)
            ), encoding="ascii")

        write_inventory(paths)
        result = self.check("--check-collected")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("PHANTOWD_RC0_COLLECTED_LEGAL_FILES sources=4 licenses=3",
                      result.stdout)

        for path, error in (
            ("sources/tool-1.2/tool-1.2.tar.xz", "missing collected source"),
            ("host-sources/tool-1.1/tables.tar.xz", "missing collected source"),
            ("host-licenses/tool-1.1/LICENSE", "missing collected license"),
            ("host-licenses/buildroot/COPYING", "missing collected license"),
        ):
            with self.subTest(path=path):
                write_inventory(paths - {path})
                self.assert_refused(f"{error}: {path}", "--check-collected")
        write_inventory(paths | {"host-licenses/tool-1.1/foreign-LICENSE"})
        self.assert_refused("unexpected collected license file", "--check-collected")

    def test_collected_shared_downloads_must_match_by_cache_path(self):
        for reference in ("tool", "host-tool"):
            self.packages[reference]["downloads"].append({"source": "tables.tar.xz"})
        target = "sources/tool-1.2/tables.tar.xz"
        host = "host-sources/tool-1.1/tables.tar.xz"
        inventory = {
            path: "0" * 64 for path in (
                "licenses/tool-1.2/LICENSE", "host-licenses/tool-1.1/LICENSE",
                "host-licenses/buildroot/COPYING",
                f"phantowd-build-inputs/buildroot-{VERSION}.tar.xz",
                "sources/tool-1.2/tool-1.2.tar.xz", "host-sources/tool-1.1/tool-1.1.tar.xz",
                target, host,
            )
        }

        def write_inventory():
            (self.root / "legal-files.sha256").write_text("".join(
                f"{digest}  {path}\n" for path, digest in sorted(inventory.items())
            ), encoding="ascii")

        write_inventory()
        result = self.check("--check-collected")
        self.assertEqual(result.returncode, 0, result.stderr)
        result = self.check("--emit-download-plan")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout)["cache"]["tool/tables.tar.xz"]["sha256"], "0" * 64)

        inventory[host] = "1" * 64
        write_inventory()
        for option in ("--check-collected", "--emit-download-plan"):
            with self.subTest(option=option):
                self.assert_refused("conflicting sources for download cache entry: tool/tables.tar.xz", option)

        self.packages["host-tool"]["dl_dir"] = "host-tool"
        result = self.check("--check-collected")
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_collected_patch_bytes_and_order_match_buildroot(self):
        build = self.root / "build"
        directory = build / "tool-1.2"
        directory.mkdir(parents=True)
        host = build / "host-tool-1.1"
        host.mkdir()
        (directory / ".stamp_patched").touch()
        (host / ".stamp_patched").touch()
        (host / ".applied_patches_list").touch()
        first = self.root / "first.patch"
        second = self.root / "second.patch"
        first.write_bytes(b"first patch bytes")
        second.write_bytes(b"second patch bytes")
        applied = directory / ".applied_patches_list"
        applied.write_text(f"{first}\n{second}\n", encoding="utf-8")
        files = {
            "licenses/tool-1.2/LICENSE": b"target license",
            "host-licenses/tool-1.1/LICENSE": b"host license",
            "host-licenses/buildroot/COPYING": b"Buildroot license",
            "sources/tool-1.2/tool-1.2.tar.xz": b"target source",
            "host-sources/tool-1.1/tool-1.1.tar.xz": b"host source",
            f"phantowd-build-inputs/buildroot-{VERSION}.tar.xz": b"Buildroot source",
            "sources/tool-1.2/first.patch": first.read_bytes(),
            "sources/tool-1.2/second.patch": second.read_bytes(),
            "sources/tool-1.2/series": b"first.patch\nsecond.patch\n",
        }
        receipt = self.root / "legal-files.sha256"

        def write_inventory(changes):
            inventory = files | changes
            receipt.write_text("".join(
                f"{hashlib.sha256(data).hexdigest()}  {name}\n"
                for name, data in sorted(inventory.items()) if data is not None
            ), encoding="ascii")

        args = ("--applied-patches", str(build))
        write_inventory({})
        result = self.check(*args)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("PHANTOWD_RC0_APPLIED_PATCHES patches=2 series=1", result.stdout)

        for path, replacement, error in (
            ("sources/tool-1.2/series", b"second.patch\nfirst.patch\n", "patch or series differs"),
            ("sources/tool-1.2/series", None, "patch or series differs"),
            ("sources/tool-1.2/second.patch", b"changed", "patch or series differs"),
            ("sources/tool-1.2/second.patch", None, "patch or series differs"),
            ("host-sources/tool-1.1/foreign.patch", b"extra", "unexpected collected source file"),
        ):
            with self.subTest(path=path, replacement=replacement):
                write_inventory({path: replacement})
                self.assert_refused(error, *args)

        write_inventory({})
        applied.write_text(f"{first}\n{first}\n", encoding="utf-8")
        self.assert_refused("invalid or repeated applied patch", *args)
        applied.unlink()
        self.assert_refused("missing applied patch list", *args)
        (directory / ".stamp_patched").unlink()
        self.assert_refused("invalid patch phase evidence", *args)

    def test_collected_local_sources_require_rsync_evidence(self):
        build = self.root / "build"
        host = build / "host-tool-1.1"
        host.mkdir(parents=True)
        (host / ".stamp_patched").touch()
        (host / ".applied_patches_list").touch()
        args = ("--applied-patches", str(build))
        names = {
            "host-licenses/tool-1.1/LICENSE",
            "host-licenses/buildroot/COPYING",
            "host-sources/tool-1.1/tool-1.1.tar.xz",
            f"phantowd-build-inputs/buildroot-{VERSION}.tar.xz",
        }
        package = self.packages.pop("tool")
        del self.dependencies["tool"]
        for name, suffix in (("phantowd-api", "-go2"), ("phantowd-code-hash", "")):
            with self.subTest(package=name):
                self.packages.pop("phantowd-api", None)
                self.dependencies.pop("phantowd-api", None)
                archive = f"{name}-1.2{suffix}.tar.gz"
                site = f"/external/src/{name}"
                self.target[0] = [name, "1.2", f"MIT,{SCOPED_LICENSE}", "LICENSE",
                                  archive, site, ""]
                self.packages[name] = dict(
                    package, name=name, package_dir=f"/external/package/{name}",
                    patches=[], downloads=[{"source": archive, "uris": [f"local+{site}"]}],
                )
                self.components[0].update({"bom-ref": name, "name": name})
                self.dependencies[ROOT] = [name, "host-tool"]
                self.dependencies[name] = ["skeleton", "host-tool"]
                package_path = build / f"{name}-1.2"
                package_path.mkdir()
                synced = package_path / ".stamp_rsynced"
                synced.touch()
                receipt = self.root / "legal-files.sha256"
                receipt.write_text("".join(
                    f"{'0' * 64}  {name}\n" for name in sorted(names | {
                        f"licenses/{name}-1.2/LICENSE",
                        f"sources/{name}-1.2/{name}-1.2.tar.gz",
                    })
                ), encoding="ascii")
                result = self.check(*args)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn("PHANTOWD_RC0_APPLIED_PATCHES patches=0 series=0", result.stdout)

                synced.unlink()
                self.assert_refused("invalid local source sync evidence", *args)
                synced.symlink_to(host / ".stamp_patched")
                self.assert_refused("invalid local source sync evidence", *args)
                synced.unlink()
                synced.touch()
                record = package_path / ".applied_patches_list"
                record.touch()
                self.assert_refused("invalid local source sync evidence", *args)
                record.unlink()
                (package_path / ".stamp_patched").touch()
                self.assert_refused("invalid local source sync evidence", *args)
                (package_path / ".stamp_patched").unlink()
                self.packages[name]["downloads"][0]["uris"] = ["https://example.invalid"]
                self.assert_refused("unreviewed local source", *args)

    def test_rejects_removed_or_repeated_manifest_row(self):
        removed = self.host.pop()
        self.assert_refused("missing host license row")
        self.host.extend([removed, removed])
        self.assert_refused("invalid or duplicate row")

    def test_rejects_version_or_license_mismatch(self):
        self.target[0][1] = "1.1"
        self.assert_refused("license metadata differs for tool")
        self.target[0][1] = "1.2"
        self.target[0][3] = "COPYING"
        self.assert_refused("license metadata differs for tool")

    def test_rejects_changed_or_missing_sbom_license_terms(self):
        component = self.components[0]
        original = component["licenses"]
        for licenses in (
            original[1:],
            [{"license": {"id": "BSD-3-Clause"}}, original[1]],
            [original[0], {"license": {"name": "BSD-3-Clause (tool)"}}],
        ):
            with self.subTest(licenses=licenses):
                component["licenses"] = licenses
                self.assert_refused("SBOM licenses differ for tool")

    def test_rejects_wrong_spdx_license_representation(self):
        component = self.components[0]
        original = component["licenses"]
        for licenses in (
            [{"license": {"name": "MIT"}}, original[1]],
            [original[0], {"license": {"id": SCOPED_LICENSE}}],
            [{"license": {"id": "MIT", "name": "MIT"}}, original[1]],
        ):
            with self.subTest(licenses=licenses):
                component["licenses"] = licenses
                self.assert_refused("SBOM licenses differ for tool")

    def test_checks_license_for_in_tree_package_without_manifest_row(self):
        self.components[2]["licenses"] = [{"license": {"id": "MIT"}}]
        self.assert_refused("SBOM licenses differ for skeleton")

    def test_rejects_unbalanced_or_empty_declarations(self):
        for declaration in ("MIT (tool, adapter", "MIT), BSD-3-Clause", "MIT, "):
            with self.subTest(declaration=declaration):
                self.packages["tool"]["licenses"] = declaration
                self.assert_refused("Buildroot license declaration")

    def test_rejects_an_invalid_spdx_enum(self):
        for values in ([], ["MIT", "MIT"], [12]):
            with self.subTest(values=values):
                self.spdx = {"enum": values}
                self.assert_refused("invalid SPDX identifier schema")

    def test_rejects_missing_sbom_reference_or_reversed_role(self):
        removed = self.components.pop(0)
        self.assert_refused("missing or invalid Buildroot package entry")
        removed["properties"][0]["value"] = "host"
        self.components.append(removed)
        self.assert_refused("SBOM metadata differs for tool")

    def test_rejects_source_placeholder_and_nonredistributable_package(self):
        self.target[0][4] = "not saved"
        self.assert_refused("source and license declarations require review")
        self.target[0][4] = "tool-1.2.tar.xz"
        self.packages["tool"]["redistributable"] = False
        self.assert_refused("source and license declarations require review")

    def test_rejects_wrong_buildroot_release(self):
        self.host[0][1] = "2025.02.17"
        self.assert_refused("Buildroot's separate host license row differs")

    def test_rejects_an_unversioned_external_package(self):
        self.packages["skeleton"]["package_dir"] = "/external/package/skeleton"
        self.assert_refused("unreviewed in-tree package skeleton")

    def test_refuses_missing_or_spurious_package_edges(self):
        edges = self.dependencies["tool"]
        for missing in ("skeleton", "host-tool"):
            with self.subTest(missing=missing):
                self.dependencies["tool"] = [
                    ref for ref in edges if ref != missing
                ]
                self.assert_refused(
                    "Buildroot SBOM dependencies differ for tool"
                )
        self.dependencies["host-tool"] = ["skeleton"]
        self.assert_refused("Buildroot SBOM dependencies differ for host-tool")

    def test_refuses_invalid_dependency_records(self):
        self.dependencies["host-tool"] = ["virtual"]
        self.assert_refused("unknown SBOM dependency reference")
        self.dependencies["host-tool"] = ["skeleton", "skeleton"]
        self.assert_refused("invalid or duplicate dependency references")
        del self.dependencies["host-tool"]
        self.assert_refused("missing CycloneDX dependency records")

    def test_refuses_incomplete_project_edges(self):
        self.dependencies[ROOT].remove("host-tool")
        self.assert_refused("Buildroot SBOM project dependencies differ")


class DownloadCacheMaterializationTests(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name)
        self.cache = self.root / "cache"
        self.source = self.root / "source.tar.gz"
        self.go_sdk = self.root / "go-sdk.tar.gz"
        self.go_hash = self.root / "go.hash"
        code = runpy.run_path(str(CHECKER))
        self.materialize_cache = code["materialize_download_cache"]
        self.verify_cache = code["verify_download_cache"]
        name = "go1.26.11.src.tar.gz"
        self.sdk_name = "go1.26.11.linux-amd64.tar.gz"
        self.member = f"legal-info/host-sources/go-bin-1.26.11/{name}"
        self.plan = {
            f"go/{name}": {"package": "host-go-bin", "member": self.member, "sha256": self.digest(b"source")},
            f"go/{self.sdk_name}": {"package": "host-go-bin", "member": None, "sha256": None},
        }
        self.go_sdk.write_bytes(b"sdk")
        self.go_hash.write_text(f"sha256  {self.digest(b'source')}  {name}\n"
                                f"sha256  {self.digest(b'sdk')}  {self.sdk_name}\n", encoding="ascii")

    @staticmethod
    def digest(data):
        return hashlib.sha256(data).hexdigest()

    def archive(self, entries):
        with tarfile.open(self.source, "w:gz") as archive:
            for name, contents in entries:
                member = tarfile.TarInfo(name)
                if contents is None:
                    member.type = tarfile.SYMTYPE
                    member.linkname = "elsewhere"
                    archive.addfile(member)
                else:
                    member.size = len(contents)
                    archive.addfile(member, io.BytesIO(contents))
        return self.digest(self.source.read_bytes())

    def materialize(self, source_sha256):
        return self.materialize_cache(self.cache, self.plan, self.go_hash,
                                      self.source, source_sha256, self.go_sdk)

    def test_selects_inputs_and_preserves_a_completed_cache(self):
        pin = self.archive([(self.member, b"source"), ("unrelated", b"extra")])
        receipt = self.materialize(pin)
        self.assertEqual(receipt, self.verify_cache(self.cache, self.plan, self.go_hash))
        self.assertEqual((self.cache / f"go/{self.sdk_name}").read_bytes(), b"sdk")
        self.assertFalse((self.cache / "unrelated").exists())
        with self.assertRaisesRegex(ValueError, "destination already exists"):
            self.materialize(pin)
        self.assertEqual(receipt, self.verify_cache(self.cache, self.plan, self.go_hash))

    def test_input_refusals_leave_no_cache_or_staging_directory(self):
        for entries, error in (
            ([], "lacks a planned"),
            ([(self.member, None)], "non-regular source member"),
            ([(self.member, b"source")] * 2, "ambiguous or non-regular"),
            ([(self.member, b"different")], "differs from its pin"),
        ):
            with self.subTest(error=error):
                pin = self.archive(entries)
                with self.assertRaisesRegex(ValueError, error):
                    self.materialize(pin)
                self.assertFalse(self.cache.exists())
                self.assertEqual(list(self.root.glob(".rc0-cache-*")), [])
        pin = self.archive([(self.member, b"source")])
        with self.assertRaisesRegex(ValueError, "archive differs from its recorded SHA-256"):
            self.materialize("0" * 64)
        self.go_sdk.write_bytes(b"different sdk")
        with self.assertRaisesRegex(ValueError, "differs from its pin"):
            self.materialize(pin)
        self.assertFalse(self.cache.exists())
        self.assertEqual(list(self.root.glob(".rc0-cache-*")), [])


if __name__ == "__main__":
    unittest.main()
