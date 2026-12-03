#!/usr/bin/env python3
"""Unit tests for the image Go-module SBOM augmentation."""

import importlib.util
from copy import deepcopy
import pathlib
import subprocess
import sys
import unittest


SCRIPT = pathlib.Path(__file__).with_name("augment-cyclonedx.py")
SPEC = importlib.util.spec_from_file_location("augment_cyclonedx", SCRIPT)
augment_cyclonedx = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(augment_cyclonedx)


class AugmentCycloneDXTests(unittest.TestCase):
    def setUp(self):
        api_module = augment_cyclonedx.API_MODULE
        self.info = {
            "Path": api_module,
            "Main": {"Path": api_module, "Version": "(devel)"},
            "Deps": [
                {"Path": "golang.org/x/sys", "Version": "v0.48.0"},
                {"Path": "golang.org/x/crypto", "Version": "v0.57.0"},
            ],
        }
        self.modules = augment_cyclonedx.modules_from_build_info(self.info)
        self.bom = {
            "bomFormat": "CycloneDX",
            "components": [
                {
                    "type": "library",
                    "bom-ref": "phantowd-api",
                    "name": "phantowd-api",
                    "properties": [{"name": "BR_TYPE", "value": "target"}],
                }
            ],
            "dependencies": [{"ref": "phantowd-api", "dependsOn": []}],
        }

    def test_adds_pinned_go_components_licenses_and_dependency_edges(self):
        result = augment_cyclonedx.augment(self.bom, self.modules)
        components = {item["name"]: item for item in result["components"]}
        dependencies = {
            item["ref"]: item["dependsOn"] for item in result["dependencies"]
        }

        self.assertEqual(
            components["golang.org/x/crypto"]["version"], "v0.57.0"
        )
        self.assertEqual(components["golang.org/x/sys"]["version"], "v0.48.0")
        for name in ("golang.org/x/crypto", "golang.org/x/sys"):
            self.assertEqual(
                components[name]["licenses"][0]["license"]["id"],
                "BSD-3-Clause",
            )
        self.assertEqual(
            dependencies["phantowd-api"],
            [module["purl"] for module in self.modules],
        )
        self.assertEqual(
            dependencies[self.modules[0]["purl"]],
            self.modules[0]["depends_on"],
        )

    def test_rejects_duplicate_or_ambiguous_input(self):
        duplicate = {
            "type": "library",
            "bom-ref": "another-api",
            "name": "phantowd-api",
        }
        self.bom["components"].append(duplicate)
        with self.assertRaises(ValueError):
            augment_cyclonedx.augment(self.bom, self.modules)

    def test_rejects_repeated_augmentation(self):
        augmented = augment_cyclonedx.augment(self.bom, self.modules)
        with self.assertRaises(ValueError):
            augment_cyclonedx.augment(augmented, self.modules)

    def test_refuses_other_components_claiming_a_linked_identity(self):
        aliases = {
            "API reference": {
                "type": "library", "name": "another-api",
                "bom-ref": "phantowd-api",
            },
            "Go package URL": {
                "type": "library", "name": "another-module",
                "bom-ref": "another-module", "purl": self.modules[1]["purl"],
            },
        }
        for scenario, alias in aliases.items():
            with self.subTest(scenario=scenario, mode="prepare"):
                base = deepcopy(self.bom)
                base["components"].append(alias)
                original = deepcopy(base)
                with self.assertRaises(ValueError):
                    augment_cyclonedx.augment(base, self.modules)
                self.assertEqual(base, original)
            with self.subTest(scenario=scenario, mode="archive"):
                archived = augment_cyclonedx.augment(
                    deepcopy(self.bom), self.modules
                )
                archived["components"].append(alias)
                with self.assertRaises(ValueError):
                    augment_cyclonedx.verify_archived(archived, self.modules)

    def test_archived_go_components_and_edges_match_packaged_modules(self):
        document = augment_cyclonedx.augment(self.bom, self.modules)
        augment_cyclonedx.verify_archived(document, self.modules)
        for scenario in ("wrong version", "missing API edge",
                         "unexpected API edge", "duplicate component"):
            with self.subTest(scenario=scenario):
                altered = deepcopy(document)
                if scenario == "wrong version":
                    altered["components"][1]["version"] = "v0.0.0"
                elif scenario == "missing API edge":
                    altered["dependencies"][0]["dependsOn"].pop()
                elif scenario == "unexpected API edge":
                    altered["dependencies"][0]["dependsOn"].append(
                        "pkg:golang/example.invalid@v0.0.0",
                    )
                else:
                    altered["components"].append(altered["components"][1])
                with self.assertRaises(ValueError):
                    augment_cyclonedx.verify_archived(altered, self.modules)

    def test_refuses_unaccounted_components_and_go_edges(self):
        for archived in (False, True):
            for scenario in ("unattributed component", "uncompiled Go package",
                             "foreign edge", "orphan Go dependency record"):
                with self.subTest(archived=archived, scenario=scenario):
                    bom = deepcopy(self.bom)
                    if archived:
                        augment_cyclonedx.augment(bom, self.modules)
                    other = {
                        "bom-ref": "other", "name": "other",
                        "properties": [{"name": "BR_TYPE", "value": "host"}],
                    }
                    if scenario == "unattributed component":
                        del other["properties"]
                        bom["components"].append(other)
                    elif scenario == "uncompiled Go package":
                        other["purl"] = "pkg:golang/example.invalid@v0.0.0"
                        bom["components"].append(other)
                    elif scenario == "foreign edge":
                        bom["components"].append(other)
                        bom["dependencies"].append({
                            "ref": "other",
                            "dependsOn": [self.modules[0]["purl"]],
                        })
                    else:
                        bom["dependencies"].append({
                            "ref": "pkg:golang/example.invalid@v0.0.0",
                            "dependsOn": [],
                        })
                    original = deepcopy(bom)
                    check = (augment_cyclonedx.verify_archived if archived
                             else augment_cyclonedx.augment)
                    with self.assertRaises(ValueError):
                        check(bom, self.modules)
                    self.assertEqual(bom, original)

    def test_cli_requires_explicit_go_pin_before_opening_images(self):
        for mode in (["installed-api"], ["--verify-archived"]):
            with self.subTest(mode=mode):
                result = subprocess.run(
                    [sys.executable, "-B", str(SCRIPT), "go", "debugfs",
                     "unopened-root.ext2", *mode],
                    capture_output=True, text=True, timeout=5,
                )
                self.assertEqual(result.returncode, 2, result.stderr)
                self.assertIn("required: --expected-go-version", result.stderr)
                self.assertEqual(result.stdout, "")

    def test_requires_the_pinned_linux_armv5_compiler_and_target(self):
        info = dict(self.info, GoVersion="go1.26.11", Settings=[
            {"Key": "GOOS", "Value": "linux"},
            {"Key": "GOARCH", "Value": "arm"},
            {"Key": "GOARM", "Value": "5"},
            {"Key": "CGO_ENABLED", "Value": "0"},
        ])
        augment_cyclonedx.check_armv5_build(info, "1.26.11")
        with self.assertRaises(ValueError):
            augment_cyclonedx.check_armv5_build(info, "1.26.10")
        for index, value in enumerate(("windows", "arm64", "7", "1")):
            altered = deepcopy(info)
            altered["Settings"][index]["Value"] = value
            setting = altered["Settings"][index]["Key"]
            with self.subTest(setting=setting), self.assertRaises(ValueError):
                augment_cyclonedx.check_armv5_build(altered, "1.26.11")
        info["Settings"].append(info["Settings"][0])
        with self.assertRaises(ValueError):
            augment_cyclonedx.check_armv5_build(info, "1.26.11")

    def test_versions_follow_binary_regardless_of_dependency_order(self):
        self.info["Deps"][0]["Version"] = "v6.5.4"
        self.info["Deps"][1]["Version"] = "v9.8.7-pre.1+incompatible"
        modules = augment_cyclonedx.modules_from_build_info(self.info)
        self.assertEqual(modules[0]["version"], "v9.8.7-pre.1+incompatible")
        self.assertTrue(
            modules[0]["purl"].endswith("v9.8.7-pre.1%2Bincompatible")
        )
        self.assertEqual(modules[1]["version"], "v6.5.4")

    def test_rejects_unreviewed_missing_duplicate_and_replaced_modules(self):
        existing = self.info["Deps"]
        foreign = {"Path": "example.invalid/new", "Version": "v1.2.3"}
        cases = {
            "unreviewed": existing + [foreign],
            "missing": existing[1:],
            "duplicate": existing + existing[1:],
            "replaced": [dict(existing[0], Replace=foreign), existing[1]],
            "invalid version": [
                dict(existing[0], Version="../bad"), existing[1],
            ],
            "invalid record": [None, existing[1]],
        }
        for name, dependencies in cases.items():
            with self.subTest(name=name), self.assertRaises(ValueError):
                augment_cyclonedx.modules_from_build_info(
                    dict(self.info, Deps=dependencies)
                )

    def test_rejects_another_executable_and_incomplete_build_metadata(self):
        for path in ("Path", "Main", "Deps"):
            with (
                self.subTest(path=path),
                self.assertRaises(ValueError),
            ):
                incomplete = dict(self.info)
                incomplete.pop(path)
                augment_cyclonedx.modules_from_build_info(incomplete)


if __name__ == "__main__":
    unittest.main()
