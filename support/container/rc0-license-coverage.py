#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors
"""Cross-check the RC0 build graph, license manifests and CycloneDX SBOM."""

import argparse
import csv
import json
from pathlib import Path
import re
import sys


MANIFEST_COLUMNS = [
    "PACKAGE", "VERSION", "LICENSE", "LICENSE FILES", "SOURCE ARCHIVE",
    "SOURCE SITE", "DEPENDENCIES WITH LICENSES",
]


def manifest(path):
    with path.open(encoding="utf-8", newline="") as file:
        reader = csv.DictReader(file, strict=True)
        if reader.fieldnames != MANIFEST_COLUMNS:
            raise ValueError(f"unexpected manifest columns in {path.name}")
        rows = {}
        for row in reader:
            name = row["PACKAGE"]
            if (None in row or None in row.values()
                    or not re.fullmatch(r"[a-z0-9_.-]+", name)
                    or name in rows):
                raise ValueError(f"invalid or duplicate row in {path.name}")
            rows[name] = row
    return rows


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON object key")
        result[key] = value
    return result


def read_json(path):
    with path.open(encoding="utf-8") as file:
        result = json.load(file, object_pairs_hook=unique_object)
    if not isinstance(result, dict):
        raise ValueError(f"expected a JSON object in {path.name}")
    return result


def buildroot_components(bom):
    if bom.get("bomFormat") != "CycloneDX":
        raise ValueError("expected a CycloneDX SBOM")
    records = {}
    references = set()
    for component in bom["components"]:
        reference = component.get("bom-ref")
        if (not isinstance(reference, str) or not reference
                or reference in references):
            raise ValueError("invalid or duplicate SBOM component reference")
        references.add(reference)
        types = [prop["value"] for prop in component.get("properties", [])
                 if prop["name"] == "BR_TYPE"]
        if types:
            if types not in (["host"], ["target"]):
                raise ValueError(
                    f"invalid Buildroot SBOM role for {reference}"
                )
            records[reference] = (types[0], component)
    return records, references


def reference_set(values):
    if (not isinstance(values, list)
            or any(not isinstance(value, str) or not value for value in values)
            or len(values) != len(set(values))):
        raise ValueError("invalid or duplicate dependency references")
    return set(values)


def check_dependency_graph(bom, packages, build_refs, component_refs):
    root = bom["metadata"]["component"]["bom-ref"]
    if not isinstance(root, str) or not root or root in component_refs:
        raise ValueError("invalid CycloneDX project reference")
    expected_refs = component_refs | {root}
    observed = {}
    if not isinstance(bom["dependencies"], list):
        raise ValueError("expected CycloneDX dependency records")
    for record in bom["dependencies"]:
        ref = record["ref"]
        if ref not in expected_refs or ref in observed:
            raise ValueError("unknown or duplicate SBOM dependency record")
        observed[ref] = reference_set(record["dependsOn"])
        if not observed[ref] <= component_refs:
            raise ValueError(f"unknown SBOM dependency reference for {ref}")
    if observed.keys() != expected_refs:
        raise ValueError("missing CycloneDX dependency records")

    providers = {}
    for ref, package in packages.items():
        for provided in reference_set(package.get("provides", [])):
            providers.setdefault(provided, set()).add(ref)
    declared = set()
    for ref in sorted(build_refs):
        direct = reference_set(packages[ref]["dependencies"])
        declared.update(direct)
        expected = set()
        for dependency in direct:
            if packages[dependency].get("virtual") is True:
                # The pinned generator substitutes declared providers.
                expected.update(providers.get(dependency, ()))
            else:
                expected.add(dependency)
        if observed[ref] & build_refs != expected:
            raise ValueError(f"Buildroot SBOM dependencies differ for {ref}")

    # Buildroot determines the project edges from the filtered package graph.
    # Virtual aliases are absent from that graph, leaving their providers as
    # roots unless another real package also declares a direct edge to them.
    if observed[root] != build_refs - declared:
        raise ValueError("Buildroot SBOM project dependencies differ")


def normalized_license(value):
    if not isinstance(value, str):
        raise ValueError("expected a Buildroot license declaration")
    terms = []
    start = depth = 0
    for index, character in enumerate(value):
        if character == "," and depth == 0:
            terms.append(value[start:index].strip())
            start = index + 1
        elif character == "(":
            depth += 1
        elif character == ")":
            depth -= 1
            if depth < 0:
                raise ValueError("unbalanced Buildroot license declaration")
    terms.append(value[start:].strip())
    if depth or not all(terms):
        raise ValueError("invalid Buildroot license declaration")
    return terms


def spdx_identifiers(schema):
    identifiers = read_json(schema).get("enum")
    if (not isinstance(identifiers, list) or not identifiers
            or any(not isinstance(label, str) or not label for label in identifiers)
            or len(identifiers) != len(set(identifiers))):
        raise ValueError("invalid SPDX identifier schema")
    return set(identifiers)


def check_package(reference, package, row, sbom, spdx):
    name, version, kind = package["name"], package["version"], package["type"]
    sbom_kind, component = sbom
    if (sbom_kind != kind or component.get("name") != name
            or component.get("version", "") != version):
        raise ValueError(f"SBOM metadata differs for {reference}")
    license_terms = normalized_license(package["licenses"])
    exported_licenses = [
        {"license": {"id" if label in spdx else "name": label}}
        for label in license_terms
    ]
    if component.get("licenses") != exported_licenses:
        raise ValueError(f"SBOM licenses differ for {reference}")
    if not version and not package["downloads"]:
        source = package["package_dir"]
        if row is not None or not source.startswith("package/"):
            raise ValueError(f"unreviewed in-tree package {reference}")
        return
    if row is None:
        raise ValueError(f"missing {kind} license row for {reference}")
    if (row["VERSION"] != version
            or normalized_license(row["LICENSE"]) != license_terms
            or row["LICENSE FILES"].split() != package["license_files"]):
        raise ValueError(f"license metadata differs for {reference}")
    missing = {"", "unknown", "not saved"}
    if (package["redistributable"] is not True
            or any(row[column] in missing for column in (
                "LICENSE", "LICENSE FILES", "SOURCE ARCHIVE", "SOURCE SITE"
            ))):
        raise ValueError(
            f"source and license declarations require review for {reference}"
        )


def verify(directory, buildroot_version, spdx_schema):
    spdx = spdx_identifiers(spdx_schema)
    rows = {
        "target": manifest(directory / "license-manifest.csv"),
        "host": manifest(directory / "host-license-manifest.csv"),
    }
    buildroot_row = rows["host"].pop("buildroot", None)
    if (buildroot_row is None or buildroot_row["VERSION"] != buildroot_version
            or buildroot_row["LICENSE"] != "GPL-2.0+"
            or buildroot_row["LICENSE FILES"] != "COPYING"
            or buildroot_row["SOURCE ARCHIVE"] != "not saved"
            or buildroot_row["SOURCE SITE"] != "not saved"):
        raise ValueError("Buildroot's separate host license row differs")
    counts = {kind: len(entries) for kind, entries in rows.items()}
    bom = read_json(directory / "sbom.cdx.json")
    sbom, component_refs = buildroot_components(bom)
    build_refs = set(sbom)
    packages = read_json(directory / "buildroot-show-info.json")
    in_tree = []
    for reference, package in sorted(packages.items()):
        kind = package["type"]
        if kind == "rootfs" or package["virtual"] is True:
            continue
        if (kind not in rows or package["virtual"] is not False
                or reference not in sbom):
            raise ValueError(
                f"missing or invalid Buildroot package entry for {reference}"
            )
        row = rows[kind].pop(package["name"], None)
        check_package(reference, package, row, sbom.pop(reference), spdx)
        if row is None:
            in_tree.append(reference)
    if any(rows.values()) or sbom or not all(counts.values()):
        raise ValueError("unmatched license or SBOM entries")
    check_dependency_graph(bom, packages, build_refs, component_refs)
    return counts, in_tree


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("comparison", type=Path)
    parser.add_argument("buildroot_version")
    parser.add_argument("spdx_schema", type=Path, help="SPDX schema authenticated by the build")
    args = parser.parse_args()
    try:
        counts, in_tree = verify(args.comparison, args.buildroot_version, args.spdx_schema)
    except (OSError, TypeError, AttributeError, KeyError,
            ValueError, csv.Error) as error:
        print(f"RC0 license metadata check failed: {error}", file=sys.stderr)
        return 1
    in_tree_report = ",".join(in_tree) or "none"
    print("PHANTOWD_RC0_LICENSE_METADATA", f"target={counts['target']}",
          f"host={counts['host']}", f"buildroot_only={in_tree_report}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
