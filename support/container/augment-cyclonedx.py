#!/usr/bin/env python3
"""Add the image API's compiled Go modules to Buildroot's CycloneDX output."""

import argparse
import filecmp
import json
import re
import subprocess
import sys
from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.parse import quote


API_MODULE = "github.com/PhantoNull/phantowd-ex4/phantowd-api"
MODULE_SOURCES = {
    "golang.org/x/crypto": "https://go.googlesource.com/crypto",
    "golang.org/x/sys": "https://go.googlesource.com/sys",
}


def read_image_build_info(go, debugfs, image, installed_api):
    with TemporaryDirectory(prefix="phantowd-api-sbom-") as scratch:
        executable = Path(scratch) / "api"
        subprocess.run(
            [debugfs, "-R", "dump /usr/bin/phantowd-api api",
             str(image.resolve(strict=True))],
            cwd=scratch, capture_output=True, check=True,
        )
        if not executable.is_file() or not filecmp.cmp(
            executable, installed_api, shallow=False,
        ):
            raise ValueError(
                "root filesystem API differs from the installed API"
            )
        result = subprocess.run(
            [go, "version", "-m", "-json", str(executable)],
            capture_output=True, check=True,
        )
        return json.loads(result.stdout)


def modules_from_build_info(info):
    if not isinstance(info, dict) or info.get("Path") != API_MODULE:
        raise ValueError("expected build information for phantowd-api")
    main = info.get("Main")
    if not isinstance(main, dict) or main.get("Path") != API_MODULE:
        raise ValueError("unexpected phantowd-api main Go module")
    dependencies = info.get("Deps")
    if not isinstance(dependencies, list):
        raise ValueError("missing compiled Go module dependencies")

    versions = {}
    for dependency in dependencies:
        if not isinstance(dependency, dict):
            raise ValueError("invalid compiled Go module record")
        name = dependency.get("Path")
        version = dependency.get("Version")
        if not isinstance(name, str) or name not in MODULE_SOURCES:
            raise ValueError("compiled Go module lacks reviewed SBOM metadata")
        if dependency.get("Replace") is not None:
            raise ValueError(f"compiled Go module has a replacement: {name}")
        if (name in versions or not isinstance(version, str)
                or not re.fullmatch(
                    r"v[0-9]+\.[0-9]+\.[0-9]+(?:[-+][A-Za-z0-9.+-]+)?",
                    version,
                )):
            raise ValueError(f"invalid or repeated compiled Go module: {name}")
        versions[name] = version

    missing = set(MODULE_SOURCES) - set(versions)
    if missing:
        raise ValueError(
            f"Go modules missing from the API binary: {sorted(missing)}"
        )

    modules = []
    for name, vcs_url in MODULE_SOURCES.items():
        version = versions[name]
        purl = f"pkg:golang/{name}@{quote(version, safe='')}"
        modules.append(
            {
                "name": name,
                "version": version,
                "purl": purl,
                "vcs_url": vcs_url,
                "depends_on": [],
            }
        )
    modules[0]["depends_on"].append(modules[1]["purl"])
    return modules


def _set_dependency(dependencies, ref, required):
    records = [entry for entry in dependencies if entry.get("ref") == ref]
    if len(records) > 1:
        raise ValueError(f"duplicate CycloneDX dependency ref: {ref}")
    if not records:
        records.append({"ref": ref, "dependsOn": []})
        dependencies.append(records[0])
    edges = records[0].setdefault("dependsOn", [])
    if not isinstance(edges, list):
        raise ValueError(f"invalid CycloneDX dependency edges for: {ref}")
    for dependency in required:
        if dependency not in edges:
            edges.append(dependency)


def augment(document, modules):
    components = document.get("components")
    dependencies = document.get("dependencies")
    if not isinstance(components, list) or not isinstance(dependencies, list):
        raise ValueError(
            "expected CycloneDX components and dependencies arrays"
        )
    api = [item for item in components if item.get("name") == "phantowd-api"]
    if len(api) != 1:
        raise ValueError("expected exactly one phantowd-api SBOM component")

    module_names = {module.get("name") for module in modules}
    module_count = len(MODULE_SOURCES)
    if module_names != set(MODULE_SOURCES) or len(modules) != module_count:
        raise ValueError(
            "Go module metadata does not match expected dependencies"
        )
    by_name = {module["name"]: module for module in modules}
    ordered_modules = [by_name[name] for name in MODULE_SOURCES]

    for module in ordered_modules:
        ref = module["purl"]
        already_present = any(
            item.get("bom-ref") == ref or item.get("name") == module["name"]
            for item in components
        )
        if already_present:
            module_name = module["name"]
            raise ValueError(
                f"Go module already present in CycloneDX input: {module_name}"
            )
        components.append(
            {
                "type": "library",
                "bom-ref": ref,
                "name": module["name"],
                "version": module["version"],
                "purl": ref,
                "licenses": [{"license": {"id": "BSD-3-Clause"}}],
                "externalReferences": [
                    {"type": "vcs", "url": module["vcs_url"]}
                ],
            }
        )

    api_ref = api[0].get("bom-ref")
    if not isinstance(api_ref, str) or not api_ref:
        raise ValueError("phantowd-api SBOM component has no bom-ref")
    _set_dependency(
        dependencies, api_ref, [module["purl"] for module in ordered_modules]
    )
    for module in ordered_modules:
        _set_dependency(dependencies, module["purl"], module["depends_on"])
    return document


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("go")
    parser.add_argument("debugfs")
    parser.add_argument("image", type=Path)
    parser.add_argument("installed_api", type=Path)
    args = parser.parse_args()

    try:
        info = read_image_build_info(
            args.go, args.debugfs, args.image, args.installed_api
        )
        modules = modules_from_build_info(info)
        document = json.load(sys.stdin)
        result = augment(document, modules)
        json.dump(result, sys.stdout, indent=2)
        sys.stdout.write("\n")
    except (OSError, subprocess.SubprocessError, ValueError) as error:
        message = f"CycloneDX Go-module augmentation failed: {error}"
        print(message, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
