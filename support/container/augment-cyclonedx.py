#!/usr/bin/env python3
"""Add or verify the packaged API's Go modules in the CycloneDX SBOM."""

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


def read_image_build_info(go, debugfs, image, installed_api=None):
    if installed_api is None and (image.is_symlink() or not image.is_file()):
        raise ValueError("a regular root filesystem image is required")
    with TemporaryDirectory(prefix="phantowd-api-sbom-") as scratch:
        executable = Path(scratch) / "api"
        subprocess.run(
            [debugfs, "-R", "dump /usr/bin/phantowd-api api",
             str(image.resolve(strict=True))],
            cwd=scratch, capture_output=True, check=True,
        )
        if not executable.is_file():
            raise ValueError("the root filesystem has no packaged API")
        if installed_api is not None and not filecmp.cmp(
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


def check_armv5_build(info, expected_version):
    declared = info.get("Settings")
    if (info.get("GoVersion") != f"go{expected_version}"
            or not isinstance(declared, list)):
        raise ValueError("packaged API Go version or build settings differ")
    settings = {}
    for setting in declared:
        key, value = setting["Key"], setting["Value"]
        if (not isinstance(key, str) or not isinstance(value, str)
                or key in settings):
            raise ValueError("invalid or duplicate packaged API build setting")
        settings[key] = value
    expected = {"GOOS": "linux", "GOARCH": "arm", "GOARM": "5",
                "CGO_ENABLED": "0"}
    if any(settings.get(key) != value for key, value in expected.items()):
        raise ValueError("packaged API differs from RC0 Linux ARMv5 settings")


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


def sbom_records(document):
    components = document.get("components")
    dependencies = document.get("dependencies")
    if not isinstance(components, list) or not isinstance(dependencies, list):
        raise ValueError(
            "expected CycloneDX components and dependencies arrays"
        )
    api = [item for item in components if item.get("name") == "phantowd-api"]
    if len(api) != 1:
        raise ValueError("expected exactly one phantowd-api SBOM component")
    api_ref = api[0].get("bom-ref")
    if not isinstance(api_ref, str) or not api_ref:
        raise ValueError("phantowd-api SBOM component has no bom-ref")
    if sum(item.get("bom-ref") == api_ref for item in components) != 1:
        raise ValueError(
            "multiple SBOM components share the phantowd-api bom-ref"
        )
    return components, dependencies, api_ref


def module_component(module):
    return {
        "type": "library", "bom-ref": module["purl"], "name": module["name"],
        "version": module["version"], "purl": module["purl"],
        "licenses": [{"license": {"id": "BSD-3-Clause"}}],
        "externalReferences": [{"type": "vcs", "url": module["vcs_url"]}],
    }


def module_records(components, module):
    return [item for item in components
            if item.get("bom-ref") == module["purl"]
            or item.get("purl") == module["purl"]
            or item.get("name") == module["name"]]


def is_go_reference(value):
    return isinstance(value, str) and value.startswith("pkg:golang/")


def check_go_graph_scope(components, dependencies, go_refs, api_ref):
    for component in components:
        reference = component.get("bom-ref")
        if reference in go_refs:
            continue
        roles = [prop["value"] for prop in component.get("properties", [])
                 if prop["name"] == "BR_TYPE"]
        if (roles not in (["host"], ["target"])
                or is_go_reference(reference)
                or is_go_reference(component.get("purl"))):
            raise ValueError(f"unattributed SBOM component: {reference}")

    go_owners = go_refs | {api_ref} if go_refs else set()
    for record in dependencies:
        reference = record.get("ref")
        if reference not in go_owners and (
                is_go_reference(reference)
                or any(is_go_reference(edge)
                       for edge in record.get("dependsOn", []))):
            raise ValueError(f"unattributed SBOM Go dependency: {reference}")


def verify_archived(document, modules):
    if document.get("bomFormat") != "CycloneDX":
        raise ValueError("expected an archived CycloneDX SBOM")
    components, dependencies, api_ref = sbom_records(document)
    go_refs = {module["purl"] for module in modules}
    check_go_graph_scope(components, dependencies, go_refs, api_ref)

    def edges(reference):
        rows = [entry for entry in dependencies
                if entry.get("ref") == reference]
        if len(rows) != 1 or not isinstance(rows[0].get("dependsOn"), list):
            raise ValueError(f"missing or ambiguous SBOM edges: {reference}")
        values = rows[0]["dependsOn"]
        if (any(not isinstance(value, str) or not value for value in values)
                or len(set(values)) != len(values)):
            raise ValueError(f"invalid or duplicate SBOM edge for {reference}")
        return set(values)

    for module in modules:
        name = module["name"]
        if module_records(components, module) != [module_component(module)]:
            raise ValueError(f"SBOM component differs from the API: {name}")
        if edges(module["purl"]) != set(module["depends_on"]):
            raise ValueError(f"SBOM module dependencies differ: {name}")
    go_edges = {ref for ref in edges(api_ref) if is_go_reference(ref)}
    if go_edges != go_refs:
        raise ValueError("archived SBOM Go dependencies differ from the API")


def augment(document, modules):
    components, dependencies, api_ref = sbom_records(document)

    module_names = {module.get("name") for module in modules}
    module_count = len(MODULE_SOURCES)
    if module_names != set(MODULE_SOURCES) or len(modules) != module_count:
        raise ValueError(
            "Go module metadata does not match expected dependencies"
        )
    by_name = {module["name"]: module for module in modules}
    ordered_modules = [by_name[name] for name in MODULE_SOURCES]

    for module in ordered_modules:
        if module_records(components, module):
            module_name = module["name"]
            raise ValueError(
                f"Go module already present in CycloneDX input: {module_name}"
            )
    check_go_graph_scope(components, dependencies, set(), api_ref)
    components.extend(module_component(module) for module in ordered_modules)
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
    parser.add_argument("installed_api", type=Path, nargs="?")
    parser.add_argument("--verify-archived", action="store_true",
                        help="compare the SBOM on stdin with the packaged API")
    parser.add_argument("--expected-go-version",
                        help="Go version from the RC0 checkout, no go prefix")
    args = parser.parse_args()
    if args.verify_archived and args.installed_api is not None:
        parser.error("--verify-archived accepts only the root filesystem")
    if not args.verify_archived and args.installed_api is None:
        parser.error("augmentation needs the installed API binary")
    if args.verify_archived or args.expected_go_version is not None:
        if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+",
                            args.expected_go_version or ""):
            parser.error("--expected-go-version needs a major.minor.patch")

    try:
        info = read_image_build_info(
            args.go, args.debugfs, args.image, args.installed_api
        )
        modules = modules_from_build_info(info)
        if args.expected_go_version is not None:
            check_armv5_build(info, args.expected_go_version)
        document = json.load(sys.stdin)
        if args.verify_archived:
            verify_archived(document, modules)
            print(f"Verified RC0 ARMv5 API and {len(modules)} SBOM Go modules")
        else:
            result = augment(document, modules)
            json.dump(result, sys.stdout, indent=2)
            sys.stdout.write("\n")
    except (OSError, subprocess.SubprocessError, ValueError, KeyError,
            TypeError, AttributeError) as error:
        message = f"CycloneDX Go-module check failed: {error}"
        print(message, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
