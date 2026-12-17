#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors
"""Cross-check the RC0 package graph, SBOM and legal evidence."""

import argparse
from contextlib import contextmanager
import csv
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import sys
import tarfile
import tempfile
import zlib


MANIFEST_COLUMNS = [
    "PACKAGE", "VERSION", "LICENSE", "LICENSE FILES", "SOURCE ARCHIVE",
    "SOURCE SITE", "DEPENDENCIES WITH LICENSES",
]

LOCAL_SOURCE_SUFFIXES = {"phantowd-api": "-go2", "phantowd-code-hash": ""}
CACHE_COMPONENT = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.+~-]*")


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


def retained_files(path):
    files = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        digest, separator, name = line.partition("  ")
        if (not separator or not re.fullmatch(r"[0-9a-f]{64}", digest)
                or not name or name in files):
            raise ValueError("invalid collected legal file inventory")
        files[name] = digest
    return files


def collected_archives(reference, package, row):
    version = row["VERSION"]
    declared = row["SOURCE ARCHIVE"]
    download_names = [download["source"] for download in package["downloads"]]
    downloads = set(download_names)
    if (len(downloads) != len(download_names)
            or any(not isinstance(name, str) or not name for name in downloads)):
        raise ValueError(f"invalid source downloads for {reference}")
    if reference in LOCAL_SOURCE_SUFFIXES:
        # The local legal-info rule archives the source tree independently
        # of its declared download name.
        source = Path(package["package_dir"]).parent.parent / "src" / reference
        suffix = LOCAL_SOURCE_SUFFIXES[reference]
        if (declared != f"{reference}-{version}{suffix}.tar.gz" or downloads != {declared}
                or not source.is_absolute() or row["SOURCE SITE"] != str(source)
                or f"local+{source}" not in package["downloads"][0]["uris"]
                or package["patches"] != []):
            raise ValueError(f"unreviewed local source declaration for {reference}")
        return {f"{reference}-{version}.tar.gz"}
    if reference == "host-go-bin":
        # The host compiler binary has a distinct upstream source distribution.
        if (declared != f"go{version}.src.tar.gz"
                or downloads != {f"go{version}.linux-amd64.tar.gz"}):
            raise ValueError("unreviewed host Go source archive")
        return {declared}
    if declared not in downloads:
        raise ValueError(f"unreviewed source archive for {reference}")
    return downloads


def record_downloads(plan, reference, package, source_dir, archives, collected):
    if reference in LOCAL_SOURCE_SUFFIXES:
        return
    cache_dir = package["dl_dir"]
    if not CACHE_COMPONENT.fullmatch(cache_dir) or not all(
        CACHE_COMPONENT.fullmatch(part) for part in source_dir.split("/")
    ):
        raise ValueError(f"unsupported download directory for {reference}")
    downloads = {download["source"] for download in package["downloads"]}
    # Buildroot's source target can fetch a corresponding source archive in
    # addition to the downloads shown by show-info for a binary SDK.
    for archive in sorted(downloads | archives):
        if not CACHE_COMPONENT.fullmatch(archive):
            raise ValueError(f"unsupported download name for {reference}")
        destination = f"{cache_dir}/{archive}"
        if archive not in archives:
            # collected_archives admits this case for the binary Go SDK only.
            record = {"package": reference, "member": None, "sha256": None}
        else:
            retained = f"{source_dir}/{archive}"
            if retained not in collected:
                raise ValueError(f"missing collected download: {retained}")
            record = {"package": reference, "member": f"legal-info/{retained}",
                      "sha256": collected[retained]}
        previous = plan.setdefault(destination, record)
        if previous["sha256"] != record["sha256"]:
            raise ValueError(f"conflicting sources for download cache entry: {destination}")


def go_sdk_pin(plan, recipe_hash):
    external = [name for name, row in plan.items() if row["member"] is None]
    if len(external) != 1:
        raise ValueError("expected one separately supplied Go binary SDK")
    sdk, = external
    match = re.fullmatch(r"go/(go[0-9]+\.[0-9]+\.[0-9]+)\.linux-amd64\.tar\.gz", sdk)
    if match is None or plan[sdk]["package"] != "host-go-bin":
        raise ValueError("unexpected separately supplied download")
    source_name = f"{match[1]}.src.tar.gz"
    source = plan.get(f"go/{source_name}")
    if source is None or source["package"] != "host-go-bin" or source["member"] is None:
        raise ValueError("the download plan lacks the corresponding Go source archive")
    if recipe_hash.is_symlink() or not recipe_hash.is_file():
        raise ValueError("a regular prepared Buildroot Go hash file is required")
    wanted = {Path(sdk).name, source_name}
    pins = {}
    for row in recipe_hash.read_text(encoding="utf-8").splitlines():
        fields = row.split("#", 1)[0].split()
        if not fields or fields[-1] not in wanted:
            continue
        if (len(fields) != 3 or fields[0] != "sha256" or fields[-1] in pins
                or not re.fullmatch(r"[0-9a-f]{64}", fields[1])):
            raise ValueError("invalid or duplicate Go archive pin in the prepared recipe")
        pins[fields[-1]] = fields[1]
    if pins.keys() != wanted or pins[source_name] != source["sha256"]:
        raise ValueError("prepared Go recipe pins differ from the retained Go source")
    return sdk, pins[Path(sdk).name]


def verify_download_cache(cache, plan, recipe_hash):
    sdk, sdk_pin = go_sdk_pin(plan, recipe_hash)
    expected = {}
    for destination in plan:
        directory, filename = destination.split("/")
        expected.setdefault(directory, set()).add(filename)
    if (cache.is_symlink() or not cache.is_dir()
            or {entry.name for entry in cache.iterdir()} != expected.keys()):
        raise ValueError("unexpected download cache directory roster")
    for name, files in sorted(expected.items()):
        directory = cache / name
        if (directory.is_symlink() or not directory.is_dir()
                or {entry.name for entry in directory.iterdir()} != files):
            raise ValueError(f"unexpected download cache file roster: {name}")
    inventory = hashlib.sha256()
    for destination, row in sorted(plan.items()):
        path = cache / destination
        if path.is_symlink() or not path.is_file():
            raise ValueError(f"expected a regular download cache file: {destination}")
        with path.open("rb") as payload:
            actual = hashlib.file_digest(payload, "sha256").hexdigest()
        if actual != (sdk_pin if destination == sdk else row["sha256"]):
            raise ValueError(f"download cache file differs from its pin: {destination}")
        inventory.update(f"{actual}  {destination}\n".encode("ascii"))
    return inventory.hexdigest()


@contextmanager
def open_regular_input(path):
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    with os.fdopen(descriptor, "rb") as payload:
        before = os.fstat(descriptor)
        if not stat.S_ISREG(before.st_mode):
            raise ValueError("a regular archive file is required")
        yield payload
        after = os.fstat(descriptor)
        if (before.st_size, before.st_mtime_ns, before.st_ctime_ns) != (
                after.st_size, after.st_mtime_ns, after.st_ctime_ns):
            raise ValueError("archive changed while staging the download cache")


def source_members(plan, stage):
    members = {}
    for destination, row in plan.items():
        path = stage / destination
        path.parent.mkdir(exist_ok=True)
        if row["member"] is not None:
            members.setdefault(row["member"], []).append(path)
    return members


def stage_source_members(source, source_sha256, members):
    seen = set()
    with open_regular_input(source) as payload:
        if hashlib.file_digest(payload, "sha256").hexdigest() != source_sha256:
            raise ValueError("source archive differs from its recorded SHA-256")
        payload.seek(0)
        with tarfile.open(fileobj=payload, mode="r|gz") as archive:
            for member in archive:
                paths = members.get(member.name)
                if paths is None:
                    continue
                if member.name in seen or member.type not in (tarfile.REGTYPE, tarfile.AREGTYPE):
                    raise ValueError(f"ambiguous or non-regular source member: {member.name}")
                seen.add(member.name)
                original, *copies = paths
                with archive.extractfile(member) as contents, original.open("xb") as output:
                    shutil.copyfileobj(contents, output)
                for copy in copies:
                    shutil.copyfile(original, copy)
        if seen != members.keys():
            raise ValueError("the source archive lacks a planned download cache member")


def materialize_download_cache(cache, plan, recipe_hash, source, source_sha256, go_sdk):
    if cache.exists() or cache.is_symlink():
        raise ValueError("the download cache destination already exists")
    sdk, _ = go_sdk_pin(plan, recipe_hash)
    with tempfile.TemporaryDirectory(prefix=".rc0-cache-", dir=cache.parent) as temporary:
        stage = Path(temporary) / "cache"
        stage.mkdir(mode=0o700)
        stage_source_members(source, source_sha256, source_members(plan, stage))
        with open_regular_input(go_sdk) as payload, (stage / sdk).open("xb") as output:
            shutil.copyfileobj(payload, output)
        inventory = verify_download_cache(stage, plan, recipe_hash)
        # Reserve the name so concurrent materializations cannot replace each
        # other's cache. Only publish complete, independently checked inputs.
        cache.mkdir(mode=0o700)
        try:
            stage.rename(cache)
        except OSError:
            cache.rmdir()
            raise
    return inventory


def applied_patch_records(build, reference, version, source_dir, archives):
    if (not re.fullmatch(r"[a-z0-9_.-]+", reference)
            or not re.fullmatch(r"[A-Za-z0-9_.+~-]+", version)):
        raise ValueError("invalid patched package build directory")
    directory = build / f"{reference}-{version}"
    if directory.is_symlink() or not directory.is_dir():
        raise ValueError(f"missing or invalid build directory for {reference}")
    synced = directory / ".stamp_rsynced"
    patched = directory / ".stamp_patched"
    record = directory / ".applied_patches_list"
    if reference in LOCAL_SOURCE_SUFFIXES:
        if (synced.is_symlink() or not synced.is_file()
                or patched.exists() or patched.is_symlink()
                or record.exists() or record.is_symlink()):
            raise ValueError(f"invalid local source sync evidence for {reference}")
        return {}
    if synced.exists() or synced.is_symlink() or patched.is_symlink() or not patched.is_file():
        raise ValueError(f"invalid patch phase evidence for {reference}")
    if record.is_symlink() or not record.is_file():
        raise ValueError(f"missing applied patch list for {reference}")
    files = {}
    order = []
    for line in record.read_text(encoding="utf-8").splitlines():
        original = Path(line)
        patch = original.name
        if (not original.is_absolute() or original.is_symlink() or not original.is_file()
                or patch == "series" or patch in archives or patch in order):
            raise ValueError(f"invalid or repeated applied patch for {reference}")
        with original.open("rb") as source:
            files[f"{source_dir}/{patch}"] = hashlib.file_digest(source, "sha256").hexdigest()
        order.append(patch)
    if order:
        series = "".join(f"{patch}\n" for patch in order).encode("utf-8")
        files[f"{source_dir}/series"] = hashlib.sha256(series).hexdigest()
    return files


def check_collected_files(collected, sources, notices, patches):
    paths = collected.keys()
    if missing_sources := sources - paths:
        raise ValueError(f"missing collected source: {min(missing_sources)}")
    if missing_notices := notices - paths:
        raise ValueError(f"missing collected license: {min(missing_notices)}")
    if {name for name in paths if name.startswith(("licenses/", "host-licenses/"))} != notices:
        raise ValueError("unexpected collected license file")
    if patches is not None:
        for name, digest in sorted(patches.items()):
            if collected.get(name) != digest:
                raise ValueError(f"collected patch or series differs from the build: {name}")
        source_files = {name for name in paths if name.startswith(("sources/", "host-sources/"))}
        if extra := source_files - sources - patches.keys():
            raise ValueError(f"unexpected collected source file: {min(extra)}")
    return len(sources), len(notices)


def verify(directory, buildroot_version, spdx_schema, check_collected, build, download_plan=None):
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
    sources = {f"phantowd-build-inputs/buildroot-{buildroot_version}.tar.xz"}
    notices = {"host-licenses/buildroot/COPYING"}
    patches = {} if build is not None else None
    legal = retained_files(directory / "legal-files.sha256") if check_collected else None
    downloads = []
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
        elif check_collected:
            prefix = "host-" if kind == "host" else ""
            # Buildroot uses the raw download version in CSV and its
            # sanitized version in the build and legal-info directories.
            version = re.sub(r"[/ :]", "_", " ".join(row["VERSION"].split()))
            base = f'{row["PACKAGE"]}-{version}'
            source_dir = f"{prefix}sources/{base}"
            archives = collected_archives(reference, package, row)
            sources.update(f"{source_dir}/{archive}" for archive in archives)
            downloads.append((reference, package, source_dir, archives))
            if patches is not None:
                patches.update(applied_patch_records(
                    build, reference, version, source_dir, archives,
                ))
            notices.update(f"{prefix}licenses/{base}/{notice}"
                           for notice in package["license_files"])
    if any(rows.values()) or sbom or not all(counts.values()):
        raise ValueError("unmatched license or SBOM entries")
    check_dependency_graph(bom, packages, build_refs, component_refs)
    collected = None
    if check_collected:
        collected = check_collected_files(legal, sources, notices, patches)
        plan = download_plan if download_plan is not None else {}
        for reference, package, source_dir, archives in downloads:
            record_downloads(plan, reference, package, source_dir, archives, legal)
    return counts, in_tree, collected, patches


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("comparison", type=Path)
    parser.add_argument("buildroot_version")
    parser.add_argument("spdx_schema", type=Path, help="SPDX schema authenticated by the build")
    parser.add_argument("--check-collected", action="store_true",
                        help="require source archives and license copies in legal-files.sha256")
    parser.add_argument("--applied-patches", type=Path, metavar="BUILD_DIR",
                        help="also check the exact patch bytes and order against the build")
    download = parser.add_mutually_exclusive_group()
    download.add_argument("--emit-download-plan", action="store_true",
                          help="report Buildroot download cache inputs as JSON on stdout")
    download.add_argument("--verify-download-cache", type=Path, metavar="CACHE_DIR",
                          help="check all staged cache inputs before an offline Buildroot run")
    download.add_argument("--materialize-download-cache", type=Path, metavar="NEW_CACHE_DIR",
                          help="stage and verify the downloads in a new directory")
    parser.add_argument("--source-archive", type=Path, help="verified RC0 source tar archive")
    parser.add_argument("--source-archive-sha256", help="independently recorded SHA-256 of that archive")
    parser.add_argument("--go-sdk", type=Path, help="the separately supplied Go binary SDK archive")
    parser.add_argument("--go-sdk-hash-file", type=Path, metavar="GO_HASH",
                        help="package/go/go.hash from the independently prepared Buildroot checkout")
    args = parser.parse_args()
    materialize = args.materialize_download_cache is not None
    check_cache = materialize or args.verify_download_cache is not None
    if check_cache != (args.go_sdk_hash_file is not None):
        parser.error("cache verification and materialization require --go-sdk-hash-file")
    source_inputs = (args.source_archive, args.source_archive_sha256, args.go_sdk)
    if (materialize and not all(source_inputs)) or (not materialize and any(source_inputs)):
        parser.error("--source-archive, --source-archive-sha256 and --go-sdk are required together for materialization")
    if materialize and not re.fullmatch(r"[0-9a-f]{64}", args.source_archive_sha256):
        parser.error("--source-archive-sha256 requires a lowercase SHA-256")
    plan = {} if args.emit_download_plan or check_cache else None
    try:
        counts, in_tree, collected, patches = verify(
            args.comparison, args.buildroot_version, args.spdx_schema,
            args.check_collected or args.applied_patches is not None or plan is not None,
            args.applied_patches, plan,
        )
        if materialize:
            inventory_sha256 = materialize_download_cache(
                args.materialize_download_cache, plan, args.go_sdk_hash_file,
                args.source_archive, args.source_archive_sha256, args.go_sdk,
            )
        elif check_cache:
            inventory_sha256 = verify_download_cache(args.verify_download_cache, plan, args.go_sdk_hash_file)
    except (OSError, TypeError, AttributeError, KeyError,
            ValueError, csv.Error, EOFError, tarfile.TarError, zlib.error) as error:
        print(f"RC0 license metadata check failed: {error}", file=sys.stderr)
        return 1
    in_tree_report = ",".join(in_tree) or "none"
    diagnostics = sys.stderr if args.emit_download_plan else sys.stdout
    print("PHANTOWD_RC0_LICENSE_METADATA", f"target={counts['target']}",
          f"host={counts['host']}", f"buildroot_only={in_tree_report}", file=diagnostics)
    if collected is not None:
        sources, notices = collected
        print("PHANTOWD_RC0_COLLECTED_LEGAL_FILES", f"sources={sources}", f"licenses={notices}",
              file=diagnostics)
    if patches is not None:
        series = sum(name.endswith("/series") for name in patches)
        print("PHANTOWD_RC0_APPLIED_PATCHES", f"patches={len(patches) - series}", f"series={series}",
              file=diagnostics)
    if args.emit_download_plan:
        print(json.dumps({"format": "phantowd-rc0-download-plan-v1", "cache": plan},
                         indent=2, sort_keys=True))
    if check_cache:
        print("PHANTOWD_RC0_DOWNLOAD_CACHE_VERIFIED", f"files={len(plan)}",
              f"inventory_sha256={inventory_sha256}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
