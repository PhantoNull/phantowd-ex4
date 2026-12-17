#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors
"""Verify the generated Buildroot inventory and optionally package source evidence."""

import argparse
import gzip
import hashlib
import io
import os
from pathlib import Path, PurePosixPath
import re
import subprocess
import sys
import tarfile
import tempfile
import zlib


UPSTREAM_MANIFEST = "legal-info.sha256"
SUPPLEMENT = "phantowd-build-inputs"
RECEIPT = "legal-files.sha256"
SOURCE_ARCHIVE = "rc0-source.tar.gz"
SPDX_SCHEMA = "spdx.schema.json"
LOCAL_PACKAGES = ("phantowd-api", "phantowd-code-hash")
MAX_LOCAL_COMPRESSED_BYTES = 16 * 1024 * 1024
MAX_LEGAL_METADATA_BYTES = 4 * 1024 * 1024
BUILD_INPUT_DIRS = ("sources", "host-sources", "licenses", "host-licenses", SUPPLEMENT)
LEGAL_ROLES = {
    "README", "buildroot.config", "manifest.csv", "host-manifest.csv",
    "sources", "host-sources", "licenses", "host-licenses", UPSTREAM_MANIFEST,
    SUPPLEMENT,
}


def sha256(path):
    with path.open("rb") as file:
        return hashlib.file_digest(file, "sha256").hexdigest()


class HashingReader:
    def __init__(self, stream):
        self.stream = stream
        self.digest = hashlib.sha256()

    def read(self, size=-1):
        data = self.stream.read(size)
        self.digest.update(data)
        return data


def regular(path):
    if path.is_symlink() or not path.is_file():
        raise ValueError(f"expected a regular input file: {path.name}")
    return path


def verify_upstream_manifest(data, files):
    expected = {}
    for line in data.decode("utf-8").splitlines():
        digest, separator, name = line.partition("  ")
        if not separator or not re.fullmatch("[0-9a-f]{64}", digest) or name in expected:
            raise ValueError("invalid Buildroot legal-info manifest")
        expected[name] = digest
    upstream = {name: digest for name, digest in files.items()
                if name != UPSTREAM_MANIFEST and not name.startswith(SUPPLEMENT + "/")}
    if expected != upstream:
        raise ValueError("Buildroot legal-info manifest differs from the collected files")


def expected_patch_series(files):
    packages = {}
    for name in files:
        parent, _, member = name.rpartition("/")
        if parent.startswith(("sources/", "host-sources/")):
            packages.setdefault(parent, set()).add(member)
    series = {}
    for parent, members in packages.items():
        patch_files = {member for member in members if member.endswith(".patch")}
        path = f"{parent}/series"
        if "series" in members:
            series[path] = members - {"series"}, patch_files
        elif patch_files:
            raise ValueError(f"missing series for collected patches: {parent}")
    return series


def verify_patch_series(data, path, available, patch_files):
    names = data.decode("utf-8").splitlines()
    members = set(names)
    if (not names or data != "".join(f"{name}\n" for name in names).encode("utf-8")
            or len(members) != len(names) or not patch_files <= members or not members <= available):
        raise ValueError(f"collected patch series differs from its source directory: {path}")
    return len(names)


def read_legal_metadata(stream):
    content = stream.read(MAX_LEGAL_METADATA_BYTES + 1)
    if len(content) > MAX_LEGAL_METADATA_BYTES:
        raise ValueError("collected legal metadata exceeds its size bound")
    return content


def inventory(root, buildroot_archive):
    if root.is_symlink() or not root.is_dir():
        raise ValueError("expected a real legal-info directory")
    if {path.name for path in root.iterdir()} != LEGAL_ROLES:
        raise ValueError("unexpected legal-info root inventory")
    for name in BUILD_INPUT_DIRS:
        path = root / name
        if path.is_symlink() or not path.is_dir():
            raise ValueError(f"expected a legal-info directory: {name}")
    if not re.fullmatch(r"buildroot-[0-9.]+\.tar\.xz", buildroot_archive):
        raise ValueError("invalid Buildroot archive name")
    supplement_prefix = f"{SUPPLEMENT}/"
    supplement = supplement_prefix + buildroot_archive

    files = {}
    directories = []
    for path in sorted(root.rglob("*")):
        relative = path.relative_to(root).as_posix()
        if "\\" in relative or any(ord(char) < 32 or ord(char) == 127
                                   for char in relative):
            raise ValueError("unsupported legal-info path")
        if path.is_dir() and not path.is_symlink():
            directories.append(relative)
        else:
            files[relative] = sha256(regular(path))

    for name in ("README", "buildroot.config", "manifest.csv", "host-manifest.csv",
                 UPSTREAM_MANIFEST, supplement):
        if name not in files:
            raise ValueError(f"missing legal-info file: {name}")
    supplemental_files = {name for name in files if name.startswith(supplement_prefix)}
    if (supplemental_files != {supplement}
            or any(name.startswith(supplement_prefix) for name in directories)):
        raise ValueError("unexpected supplemental source file")

    with (root / UPSTREAM_MANIFEST).open("rb") as stream:
        verify_upstream_manifest(read_legal_metadata(stream), files)
    for path, contract in expected_patch_series(files).items():
        with (root / path).open("rb") as stream:
            verify_patch_series(read_legal_metadata(stream), path, *contract)

    receipt = "".join(f"{files[name]}  {name}\n" for name in sorted(files)).encode()
    return directories, files, receipt


def tar_file(tar, name, content):
    entry = tarfile.TarInfo(name)
    entry.mode = 0o644
    if isinstance(content, bytes):
        entry.size = len(content)
        tar.addfile(entry, io.BytesIO(content))
        return
    with content.open("rb") as source:
        entry.size = os.fstat(source.fileno()).st_size
        tar.addfile(entry, source)


def checkout_git(checkout):
    checkout = checkout.resolve(strict=True)
    return ["git", "--no-replace-objects", "-c", f"safe.directory={checkout}",
            "-C", str(checkout)]


def archive_command(git, commit):
    return [*git, "-c", "tar.umask=0002", "archive", "--format=tar",
            "--prefix=phantowd-ex4/", commit]


def source_identity(commit, tree, project_hash, linux_hash):
    return (
        "format=phantowd-rc0-source-evidence-v1\n"
        f"commit={commit}\ntree={tree}\n"
        f"project_tar_sha256={project_hash}\nlinux_config_sha256={linux_hash}\n"
        "flashable=no\ninstallable=no\n"
    ).encode()


def export_bundle(output, checkout, commit, tree, comparison, root, directories, files, receipt,
                  schema_path):
    for value in (commit, tree):
        if not value or not re.fullmatch("[0-9a-f]{40}", value):
            raise ValueError("source export requires the exact Git commit and tree")
    git = checkout_git(checkout)
    environment = dict(os.environ, GIT_OPTIONAL_LOCKS="0")
    source = subprocess.check_output(
        [*git, "rev-parse", "HEAD", "HEAD^{tree}"], env=environment,
    ).decode("ascii").splitlines()
    if source != [commit, tree]:
        raise ValueError("source checkout does not match the requested commit and tree")
    if subprocess.check_output(
        [*git, "status", "--porcelain", "--untracked-files=normal"],
        env=environment,
    ):
        raise ValueError("source checkout contains uncommitted files")
    linux = regular(comparison / "linux.config")
    schema = None
    if schema_path is not None:
        values = subprocess.check_output(
            [*git, "show", f"{commit}:versions.env"], env=environment,
        ).decode("ascii").splitlines()
        schema, schema_hash = pinned_spdx_schema(schema_path, values)

    # The caller owns the report directory. Build the complete package in a
    # temporary sibling before exposing it under the requested fresh path.
    with tempfile.TemporaryDirectory(dir=output.parent, prefix=".rc0-source-") as scratch:
        stage = Path(scratch)
        project = stage / "project.tar"
        with project.open("wb") as archive:
            subprocess.run(
                archive_command(git, commit), stdout=archive, env=environment, check=True,
            )
        identity = source_identity(commit, tree, sha256(project), sha256(linux))
        bundle = stage / SOURCE_ARCHIVE
        with (
            bundle.open("wb") as raw,
            gzip.GzipFile(filename="", mode="wb", compresslevel=1,
                          fileobj=raw, mtime=0) as compressed,
            tarfile.open(fileobj=compressed, mode="w|", format=tarfile.PAX_FORMAT) as tar,
        ):
            tar_file(tar, "source.txt", identity)
            tar_file(tar, "phantowd-ex4.tar", project)
            tar_file(tar, "linux.config", linux)
            tar_file(tar, RECEIPT, receipt)
            for directory in ("", *directories):
                entry = tarfile.TarInfo((Path("legal-info") / directory).as_posix())
                entry.type = tarfile.DIRTYPE
                entry.mode = 0o755
                tar.addfile(entry)
            for name in sorted(files):
                tar_file(tar, f"legal-info/{name}", root / name)
        artifact_names = [bundle.name]
        checksum = f"{sha256(bundle)}  {bundle.name}\n"
        if schema is not None:
            (stage / SPDX_SCHEMA).write_bytes(schema)
            artifact_names.append(SPDX_SCHEMA)
            checksum += f"{schema_hash}  {SPDX_SCHEMA}\n"
        (stage / "SHA256SUMS").write_text(checksum, encoding="ascii")
        artifact_names.append("SHA256SUMS")

        # Reserve a fresh output directory and expose only fully written files.
        output.mkdir()
        published = []
        try:
            for name in artifact_names:
                path = output / name
                os.link(stage / name, path)
                published.append(path)
        except OSError:
            for path in published:
                path.unlink()
            output.rmdir()
            raise


def parse_comparison_inventory(receipt):
    files = {}
    for line in receipt.decode("utf-8").splitlines():
        digest, separator, name = line.partition("  ")
        path = PurePosixPath(name)
        if (not separator or not re.fullmatch("[0-9a-f]{64}", digest)
                or not name or path.is_absolute() or path.as_posix() != name
                or ".." in path.parts or any(char in name for char in ("\\", "\0"))
                or name in files):
            raise ValueError("invalid retained legal-info inventory")
        files[name] = digest
    canonical = "".join(f"{files[name]}  {name}\n" for name in sorted(files)).encode()
    if canonical != receipt:
        raise ValueError("retained legal-info inventory is not canonical")
    for name in files:
        first, path_separator, _ = name.partition("/")
        if first not in LEGAL_ROLES or bool(path_separator) != (first in BUILD_INPUT_DIRS):
            raise ValueError("unexpected retained legal-info role")
    return files


def local_source_entry(archive, member):
    if member.issym():
        return ("symlink", member.linkname)
    if member.type in (tarfile.REGTYPE, tarfile.AREGTYPE):
        with archive.extractfile(member) as stream:
            digest = hashlib.file_digest(stream, "sha256").hexdigest()
        return ("regular", member.size, bool(member.mode & 0o111), digest)
    raise ValueError("unexpected local source archive member type")


def expected_local_sources(git, commit, legal):
    sources = {}
    for package in LOCAL_PACKAGES:
        pattern = rf"sources/({package}-[0-9]+(?:\.[0-9]+)*)/\1\.tar\.gz"
        matches = [name for name in legal if re.fullmatch(pattern, name)]
        if len(matches) != 1:
            raise ValueError(f"expected one retained local source archive for {package}")
        path, = matches
        prefix = PurePosixPath(path).parent.name
        expected = {}
        command = [*git, "archive", "--format=tar", f"{commit}:src/{package}"]
        with subprocess.Popen(command, stdout=subprocess.PIPE) as process:
            with tarfile.open(fileobj=process.stdout, mode="r|") as archive:
                for member in archive:
                    # The legal source repack lists files rather than directories.
                    if not member.isdir():
                        expected[member.name] = local_source_entry(archive, member)
            if process.wait() != 0 or not expected:
                raise ValueError(f"could not read the trusted Git source tree for {package}")
        sources[f"legal-info/{path}"] = (prefix, expected)
    return sources


def verify_local_source(data, prefix, expected):
    seen = set()
    root = prefix + "/"
    with gzip.GzipFile(fileobj=io.BytesIO(data)) as payload, tarfile.open(fileobj=payload, mode="r|") as archive:
        for member in archive:
            name = member.name.removeprefix(root)
            if not member.name.startswith(root) or name not in expected or name in seen:
                raise ValueError(f"unexpected or repeated local source member for {prefix}")
            want = expected[name]
            wrong_regular_size = member.isreg() and (want[0] != "regular" or member.size != want[1])
            if wrong_regular_size or local_source_entry(archive, member) != want:
                raise ValueError(f"local source member differs from Git for {prefix}: {name}")
            seen.add(name)
        trailing = archive.fileobj.read(64 * 1024 + 1)
        if len(trailing) > 64 * 1024 or trailing.strip(b"\0"):
            raise ValueError(f"unexpected data after local source archive for {prefix}")
    if seen != expected.keys():
        raise ValueError(f"local source archive is missing Git entries for {prefix}")


def verify_archive_members(compressed, expected_files, expected_dirs, legal_files, local_sources):
    series = expected_patch_series(legal_files)
    patches = 0
    seen = set()
    required = set(expected_files) | expected_dirs
    with gzip.GzipFile(fileobj=compressed, mode="rb") as payload, tarfile.open(fileobj=payload, mode="r|") as archive:
        for member in archive:
            name = member.name
            if name in seen or name not in required:
                raise ValueError("unexpected or repeated member in source bundle")
            seen.add(name)
            if name in expected_dirs and member.isdir():
                continue
            if member.type != tarfile.REGTYPE or name not in expected_files:
                raise ValueError("unexpected member type in source bundle")
            with archive.extractfile(member) as stream:
                local = local_sources.get(name)
                legal_name = name.removeprefix("legal-info/")
                metadata = legal_name == UPSTREAM_MANIFEST or legal_name in series
                if local is not None:
                    data = stream.read(MAX_LOCAL_COMPRESSED_BYTES + 1)
                    if len(data) > MAX_LOCAL_COMPRESSED_BYTES:
                        raise ValueError("local source archive exceeds its compressed size bound")
                    actual = hashlib.sha256(data).hexdigest()
                elif metadata:
                    data = read_legal_metadata(stream)
                    actual = hashlib.sha256(data).hexdigest()
                else:
                    actual = hashlib.file_digest(stream, "sha256").hexdigest()
                if actual != expected_files[name]:
                    raise ValueError(f"source bundle member differs from independent evidence: {name}")
                if local is not None:
                    verify_local_source(data, *local)
                elif legal_name == UPSTREAM_MANIFEST:
                    verify_upstream_manifest(data, legal_files)
                elif legal_name in series:
                    patches += verify_patch_series(data, legal_name, *series[legal_name])
        # tarfile stops at the first end marker. Consume the remaining stream
        # to check gzip integrity and refuse another payload after that marker.
        while trailing := archive.fileobj.read(64 * 1024):
            if trailing.strip(b"\0"):
                raise ValueError("unexpected data after the source archive")
    if seen != required:
        raise ValueError("a required source bundle member is missing")
    return patches, len(series)


def checkout_version(values, name, syntax):
    matches = [line.partition("=")[2] for line in values if line.startswith(name + "=")]
    if len(matches) != 1 or not re.fullmatch(syntax, matches[0]):
        raise ValueError(f"missing or invalid {name} in the trusted Git checkout")
    return matches[0]


def pinned_spdx_schema(path, values):
    expected = checkout_version(values, "CYCLONEDX_SPDX_SCHEMA_SHA256", r"[0-9a-f]{64}")
    limit = 1024 * 1024
    with regular(path).open("rb") as file:
        data = file.read(limit + 1)
    if not data or len(data) > limit or hashlib.sha256(data).hexdigest() != expected:
        raise ValueError("SPDX schema differs from the trusted Git checkout pin")
    return data, expected


def checked_build_versions(buildroot_config, linux_config, values):
    syntax = r"[0-9]+\.[0-9]+\.[0-9]+"
    buildroot = checkout_version(values, "BUILDROOT_VERSION", syntax)
    kernel = checkout_version(values, "LINUX_VERSION", syntax)
    limit = 1024 * 1024
    kernel_header = linux_config[:512].split(b"\n", 3)
    if len(buildroot_config) > limit:
        raise ValueError("the resolved Buildroot configuration exceeds the version check limit")
    lines = buildroot_config.split(b"\n")
    if lines[2:3] != [f"# Buildroot {buildroot} Configuration".encode("ascii")]:
        raise ValueError("the resolved Buildroot version differs from the trusted Git checkout")
    option = b"BR2_LINUX_KERNEL_CUSTOM_VERSION_VALUE="
    if ([line for line in lines if line.startswith(option)] != [option + f'"{kernel}"'.encode("ascii")]
            or kernel_header[2:3] != [f"# Linux/arm {kernel} Kernel Configuration".encode("ascii")]):
        raise ValueError("the resolved kernel version differs from the trusted Git checkout")
    return buildroot, kernel


def verify_bundle(source, build, checkout, comparison_receipt=None, require_schema=False,
                  require_build_versions=False, require_local_sources=False, diagnostics=sys.stdout):
    if source.is_symlink() or not source.is_dir():
        raise ValueError("expected a real source artifact directory")
    names = {path.name for path in source.iterdir()}
    original_names = {SOURCE_ARCHIVE, "SHA256SUMS"}
    if names not in (original_names, original_names | {SPDX_SCHEMA}):
        raise ValueError("unexpected source artifact inventory")
    has_schema = SPDX_SCHEMA in names
    if require_schema and not has_schema:
        raise ValueError("the source artifact is missing the pinned SPDX schema")
    if build.is_symlink() or not build.is_dir():
        raise ValueError("expected a real retained image archive directory")
    git = checkout_git(checkout)
    commit, tree = subprocess.check_output(
        [*git, "rev-parse", "HEAD", "HEAD^{tree}"],
    ).decode("ascii").splitlines()
    if regular(build / "source-commit.txt").read_bytes() != f"{commit}\n".encode("ascii"):
        raise ValueError("image source commit differs from the trusted Git checkout")
    values = subprocess.check_output([*git, "show", f"{commit}:versions.env"]).decode("ascii").splitlines()
    schema_hash = None
    if has_schema:
        _, schema_hash = pinned_spdx_schema(source / SPDX_SCHEMA, values)
    bundle = regular(source / SOURCE_ARCHIVE)
    checksum_suffix = f"  {bundle.name}\n"
    if schema_hash is not None:
        checksum_suffix += f"{schema_hash}  {SPDX_SCHEMA}\n"
    suffix = checksum_suffix.encode("ascii")
    with regular(source / "SHA256SUMS").open("rb") as sums:
        checksum = sums.read(64 + len(suffix) + 1)
    if not re.fullmatch(rb"[0-9a-f]{64}" + re.escape(suffix), checksum):
        raise ValueError("invalid outer source archive checksum inventory")
    version = checkout_version(values, "BUILDROOT_VERSION", r"[0-9]+(?:\.[0-9]+)+")
    buildroot_hash = checkout_version(values, "BUILDROOT_ARCHIVE_SHA256", r"[0-9a-f]{64}")
    comparison = build / "rc0-armv5"
    if comparison.is_symlink() or not comparison.is_dir():
        raise ValueError("expected a real RC0 image data directory")
    buildroot_config = regular(comparison / "buildroot.config").read_bytes()
    linux_config = regular(comparison / "linux.config").read_bytes()
    receipt = regular(comparison / RECEIPT).read_bytes()
    metadata = {
        "buildroot.config": hashlib.sha256(buildroot_config).hexdigest(),
        "linux.config": hashlib.sha256(linux_config).hexdigest(),
        "license-manifest.csv": sha256(regular(comparison / "license-manifest.csv")),
        "host-license-manifest.csv": sha256(regular(comparison / "host-license-manifest.csv")),
        RECEIPT: hashlib.sha256(receipt).hexdigest(),
    }
    comparison_hash = None
    if comparison_receipt is not None:
        # Use the same receipt already checked against the complete image archive.
        _, checksums = comparison_receipt.decode("ascii").split("\nsha256sums=\n", 1)
        expected_metadata = {name: digest for digest, name in
                             (row.split("  ", 1) for row in checksums.splitlines())}
        for name, digest in metadata.items():
            if expected_metadata.get(name) != digest:
                raise ValueError(f"{name} differs from the verified comparison receipt")
        comparison_hash = hashlib.sha256(comparison_receipt).hexdigest()
    versions = checked_build_versions(buildroot_config, linux_config, values) if require_build_versions else None
    legal = parse_comparison_inventory(receipt)
    supplemental = f"{SUPPLEMENT}/buildroot-{version}.tar.xz"
    if legal.get(supplemental) != buildroot_hash or {
        name for name in legal if name.startswith(SUPPLEMENT + "/")
    } != {supplemental}:
        raise ValueError("retained legal-info inventory differs from the Buildroot pin")
    for package, exported in (("buildroot.config", "buildroot.config"), ("manifest.csv", "license-manifest.csv"),
                              ("host-manifest.csv", "host-license-manifest.csv")):
        if metadata[exported] != legal.get(package):
            raise ValueError(f"legal-info differs from the retained image metadata: {package}")
    for name in ("README", UPSTREAM_MANIFEST):
        if name not in legal:
            raise ValueError(f"missing legal-info member: {name}")

    with subprocess.Popen(archive_command(git, commit), stdout=subprocess.PIPE) as process:
        project_hash = hashlib.file_digest(process.stdout, "sha256").hexdigest()
        if process.wait() != 0:
            raise ValueError("could not regenerate the trusted Git archive")
    linux_hash = metadata["linux.config"]
    expected = {
        "source.txt": hashlib.sha256(source_identity(commit, tree, project_hash, linux_hash)).hexdigest(),
        "phantowd-ex4.tar": project_hash,
        "linux.config": linux_hash,
        RECEIPT: metadata[RECEIPT],
        **{f"legal-info/{name}": digest for name, digest in legal.items()},
    }
    directories = {"legal-info", *(f"legal-info/{name}" for name in BUILD_INPUT_DIRS)}
    directories.update(parent.as_posix() for name in legal
                       for parent in PurePosixPath("legal-info", name).parents if parent.parts)
    local_sources = expected_local_sources(git, commit, legal) if require_local_sources else {}
    with bundle.open("rb") as archive_file:
        compressed = HashingReader(archive_file)
        patches, series = verify_archive_members(compressed, expected, directories, legal, local_sources)
        bundle_hash = compressed.digest.hexdigest()
    if checksum[:64] != bundle_hash.encode("ascii"):
        raise ValueError("outer source archive checksum differs")
    print(f"PHANTOWD_RC0_RETAINED_PATCH_SERIES_VERIFIED patches={patches} series={series}", file=diagnostics)
    for prefix, entries in local_sources.values():
        print(f"PHANTOWD_RC0_LOCAL_SOURCE_VERIFIED package={prefix} entries={len(entries)}", file=diagnostics)
    receipt_identity = (f" comparison_receipt_sha256={comparison_hash}"
                        if comparison_hash else "")
    schema_identity = f" spdx_schema_sha256={schema_hash}" if schema_hash is not None else ""
    print(f"PHANTOWD_RC0_SOURCE_BUNDLE_VERIFIED commit={commit} tree={tree} "
          f"archive_sha256={bundle_hash} legal_files={len(legal)} flashable=no installable=no"
          f"{receipt_identity}{schema_identity}", file=diagnostics)
    return checksum, versions


def verify_retained_source(arguments):
    parser = argparse.ArgumentParser(description="Match one retained RC0 source bundle to a trusted build archive and Git checkout.")
    parser.add_argument("source_artifact", type=Path)
    parser.add_argument("build_archive", type=Path)
    parser.add_argument("project_git", type=Path)
    parser.add_argument("--comparison-receipt", type=Path,
                        help="independently retained full RC0 comparison receipt")
    parser.add_argument("--run-id")
    parser.add_argument("--run-attempt")
    parser.add_argument("--lane", choices=("one", "two"))
    parser.add_argument("--require-spdx-schema", action="store_true",
                        help="require the schema used for the offline license metadata check")
    parser.add_argument("--require-local-sources", action="store_true",
                        help="compare the local Buildroot source archives with the exact Git inputs")
    output = parser.add_mutually_exclusive_group()
    output.add_argument("--release-checksums", action="store_true",
                        help="emit verified checksums for both image and source assets on stdout")
    output.add_argument("--release-receipt", action="store_true",
                        help="emit the full image and source research release receipt on stdout")
    args = parser.parse_args(arguments)
    comparison = (args.comparison_receipt, args.run_id, args.run_attempt, args.lane)
    if any(value is not None for value in comparison) and not all(comparison):
        parser.error("comparison requires --comparison-receipt, --run-id, --run-attempt and --lane")
    release_output = args.release_checksums or args.release_receipt
    if release_output and not all(comparison):
        parser.error("release evidence requires a full comparison receipt and lane identity")
    try:
        comparison_hash = None
        comparison_bytes = None
        if args.comparison_receipt:
            receipt = regular(args.comparison_receipt).resolve()
            with receipt.open("rb") as file:
                comparison_bytes = file.read(8193)
            if len(comparison_bytes) > 8192:
                raise ValueError("full comparison receipt exceeds the receipt size limit")
            comparison_hash = hashlib.sha256(comparison_bytes).hexdigest()
            verifier = Path(__file__).resolve().parents[1] / "rc0-reproducibility-receipt.sh"
            with tempfile.TemporaryDirectory(prefix="rc0-source-receipt-") as temporary:
                snapshot = Path(temporary).resolve() / "comparison.txt"
                snapshot.write_bytes(comparison_bytes)
                command = ["sh", str(verifier), "--verify-candidate",
                           str(args.build_archive.absolute()), str(snapshot),
                           args.run_id, args.run_attempt, args.lane]
                verified = subprocess.run(
                    command, cwd=args.project_git, stdout=subprocess.DEVNULL,
                    env=dict(os.environ, GIT_NO_REPLACE_OBJECTS="1"),
                )
            if verified.returncode:
                raise ValueError("the image archive does not match the full comparison receipt")
            if sha256(regular(receipt)) != comparison_hash:
                raise ValueError("comparison receipt changed during verification")
        source_checksums, versions = verify_bundle(
            args.source_artifact, args.build_archive, args.project_git, comparison_bytes,
            require_schema=args.require_spdx_schema or release_output,
            require_build_versions=args.release_receipt,
            require_local_sources=args.require_local_sources,
            diagnostics=sys.stderr if release_output else sys.stdout,
        )
        if args.release_receipt:
            buildroot, kernel = versions
            header = ("format=phantowd-rc0-research-release-v2\n"
                      f"image_comparison_sha256={comparison_hash}\n"
                      f"buildroot_version={buildroot}\nkernel_version={kernel}\n").encode("ascii")
            sys.stdout.buffer.write(header + comparison_bytes + b"source_sha256sums=\n"
                                    + source_checksums)
        elif args.release_checksums:
            _, image_checksums = comparison_bytes.split(b"\nsha256sums=\n", 1)
            sys.stdout.buffer.write(image_checksums + source_checksums)
        return 0
    except (OSError, ValueError, tarfile.TarError, EOFError, zlib.error, subprocess.SubprocessError) as error:
        print(f"RC0 source verification failed: {error}", file=sys.stderr)
        return 1


def main():
    if sys.argv[1:2] == ["--verify-bundle"]:
        return verify_retained_source(sys.argv[2:])
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("legal_info", type=Path)
    parser.add_argument("buildroot_archive")
    parser.add_argument("comparison", type=Path)
    parser.add_argument("--bundle", type=Path)
    parser.add_argument("--project-git", type=Path)
    parser.add_argument("--commit")
    parser.add_argument("--tree")
    parser.add_argument("--spdx-schema", type=Path, help="include the pinned SPDX schema in the exported artifact")
    args = parser.parse_args()
    export_inputs = (args.bundle, args.project_git, args.commit, args.tree)
    if any(export_inputs) and not all(export_inputs):
        parser.error("source export requires --bundle, --project-git, --commit and --tree")
    if args.spdx_schema and not args.bundle:
        parser.error("--spdx-schema requires --bundle")

    try:
        directories, files, receipt = inventory(args.legal_info, args.buildroot_archive)
        if sha256(regular(args.comparison / "buildroot.config")) != files["buildroot.config"]:
            raise ValueError("Buildroot config differs from the comparison input")
        output = args.comparison / RECEIPT
        if output.exists() or output.is_symlink():
            raise ValueError("comparison already has a legal source receipt")
        if args.bundle:
            export_bundle(args.bundle, args.project_git, args.commit, args.tree,
                          args.comparison, args.legal_info, directories, files, receipt,
                          args.spdx_schema)
        with output.open("xb") as destination:
            destination.write(receipt)
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        print(f"RC0 source evidence failed: {error}", file=sys.stderr)
        return 1
    print(f"PHANTOWD_RC0_SOURCE_INVENTORY files={len(files)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
