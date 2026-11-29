#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors
"""Verify the generated Buildroot inventory and optionally package source evidence."""

import argparse
import gzip
import hashlib
import io
import os
from pathlib import Path
import re
import subprocess
import sys
import tarfile
import tempfile


UPSTREAM_MANIFEST = "legal-info.sha256"
SUPPLEMENT = "phantowd-build-inputs"
RECEIPT = "legal-files.sha256"
LEGAL_ROLES = {
    "README", "buildroot.config", "manifest.csv", "host-manifest.csv",
    "sources", "host-sources", "licenses", "host-licenses", UPSTREAM_MANIFEST,
    SUPPLEMENT,
}


def sha256(path):
    with path.open("rb") as file:
        return hashlib.file_digest(file, "sha256").hexdigest()


def regular(path):
    if path.is_symlink() or not path.is_file():
        raise ValueError(f"expected a regular input file: {path.name}")
    return path


def inventory(root, buildroot_archive):
    if root.is_symlink() or not root.is_dir():
        raise ValueError("expected a real legal-info directory")
    if {path.name for path in root.iterdir()} != LEGAL_ROLES:
        raise ValueError("unexpected legal-info root inventory")
    for name in ("sources", "host-sources", "licenses", "host-licenses", SUPPLEMENT):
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

    expected = {}
    for line in (root / UPSTREAM_MANIFEST).read_text(encoding="utf-8").splitlines():
        digest, separator, name = line.partition("  ")
        if not separator or not re.fullmatch("[0-9a-f]{64}", digest) or name in expected:
            raise ValueError("invalid Buildroot legal-info manifest")
        expected[name] = digest
    upstream = {name: digest for name, digest in files.items()
                if name not in (UPSTREAM_MANIFEST, supplement)}
    if expected != upstream:
        raise ValueError("Buildroot legal-info manifest differs from the collected files")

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


def export_bundle(output, checkout, commit, tree, comparison, root, directories, files, receipt):
    for value in (commit, tree):
        if not value or not re.fullmatch("[0-9a-f]{40}", value):
            raise ValueError("source export requires the exact Git commit and tree")
    checkout = checkout.resolve(strict=True)
    git = ["git", "--no-replace-objects", "-c", f"safe.directory={checkout}",
           "-C", str(checkout)]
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

    # The caller owns the report directory. Build the complete package in a
    # temporary sibling before exposing it under the requested fresh path.
    with tempfile.TemporaryDirectory(dir=output.parent, prefix=".rc0-source-") as scratch:
        stage = Path(scratch)
        project = stage / "project.tar"
        with project.open("wb") as archive:
            subprocess.run(
                [*git, "-c", "tar.umask=0002", "archive", "--format=tar",
                 "--prefix=phantowd-ex4/", commit],
                stdout=archive, env=environment, check=True,
            )
        identity = (
            "format=phantowd-rc0-source-evidence-v1\n"
            f"commit={commit}\ntree={tree}\n"
            f"project_tar_sha256={sha256(project)}\nlinux_config_sha256={sha256(linux)}\n"
            "flashable=no\ninstallable=no\n"
        ).encode()
        bundle = stage / "rc0-source.tar.gz"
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
        checksum = f"{sha256(bundle)}  {bundle.name}\n"
        (stage / "SHA256SUMS").write_text(checksum, encoding="ascii")

        # Name reservation refuses an existing file, symlink or empty directory.
        # Both links refer to fully written bytes on the same filesystem.
        output.mkdir()
        try:
            os.link(bundle, output / bundle.name)
            os.link(stage / "SHA256SUMS", output / "SHA256SUMS")
        except OSError:
            (output / bundle.name).unlink(missing_ok=True)
            output.rmdir()
            raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("legal_info", type=Path)
    parser.add_argument("buildroot_archive")
    parser.add_argument("comparison", type=Path)
    parser.add_argument("--bundle", type=Path)
    parser.add_argument("--project-git", type=Path)
    parser.add_argument("--commit")
    parser.add_argument("--tree")
    args = parser.parse_args()
    export_inputs = (args.bundle, args.project_git, args.commit, args.tree)
    if any(export_inputs) and not all(export_inputs):
        parser.error("source export requires --bundle, --project-git, --commit and --tree")

    try:
        directories, files, receipt = inventory(args.legal_info, args.buildroot_archive)
        if sha256(regular(args.comparison / "buildroot.config")) != files["buildroot.config"]:
            raise ValueError("Buildroot config differs from the comparison input")
        output = args.comparison / RECEIPT
        if output.exists() or output.is_symlink():
            raise ValueError("comparison already has a legal source receipt")
        if args.bundle:
            export_bundle(args.bundle, args.project_git, args.commit, args.tree,
                          args.comparison, args.legal_info, directories, files, receipt)
        with output.open("xb") as destination:
            destination.write(receipt)
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        print(f"RC0 source evidence failed: {error}", file=sys.stderr)
        return 1
    print(f"PHANTOWD_RC0_SOURCE_INVENTORY files={len(files)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
