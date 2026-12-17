#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

"""Download exact hosted RC0, ARMv5 baseline or EX4 Stage B3 evidence."""

import argparse
from hashlib import sha256
import json
import os
from pathlib import Path, PurePosixPath
import re
import runpy
import shutil
import stat
import subprocess
import sys
from tempfile import TemporaryDirectory
from zipfile import BadZipFile, ZipFile


REPOSITORY = "PhantoNull/phantowd-ex4"
WORKFLOW = ".github/workflows/rc0-reproducibility.yml"
BASELINE = "qemu-baseline"
STAGE_B3 = "ex4-stage-b3"
WORKFLOWS = {
    "rc0": (WORKFLOW, "RC0 reproducibility run"),
    BASELINE: (".github/workflows/qemu-armv5.yml", "ARMv5 baseline run"),
    STAGE_B3: (".github/workflows/ex4-stage-b3.yml", "EX4 Stage B3 run"),
}
BASELINE_ARTIFACTS = ("phantowd-qemu-armv5", "phantowd-ex4-dtb-research",
                      "phantowd-qemu-research-source", "phantowd-qemu-artifact-evidence")
STAGE_B3_ARTIFACT = "phantowd-ex4-stage-b3-compile-only"
MAX_ARCHIVE_BYTES = 2 << 30
MAX_METADATA_BYTES = 8 << 20
MAX_ARCHIVE_ENTRIES = 1024
BLOCK_BYTES = 1 << 20


def gh_api(endpoint, *options):
    return ["gh", "api", "--hostname", "github.com", *options, f"repos/{REPOSITORY}/{endpoint}"]


def github_json(endpoint):
    result = subprocess.run(gh_api(endpoint), capture_output=True, timeout=60, check=False)
    if result.returncode or len(result.stdout) > MAX_METADATA_BYTES:
        raise ValueError(f"GitHub could not supply bounded workflow metadata for {endpoint}")
    return json.loads(result.stdout)


def artifact_pages(run):
    prefix = f"actions/runs/{run}/artifacts?per_page=100&page="
    first = github_json(prefix + "1")
    total = first["total_count"]
    if type(total) is not int or not 0 <= total <= 10000:
        raise ValueError("the workflow run has an invalid artifact count")
    for page in range(1, max(1, (total + 99) // 100) + 1):
        response = first if page == 1 else github_json(prefix + str(page))
        if response["total_count"] != total or len(response["artifacts"]) != min(100, total - (page - 1) * 100):
            raise ValueError("the workflow artifact inventory changed while it was read")
        yield response


def match_attempt(metadata, checkout, commit, run, attempt, profile="rc0"):
    workflow, label = WORKFLOWS[profile]
    if not isinstance(metadata, dict) or (metadata.get("id"), metadata.get("run_attempt"), metadata.get("path"),
            metadata.get("status"), metadata.get("conclusion")) != (run, attempt, workflow, "completed", "success"):
        raise ValueError(f"the requested attempt must be a successful {label}")
    head = metadata.get("head_sha")
    if not isinstance(head, str) or re.fullmatch(r"[a-f0-9]{40}", head) is None:
        raise ValueError("the workflow attempt has an invalid source commit")
    if head != commit:
        if metadata.get("event") != "pull_request":
            raise ValueError("the exact checkout differs from the workflow attempt source")
        # GitHub reports the PR branch head while its workflow uses the merge commit.
        source = subprocess.check_output(["git", "-C", checkout, "cat-file", "-p", commit], text=True)
        header = source.split("\n\n", 1)[0].splitlines()
        parents = [line[7:] for line in header if line.startswith("parent ")]
        if len(parents) != 2 or parents[1] != head:
            raise ValueError("the exact checkout differs from the workflow attempt source")
    return head


def select_artifacts(pages, required, run, head):
    selected = {}
    ids = set()
    for page in pages:
        for item in page["artifacts"]:
            name = item["name"]
            if name not in required:
                continue
            identity = item.get("workflow_run") or {}
            artifact_id, size, digest = item.get("id"), item.get("size_in_bytes"), item.get("digest")
            if (name in selected or type(artifact_id) is not int or artifact_id < 1 or artifact_id in ids or
                    type(size) is not int or not 0 < size <= MAX_ARCHIVE_BYTES or
                    not isinstance(digest, str) or re.fullmatch(r"sha256:[a-f0-9]{64}", digest) is None or
                    item.get("expired") is not False or not isinstance(identity, dict) or
                    identity.get("id") != run or identity.get("head_sha") != head):
                raise ValueError(f"{name} has ambiguous, expired or invalid archive metadata")
            selected[name] = (artifact_id, size, digest[7:])
            ids.add(artifact_id)
    if missing := [name for name in required if name not in selected]:
        raise ValueError("required workflow archives are unavailable " + ", ".join(missing))
    return selected


def download_archive(path, artifact_id, size, digest):
    command = ["timeout", "--kill-after=5s", "900s", *gh_api(f"actions/artifacts/{artifact_id}/zip")]
    checksum = sha256()
    remaining = size
    with path.open("xb") as target, subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as reader:
        try:
            while remaining and (block := reader.stdout.read(min(BLOCK_BYTES, remaining))):
                target.write(block)
                checksum.update(block)
                remaining -= len(block)
            if remaining or reader.stdout.read(1) or reader.wait() or checksum.hexdigest() != digest:
                raise ValueError(f"archive {artifact_id} differs from its GitHub size or SHA-256")
        finally:
            if reader.poll() is None:
                reader.terminate()


def archive_members(archive):
    entries = archive.infolist()
    if not 0 < len(entries) <= MAX_ARCHIVE_ENTRIES:
        raise ValueError("archive has an invalid file count")
    members = {}
    total = 0
    for entry in entries:
        name = entry.filename.rstrip("/") if entry.is_dir() else entry.filename
        parts = name.split("/")
        path = PurePosixPath(name)
        kind = stat.S_IFMT(entry.external_attr >> 16)
        if (entry.orig_filename != entry.filename or
                any(part in (".", "..") or re.fullmatch(r"[A-Za-z0-9._+-]{1,128}", part) is None for part in parts) or
                (entry.is_dir() and entry.filename != name + "/") or
                path in members or kind not in (0, stat.S_IFDIR if entry.is_dir() else stat.S_IFREG) or
                entry.flag_bits & 1 or entry.file_size < 0 or (entry.is_dir() and entry.file_size != 0)):
            raise ValueError("archive contains an unsafe, encrypted or duplicate entry")
        total += entry.file_size
        if total > MAX_ARCHIVE_BYTES:
            raise ValueError("archive expands beyond the RC0 verification size limit")
        members[path] = entry
    for path in members:
        if any(parent in members and not members[parent].is_dir() for parent in path.parents):
            raise ValueError("archive contains a file where a directory is required")
    return members, total


def extract_archive(path, directory):
    with ZipFile(path) as archive:
        members, size = archive_members(archive)
        if size > shutil.disk_usage(directory.parent).free:
            raise ValueError("temporary storage is too small for the extracted archive")
        directory.mkdir()
        for member, entry in members.items():
            target = directory / member
            if entry.is_dir():
                target.mkdir(parents=True, exist_ok=True)
            else:
                target.parent.mkdir(parents=True, exist_ok=True)
                with archive.open(entry) as source, target.open("xb") as output:
                    shutil.copyfileobj(source, output, BLOCK_BYTES)
                    if output.tell() != entry.file_size:
                        raise ValueError("extracted archive member differs from its declared size")


def download_artifacts(root, required, artifacts):
    rows = []
    archive = root / "download.zip"
    for name in required:
        artifact_id, size, checksum = artifacts[name]
        if size > shutil.disk_usage(root).free:
            raise ValueError(f"temporary storage is too small to download {name}")
        download_archive(archive, artifact_id, size, checksum)
        extract_archive(archive, root / name)
        archive.unlink()
        rows.append(f"{checksum}  {name}.zip\n")
        print(f"Verified GitHub archive {name} id={artifact_id} bytes={size} sha256={checksum}", file=sys.stderr)
    return "".join(rows)


def require_host_tool(name, option):
    try:
        subprocess.run([name, option], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                       timeout=10, check=True)
    except (OSError, subprocess.SubprocessError) as error:
        raise ValueError(f"{name} must be runnable on the host before downloading RC0 archives") from error


def native_export_destination(path):
    destination = path.parent.resolve(strict=True) / path.name
    if not destination.parent.is_dir():
        raise ValueError("the native release output parent must be an existing directory")
    if os.path.lexists(destination):
        raise FileExistsError(f"native release output already exists: {destination}")
    return destination


def export_native_release(root, destination, attempt, report, inventory):
    checker = runpy.run_path(str(Path(__file__).with_name("verify-rc0-release-preview.py")))

    def artifact(kind):
        return root / f"phantowd-rc0-{kind}"

    lane_one = artifact(f"images-{attempt}-one")
    image = lane_one / "rc0-armv5"
    source = artifact(f"source-evidence-{attempt}")
    xz = artifact(f"xz-{attempt}-one")
    comparison = artifact(f"xz-comparison-{attempt}") / "rc0-xz-comparison.txt"
    native = checker["read_bounded"](artifact(f"native-release-{attempt}") / "rc0-native-release.txt", 8192)
    if f"native_release_sha256={sha256(native).hexdigest()}" not in report.splitlines():
        raise ValueError("the exported native receipt does not match the offline verification")
    _, _, checksums, names, _, sizes = checker["parse_receipt"](native)
    files = {name: image / name for name in checker["IMAGE_FILES"]}
    files.update({name: source / name for name in checker["SOURCE_FILES"]})
    files.update({"rootfs.squashfs": xz / "rootfs.squashfs", "rc0-xz-comparison.txt": comparison})
    if set(names) != files.keys():
        raise ValueError("the native release payload roster is incomplete")

    stage = root / "export"
    bundle = stage / "payloads"
    bundle.mkdir(parents=True)
    for row in checksums.decode("ascii").splitlines():
        expected, name = row.split("  ", 1)
        path = files[name]
        info = path.lstat()
        if (not stat.S_ISREG(info.st_mode) or not 0 < info.st_size <= checker["MAX_ARTIFACT_BYTES"]
                or info.st_size != sizes.get(name, info.st_size)):
            raise ValueError(f"the native release payload has an invalid size or type: {name}")
        digest = sha256()
        with path.open("rb") as stream:
            for block in iter(lambda: stream.read(BLOCK_BYTES), b""):
                digest.update(block)
        if digest.hexdigest() != expected:
            raise ValueError(f"the native release payload differs from the verified receipt: {name}")
        os.link(path, bundle / name, follow_symlinks=False)

    archive = stage / "archive"
    (archive / "rc0-armv5").mkdir(parents=True)
    for name in checker["IMAGE_FILES"]:
        os.link(bundle / name, archive / "rc0-armv5" / name)
    for name in ("source.txt", "source-commit.txt", "rc0-armv5/SHA256SUMS"):
        os.link(lane_one / name, archive / name, follow_symlinks=False)
    (stage / "rc0-native-release.txt").write_bytes(native)
    (stage / "payloads.sha256").write_bytes(checksums)
    (stage / "archives.sha256").write_text(inventory, encoding="ascii")
    (stage / "verified-run.txt").write_text(report, encoding="ascii")
    move = subprocess.run(["mv", "--no-clobber", "--no-target-directory", "--", stage, destination], check=False)
    if stage.exists() and os.path.lexists(destination):
        raise FileExistsError(f"native release output already exists: {destination}")
    move.check_returncode()
    if stage.exists():
        raise ValueError("the verified native release could not be published")


def verify_run(args):
    destination = native_export_destination(args.export_native_release) if args.export_native_release else None
    checkout = args.checkout.resolve(strict=True)
    commit = subprocess.check_output(["git", "-C", checkout, "rev-parse", "HEAD^{commit}"], text=True).strip()
    checkout_args = [str(checkout), str(args.run), str(args.attempt)]
    source_flags = ["--with-source"] if args.with_source or destination else []
    guest_flags = ["--guest-reports-only"] if args.guest_reports_only else []
    sbom_flags = []
    if args.with_sbom:
        go, schema = [Path(path).resolve(strict=True) for path in args.with_sbom]
        if not go.is_file() or not os.access(go, os.X_OK) or not schema.is_file():
            raise ValueError("SBOM replay requires a host Go executable and a schema file")
        sbom_flags = ["--with-sbom", str(go), str(schema)]
    planner = Path(__file__).with_name("verify-rc0-run.sh")
    required = subprocess.check_output([
        "sh", planner, "--list-artifacts", *guest_flags, *source_flags, *checkout_args,
    ], text=True).splitlines()
    if not required or len(set(required)) != len(required) or any(
            re.fullmatch(r"phantowd-rc0-[a-z0-9-]+", name) is None for name in required):
        raise ValueError("the checkout requires an invalid archive roster")
    if destination and f"phantowd-rc0-native-release-{args.attempt}" not in required:
        raise ValueError("this workflow did not produce a native release receipt")
    with_xz = f"phantowd-rc0-xz-comparison-{args.attempt}" in required
    if with_xz:
        require_host_tool("unsquashfs", "-help")
    if with_xz or sbom_flags:
        require_host_tool("debugfs", "-V")
    metadata = github_json(f"actions/runs/{args.run}/attempts/{args.attempt}")
    artifact_head = match_attempt(metadata, checkout, commit, args.run, args.attempt)
    artifacts = select_artifacts(artifact_pages(args.run), required, args.run, artifact_head)
    parent = destination.parent if destination else None
    with TemporaryDirectory(prefix="phantowd-hosted-rc0.", dir=parent) as temporary:
        root = Path(temporary)
        archive_checksums = download_artifacts(root, required, artifacts)
        verifier = planner if args.guest_reports_only else checkout / "support/verify-rc0-run.sh"
        receipt = subprocess.check_output([
            "sh", verifier, *guest_flags, *source_flags, *sbom_flags, root, *checkout_args,
        ], text=True)
        digest = sha256(archive_checksums.encode("ascii")).hexdigest()
        report = receipt + f"hosted_archives_verified={len(required)}\nhosted_archive_inventory_sha256={digest}\n"
        if destination:
            export_native_release(root, destination, args.attempt, report, archive_checksums)
    return report


def replay_baseline(checkout, root, run, attempt):
    qemu, dtb, source, evidence = (root / name for name in BASELINE_ARTIFACTS)
    computed = subprocess.check_output([
        sys.executable, "-B", checkout / "support/qemu-artifact-evidence.py", checkout, qemu, dtb,
        source, str(run), str(attempt),
    ])
    with (evidence / "qemu-artifact-evidence.txt").open("rb") as retained:
        if retained.read(len(computed) + 1) != computed:
            raise ValueError("the reconstructed ARMv5 baseline receipt differs from the hosted receipt")
    return computed.decode("ascii")


def replay_stage_b3(checkout, root, run, attempt):
    archive = root / STAGE_B3_ARTIFACT
    subprocess.run([
        "sh", checkout / "support/container/audit-ex4-stage-b-kernel-config.sh", "b3", archive / "linux.config",
    ], cwd=checkout, stdout=sys.stderr, check=True)
    subprocess.run([
        sys.executable, "-B", checkout / "support/verify-ex4-stage-b3-artifact.py", archive,
        "--verify-initramfs", "--verify-kernel-config", "--require-source", str(run), str(attempt),
    ], cwd=checkout, stdout=sys.stderr, check=True)
    subprocess.run([
        sys.executable, "-B", checkout / "support/container/audit-ex4-stage-b-device-tree.py",
        "b3", "fdtget", archive / "kirkwood-wd-mycloud-ex4-stage-b3.dtb",
    ], cwd=checkout, stdout=sys.stderr, check=True)
    return (archive / "source.txt").read_text(encoding="ascii")


def verify_board_run(args):
    checkout = args.checkout.resolve(strict=True)
    if subprocess.check_output(["git", "-C", checkout, "status", "--porcelain", "--untracked-files=no"]):
        raise ValueError("the exact board checkout has tracked changes")
    commit = subprocess.check_output(["git", "-C", checkout, "rev-parse", "HEAD^{commit}"], text=True).strip()
    if args.profile == BASELINE:
        required, replay = BASELINE_ARTIFACTS, replay_baseline
    else:
        required, replay = (STAGE_B3_ARTIFACT,), replay_stage_b3
    metadata = github_json(f"actions/runs/{args.run}/attempts/{args.attempt}")
    head = match_attempt(metadata, checkout, commit, args.run, args.attempt, args.profile)
    if args.profile == STAGE_B3:
        require_host_tool("fdtget", "-V")
    artifacts = select_artifacts(artifact_pages(args.run), required, args.run, head)
    with TemporaryDirectory(prefix="phantowd-hosted-board.") as temporary:
        root = Path(temporary)
        archive_checksums = download_artifacts(root, required, artifacts)
        receipt = replay(checkout, root, args.run, args.attempt)
    digest = sha256(archive_checksums.encode("ascii")).hexdigest()
    return receipt + f"hosted_archives_verified={len(required)}\nhosted_archive_inventory_sha256={digest}\n"


def run_number(value):
    if re.fullmatch(r"[1-9][0-9]{0,18}", value) is None:
        raise argparse.ArgumentTypeError("expected a positive decimal run number")
    return int(value)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("checkout", type=Path)
    parser.add_argument("run", type=run_number)
    parser.add_argument("attempt", type=run_number)
    parser.add_argument("--profile", choices=WORKFLOWS, default="rc0",
                        help="select the RC0, ARMv5 baseline or EX4 Stage B3 workflow")
    parser.add_argument("--guest-reports-only", action="store_true",
                        help="verify retained RC0 guest reports against the hosted comparison receipt")
    parser.add_argument("--with-source", action="store_true")
    parser.add_argument("--with-sbom", nargs=2, metavar=("HOST_GO", "SPDX_SCHEMA"))
    parser.add_argument("--export-native-release", type=Path, metavar="NEW_DIRECTORY",
                        help="retain the verified native XZ research payloads for signing and rehearsal")
    args = parser.parse_args()
    needs_images = args.with_source or args.with_sbom or args.export_native_release
    if args.profile != "rc0" and (args.guest_reports_only or needs_images):
        parser.error("guest report, source, SBOM and native export options apply only to the rc0 profile")
    if args.guest_reports_only and needs_images:
        parser.error("--guest-reports-only requires a separate run from source, SBOM or native export verification")
    os.environ["GIT_NO_REPLACE_OBJECTS"] = "1"
    os.environ["GH_PROMPT_DISABLED"] = "1"
    os.environ["GH_NO_UPDATE_NOTIFIER"] = "1"
    os.umask(0o077)
    try:
        report = verify_run(args) if args.profile == "rc0" else verify_board_run(args)
    except (OSError, ValueError, KeyError, TypeError, BadZipFile, RuntimeError, subprocess.SubprocessError) as error:
        label = "RC0" if args.profile == "rc0" else args.profile
        sys.exit(f"Hosted {label} replay failed: {error}")
    print(report, end="")


if __name__ == "__main__":
    main()
