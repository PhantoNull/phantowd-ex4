#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

"""Rehearse restoring a generated share and LUN in disposable Linux storage."""

from contextlib import nullcontext
from dataclasses import replace
import errno
import hashlib
from itertools import count
import json
import os
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
from pathlib import Path
from unittest import mock

SUPPORT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SUPPORT))
import lun_restore_evidence
import restore_block_devices
import share_identity_review
import share_restore_evidence
import volume_restore_evidence
from share_restore_evidence import manifest


ACCESS_ACL = "system.posix_acl_access"
DEFAULT_ACL = "system.posix_acl_default"
USER_ATTRIBUTE = "user.phantowd.fixture"
NAMED_UID = 12345 if os.getuid() != 12345 else 12346
FIXTURE_GROUPS = {*os.getgroups(), os.getgid()}
NAMED_GID = next(gid for gid in count(23456) if gid not in FIXTURE_GROUPS)
LUN_CAPACITY = 16 * 1024 * 1024
LUN_FS_UUID = "7ef3f7be-1f38-481c-a37d-2a1c35ddbb4a"
LUN_CONTENT = b"synthetic application checkpoint\n"


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def digest(path):
    with path.open("rb") as file:
        return hashlib.file_digest(file, "sha256").hexdigest()


def require_restore_inputs_retained(module, paths, verify, *, collector="collect_entries"):
    collect = getattr(module, collector)
    for path in paths:
        original_digest = digest(path)
        original_inode = path.stat().st_ino
        replacement = path.with_name(path.name + ".replacement")
        shutil.copyfile(path, replacement)

        def replace_before_collection(tree):
            replacement.replace(path)
            return collect(tree)

        with mock.patch.object(module, collector, side_effect=replace_before_collection):
            try:
                verify()
            except ValueError:
                pass
            else:
                raise RuntimeError("restore accepted a late replacement of approved input")
        require(digest(path) == original_digest and path.stat().st_ino != original_inode,
                "late replacement must have identical bytes on a different inode")


def acl(named_uid, named_gid=None, *, extra_uid=None):
    # Linux POSIX ACL xattr version 2. The named user differs from the owner.
    undefined_id = 0xFFFFFFFF
    owner, user, group, named_group, mask, other = 1, 2, 4, 8, 16, 32
    named_users = [(user, 4, named_uid)]
    if extra_uid is not None:
        named_users.append((user, 1, extra_uid))
        named_users.sort(key=lambda entry: entry[2])
    entries = [(owner, 7, undefined_id), *named_users, (group, 0, undefined_id)]
    if named_gid is not None:
        entries.append((named_group, 4, named_gid))
    entries.extend(((mask, 5, undefined_id), (other, 0, undefined_id)))
    return struct.pack("<I", 2) + b"".join(struct.pack("<HHI", *entry) for entry in entries)


def make_share(source, alternate_gid):
    source.mkdir(mode=0o700)
    data = source / "data"
    data.mkdir(mode=0o750)
    document = data / "document"
    document.write_bytes(b"backup rehearsal\n")
    document.chmod(0o640)
    os.link(document, data / "alias")
    symlink = data / "relative-link"
    symlink.symlink_to("document")
    os.link(symlink, data / "relative-link-alias", follow_symlinks=False)
    (source / "link-outside-share").symlink_to("../outside")
    (source / "dangling-link").symlink_to("absent")
    content = data / "content"
    content.write_bytes(b"original\n")
    content.chmod(0o600)
    if alternate_gid is not None:
        os.chown(content, -1, alternate_gid)
    os.setxattr(content, USER_ATTRIBUTE, b"fixture\0version")
    (data / "name with a tab\tand a newline\n").write_bytes(b"unambiguous path\n")
    with (data / "sparse").open("wb") as sparse:
        sparse.write(b"head")
        sparse.seek(8 * 1024 * 1024)
        sparse.write(b"tail")
    os.setxattr(document, ACCESS_ACL, acl(NAMED_UID))
    os.setxattr(data, DEFAULT_ACL, acl(NAMED_UID, NAMED_GID))


def tar(*args):
    environment = dict(os.environ, LC_ALL="C")
    environment.pop("TAR_OPTIONS", None)
    subprocess.run(["tar", *args], check=True, env=environment, timeout=20)


def restore(archive, destination, *, preserve_attributes=True):
    destination.mkdir(mode=0o700)
    attributes = ("--acls", "--xattrs") if preserve_attributes else ()
    tar("--extract", "--numeric-owner", "--same-owner", "--same-permissions",
        *attributes, "--file", archive, "--directory", destination)


def verify_faults(restored, expected, alternate_gid):
    sparse = restored / "data/sparse"
    before = sparse.stat()
    with sparse.open("r+b") as file:
        payload = file.read()
        file.seek(0)
        file.write(payload)
        file.flush()
        os.fsync(file.fileno())
    os.utime(sparse, ns=(before.st_atime_ns, before.st_mtime_ns))
    sparse_after = manifest(restored)["data/sparse"]
    sparse_before = expected["data/sparse"]
    require(sparse_after.content == sparse_before.content and
            sparse_after.size_bytes == sparse_before.size_bytes and
            sparse_after.mtime_ns == sparse_before.mtime_ns and
            sparse_before.sparse_holes and not sparse_after.sparse_holes,
            "the manifest must distinguish a dense restore with identical bytes")

    content = restored / "data/content"
    before = content.stat()
    content.write_bytes(b"replaced\n")
    os.utime(content, ns=(before.st_atime_ns, before.st_mtime_ns))
    mutated = manifest(restored)
    require(mutated["data/content"].size_bytes == expected["data/content"].size_bytes and
            mutated["data/content"].mtime_ns == expected["data/content"].mtime_ns and
            mutated["data/content"].content != expected["data/content"].content,
            "the digest must distinguish changed bytes with the same size and mtime")

    document = restored / "data/document"
    before = document.stat()
    payload = document.read_bytes()
    document.unlink()
    document.write_bytes(payload)
    document.chmod(stat.S_IMODE(before.st_mode))
    os.utime(document, ns=(before.st_atime_ns, before.st_mtime_ns))
    mutated = manifest(restored)
    require(mutated["data/document"].content == expected["data/document"].content and
            mutated["data/document"].hardlink_anchor != expected["data/document"].hardlink_anchor,
            "the manifest must distinguish a copied file from its hard link")

    link = restored / "data/relative-link-alias"
    times = link.lstat()
    target = os.readlink(link)
    link.unlink()
    link.symlink_to(target)
    os.utime(link, ns=(times.st_atime_ns, times.st_mtime_ns), follow_symlinks=False)
    alias = manifest(restored)["data/relative-link-alias"]
    original = expected["data/relative-link-alias"]
    require(original.hardlink_anchor == "data/relative-link" and alias.hardlink_anchor is None and
            replace(original, hardlink_anchor=None) == alias,
            "the manifest must distinguish identical symlink targets without the original hard link")

    content.chmod(0o644)
    changed_link = restored / "data/relative-link"
    changed_link.unlink()
    changed_link.symlink_to("content")
    (restored / "dangling-link").unlink()
    (restored / "unexpected").touch()
    mutated = manifest(restored)
    require(mutated["data/content"].mode != expected["data/content"].mode and
            mutated["data/relative-link"].content != expected["data/relative-link"].content,
            "the manifest must distinguish changed modes and symbolic link targets")
    require("dangling-link" not in mutated and "unexpected" in mutated and
            mutated.keys() != expected.keys(), "the manifest must distinguish missing and extra entries")

    if alternate_gid is not None:
        os.chown(content, -1, os.getgid())
        require(manifest(restored)["data/content"].gid != expected["data/content"].gid,
                "the manifest must distinguish changed numeric group ownership")


def ext_tool(name, *args):
    environment = dict(os.environ, LC_ALL="C")
    environment["PATH"] = environment.get("PATH", os.defpath) + ":/usr/sbin:/sbin"
    return subprocess.run([name, *args], check=True, env=environment, timeout=20,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE).stdout


def manifest_command(root):
    return subprocess.run([sys.executable, "-B", str(SUPPORT / "share_restore_evidence.py"), root],
                          capture_output=True, timeout=20)


def compare_reports(root, source, restored, expected_code):
    left, right = root / "source-report.json", root / "restored-report.json"
    left.write_bytes(source)
    right.write_bytes(restored)
    result = subprocess.run(
        [sys.executable, "-B", str(SUPPORT / "share_restore_evidence.py"), "--compare", left, right],
        capture_output=True, timeout=20,
    )
    require(result.returncode == expected_code, f"unexpected comparison exit: {result.returncode} {result.stderr!r}")
    require(left.read_bytes() == source and right.read_bytes() == restored, "comparison changed recorded evidence")
    if expected_code == 1:
        require(not result.stdout and str(left).encode() not in result.stderr and str(right).encode() not in result.stderr,
                "invalid comparison must refuse without exposing evidence paths")
        return None
    require(not result.stderr and b"data/" not in result.stdout and b"system.posix" not in result.stdout,
            "comparison must withhold private file and ACL names")
    report = json.loads(result.stdout)
    require(report["format"] == "phantowd-share-restore-comparison-v1", "unexpected comparison format")
    require(report["verified"] == (expected_code == 0), "unexpected restore verdict")
    return report


def verify_restored_report(source, restored, source_sha256, expected_code, *options):
    result = subprocess.run(
        [sys.executable, "-B", str(SUPPORT / "share_restore_evidence.py"), "--verify-restored",
         source, restored, "--source-sha256", source_sha256, *options],
        capture_output=True, timeout=20,
    )
    require(result.returncode == expected_code, f"unexpected direct verification exit: {result.returncode} {result.stderr!r}")
    if expected_code == 1:
        require(not result.stdout and str(source).encode() not in result.stderr and str(restored).encode() not in result.stderr,
                "invalid direct verification must withhold both paths")
        return None
    require(not result.stderr and b"data/" not in result.stdout and b"system.posix" not in result.stdout,
            "direct verification must withhold private file and ACL names")
    report = json.loads(result.stdout)
    require(report["format"] == "phantowd-share-restore-verification-v1" and
            report["source_manifest_sha256"] == source_sha256 and report["verified"] == (expected_code == 0),
            "unexpected direct restore verdict or source identity")
    return report


def check_pinned_backup(root, source, restored, source_pin, archive, archive_pin):
    command = [sys.executable, "-B", str(SUPPORT / "share_restore_evidence.py"),
               "--verify-backup", source, "--source-sha256", source_pin]
    archive_options = ("--backup-archive", archive, "--backup-sha256", archive_pin)
    expected = {"backup_archive_bytes": archive.stat().st_size, "backup_archive_sha256": archive_pin}
    result = subprocess.run([*command, *archive_options], capture_output=True, timeout=20)
    require(result.returncode == 0 and not result.stderr and json.loads(result.stdout) == {
        "format": "phantowd-share-backup-verification-v1", "verified": True,
        "source_manifest_sha256": source_pin, **expected,
    }, "backup preflight did not verify both pinned inputs")
    verified = verify_restored_report(source, restored, source_pin, 0, *archive_options)
    require(all(verified.get(key) == value for key, value in expected.items()),
            "restore verification omitted the approved archive evidence")

    swapped = root / "backup-swap.tar"
    shutil.copyfile(archive, swapped)
    changed = root / "backup-changed.tar"
    shutil.copyfile(archive, changed)
    with changed.open("r+b") as output:
        output.write(b"changed")
    alias = root / "backup-alias.tar"
    alias.symlink_to(archive)
    pipe = root / "backup-pipe.tar"
    os.mkfifo(pipe, 0o600)
    for rejected in (changed, alias, pipe):
        result = subprocess.run([*command, "--backup-archive", rejected, "--backup-sha256", archive_pin],
                                capture_output=True, timeout=5)
        require(result.returncode == 1 and not result.stdout and str(rejected).encode() not in result.stderr,
                "backup preflight accepted or exposed invalid archive evidence")
    with mock.patch.object(share_restore_evidence, "collect_entries", side_effect=AssertionError("unexpected tree walk")):
        try:
            share_restore_evidence.verify_restored_tree(source, restored, source_pin,
                                                        backup_archive=(changed, archive_pin))
        except ValueError:
            pass
        else:
            raise RuntimeError("restore accepted a changed archive before collection")

    replacement = root / "backup-replacement.tar"
    shutil.copyfile(archive, replacement)
    collect = share_restore_evidence.collect_entries

    def replace_archive_then_collect(tree):
        replacement.replace(swapped)
        return collect(tree)

    with mock.patch.object(share_restore_evidence, "collect_entries", side_effect=replace_archive_then_collect):
        try:
            share_restore_evidence.verify_restored_tree(source, restored, source_pin,
                                                        backup_archive=(swapped, archive_pin))
        except ValueError:
            pass
        else:
            raise RuntimeError("restore accepted a replaced archive during collection")
    result = subprocess.run([*command, "--backup-archive", archive], capture_output=True, timeout=5)
    require(result.returncode == 2 and not result.stdout, "backup preflight accepted an unpinned archive")
    print("PHANTOWD_SHARE_BACKUP manifest=verified archive=verified restore=matched "
          "changed=refused replaced=refused symlink=refused fifo=refused")


def check_restore_space_budget(source, source_sha256, entries):
    script = SUPPORT / "share_restore_evidence.py"
    command = [sys.executable, "-B", str(script), "--estimate-restore-space", source,
               "--destination-block-bytes", "4096"]
    allowance = 1 << 20
    result = subprocess.run([*command, "--source-sha256", source_sha256, "--additional-bytes", str(allowance)],
                            capture_output=True, timeout=20)
    require(result.returncode == 0 and not result.stderr and b"data/" not in result.stdout,
            "the pinned restore budget must report counts without private paths")
    report = json.loads(result.stdout)
    logical = sum(entries[path].size_bytes for path in (
        "data/document", "data/content", "data/name with a tab\tand a newline\n", "data/sparse",
    ))
    dense = 8 * 1024 * 1024 + 4 * 4096
    require(report["source_manifest_sha256"] == source_sha256 and report["regular_file_inodes"] == 4 and
            report["logical_file_bytes"] == logical and report["allocated_bytes_if_dense"] == dense and
            4 * 4096 <= report["allocated_bytes_if_sparse_preserved"] < dense and
            report["additional_bytes"] == allowance and report["required_per_filesystem_bytes"] == dense + allowance,
            "the restore budget must round file data and count a hard-linked inode once")
    inode_result = subprocess.run([*command, "--source-sha256", source_sha256, "--additional-bytes", str(allowance),
                                   "--additional-inodes", "3"], capture_output=True, timeout=20)
    require(inode_result.returncode == 0 and not inode_result.stderr and b"data/" not in inode_result.stdout,
            "inode budget must validate the pinned manifest without paths")
    inode_report = json.loads(inode_result.stdout)
    require(inode_report["format"] == "phantowd-share-restore-space-v2" and
            inode_report["directory_inodes"] == 1 and inode_report["symlink_inodes"] == 3 and
            inode_report["additional_inodes"] == 3 and inode_report["required_per_filesystem_inodes"] == 11 and
            inode_report["required_per_filesystem_bytes"] == report["required_per_filesystem_bytes"],
            "inode budget must omit the existing root and count both regular and symbolic hard links once")
    for options in (
        ["--source-sha256", "0" * 64],
        ["--source-sha256", source_sha256, "--additional-bytes", str((1 << 64) - 1)],
        ["--source-sha256", source_sha256, "--additional-inodes", str((1 << 64) - 1)],
        ["--source-sha256", source_sha256, "--additional-inodes", "-1"],
    ):
        refused = subprocess.run([*command, *options], capture_output=True, timeout=20)
        require(refused.returncode == 1 and not refused.stdout and str(source).encode() not in refused.stderr,
                "an unapproved manifest or unrepresentable estimate must withhold the budget and private paths")
    require(digest(source) == source_sha256, "the restore budget modified the source manifest")

    sparse_blocks = share_restore_evidence.sparse_data_blocks
    require(sparse_blocks(8193, [[1, 2], [3, 8192]], 4096) == 2,
            "two data spans in the same destination block must count that block once")
    require(sparse_blocks(8193, [[0, 8193]], 4096) == 0 and
            sparse_blocks(8193, [[4096, 8193]], 4096) == 1,
            "holes that cover the final partial block must leave that block unallocated")
    require(sparse_blocks(8193, [[1, 4096], [4096, 8192]], 4096) == 2,
            "adjacent holes must not allocate a destination block between them")


def check_invalid_saved_manifests(root, source):
    def altered(change):
        report = json.loads(source)
        change(report)
        return json.dumps(report).encode()

    invalid = (
        source.replace(b'manifest-v2', b'manifest-v1', 1),
        b'{"entries":{},' + source[1:],
        altered(lambda report: report["entries"].pop(".")),
        altered(lambda report: report["entries"]["data/content"].update(uid=True)),
        altered(lambda report: report["entries"]["data/content"].update(hardlink_anchor="unexpected")),
        altered(lambda report: report["entries"]["data/sparse"].update(sparse_holes=[[1, 0]])),
    )
    for report in invalid:
        compare_reports(root, source, report, 1)

    forbidden = (root / "manifest-symlink", root / "manifest-fifo")
    forbidden[0].symlink_to(root / "source-report.json")
    os.mkfifo(forbidden[1], 0o600)
    for path in forbidden:
        result = subprocess.run(
            [sys.executable, "-B", str(SUPPORT / "share_restore_evidence.py"), "--compare",
             root / "source-report.json", path],
            capture_output=True, timeout=5,
        )
        require(result.returncode == 1 and not result.stdout and str(path).encode() not in result.stderr,
                "comparison must refuse a special manifest input without opening it")


def check_share_identity_review(root, source, expected):
    roster = root / "approved-identities.json"
    changed = root / "review-source.json"
    source_pin = digest(source)
    owner_ids = {row.uid for row in expected.values()}
    owning_group_ids = {row.gid for row in expected.values()}
    require(NAMED_UID not in owner_ids and NAMED_GID not in owning_group_ids,
            "fixture ACL identities must differ from inode ownership")
    approved = {
        "format": "phantowd-share-identity-roster-v1",
        "uids": sorted(owner_ids | {NAMED_UID}),
        "gids": sorted(owning_group_ids | {NAMED_GID}),
    }

    def check(document, code, *, manifest_path=source, manifest_pin=source_pin, roster_pin=None):
        roster.write_text(json.dumps(document), encoding="utf-8")
        result = subprocess.run(
            [sys.executable, "-B", str(SUPPORT / "share_identity_review.py"), str(manifest_path), str(roster),
             "--source-sha256", manifest_pin, "--roster-sha256", roster_pin or digest(roster)],
            capture_output=True, check=False, timeout=20,
        )
        require(result.returncode == code, f"unexpected identity review exit: {result.returncode} {result.stderr!r}")
        if code == 1:
            require(not result.stdout and str(manifest_path).encode() not in result.stderr and
                    str(roster).encode() not in result.stderr, "identity refusal exposed input details")
            return None
        require(not result.stderr and b"data/" not in result.stdout, "identity report exposed share paths")
        report = json.loads(result.stdout)
        require(report["verified"] == (code == 0) and report["source_manifest_sha256"] == manifest_pin and
                report["identity_roster_sha256"] == digest(roster), "identity report was not bound to both inputs")
        return report

    matched = check(approved, 0)
    require(matched["named_acl_uid_count"] == matched["named_acl_gid_count"] == 1 and
            matched["owner_uid_count"] == len(owner_ids) and matched["owning_gid_count"] == len(owning_group_ids),
            "identity review lost or conflated named ACL and inode principals")
    missing = check({**approved, "uids": sorted(owner_ids), "gids": sorted(owning_group_ids)}, 2)
    require(missing["missing_uids"] == [NAMED_UID] and missing["missing_gids"] == [NAMED_GID],
            "identity review missed principals referenced only by access or default ACLs")
    unapproved_owners = check({**approved, "uids": [NAMED_UID], "gids": [NAMED_GID]}, 2)
    require(unapproved_owners["missing_uids"] == sorted(owner_ids) and
            unapproved_owners["missing_gids"] == sorted(owning_group_ids),
            "identity review missed inode ownership")
    check({**approved, "uids": [*approved["uids"], NAMED_UID]}, 1)
    check(approved, 1, manifest_pin="0" * 64)
    check(approved, 1, roster_pin="0" * 64)
    for mismatched_permission in (stat.S_IWUSR, stat.S_IWGRP, stat.S_IROTH):
        manifest_data = json.loads(source.read_text(encoding="utf-8"))
        for path in ("data/document", "data/alias"):
            manifest_data["entries"][path]["mode"] ^= mismatched_permission
        changed.write_text(json.dumps(manifest_data), encoding="utf-8")
        check(approved, 1, manifest_path=changed, manifest_pin=digest(changed))

    manifest_data = json.loads(source.read_text(encoding="utf-8"))
    manifest_data["entries"]["data"]["mode"] ^= stat.S_IWGRP
    changed.write_text(json.dumps(manifest_data), encoding="utf-8")
    check(approved, 0, manifest_path=changed, manifest_pin=digest(changed))

    manifest_data = json.loads(source.read_text(encoding="utf-8"))
    manifest_data["entries"]["."]["attributes"]["security.NTACL"] = "00"
    changed.write_text(json.dumps(manifest_data), encoding="utf-8")
    review = check(approved, 2, manifest_path=changed, manifest_pin=digest(changed))
    require(review["other_attributes_requiring_review"] == 1 and not review["missing_uids"] and
            not review["missing_gids"], "non-POSIX access metadata was accepted")
    manifest_data["entries"]["data"]["attributes"][DEFAULT_ACL] = acl(NAMED_UID, NAMED_GID).hex()[:-2]
    changed.write_text(json.dumps(manifest_data), encoding="utf-8")
    check(approved, 1, manifest_path=changed, manifest_pin=digest(changed))
    require(digest(source) == source_pin, "identity review changed the source evidence")
    print("PHANTOWD_SHARE_IDENTITY_REVIEW ownership=verified named_acl_uids=verified named_acl_gids=verified "
          "unmapped=reported non_posix=review malformed=refused mode_conflict=refused pins=verified")


def make_identity_remap_fixture(root, source, restored):
    root.mkdir()
    target_rows = json.loads(source.read_text(encoding="utf-8"))
    owners = {row["uid"] for row in target_rows["entries"].values()}
    groups = {row["gid"] for row in target_rows["entries"].values()}
    extra_uid = next(uid for uid in count(NAMED_UID + 1) if uid not in owners)
    target_uids = owners | {NAMED_UID, extra_uid}
    target_gids = groups | {NAMED_GID}
    old_uids = (uid for uid in count(26000) if uid not in target_uids)
    old_gids = (gid for gid in count(27000) if gid not in target_gids)
    users = dict(zip([extra_uid, NAMED_UID, *sorted(owners)], old_uids))
    groups = dict(zip(sorted(target_gids), old_gids))
    for row in target_rows["entries"].values():
        row["uid"] = users[row["uid"]]
        row["gid"] = groups[row["gid"]]
    for relative, attribute, group in (("data/document", ACCESS_ACL, None),
                                       ("data", DEFAULT_ACL, NAMED_GID)):
        os.setxattr(restored / relative, attribute, acl(extra_uid, group, extra_uid=NAMED_UID))
        source_acl = acl(users[extra_uid], groups[group] if group is not None else None, extra_uid=users[NAMED_UID])
        target_rows["entries"][relative]["attributes"][attribute] = source_acl.hex()
        if attribute == ACCESS_ACL:
            target_rows["entries"]["data/alias"]["attributes"][attribute] = source_acl.hex()
    legacy = root / "mapped-source.json"
    legacy.write_text(json.dumps(target_rows), encoding="utf-8")
    roster = root / "mapped-roster.json"
    roster.write_text(json.dumps({
        "format": "phantowd-share-identity-roster-v1",
        "uids": sorted(target_uids), "gids": sorted(target_gids),
    }), encoding="utf-8")
    mapping = root / "identity-map.json"
    approved_map = {
        "format": "phantowd-share-identity-mapping-v1",
        "uids": [[old, new] for new, old in users.items()],
        "gids": [[old, new] for new, old in groups.items()],
    }
    mapping.write_text(json.dumps(approved_map), encoding="utf-8")
    return legacy, roster, mapping


def check_remapped_share_restore(root, archive, source):
    restored = root / "mapped-restore"
    restore(archive, restored)
    legacy, roster, mapping = make_identity_remap_fixture(root / "identity-inputs", source, restored)
    approved_map = json.loads(mapping.read_bytes())
    old_extra_uid, extra_uid = approved_map["uids"][0]
    target_rows = json.loads(legacy.read_bytes())
    original_pin = digest(legacy)
    roster_pin = digest(roster)

    def check(document, code, *, map_pin=None, manifest_path=legacy, archive_options=()):
        mapping.write_text(json.dumps(document), encoding="utf-8")
        mapped_pin = digest(mapping)
        result = subprocess.run(
            [sys.executable, "-B", str(SUPPORT / "share_identity_review.py"), str(manifest_path), str(roster),
             "--source-sha256", digest(manifest_path), "--roster-sha256", roster_pin,
             "--verify-remapped", str(restored), "--identity-map", str(mapping),
             "--identity-map-sha256", map_pin or mapped_pin, *archive_options],
            capture_output=True, check=False, timeout=20,
        )
        require(result.returncode == code, f"unexpected mapped verification exit: {result.returncode} {result.stderr!r}")
        if code == 1:
            require(not result.stdout and str(root).encode() not in result.stderr,
                    "invalid mapping disclosed private input details")
            return None
        require(not result.stderr and b"data/" not in result.stdout, "mapped verification exposed share paths")
        report = json.loads(result.stdout)
        require(report["verified"] == (code == 0) and report["source_manifest_sha256"] == digest(manifest_path) and
                report["identity_roster_sha256"] == roster_pin and report["identity_mapping_sha256"] == mapped_pin,
                "mapped verification did not bind all approved inputs")
        return report

    matched = check(approved_map, 0)
    approved_archive_pin = digest(archive)
    pinned = check(approved_map, 0, archive_options=(
        "--backup-archive", archive, "--backup-sha256", approved_archive_pin,
    ))
    require(pinned == {**matched, "backup_archive_sha256": approved_archive_pin,
                       "backup_archive_bytes": archive.stat().st_size},
            "mapped verification did not preserve the result with a pinned archive")
    mapping_pin = digest(mapping)
    require_restore_inputs_retained(
        share_identity_review, (legacy, roster, mapping),
        lambda: share_identity_review.verify_remapped(legacy, roster, restored, mapping, original_pin,
                                                     roster_pin, mapping_pin),
    )
    check(approved_map, 1, archive_options=("--backup-archive", archive, "--backup-sha256", "0" * 64))
    observed = manifest_command(restored)
    require(observed.returncode == 0 and not matched["differences"] and
            matched["restored_manifest_sha256"] == hashlib.sha256(observed.stdout).hexdigest(),
            "mapped verification did not bind the exact restored tree")
    check({**approved_map, "uids": approved_map["uids"][1:]}, 1)
    check({**approved_map, "uids": [[old_extra_uid, NAMED_UID], *approved_map["uids"][1:]]}, 1)
    check({**approved_map, "gids": [*approved_map["gids"], approved_map["gids"][0]]}, 1)
    check({**approved_map, "uids": [[old_extra_uid, extra_uid + 100000], *approved_map["uids"][1:]]}, 1)
    check(approved_map, 1, map_pin="0" * 64)
    inconsistent = root / "mapped-inconsistent-acl.json"
    for path in ("data/document", "data/alias"):
        target_rows["entries"][path]["mode"] ^= stat.S_IWGRP
    inconsistent.write_text(json.dumps(target_rows), encoding="utf-8")
    check(approved_map, 1, manifest_path=inconsistent)
    for path in ("data/document", "data/alias"):
        target_rows["entries"][path]["mode"] ^= stat.S_IWGRP

    target_rows["entries"]["."]["attributes"]["security.NTACL"] = "00"
    opaque = root / "mapped-opaque-source.json"
    opaque.write_text(json.dumps(target_rows), encoding="utf-8")
    check(approved_map, 1, manifest_path=opaque)
    os.setxattr(restored / "data", DEFAULT_ACL, acl(NAMED_UID, NAMED_GID, extra_uid=extra_uid))
    mismatch = check(approved_map, 2)
    require(mismatch["differences"] == {"posix_acl": 1} and digest(legacy) == original_pin,
            "mapped verification failed to isolate swapped ACL permissions or changed the source evidence")
    print("PHANTOWD_SHARE_REMAPPED_RESTORE owner_ids=verified access_and_default_acl=verified "
          "identity_collisions=refused missing_ids=refused opaque_acl=refused permissions_swap=detected")


def require_closed_hardlink_groups(root, outside):
    for name in ("data/document", "data/relative-link"):
        alias = outside / "external-alias"
        os.link(root / name, alias, follow_symlinks=False)
        observed = (root / name).lstat()
        require(os.path.samestat(observed, alias.lstat()) and observed.st_nlink == 3,
                "external fixture must share the same inode as both original paths")
        refused = manifest_command(root)
        require(refused.returncode == 1 and not refused.stdout and
                b"hard-link group is incomplete inside the share" in refused.stderr,
                "a group with a link outside the share must fail without a partial manifest")
        require(os.path.samestat(observed, alias.lstat()),
                "collecting an incomplete hard-link group must preserve the alias")
        alias.unlink()
        require(manifest_command(root).returncode == 0,
                "the same share must pass after all hard links are again within it")


def require_collection_refuses_changes(root):
    changing = root / "changing"
    changing.mkdir()
    contents = changing / "file"
    contents.write_bytes(b"before\n")
    contents.chmod(0o640)
    original_digest = share_restore_evidence.hash_exact_file

    def read_then_change(file, size):
        checksum = original_digest(file, size)
        contents.write_bytes(b"after!\n")
        contents.chmod(0o600)
        return checksum

    with mock.patch.object(share_restore_evidence, "hash_exact_file", side_effect=read_then_change):
        try:
            manifest(changing)
        except RuntimeError as error:
            require("entry changed during collection" in str(error),
                    "an observed metadata change must be classified as a changed file")
        else:
            raise RuntimeError("the manifest accepted an observed concurrent write")


def require_collection_rechecks_earlier_directories(root):
    tree = root / "between-directories"
    earlier = tree / "a-first"
    later = tree / "z-last"
    earlier.mkdir(parents=True)
    later.mkdir()
    contents = earlier / "file"
    contents.write_bytes(b"before\n")
    contents.chmod(0o640)
    (later / "file").write_bytes(b"later\n")
    original_digest = share_restore_evidence.hash_exact_file
    reads = 0

    def change_earlier_file(file, size):
        nonlocal reads
        reads += 1
        if reads == 2:
            contents.write_bytes(b"after!\n")
            contents.chmod(0o600)
        return original_digest(file, size)

    with mock.patch.object(share_restore_evidence, "hash_exact_file", side_effect=change_earlier_file):
        try:
            manifest(tree)
        except RuntimeError as error:
            require("entry changed during collection at 'a-first/file'" in str(error),
                    "the recheck must identify the earlier file")
        else:
            raise RuntimeError("the manifest accepted a write to an already collected file")
    require(reads == 2, "the fixture must change the file during the later directory read")


def require_collection_reads_each_regular_inode_once(root):
    share = root / "linked-payload"
    share.mkdir()
    payload = share / "first"
    with payload.open("wb") as file:
        file.write(b"head")
        file.seek(8 * 1024 * 1024)
        file.write(b"tail")
    os.setxattr(payload, USER_ATTRIBUTE, b"shared")
    for path in (share / "second", share / "third"):
        os.link(payload, path)
    with mock.patch.object(share_restore_evidence, "hash_exact_file",
                           wraps=share_restore_evidence.hash_exact_file) as read:
        with mock.patch.object(share_restore_evidence, "sparse_holes",
                               wraps=share_restore_evidence.sparse_holes) as extent:
            report = manifest(share)
    require(read.call_count == extent.call_count == 1,
            "regular-file hard links must share one content and extent read")
    require(report["first"] == report["second"] == report["third"] and
            report["first"].hardlink_anchor == "first" and report["first"].sparse_holes,
            "every link must retain the full inode evidence and original topology")


def require_collection_does_not_follow_file_growth(root):
    share = root / "bounded-read"
    share.mkdir()
    payload = share / "file"
    size = 2 * 1024 * 1024 + 17
    payload.write_bytes(b"x" * size)
    real_read = os.read
    calls = []

    def read_then_grow(descriptor, requested):
        chunk = real_read(descriptor, requested)
        calls.append((requested, len(chunk)))
        if len(calls) == 1:
            with payload.open("ab") as writer:
                writer.write(b"more data" * 10_000)
        return chunk

    with mock.patch.object(os, "read", side_effect=read_then_grow):
        try:
            manifest(share)
        except RuntimeError as error:
            require("entry changed during collection at 'file'" in str(error),
                    "a file that grew must require a new quiesced capture")
        else:
            raise RuntimeError("the manifest accepted a file that grew while being read")
    require(sum(read for _, read in calls) == size + 1 and calls[-1] == (1, 1),
            "the verifier must stop after the original size plus one EOF probe")


def copy_lun(source, destination, *, preallocate=False):
    with source.open("rb") as original, destination.open("xb") as restored:
        if preallocate:
            os.posix_fallocate(restored.fileno(), 0, LUN_CAPACITY)
        shutil.copyfileobj(original, restored, length=64 * 1024)
        restored.flush()
        os.fsync(restored.fileno())


def check_lun_image(path, expected_sha256):
    return lun_restore_evidence.verify_image(path, LUN_CAPACITY, expected_sha256)


def lun_command(path, expected_sha256, *args):
    return subprocess.run([sys.executable, "-B", str(SUPPORT / "lun_restore_evidence.py"), path,
                           "--capacity-bytes", str(LUN_CAPACITY), "--sha256", expected_sha256, *args],
                          capture_output=True, timeout=20)


def verify_lun_concurrent_change(root, original, expected_sha256):
    changed = root / "lun-late-write.raw"
    copy_lun(original, changed)
    changed.chmod(0o640)
    real_hash = lun_restore_evidence.hash_exact_image

    def change_after_hash(descriptor, capacity):
        observed = real_hash(descriptor, capacity)
        with changed.open("r+b") as stream:
            stream.write(b"Y")
        changed.chmod(0o600)
        return observed

    with mock.patch.object(lun_restore_evidence, "hash_exact_image", side_effect=change_after_hash):
        require(check_lun_image(changed, expected_sha256) == "changed",
                "the verifier must detect a write after hashing")

    copy = root / "lun-next.raw"
    copy_lun(original, copy)

    def replace_after_hash(descriptor, capacity):
        observed = real_hash(descriptor, capacity)
        copy.replace(original)
        return observed

    with mock.patch.object(lun_restore_evidence, "hash_exact_image", side_effect=replace_after_hash):
        require(check_lun_image(original, expected_sha256) == "changed",
                "a different pathname object must fail even with identical bytes")


def rehearse_lun_filesystem_check(root, restored, expected_sha256):
    before = restored.stat()
    verified = lun_command(restored, expected_sha256, "--ext4-uuid", LUN_FS_UUID)
    require(verified.returncode == 0 and json.loads(verified.stdout)["filesystem_check"] == "ext4-read-only" and
            LUN_FS_UUID.encode() not in verified.stdout,
            "the read-only ext4 check must verify the pinned filesystem without disclosing its UUID")
    require(restored.stat().st_ctime_ns == before.st_ctime_ns and digest(restored) == expected_sha256,
            "checking ext4 must preserve the restored file")
    if api := os.environ.get("PHANTOWD_RC0_ALLOCATION_API"):
        combined = lun_command(restored, expected_sha256, "--ext4-uuid", LUN_FS_UUID, "--rc0-api", api)
        require(combined.returncode == 0 and json.loads(combined.stdout) == {
            "format": "phantowd-lun-restore-check-v1", "verified": True,
            "capacity_bytes": LUN_CAPACITY, "sha256": expected_sha256,
            "allocation_check": "rc0-ext4-extents", "filesystem_check": "ext4-read-only",
            "allocation_verifier_sha256": digest(Path(api)),
        }, "the same LUN must pass both RC0 allocation and ext4 consistency checks")

    wrong = lun_command(restored, expected_sha256, "--ext4-uuid", "11111111-2222-3333-4444-555555555555")
    require(wrong.returncode == 1 and json.loads(wrong.stdout)["reason"] == "filesystem-uuid",
            "the filesystem check must refuse an independently pinned but different UUID")

    inconsistent = root / "lun-bad-reference-count.raw"
    copy_lun(restored, inconsistent)
    ext_tool("debugfs", "-w", "-R", "set_inode_field /checkpoint links_count 2", inconsistent)
    inconsistent_sha = digest(inconsistent)
    corrupt = lun_command(inconsistent, inconsistent_sha, "--ext4-uuid", LUN_FS_UUID)
    require(corrupt.returncode == 1 and json.loads(corrupt.stdout)["reason"] == "filesystem-inconsistent",
            "matching logical bytes must still refuse an internally inconsistent filesystem")
    require(digest(inconsistent) == inconsistent_sha, "the checker must leave the inconsistent image for review")

    for kind, offset, change in (("external-journal", 0xd0, b"\x01"),
                                 ("recovery-required", 0x3a, b"\x00\x00")):
        invalid = root / f"lun-{kind}.raw"
        copy_lun(restored, invalid)
        with invalid.open("r+b") as stream:
            stream.seek(1024 + offset)
            stream.write(change)
        with mock.patch.object(lun_restore_evidence.subprocess, "run") as blocked:
            require(lun_restore_evidence.verify_image(invalid, LUN_CAPACITY, digest(invalid), ext4_uuid=LUN_FS_UUID)
                    == f"filesystem-{kind}" and not blocked.called,
                    "external journal or unresolved filesystem recovery must refuse before external checks")

    with mock.patch.object(lun_restore_evidence.subprocess, "run", side_effect=FileNotFoundError):
        require(lun_restore_evidence.verify_image(restored, LUN_CAPACITY, expected_sha256, ext4_uuid=LUN_FS_UUID)
                == "filesystem-check-unavailable", "a missing native tool must refuse verification")


def rehearse_lun_set(root, restored, expected_sha256):
    directory = root / "lun-set"
    directory.mkdir()
    first, second = directory / "private-first.raw", directory / "private-second.raw"
    copy_lun(restored, first)
    copy_lun(restored, second)
    manifest_path = root / "recorded-lun-set.json"
    entries = [
        {"file": first.name, "capacity_bytes": LUN_CAPACITY, "sha256": expected_sha256, "ext4_uuid": LUN_FS_UUID},
        {"file": second.name, "capacity_bytes": LUN_CAPACITY, "sha256": expected_sha256},
    ]
    manifest_path.write_text(json.dumps({"format": "phantowd-lun-restore-manifest-v1", "luns": entries}))
    pin = digest(manifest_path)

    def command(expected_pin=pin, *options, restored_directory=directory):
        return subprocess.run([sys.executable, "-B", str(SUPPORT / "lun_restore_evidence.py"),
                               "--verify-set", manifest_path, restored_directory, "--manifest-sha256", expected_pin, *options],
                              capture_output=True, timeout=30)

    verified = command()
    require(verified.returncode == 0 and json.loads(verified.stdout) == {
        "format": "phantowd-lun-set-restore-check-v1", "verified": True, "manifest_sha256": pin,
        "luns_verified": 2, "ext4_filesystems_checked": 1, "allocation_check": "seek-hole",
    }, "the set command must verify both distinct LUNs and the independently approved ext4 UUID")
    rehearse_raw_lun_backup_set(root, directory, manifest_path, pin, first, second, command, verified)
    if api := os.environ.get("PHANTOWD_RC0_ALLOCATION_API"):
        checked = command(pin, "--rc0-api", api)
        require(checked.returncode == 0 and json.loads(checked.stdout) == (
            json.loads(verified.stdout) | {"allocation_check": "rc0-ext4-extents",
                                          "allocation_verifier_sha256": digest(Path(api))}),
            "both restored files must pass the RC0 extent check together")
        verifier, replacement = root / "rc0-allocation-api", root / "rc0-replacement-api"
        shutil.copy2(api, verifier)
        shutil.copy2(api, replacement)
        initial_inode = verifier.stat().st_ino
        run = subprocess.run

        def replace_verifier_after_check(argv, *args, **kwargs):
            result = run(argv, *args, **kwargs)
            if argv[1] == "--verify-lun-allocation" and replacement.exists():
                replacement.replace(verifier)
            return result

        with mock.patch.object(lun_restore_evidence.subprocess, "run", side_effect=replace_verifier_after_check):
            report = lun_restore_evidence.verify_set(directory, manifest_path, pin, rc0_api=verifier)
        require(verifier.stat().st_ino != initial_inode and digest(verifier) == digest(Path(api)),
                "the allocation verifier replacement must have identical bytes on another inode")
        require(report == {"format": "phantowd-lun-set-restore-check-v1", "verified": False,
                           "reason": "allocation-unavailable"},
                "a replaced allocation verifier must invalidate the set")
        print("PHANTOWD_LUN_ALLOCATION_VERIFIER digest=verified replaced=refused")
    require(command("0" * 64).returncode == 1, "a different source manifest pin must be refused")

    original_manifest = manifest_path.read_bytes()
    manifest_path.write_bytes(original_manifest.replace(first.name.encode(), b"../" + first.name.encode()))
    invalid = command(digest(manifest_path))
    require(invalid.returncode == 1 and json.loads(invalid.stdout)["reason"] == "manifest",
            "an independently pinned manifest cannot select a file outside the restored directory")
    manifest_path.write_bytes(original_manifest)

    second.unlink()
    absent = command()
    require(absent.returncode == 1 and json.loads(absent.stdout) == {
        "format": "phantowd-lun-set-restore-check-v1", "verified": False, "reason": "missing", "lun": 2,
    }, "a missing second backing file must be reported without disclosing its name")
    os.link(first, second)
    require(check_lun_image(first, expected_sha256) is None and check_lun_image(second, expected_sha256) is None,
            "both aliases must independently match the old single-image check")
    aliased = command()
    require(aliased.returncode == 1 and json.loads(aliased.stdout)["reason"] == "aliased-image" and
            first.name.encode() not in aliased.stdout and second.name.encode() not in aliased.stdout,
            "the set verifier must refuse aliased backing files without disclosing their names")
    second.unlink()
    copy_lun(restored, second)
    real_hash = lun_restore_evidence.hash_exact_image
    hashes = count(1)

    def replace_first_after_second_hash(descriptor, capacity):
        observed = real_hash(descriptor, capacity)
        if next(hashes) == 2:
            replacement = root / "lun-set-replacement.raw"
            copy_lun(restored, replacement)
            replacement.replace(first)
        return observed

    with mock.patch.object(lun_restore_evidence, "hash_exact_image", side_effect=replace_first_after_second_hash):
        report = lun_restore_evidence.verify_set(directory, manifest_path, pin)
    require(report["verified"] is False and report["reason"] == "changed",
            "a replaced earlier LUN with identical bytes must invalidate the set")
    require(command().returncode == 0 and digest(restored) == expected_sha256,
            "a new quiesced verification must succeed with the separate restored objects and intact source")

    replacement = root / "replacement-lun-manifest.json"
    replacement.write_bytes(original_manifest)
    original_inode = manifest_path.stat().st_ino
    hashes = count(1)

    def replace_manifest_after_second_hash(descriptor, capacity):
        observed = real_hash(descriptor, capacity)
        if next(hashes) == 2:
            replacement.replace(manifest_path)
        return observed

    with mock.patch.object(lun_restore_evidence, "hash_exact_image", side_effect=replace_manifest_after_second_hash):
        report = lun_restore_evidence.verify_set(directory, manifest_path, pin)
    require(manifest_path.stat().st_ino != original_inode and digest(manifest_path) == pin,
            "the replacement test must use a distinct manifest inode with the original bytes")
    require(report == {"format": "phantowd-lun-set-restore-check-v1", "verified": False, "reason": "manifest"},
            "a late replacement of the approved manifest must invalidate the set without exposing paths")
    require(command().returncode == 0, "a fresh check must accept the identical manifest at its new stable identity")

    directory_alias = root / "lun-set-directory-alias"
    directory_alias.symlink_to(directory, target_is_directory=True)
    for rejected_directory in (directory_alias, f"{directory_alias}/", ""):
        rejected = command(restored_directory=rejected_directory)
        require(rejected.returncode == 1 and json.loads(rejected.stdout) == {
            "format": "phantowd-lun-set-restore-check-v1", "verified": False, "reason": "unavailable",
        }, "a linked or empty restored directory must refuse verification")
    require(command(restored_directory=f"{directory}/").returncode == 0,
            "a trailing slash on the genuine directory must still work")

    with second.open("r+b") as image:
        byte = image.read(1)
        image.seek(0)
        image.write(bytes((byte[0] ^ 1,)))
    mismatch = command()
    require(mismatch.returncode == 1 and json.loads(mismatch.stdout) == {
        "format": "phantowd-lun-set-restore-check-v1", "verified": False, "reason": "digest", "lun": 2,
    }, "a verified first LUN must not hide a changed second LUN")


def rehearse_raw_lun_backup_set(root, destination, manifest_path, pin, first, second, command, verified):
    backup = root / "private-raw-backups"
    backup.mkdir()
    first_backup, second_backup = backup / first.name, backup / second.name
    copy_lun(first, first_backup)
    subprocess.run(["cp", "--reflink=never", "--sparse=always", second, second_backup], check=True, timeout=20)
    with second_backup.open("rb") as sparse:
        require(os.lseek(sparse.fileno(), 0, os.SEEK_HOLE) < LUN_CAPACITY,
                "the backup-only fixture must include an actual sparse backup")

    backup_only = subprocess.run([sys.executable, "-B", str(SUPPORT / "lun_restore_evidence.py"),
                                  "--verify-backup-set", manifest_path, backup, "--manifest-sha256", pin],
                                 capture_output=True, timeout=30)
    require(backup_only.returncode == 0 and json.loads(backup_only.stdout) == {
        "format": "phantowd-lun-set-backup-check-v1", "verified": True, "manifest_sha256": pin,
        "backup_luns_verified": 2,
    }, "backup-only must verify both sets of logical bytes even with sparse allocation")
    combined = command(pin, "--backup-directory", backup)
    require(combined.returncode == 0 and json.loads(combined.stdout) == (
        json.loads(verified.stdout) | {"backup_luns_verified": 2}),
        "the combined check must verify independent backups and all previous restore conditions")
    if api := os.environ.get("PHANTOWD_RC0_ALLOCATION_API"):
        combined = command(pin, "--backup-directory", backup, "--rc0-api", api)
        require(combined.returncode == 0 and json.loads(combined.stdout) == (
            json.loads(verified.stdout) | {"backup_luns_verified": 2, "allocation_check": "rc0-ext4-extents",
                                          "allocation_verifier_sha256": digest(Path(api))}),
            "sparse backups must be verified independently of the restored LUN extent checks")

    aliased = command(pin, "--backup-directory", destination)
    require(aliased.returncode == 1 and json.loads(aliased.stdout) == {
        "format": "phantowd-lun-set-restore-check-v1", "verified": False,
        "reason": "aliased-backup", "input": "restore",
    }, "a destination cannot also serve as its own backup evidence")
    with second_backup.open("r+b") as image:
        value = image.read(1)
        image.seek(0)
        image.write(bytes((value[0] ^ 1,)))
    bad = command(pin, "--backup-directory", backup, restored_directory=root / "unavailable-destination")
    require(bad.returncode == 1 and json.loads(bad.stdout) == {
        "format": "phantowd-lun-set-restore-check-v1", "verified": False,
        "reason": "digest", "lun": 2, "input": "backup",
    }, "a bad backup must prevent opening the destination")
    second_backup.unlink()
    copy_lun(second, second_backup)

    real_hash = lun_restore_evidence.hash_exact_image
    hashes = count(1)
    replacement = root / "replacement-backup.raw"
    copy_lun(first_backup, replacement)
    before = first_backup.stat()

    def replace_backup_after_restore_check(descriptor, capacity):
        observed = real_hash(descriptor, capacity)
        if next(hashes) == 3:
            replacement.replace(first_backup)
        return observed

    with mock.patch.object(lun_restore_evidence, "hash_exact_image", side_effect=replace_backup_after_restore_check):
        changed = lun_restore_evidence.verify_set(destination, manifest_path, pin, backup_directory=backup)
    require(first_backup.stat().st_ino != before.st_ino and digest(first_backup) == digest(first),
            "the replacement must have identical logical bytes on another inode")
    require(changed == {"format": "phantowd-lun-set-restore-check-v1", "verified": False,
                        "reason": "changed", "lun": 1, "input": "backup"},
            "a backup pathname replacement during restore checking must invalidate the result")
    require(command(pin, "--backup-directory", backup).returncode == 0,
            "a fresh comparison must accept the identical backup at its new stable identity")
    print("PHANTOWD_LUN_BACKUP_SET logical_bytes=verified sparse=accepted alias=refused replaced=refused")


def rehearse_lun_restore_space(root):
    manifest_path = root / "private-lun-space.json"
    entry = {"file": "private-disk-one.raw", "capacity_bytes": 4097, "sha256": "1" * 64}
    entries = [entry, entry | {"file": "private-disk-two.raw", "capacity_bytes": 7000}]
    document = {"format": "phantowd-lun-restore-manifest-v1", "luns": entries}
    manifest_path.write_text(json.dumps(document))
    pin = digest(manifest_path)

    def command(expected_pin, *options, block=4096):
        return subprocess.run([sys.executable, "-B", str(SUPPORT / "lun_restore_evidence.py"),
                               "--estimate-restore-space", manifest_path, "--manifest-sha256", expected_pin,
                               "--destination-block-bytes", str(block), *options], capture_output=True, timeout=20)

    estimate = command(pin, "--additional-bytes", "4096", "--additional-inodes", "3")
    require(estimate.returncode == 0 and json.loads(estimate.stdout) == {
        "format": "phantowd-lun-restore-space-v1", "source_manifest_sha256": pin,
        "destination_block_bytes": 4096, "lun_count": 2, "logical_lun_bytes": 11097,
        "allocated_lun_bytes": 16384, "additional_bytes": 4096, "required_per_filesystem_bytes": 20480,
        "additional_inodes": 3, "required_per_filesystem_inodes": 5,
    }, "the estimate must round each LUN independently and include both allowances")
    invalid = (command("0" * 64), command(pin, block=3072), command(pin, "--additional-inodes", "-1"),
               command(pin, "--additional-bytes", str((1 << 64) - 1)),
               command(pin, "--additional-inodes", str((1 << 64) - 1)))
    require(all(result.returncode == 1 and not result.stdout for result in invalid),
            "invalid pins, geometry and allowances must produce no estimate")
    for entry in entries:
        entry["capacity_bytes"] = (1 << 63) - 1
    manifest_path.write_text(json.dumps(document))
    overflow = command(digest(manifest_path))
    require(overflow.returncode == 1 and not overflow.stdout,
            "a pinned manifest cannot overflow the inspectable allocation range")
    print("PHANTOWD_LUN_RESTORE_SPACE pin=verified rounding=per-lun inodes=verified geometry=verified overflow=refused")


def block_node(sysfs, relative, dev, *, partition=False, disk=False, slaves=()):
    node = sysfs / "devices" / relative
    node.mkdir(parents=True)
    number = f"{os.major(dev)}:{os.minor(dev)}"
    (node / "dev").write_text(number + "\n", encoding="ascii")
    if partition:
        (node / "partition").write_text("1\n", encoding="ascii")
    else:
        (node / "slaves").mkdir()
        for slave in slaves:
            (node / "slaves" / slave.name).symlink_to(slave)
    if disk:
        (node / "device").mkdir()
    (sysfs / "dev/block").mkdir(parents=True, exist_ok=True)
    (sysfs / "dev/block" / number).symlink_to(node)
    return node


def check_restore_block_devices(root, argv, inputs):
    destination_dev = Path(argv[0]).stat().st_dev
    backup_parent = "/dev/shm" if Path("/dev/shm").stat().st_dev != destination_dev else "/tmp"
    with tempfile.TemporaryDirectory(prefix="phw-restore-backup-", dir=backup_parent) as directory:
        backup = Path(directory)
        migrated = list(argv)
        for flag, path in inputs.items():
            copied = backup / path.name
            if path.is_dir():
                shutil.copytree(path, copied)
            else:
                shutil.copyfile(path, copied)
            migrated[migrated.index(flag) + 1] = str(copied)
        args = volume_restore_evidence.parse_args([*migrated, "--require-separate-backup-devices"])
        backup_dev = backup.stat().st_dev
        require(destination_dev != backup_dev, "fixture backup must be on a different filesystem")
        sysfs = root / "restore-sysfs"
        disk_a, disk_b = (os.makedev(240, minor) for minor in (1, 2))
        destination = block_node(sysfs, "pci/diskA", disk_a, disk=True)
        other = block_node(sysfs, "pci/diskB", disk_b, disk=True)
        block_node(sysfs, "pci/diskA/partition1", destination_dev, partition=True)
        backup_node = block_node(sysfs, "virtual/block/mdBackup", backup_dev, slaves=(other,))
        alias = block_node(sysfs, "pci/diskA/partition2", os.makedev(240, 3), partition=True)
        slave_dir = backup_node / "slaves"

        def verify():
            report = volume_restore_evidence.verify_volume(args)
            require(report["verified"] and report["backup_filesystem_separation"] == "verified" and
                    report["backup_block_device_separation"] == "verified",
                    "combined verification must attest matching bytes on disjoint backing disks")

        def require_refusal(reason):
            try:
                verify()
            except restore_block_devices.BackupDeviceReview as error:
                require(str(error) == reason, "unexpected backing device refusal")
            else:
                raise RuntimeError("combined verification accepted uncertain backing disks")

        topology = restore_block_devices.block_topology
        with mock.patch.object(restore_block_devices, "block_topology", side_effect=lambda dev: topology(dev, sysfs)):
            verify()
            (slave_dir / alias.name).symlink_to(alias)
            require_refusal("Backup and destination share a backing block device")
            (slave_dir / alias.name).unlink()

            (slave_dir / other.name).unlink()
            require_refusal("Backup or destination block backing is unavailable")
            (slave_dir / other.name).symlink_to(other)

            original_entries = volume_restore_evidence.manifest_entries

            def change_backing_during_comparison(tree):
                (slave_dir / destination.name).symlink_to(destination)
                return original_entries(tree)

            with mock.patch.object(volume_restore_evidence, "manifest_entries", side_effect=change_backing_during_comparison):
                require_refusal("Backup or destination block topology changed during verification")
            (slave_dir / destination.name).unlink()
            verify()
    print("PHANTOWD_VOLUME_BACKUP_BLOCK_DEVICES separate=verified shared_partition=refused unknown=refused changed=refused")


def rehearse_shared_volume(root, source, source_pin, archive, archive_pin, lun_backup, lun_pin):
    volume = root / "shared-volume"
    volume.mkdir()
    share = volume / "share"
    restore(archive, share)
    luns = volume / "luns"
    luns.mkdir()
    backups = root / "raw-volume-backups"
    backups.mkdir()
    restored_lun = luns / "checkpoint.raw"
    copy_lun(lun_backup, backups / restored_lun.name)
    copy_lun(backups / restored_lun.name, restored_lun, preallocate=True)
    lun_manifest = root / "volume-lun-manifest.json"
    lun_manifest.write_text(json.dumps({
        "format": lun_restore_evidence.LUN_SET_MANIFEST,
        "luns": [{"file": restored_lun.name, "capacity_bytes": LUN_CAPACITY,
                  "sha256": lun_pin, "ext4_uuid": LUN_FS_UUID}],
    }), encoding="utf-8")
    lun_manifest_pin = digest(lun_manifest)
    argv = [
        str(volume), "--share-directory", share.name, "--share-manifest", str(source),
        "--share-manifest-sha256", source_pin, "--share-backup-archive", str(archive),
        "--share-backup-sha256", archive_pin, "--lun-directory", luns.name,
        "--lun-manifest", str(lun_manifest), "--lun-manifest-sha256", lun_manifest_pin,
        "--raw-lun-backup-directory", str(backups),
    ]
    api = os.environ.get("PHANTOWD_RC0_ALLOCATION_API")
    if api:
        argv.extend(("--rc0-api", api))
    command = [sys.executable, "-B", str(SUPPORT / "volume_restore_evidence.py"), *argv]
    verified = subprocess.run(command, capture_output=True, timeout=30)
    require(verified.returncode == 0, "the shared volume must verify both restored payloads")
    report = json.loads(verified.stdout)
    require(report["verified"] and report["share"]["verified"] and report["lun_set"]["verified"] and
            report["share"]["source_manifest_sha256"] == source_pin and
            report["share"]["backup_archive_sha256"] == archive_pin and
            report["lun_set"]["manifest_sha256"] == lun_manifest_pin and
            report["lun_set"]["luns_verified"] == report["lun_set"]["backup_luns_verified"] ==
            report["lun_set"]["ext4_filesystems_checked"] == 1 and
            os.fsencode(root) not in verified.stdout and os.fsencode(restored_lun.name) not in verified.stdout,
            "combined evidence must agree with the independent pins and omit private paths")
    require(report["lun_set"]["allocation_check"] == ("rc0-ext4-extents" if api else "seek-hole") and
            (not api or report["lun_set"]["allocation_verifier_sha256"] == digest(Path(api))) and
            ext_tool("debugfs", "-R", "cat /checkpoint", restored_lun) == LUN_CONTENT,
            "the restored LUN must retain its allocation evidence and application data")

    uuid_options = ("--destination-filesystem-uuid", LUN_FS_UUID)
    unavailable = subprocess.run([*command, *uuid_options], capture_output=True, timeout=30)
    require(unavailable.returncode == (1 if api else 2) and not unavailable.stdout,
            "a destination UUID needs a native verifier and an ext-family mount root")
    if api:
        args = volume_restore_evidence.parse_args([*argv, *uuid_options])
        refuse = volume_restore_evidence.DestinationIdentityReview
        with mock.patch.object(volume_restore_evidence, "check_destination_uuid",
                               side_effect=[None, refuse("destination changed")]) as check:
            try:
                volume_restore_evidence.verify_volume(args)
            except refuse as error:
                require(str(error) == "destination changed" and len(check.call_args_list) == 2 and
                        check.call_args_list[0] == check.call_args_list[1],
                        "a final UUID refusal must use the original destination and native verifier")
            else:
                raise RuntimeError("restore verification ignored the final destination UUID check")

    final_argv = [*argv, *uuid_options]
    allocation = nullcontext()
    if not api:
        # Isolate verifier ordering in the default host suite.
        final_argv.extend(("--rc0-api", sys.executable))
        allocation = mock.patch.object(lun_restore_evidence, "check_rc0_allocation", return_value=None)
    final_args = volume_restore_evidence.parse_args(final_argv)
    candidate = root / "final-uuid-lun-copy"
    copy_lun(restored_lun, candidate, preallocate=True)
    original_inode = restored_lun.stat().st_ino
    uuid_checks = 0

    def recheck_uuid(*_):
        nonlocal uuid_checks
        uuid_checks += 1
        if uuid_checks == 2:
            candidate.replace(restored_lun)

    with allocation, mock.patch.object(volume_restore_evidence, "check_destination_uuid", side_effect=recheck_uuid):
        try:
            volume_restore_evidence.verify_volume(final_args)
        except lun_restore_evidence.LUNSetFailure as error:
            require(error.role == "restore" and error.reason == "changed" and error.entry == 1,
                    "the final destination check must keep the original restored LUN pinned")
        else:
            raise RuntimeError("restore verification accepted a LUN changed during the final UUID check")
    require(uuid_checks == 2 and restored_lun.stat().st_ino != original_inode and
            digest(restored_lun) == lun_pin, "the final UUID test must replace the inode with identical bytes")
    print("PHANTOWD_SHARED_VOLUME_FINAL_UUID retained_lun=verified changed_inode=refused")

    for role, directory in (("backup", backups), ("restore", luns)):
        unexpected = directory / ".previous-restore.raw"
        unexpected.write_bytes(b"retained from another restore")
        refused = subprocess.run(command, capture_output=True, timeout=30)
        require(refused.returncode == 2 and json.loads(refused.stdout) == {
            "format": volume_restore_evidence.FORMAT, "verified": False,
            "input": role, "reason": "unexpected-entry",
        } and unexpected.read_bytes() == b"retained from another restore",
                "combined verification must refuse an unlisted entry without changing it")
        unexpected.unlink()
    same_filesystem = subprocess.run([*command, "--require-separate-backup-filesystems"],
                                    capture_output=True, timeout=30)
    require(same_filesystem.returncode == 1 and not same_filesystem.stdout,
            "same-filesystem backups must not produce evidence of filesystem separation")
    check_restore_block_devices(root, argv, {
        "--share-manifest": source, "--share-backup-archive": archive,
        "--lun-manifest": lun_manifest, "--raw-lun-backup-directory": backups,
    })

    document = share / "data/document"
    permissions = stat.S_IMODE(document.stat().st_mode)
    document.chmod(permissions ^ stat.S_IWUSR)
    mismatched = subprocess.run(command, capture_output=True, timeout=30)
    require(mismatched.returncode == 2 and
            json.loads(mismatched.stdout)["share"]["differences"]["permissions"] == 2,
            "a metadata change on the restored share must fail the combined verification")
    document.chmod(permissions)

    raw_backup = backups / restored_lun.name
    with raw_backup.open("r+b") as file:
        original_byte = file.read(1)
        file.seek(0)
        file.write(bytes((original_byte[0] ^ 1,)))
    refused = subprocess.run(command, capture_output=True, timeout=30)
    require(refused.returncode == 2 and json.loads(refused.stdout) == {
        "format": volume_restore_evidence.FORMAT, "verified": False,
        "input": "backup", "reason": "digest", "lun": 1,
    }, "a damaged raw backup must fail even when the restored files match")
    with raw_backup.open("r+b") as file:
        file.write(original_byte)

    args = volume_restore_evidence.parse_args(argv)
    original_mount_id = lun_restore_evidence.mount_id
    with mock.patch.object(lun_restore_evidence, "mount_id", side_effect=lambda fd: original_mount_id(fd) + 1):
        try:
            volume_restore_evidence.verify_volume(args)
        except lun_restore_evidence.LUNSetFailure as error:
            require(error.role == "restore" and error.reason == "mount-crossing",
                    "a valid LUN on a different mount must be refused")
        else:
            raise RuntimeError("the combined check accepted a LUN on another mount")
    observed_mount = share_restore_evidence.mount_id
    with mock.patch.object(share_restore_evidence, "mount_id", side_effect=lambda fd: observed_mount(fd) + 1):
        try:
            volume_restore_evidence.verify_volume(args)
        except RuntimeError as error:
            require(str(error) == "share root is on a different mount",
                    "a valid share on a different mount must be refused")
        else:
            raise RuntimeError("the combined check accepted a share on another mount")

    replacement = root / "late-lun-copy"
    copy_lun(restored_lun, replacement, preallocate=True)
    original_inode = restored_lun.stat().st_ino
    original_entries = volume_restore_evidence.manifest_entries

    def replace_lun_during_share_verification(tree):
        replacement.replace(restored_lun)
        return original_entries(tree)

    with mock.patch.object(volume_restore_evidence, "manifest_entries",
                           side_effect=replace_lun_during_share_verification):
        try:
            volume_restore_evidence.verify_volume(args)
        except lun_restore_evidence.LUNSetFailure as error:
            require(error.role == "restore" and error.reason == "changed",
                    "late LUN replacement must identify the changed restored object")
        else:
            raise RuntimeError("the combined check accepted a late LUN replacement")
    require(restored_lun.stat().st_ino != original_inode and digest(restored_lun) == lun_pin and
            digest(archive) == archive_pin and digest(raw_backup) == lun_pin,
            "the replacement must have identical bytes and the backups must stay intact")

    late_entry = luns / "late-file"

    def add_unlisted_lun_during_share_verification(tree):
        late_entry.touch()
        return original_entries(tree)

    with mock.patch.object(volume_restore_evidence, "manifest_entries",
                           side_effect=add_unlisted_lun_during_share_verification):
        try:
            volume_restore_evidence.verify_volume(args)
        except lun_restore_evidence.LUNSetFailure as error:
            require(error.role == "restore" and error.reason == "unexpected-entry",
                    "the retained roster must identify a late extra entry")
        else:
            raise RuntimeError("the combined check accepted a late extra entry")
    late_entry.unlink()

    def change_share_during_comparison(tree):
        document.chmod(permissions ^ stat.S_IWUSR)
        return original_entries(tree)

    with mock.patch.object(volume_restore_evidence, "manifest_entries", side_effect=change_share_during_comparison):
        try:
            volume_restore_evidence.verify_volume(args)
        except RuntimeError as error:
            require("entry changed during collection" in str(error),
                    "the share tree must still match its captured metadata at the end of the check")
        else:
            raise RuntimeError("the combined check accepted a late change to a share file")
    print("PHANTOWD_SHARED_VOLUME_RESTORE share=verified lun=verified mount=verified "
          "metadata_change=refused raw_backup_change=refused wrong_mount=refused "
          "late_replacement=refused late_share_change=refused extra_entries=refused "
          "late_extra_entry=refused same_backup_filesystem=refused")

    rehearse_shared_volume_remap(root, volume, source, archive, argv)


def rehearse_shared_volume_remap(root, volume, source, archive, argv):
    share = volume / "remapped-share"
    restore(archive, share)
    legacy, roster, mapping = make_identity_remap_fixture(root / "volume-identity-inputs", source, share)
    argv = list(argv)
    for flag, value in (("--share-directory", share.name), ("--share-manifest", legacy),
                        ("--share-manifest-sha256", digest(legacy))):
        argv[argv.index(flag) + 1] = str(value)
    options = ["--identity-roster", str(roster), "--roster-sha256", digest(roster),
               "--identity-map", str(mapping), "--identity-map-sha256", digest(mapping)]
    command = [sys.executable, "-B", str(SUPPORT / "volume_restore_evidence.py"), *argv]

    exact = subprocess.run(command, capture_output=True, timeout=30)
    require(exact.returncode == 2 and json.loads(exact.stdout)["lun_set"]["verified"],
            "exact comparison must reject different IDs even when the LUN is correct")
    remapped = subprocess.run([*command, *options], capture_output=True, timeout=30)
    captured = manifest_command(share)
    report = json.loads(remapped.stdout) if remapped.returncode == 0 else {}
    require(report.get("verified") and report["lun_set"]["verified"] and
            report["share"]["source_manifest_sha256"] == digest(legacy) and
            report["share"]["identity_roster_sha256"] == digest(roster) and
            report["share"]["identity_mapping_sha256"] == digest(mapping) and
            captured.returncode == 0 and report["share"]["restored_manifest_sha256"] ==
            hashlib.sha256(captured.stdout).hexdigest() and os.fsencode(root) not in remapped.stdout,
            "a correct remap must verify together with the original LUN and bind every identity input")

    for invalid, exit_code in ((options[:-2], 2), ([*options[:-1], "0" * 64], 1)):
        refused = subprocess.run([*command, *invalid], capture_output=True, timeout=30)
        require(refused.returncode == exit_code and not refused.stdout and os.fsencode(root) not in refused.stderr,
                "incomplete or unpinned identity inputs must refuse without a report")

    args = volume_restore_evidence.parse_args([*argv, *options])
    require_restore_inputs_retained(volume_restore_evidence, (roster, mapping),
                                   lambda: volume_restore_evidence.verify_volume(args),
                                   collector="manifest_entries")
    _, extra_uid = json.loads(mapping.read_bytes())["uids"][0]
    os.setxattr(share / "data", DEFAULT_ACL, acl(NAMED_UID, NAMED_GID, extra_uid=extra_uid))
    mismatched = subprocess.run([*command, *options], capture_output=True, timeout=30)
    mismatch = json.loads(mismatched.stdout) if mismatched.returncode == 2 else {}
    require(mismatch.get("lun_set", {}).get("verified") and mismatch["share"]["differences"] == {"posix_acl": 1},
            "a permission swap must refuse the combined restore even with the correct LUN")
    print("PHANTOWD_SHARED_VOLUME_REMAP owners=verified access_and_default_acl=verified lun=verified "
          "missing_options=refused wrong_pin=refused late_identity_replacement=refused permissions_swap=detected")


def rehearse_lun_restore(root, share_source, share_pin, share_archive, archive_pin):
    filesystem = root / "lun-data"
    filesystem.mkdir(mode=0o700)
    (filesystem / "checkpoint").write_bytes(LUN_CONTENT)
    source = root / "lun-source.raw"
    backup = root / "lun-backup.raw"
    restored = root / "lun-restored.raw"
    with source.open("xb") as image:
        os.posix_fallocate(image.fileno(), 0, LUN_CAPACITY)
    ext_tool("mke2fs", "-q", "-t", "ext4", "-b", "4096", "-m", "0", "-U", LUN_FS_UUID,
             "-E", "nodiscard,lazy_itable_init=0,lazy_journal_init=0", "-d", filesystem, source)
    expected_sha256 = digest(source)
    copy_lun(source, backup)
    require(backup.stat().st_size == LUN_CAPACITY and digest(backup) == expected_sha256,
            "the separate LUN backup must contain the exact logical bytes")
    rehearse_shared_volume(root, share_source, share_pin, share_archive, archive_pin, backup, expected_sha256)
    copy_lun(backup, restored, preallocate=True)
    require(check_lun_image(restored, expected_sha256) is None,
            "the restored LUN must match capacity, bytes and continuous allocation")
    verified = lun_command(restored, expected_sha256)
    require(verified.returncode == 0 and json.loads(verified.stdout) == {
        "format": "phantowd-lun-restore-check-v1", "verified": True,
        "capacity_bytes": LUN_CAPACITY, "sha256": expected_sha256, "filesystem_reports_holes": False,
    }, "the host command must record complete read-only LUN evidence")
    ext_tool("e2fsck", "-f", "-n", restored)
    require(ext_tool("blkid", "-p", "-s", "UUID", "-o", "value", restored).strip() == LUN_FS_UUID.encode(),
            "the restored filesystem must retain its UUID")
    require(ext_tool("debugfs", "-R", "cat /checkpoint", restored) == LUN_CONTENT,
            "the restored application checkpoint must be readable")
    rehearse_lun_filesystem_check(root, restored, expected_sha256)
    rehearse_lun_set(root, restored, expected_sha256)
    rehearse_lun_restore_space(root)

    sparse = root / "lun-sparse.raw"
    subprocess.run(["cp", "--reflink=never", "--sparse=always", restored, sparse], check=True, timeout=20)
    require(check_lun_image(sparse, expected_sha256) == "allocation",
            "the comparison must distinguish a sparse copy with identical logical bytes")
    with mock.patch.object(os, "lseek", side_effect=OSError(errno.EINVAL, "synthetic unsupported seek")):
        require(check_lun_image(restored, expected_sha256) == "allocation-unavailable",
                "missing hole evidence must refuse verification")

    alias = root / "lun-path-alias"
    alias.symlink_to(restored)
    fifo = root / "lun-fifo"
    os.mkfifo(fifo)
    for rejected in (alias, fifo):
        refusal = lun_command(rejected, expected_sha256)
        require(refusal.returncode == 1 and json.loads(refusal.stdout) == {
            "format": "phantowd-lun-restore-check-v1", "verified": False, "reason": "input-type",
        }, "the host command must refuse symlinks and special files without a read")

    verify_lun_concurrent_change(root, restored, expected_sha256)
    with restored.open("r+b") as image:
        first_byte = image.read(1)
        image.seek(0)
        image.write(bytes((first_byte[0] ^ 1,)))
    require(check_lun_image(restored, expected_sha256) == "digest",
            "the comparison must distinguish changed bytes at the same capacity")
    with restored.open("r+b") as image:
        image.truncate(LUN_CAPACITY - 4096)
    require(check_lun_image(restored, expected_sha256) == "capacity",
            "the comparison must distinguish an interrupted restore")
    require(digest(source) == expected_sha256 and digest(backup) == expected_sha256,
            "restore and fault controls must preserve the source and backup")


def rehearse_rc0_extent_check(root, api):
    preallocated = root / "preallocated-unwritten.raw"
    sparse = root / "equivalent-sparse.raw"
    zeros = hashlib.sha256(bytes(LUN_CAPACITY)).hexdigest()
    with preallocated.open("xb") as file:
        os.posix_fallocate(file.fileno(), 0, LUN_CAPACITY)
    with sparse.open("xb") as file:
        file.truncate(LUN_CAPACITY)
    before = preallocated.stat()
    result = lun_command(preallocated, zeros, "--rc0-api", api)
    require(result.returncode == 0 and json.loads(result.stdout) == {
        "format": "phantowd-lun-restore-check-v1", "verified": True,
        "capacity_bytes": LUN_CAPACITY, "sha256": zeros,
        "allocation_check": "rc0-ext4-extents", "allocation_verifier_sha256": digest(Path(api)),
    }, "the RC0 predicate must accept allocated unwritten ext4 blocks")
    result = lun_command(sparse, zeros, "--rc0-api", api)
    require(result.returncode == 1 and json.loads(result.stdout)["reason"] == "allocation",
            "the RC0 predicate must refuse identical bytes with allocation gaps")
    result = lun_command(preallocated, zeros, "--rc0-api", shutil.which("true"))
    require(result.returncode == 1 and json.loads(result.stdout)["reason"] == "allocation-unavailable",
            "an executable that only exits successfully must not approve the allocation")
    after = preallocated.stat()
    require(before.st_ctime_ns == after.st_ctime_ns and digest(preallocated) == zeros,
            "the offline observation must preserve allocation metadata and bytes")
    print("PHANTOWD_LUN_RC0_EXTENTS preallocated=verified sparse=refused wrong_helper=refused")


def main():
    alternate_gid = next((gid for gid in os.getgroups() if gid != os.getgid()), None)
    with tempfile.TemporaryDirectory(prefix="phantowd-restore-") as directory:
        root = Path(directory)
        source = root / "source"
        archive = root / "backup.tar"
        restored = root / "restored"
        outside = root / "outside"
        outside.mkdir(mode=0o700)
        sentinel = outside / "sentinel"
        sentinel.write_bytes(b"outside the share\n")
        make_share(source, alternate_gid)
        expected = manifest(source)
        require("link-outside-share/sentinel" not in expected and
                {"data", "data/alias", "data/content", "data/document", "data/sparse",
                 "data/relative-link", "dangling-link", "link-outside-share"}.issubset(expected),
                "the manifest must record links without traversing them")
        require(ACCESS_ACL in dict(expected["data/document"].attributes) and
                DEFAULT_ACL in dict(expected["data"].attributes) and
                USER_ATTRIBUTE in dict(expected["data/content"].attributes),
                "the source fixture must have actual ACL and xattr metadata")
        tar("--create", "--format=pax", "--acls", "--xattrs", "--sparse",
            "--numeric-owner", "--file", archive, "--directory", source, ".")
        archive_hash = digest(archive)
        restore(archive, restored)
        require(manifest(restored) == expected, "the freshly restored tree differs from the source")
        source_report = manifest_command(source)
        restored_report = manifest_command(restored)
        require(source_report.returncode == 0 and restored_report.returncode == 0 and
                source_report.stdout == restored_report.stdout and
                b"phantowd-share-restore-manifest-v2" in source_report.stdout and
                expected["data/relative-link"].hardlink_anchor == "data/relative-link" and
                expected["data/relative-link-alias"].hardlink_anchor == "data/relative-link",
                "the offline command must produce identical manifests for an exact restore")
        matched = compare_reports(root, source_report.stdout, restored_report.stdout, 0)
        require(not matched["differences"] and all(matched[name] == 0 for name in
                ("added_entries", "missing_entries", "changed_entries")), "exact restore reported a mismatch")
        pinned_source = root / "pinned-source.json"
        pinned_source.write_bytes(source_report.stdout)
        source_pin = hashlib.sha256(source_report.stdout).hexdigest()
        verified = verify_restored_report(pinned_source, restored, source_pin, 0)
        require(verified["restored_manifest_sha256"] == hashlib.sha256(restored_report.stdout).hexdigest() and
                not verified["differences"], "fresh verification differs from the independently captured restore")
        verify_restored_report(pinned_source, restored, "0" * 64, 1)
        require_restore_inputs_retained(
            share_restore_evidence, (pinned_source,),
            lambda: share_restore_evidence.verify_restored_tree(pinned_source, restored, source_pin),
        )
        check_pinned_backup(root, pinned_source, restored, source_pin, archive, archive_hash)
        check_restore_space_budget(pinned_source, source_pin, expected)
        check_share_identity_review(root, pinned_source, expected)
        check_remapped_share_restore(root, archive, pinned_source)
        with mock.patch.object(share_restore_evidence, "manifest", side_effect=AssertionError("unexpected tree walk")):
            pinned_source.write_bytes(source_report.stdout + b"\n")
            try:
                share_restore_evidence.verify_restored_tree(pinned_source, restored, source_pin)
            except ValueError:
                pass
            else:
                raise RuntimeError("tree verification accepted a modified source manifest")
            pinned_source.write_bytes(source_report.stdout)
        check_invalid_saved_manifests(root, source_report.stdout)
        require_closed_hardlink_groups(source, outside)
        require_closed_hardlink_groups(restored, outside)
        root_alias = root / "root-alias"
        root_alias.symlink_to(source, target_is_directory=True)
        refused = manifest_command(root_alias)
        require(refused.returncode == 1 and not refused.stdout,
                "the offline command must refuse a symbolic-link root")
        refused = manifest_command(str(root_alias) + "/")
        require(refused.returncode == 1 and not refused.stdout,
                "trailing slashes must not make a symbolic-link root admissible")
        refused = manifest_command("")
        require(refused.returncode == 1 and not refused.stdout,
                "an empty root must not fall back to a host path")
        special = restored / "fixture-fifo"
        os.mkfifo(special)
        refused = manifest_command(restored)
        require(refused.returncode == 1 and not refused.stdout,
                "the offline command must refuse a special file without a partial manifest")
        special.unlink()
        for tree in (source, restored):
            sparse = (tree / "data/sparse").stat()
            require(sparse.st_blocks * 512 < sparse.st_size // 2, "expected a retained sparse file")
        verify_faults(restored, expected, alternate_gid)
        os.removexattr(restored / "data", DEFAULT_ACL)
        changed = manifest_command(restored)
        require(changed.returncode == 0, "could not capture the deliberately changed restore")
        mismatched = compare_reports(root, source_report.stdout, changed.stdout, 2)
        verified = verify_restored_report(pinned_source, restored, source_pin, 2)
        require(verified["restored_manifest_sha256"] == hashlib.sha256(changed.stdout).hexdigest() and
                verified["differences"] == mismatched["differences"],
                "fresh verification changed the mismatch accounting")
        reasons = {"permissions", "content", "hardlink_group", "sparse_holes", "symlink_target", "posix_acl"}
        if alternate_gid is not None:
            reasons.add("ownership")
        require(reasons.issubset(mismatched["differences"]) and mismatched["added_entries"] == mismatched["missing_entries"] == 1,
                f"missing restore mismatch categories: {mismatched}")

        without_attributes = root / "without-attributes"
        restore(archive, without_attributes, preserve_attributes=False)
        incomplete = manifest(without_attributes)
        for path, name in (("data", DEFAULT_ACL), ("data/document", ACCESS_ACL),
                           ("data/content", USER_ATTRIBUTE)):
            require(name not in dict(incomplete[path].attributes) and
                    incomplete[path].attributes != expected[path].attributes,
                    f"restore without metadata support must lose {name}")
        attrs_missing = manifest_command(without_attributes)
        require(attrs_missing.returncode == 0, "could not capture the restore without attributes")
        report = compare_reports(root, source_report.stdout, attrs_missing.stdout, 2)
        require(report["differences"].get("posix_acl") == 3 and report["differences"].get("extended_attributes") == 1,
                "ACL and application attribute losses must remain independently visible")
        require(manifest(source) == expected and digest(archive) == archive_hash and
                sentinel.read_bytes() == b"outside the share\n",
                "the source, archive and external sentinel must stay intact")
        require_collection_refuses_changes(root)
        require_collection_rechecks_earlier_directories(root)
        require_collection_reads_each_regular_inode_once(root)
        require_collection_does_not_follow_file_growth(root)
        rehearse_lun_restore(root, pinned_source, source_pin, archive, archive_hash)
        if api := os.environ.get("PHANTOWD_RC0_ALLOCATION_API"):
            rehearse_rc0_extent_check(root, api)
    print("PHANTOWD_SHARE_RESTORE_COMPARISON exact=verified invalid=refused metadata_and_data=reported paths=withheld")
    print("PHANTOWD_SHARE_RESTORE_DIRECT source_pin=verified fresh_tree=verified altered_source=refused metadata_and_data=reported")
    print("PHANTOWD_SHARE_RESTORE_SPACE source_pin=verified hardlinks=deduplicated sparse_blocks=verified overflow=refused paths=withheld")
    print("PHANTOWD_MIGRATION_RESTORE_REHEARSAL pass=true "
          f"distinct_group_exercised={str(alternate_gid is not None).lower()}")
    print("PHANTOWD_LUN_RESTORE_REHEARSAL pass=true ext4=verified capacity=verified allocation=verified "
          "sparse_copy=refused changed_bytes=refused truncated_copy=refused")
    print("PHANTOWD_LUN_EXT4_RESTORE read_only=verified identity=verified "
          "inconsistent=refused external_journal=refused recovery_required=refused missing_tool=refused")
    print("PHANTOWD_LUN_SET_RESTORE distinct=verified pin=verified alias=refused late_replacement=refused "
          "late_manifest_replacement=refused directory_alias=refused")


if __name__ == "__main__":
    main()
