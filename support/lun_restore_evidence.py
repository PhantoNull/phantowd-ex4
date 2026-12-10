#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

"""Verify a quiesced file-backed LUN restore on a Linux host."""

import argparse
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import sys
from uuid import UUID

from share_restore_evidence import EXT_BLOCK_BYTES, MAX_UINT64
from share_restore_evidence import hash_exact_file as hash_exact_image
from share_restore_evidence import mount_id, opened, retained_input_file, stable_metadata, unique_object


EXT4_UUID = re.compile(r"[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}")
SHA256 = re.compile(r"[0-9a-f]{64}")
MAX_LUN_FILES = 64  # RC0's maximum number of backing objects.
MAX_MANIFEST_BYTES = 64 << 10
LUN_SET_MANIFEST = "phantowd-lun-restore-manifest-v1"


@dataclass(frozen=True)
class ExpectedLUN:
    name: str
    capacity: int
    sha256: str
    ext4_uuid: str | None


@dataclass(frozen=True)
class AllocationVerifier:
    descriptor: int
    sha256: str


class AllocationVerifierUnavailable(RuntimeError):
    pass


class LUNSetFailure(Exception):
    def __init__(self, role, reason, entry=None):
        super().__init__(reason)
        self.role = role
        self.reason = reason
        self.entry = entry


@contextmanager
def retained_allocation_verifier(api):
    if api is None:
        yield None
        return
    path = shutil.which(os.fspath(api))
    if path is None:
        raise AllocationVerifierUnavailable
    with ExitStack() as held:
        try:
            pin, size, recheck = held.enter_context(
                retained_input_file(os.path.realpath(path), "RC0 allocation verifier"))
            binary = held.enter_context(opened(f"/proc/self/fd/{pin}", os.O_RDONLY))
            checksum = hash_exact_image(binary, size)
            if checksum is None:
                raise ValueError("could not hash the allocation verifier")
            recheck()
        except (OSError, ValueError, RuntimeError) as error:
            raise AllocationVerifierUnavailable from error
        yield AllocationVerifier(binary, checksum)
        try:
            held.close()
        except (OSError, ValueError, RuntimeError) as error:
            raise AllocationVerifierUnavailable from error


def check_rc0_allocation(descriptor, verifier):
    try:
        result = subprocess.run(
            [f"/proc/self/fd/{verifier.descriptor}", "--verify-lun-allocation"], stdin=descriptor,
            pass_fds=(verifier.descriptor,),
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=15,
        )
    except (OSError, subprocess.TimeoutExpired):
        return "allocation-unavailable"
    if result.returncode == 0 and result.stdout == b"PHANTOWD_RC0_LUN_EXTENTS_VERIFIED\n":
        return None
    return "allocation" if result.returncode == 1 else "allocation-unavailable"


def check_ext4_restore(descriptor, expected_uuid):
    # The ext-family primary superblock starts at byte 1024. Refuse a journal
    # on another device or pending replay before invoking the checker.
    superblock = os.pread(descriptor, 1024, 1024)
    if len(superblock) != 1024 or superblock[0x38:0x3a] != b"\x53\xef":
        return "filesystem-type"
    if str(UUID(bytes=superblock[0x68:0x78])) != expected_uuid:
        return "filesystem-uuid"
    compat = int.from_bytes(superblock[0x5c:0x60], "little")
    incompat = int.from_bytes(superblock[0x60:0x64], "little")
    ro_compat = int.from_bytes(superblock[0x64:0x68], "little")
    if (incompat & 0x8 or any(superblock[0xd0:0xe0]) or any(superblock[0xe4:0xe8])
            or (compat & 0x4 and not any(superblock[0xe0:0xe4]))):
        return "filesystem-external-journal"
    if (superblock[0x3a:0x3c] != b"\x01\0" or incompat & 0x4
            or ro_compat & 0x10000 or any(superblock[0xe8:0xec])):
        return "filesystem-recovery-required"

    fd_path = f"/proc/self/fd/{descriptor}"
    try:
        probe = subprocess.run(["blkid", "-p", "-D", "-s", "TYPE", "-o", "value", "--", fd_path],
                               pass_fds=(descriptor,), stdout=subprocess.PIPE,
                               stderr=subprocess.DEVNULL, timeout=15)
        if probe.returncode == 0 and probe.stdout != b"ext4\n":
            return "filesystem-type"
        if probe.returncode in (2, 8):
            return "filesystem-type"
        if probe.returncode != 0:
            return "filesystem-check-unavailable"

        # If damaged metadata refers to an external journal during fsck,
        # resolution ends at this impossible child of the regular file.
        checked = subprocess.run(["e2fsck", "-f", "-n", "-j", f"{fd_path}/external-journal", "--", fd_path],
                                 pass_fds=(descriptor,), stdin=subprocess.DEVNULL,
                                 stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except (OSError, subprocess.TimeoutExpired):
        return "filesystem-check-unavailable"
    if checked.returncode > 0 and checked.returncode & 4:
        return "filesystem-inconsistent"
    return None if checked.returncode == 0 else "filesystem-check-unavailable"


def validate_expectations(capacity, expected_sha256, ext4_uuid):
    if type(capacity) is not int or not 0 < capacity < (1 << 63) or (
            not isinstance(expected_sha256, str) or not SHA256.fullmatch(expected_sha256)):
        raise ValueError("a positive capacity and a lowercase SHA-256 are required")
    if ext4_uuid is not None and (not isinstance(ext4_uuid, str) or
                                  not EXT4_UUID.fullmatch(ext4_uuid) or UUID(ext4_uuid).int == 0):
        raise ValueError("the source ext4 UUID must be nonzero and in lowercase canonical form")


def verify_descriptor(descriptor, capacity, expected_sha256, require_allocation, verifier, ext4_uuid):
    observed = hash_exact_image(descriptor, capacity)
    if observed is None:
        return "capacity"
    if observed != expected_sha256:
        return "digest"
    if verifier is not None:
        failure = check_rc0_allocation(descriptor, verifier)
        if failure is not None:
            return failure
    elif require_allocation:
        try:
            if os.lseek(descriptor, 0, os.SEEK_HOLE) != capacity:
                return "allocation"
        except OSError:
            return "allocation-unavailable"
    if ext4_uuid is not None:
        return check_ext4_restore(descriptor, ext4_uuid)
    return None


def verify_image(path, capacity, expected_sha256, *, require_allocation=True,
                 rc0_api=None, ext4_uuid=None):
    """Check regular-file bytes and, by default, full LUN allocation."""
    failure, _ = inspect_image(path, capacity, expected_sha256, require_allocation, rc0_api, ext4_uuid)
    return failure


def inspect_image(path, capacity, expected_sha256, require_allocation, rc0_api, ext4_uuid):
    validate_expectations(capacity, expected_sha256, ext4_uuid)
    try:
        with retained_allocation_verifier(rc0_api) as verifier:
            failure = check_image_file(path, capacity, expected_sha256, require_allocation, verifier, ext4_uuid)
            return failure, verifier.sha256 if verifier is not None else None
    except AllocationVerifierUnavailable:
        return "allocation-unavailable", None


def check_image_file(path, capacity, expected_sha256, require_allocation, verifier, ext4_uuid):
    try:
        with opened(path, os.O_PATH | os.O_NOFOLLOW) as pinned:
            original = os.fstat(pinned)
            if not stat.S_ISREG(original.st_mode):
                return "input-type"
            if original.st_size != capacity:
                return "capacity"
            expected_metadata = stable_metadata(original)
            # Reopen the pinned object only after rejecting special files.
            with opened(f"/proc/self/fd/{pinned}", os.O_RDONLY) as descriptor:
                failure = verify_descriptor(descriptor, capacity, expected_sha256, require_allocation, verifier, ext4_uuid)
                if stable_metadata(os.fstat(descriptor)) != expected_metadata:
                    return "changed"
            if stable_metadata(os.stat(path, follow_symlinks=False)) != expected_metadata:
                return "changed"
            return failure
    except OSError:
        return "unavailable"


@contextmanager
def verified_lun_set_manifest(path, expected_sha256, *, excluded_device=None, check_device=None):
    if not SHA256.fullmatch(expected_sha256):
        raise ValueError("LUN set requires an independent lowercase SHA-256")
    with retained_input_file(path, "LUN set manifest", max_bytes=MAX_MANIFEST_BYTES,
                             excluded_device=excluded_device, check_device=check_device) as (pinned, size, recheck):
        with open(f"/proc/self/fd/{pinned}", "rb") as file:
            payload = file.read(size + 1)
        if len(payload) != size or hashlib.sha256(payload).hexdigest() != expected_sha256:
            raise ValueError("manifest differs from its pin")
        recheck()
        yield parse_lun_set(payload)


def parse_lun_set(payload):
    document = json.loads(payload.decode("utf-8"), object_pairs_hook=unique_object)
    if (not isinstance(document, dict) or set(document) != {"format", "luns"} or
            document["format"] != LUN_SET_MANIFEST or not isinstance(document["luns"], list) or
            not 1 <= len(document["luns"]) <= MAX_LUN_FILES):
        raise ValueError("invalid LUN set manifest")
    seen = set()
    expected = []
    required = {"file", "capacity_bytes", "sha256"}
    for row in document["luns"]:
        if not isinstance(row, dict) or not required <= row.keys() <= required | {"ext4_uuid"}:
            raise ValueError("invalid LUN set entry")
        name = row["file"]
        if (not isinstance(name, str) or name in {"", ".", ".."} or "/" in name or "\0" in name or
                len(name.encode("utf-8")) > 255 or name in seen):
            raise ValueError("invalid or duplicate LUN filename")
        capacity, digest, uuid = row["capacity_bytes"], row["sha256"], row.get("ext4_uuid")
        if "ext4_uuid" in row and uuid is None:
            raise ValueError("invalid LUN filesystem UUID")
        validate_expectations(capacity, digest, uuid)
        seen.add(name)
        expected.append(ExpectedLUN(name, capacity, digest, uuid))
    return expected


@contextmanager
def retained_lun_set(directory, expected, role, required_mount=None, *,
                     exact_roster=False, excluded_device=None, check_device=None):
    directory = os.fsdecode(directory)
    if not directory:
        raise LUNSetFailure(role, "unavailable")
    directory = directory.rstrip("/") or "/"
    file_flags = os.O_PATH | os.O_NOFOLLOW
    root_flags = file_flags | os.O_DIRECTORY
    with ExitStack() as held:
        try:
            root = held.enter_context(opened(directory, root_flags))
            root_metadata, root_mount = stable_metadata(os.fstat(root)), mount_id(root)
            if required_mount is not None and root_mount != required_mount:
                raise LUNSetFailure(role, "mount-crossing")
            if root_metadata[0] == excluded_device:
                raise LUNSetFailure(role, "backup-on-destination")
            if check_device is not None:
                check_device(root_metadata[0])
            members, identities = [], set()
            for index, lun in enumerate(expected, 1):
                try:
                    pin = held.enter_context(opened(lun.name, file_flags, root))
                except FileNotFoundError:
                    raise LUNSetFailure(role, "missing", index) from None
                info = os.fstat(pin)
                if not stat.S_ISREG(info.st_mode):
                    raise LUNSetFailure(role, "input-type", index)
                if mount_id(pin) != root_mount:
                    raise LUNSetFailure(role, "mount-crossing", index)
                metadata = stable_metadata(info)
                identity = metadata[:2]
                if info.st_nlink != 1 or identity in identities:
                    raise LUNSetFailure(role, "aliased-image", index)
                if info.st_size != lun.capacity:
                    raise LUNSetFailure(role, "capacity", index)
                identities.add(identity)
                members.append((lun, pin, metadata))
        except (OSError, RuntimeError) as error:
            raise LUNSetFailure(role, "unavailable") from error

        if exact_roster:
            expected_names = {lun.name for lun in expected}

        def recheck():
            try:
                if exact_roster:
                    with (opened(f"/proc/self/fd/{root}", os.O_RDONLY | os.O_DIRECTORY) as view,
                          os.scandir(view) as entries):
                        if any(entry.name not in expected_names for entry in entries):
                            raise LUNSetFailure(role, "unexpected-entry")
                for index, (lun, pin, metadata) in enumerate(members, 1):
                    try:
                        with opened(lun.name, file_flags, root) as observed:
                            if (stable_metadata(os.fstat(pin)) != metadata or
                                    stable_metadata(os.fstat(observed)) != metadata or mount_id(observed) != root_mount):
                                raise LUNSetFailure(role, "changed", index)
                    except FileNotFoundError:
                        raise LUNSetFailure(role, "changed", index) from None
                with opened(directory, root_flags) as observed:
                    if stable_metadata(os.fstat(observed)) != root_metadata or mount_id(observed) != root_mount:
                        raise LUNSetFailure(role, "changed")
            except (OSError, RuntimeError) as error:
                raise LUNSetFailure(role, "unavailable") from error

        if exact_roster:
            recheck()
        yield root_metadata[:2], identities, members, recheck
        recheck()


def check_lun_set_members(members, role, verifier=None):
    restored = role == "restore"
    for index, (lun, pin, metadata) in enumerate(members, 1):
        try:
            with opened(f"/proc/self/fd/{pin}", os.O_RDONLY) as descriptor:
                if stable_metadata(os.fstat(descriptor)) != metadata:
                    raise LUNSetFailure(role, "changed", index)
                failure = verify_descriptor(descriptor, lun.capacity, lun.sha256, restored, verifier,
                                            lun.ext4_uuid if restored else None)
                if failure is not None:
                    raise LUNSetFailure(role, failure, index)
        except OSError as error:
            raise LUNSetFailure(role, "unavailable", index) from error


@contextmanager
def retained_verified_set(directory, manifest_path, manifest_sha256, *, rc0_api=None, pinned_verifier=None,
                          backup_directory=None, required_restore_mount=None,
                          exact_roster=False, excluded_backup_device=None, check_backup_device=None):
    backup_only = directory is None
    format_name = "phantowd-lun-set-backup-check-v1" if backup_only else "phantowd-lun-set-restore-check-v1"
    report = {"format": format_name, "verified": True, "manifest_sha256": manifest_sha256}
    if backup_only and (backup_directory is None or rc0_api is not None or pinned_verifier is not None):
        raise LUNSetFailure("backup", "unavailable")

    with (verified_lun_set_manifest(manifest_path, manifest_sha256,
                                    excluded_device=excluded_backup_device, check_device=check_backup_device) as expected,
          ExitStack() as verifier_hold, ExitStack() as held):
        if backup_directory is not None:
            backup_root, backup_ids, backups, recheck_backup = held.enter_context(
                retained_lun_set(backup_directory, expected, "backup", exact_roster=exact_roster,
                                 excluded_device=excluded_backup_device, check_device=check_backup_device))
            check_lun_set_members(backups, "backup")
            recheck_backup()
            report["backup_luns_verified"] = len(expected)
        if not backup_only:
            restore_root, restore_ids, restored, _ = held.enter_context(
                retained_lun_set(directory, expected, "restore", required_restore_mount, exact_roster=exact_roster))
            if backup_directory is not None and (restore_root == backup_root or restore_ids & backup_ids):
                raise LUNSetFailure("restore", "aliased-backup")
            verifier = pinned_verifier
            if verifier is None:
                verifier = verifier_hold.enter_context(retained_allocation_verifier(rc0_api))
            check_lun_set_members(restored, "restore", verifier)
            report.update(luns_verified=len(expected),
                          ext4_filesystems_checked=sum(lun.ext4_uuid is not None for lun in expected))
            if verifier is None:
                report["allocation_check"] = "seek-hole"
            else:
                report.update(allocation_check="rc0-ext4-extents", allocation_verifier_sha256=verifier.sha256)
        yield report


def verify_set(directory, manifest_path, manifest_sha256, *, rc0_api=None, backup_directory=None):
    backup_only = directory is None
    format_name = "phantowd-lun-set-backup-check-v1" if backup_only else "phantowd-lun-set-restore-check-v1"
    report = {"format": format_name, "verified": False}
    try:
        with retained_verified_set(directory, manifest_path, manifest_sha256, rc0_api=rc0_api,
                                   backup_directory=backup_directory) as verified:
            return verified
    except LUNSetFailure as error:
        report["reason"] = error.reason
        if error.entry is not None:
            report["lun"] = error.entry
        if backup_directory is not None and not backup_only:
            report["input"] = error.role
        return report
    except AllocationVerifierUnavailable:
        return report | {"reason": "allocation-unavailable"}
    except (ValueError, OSError, RuntimeError):
        return report | {"reason": "manifest"}


def estimate_restore_space(manifest_path, manifest_sha256, block_bytes, additional_bytes, additional_inodes):
    if block_bytes not in EXT_BLOCK_BYTES or not 0 <= additional_bytes <= MAX_UINT64:
        raise ValueError("invalid destination block size or additional byte allowance")
    if not 0 <= additional_inodes <= MAX_UINT64:
        raise ValueError("invalid additional inode allowance")
    with verified_lun_set_manifest(manifest_path, manifest_sha256) as expected:
        logical = sum(lun.capacity for lun in expected)
        allocated = sum((lun.capacity + block_bytes - 1) // block_bytes * block_bytes for lun in expected)
        required_bytes = allocated + additional_bytes
        required_inodes = len(expected) + additional_inodes
        if required_bytes > MAX_UINT64 or required_inodes > MAX_UINT64:
            raise ValueError("LUN restore estimate exceeds the inspectable filesystem range")
        return {
            "format": "phantowd-lun-restore-space-v1",
            "source_manifest_sha256": manifest_sha256,
            "destination_block_bytes": block_bytes,
            "lun_count": len(expected),
            "logical_lun_bytes": logical,
            "allocated_lun_bytes": allocated,
            "additional_bytes": additional_bytes,
            "required_per_filesystem_bytes": required_bytes,
            "additional_inodes": additional_inodes,
            "required_per_filesystem_inodes": required_inodes,
        }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("image", nargs="?", help="quiesced regular file holding the restored logical bytes")
    parser.add_argument("--capacity-bytes", type=int)
    parser.add_argument("--sha256", help="independently recorded SHA-256 of the source LUN")
    set_modes = parser.add_mutually_exclusive_group()
    set_modes.add_argument("--verify-set", nargs=2, metavar=("MANIFEST", "DIRECTORY"),
                           help="verify the pinned roster of quiesced restored LUN files together")
    set_modes.add_argument("--verify-backup-set", nargs=2, metavar=("MANIFEST", "DIRECTORY"),
                           help="verify raw LUN backups before opening the restored files")
    set_modes.add_argument("--estimate-restore-space", metavar="MANIFEST",
                           help="estimate fully allocated backing files for one destination filesystem")
    parser.add_argument("--backup-directory", help="verify raw backups alongside --verify-set")
    parser.add_argument("--manifest-sha256", help="independently recorded SHA-256 of the LUN set manifest")
    parser.add_argument("--destination-block-bytes", type=int, help="allocation block size of the intended ext filesystem")
    parser.add_argument("--additional-bytes", type=int, help="allowance for metadata and other payloads")
    parser.add_argument("--additional-inodes", type=int, help="allowance for destination directories and other payloads")
    parser.add_argument("--rc0-api",
                        help="trusted host build of phantowd-api for the ext4 extent check")
    parser.add_argument("--ext4-uuid", help="also check the quiesced ext4 filesystem and its independently recorded UUID")
    args = parser.parse_args()
    if args.estimate_restore_space is not None:
        if args.manifest_sha256 is None or args.destination_block_bytes is None or any(
                value is not None for value in (args.image, args.capacity_bytes, args.sha256, args.ext4_uuid,
                                                args.backup_directory, args.rc0_api)):
            parser.error("a LUN space estimate requires the manifest pin and destination block size")
        try:
            estimate = estimate_restore_space(args.estimate_restore_space, args.manifest_sha256,
                                              args.destination_block_bytes, args.additional_bytes or 0,
                                              args.additional_inodes or 0)
        except ValueError as error:
            parser.exit(1, f"LUN restore-space estimate refused: {error}\n")
        except (OSError, RuntimeError):
            parser.exit(1, "LUN restore-space estimate refused: manifest unavailable\n")
        print(json.dumps(estimate, sort_keys=True))
        return 0
    if any(value is not None for value in (args.destination_block_bytes, args.additional_bytes, args.additional_inodes)):
        parser.error("destination block size and allowances require --estimate-restore-space")
    if args.verify_set is not None or args.verify_backup_set is not None:
        if args.manifest_sha256 is None or any(value is not None for value in
                                              (args.image, args.capacity_bytes, args.sha256, args.ext4_uuid)):
            parser.error("set verification requires --manifest-sha256 and takes LUN expectations from the manifest")
        if args.verify_backup_set is not None:
            if args.backup_directory is not None or args.rc0_api is not None:
                parser.error("--verify-backup-set verifies the supplied raw backups only")
            manifest_path, backup_directory = args.verify_backup_set
            directory = None
        else:
            manifest_path, directory = args.verify_set
            backup_directory = args.backup_directory
        report = verify_set(directory, manifest_path, args.manifest_sha256, rc0_api=args.rc0_api,
                            backup_directory=backup_directory)
        print(json.dumps(report, sort_keys=True))
        return 0 if report["verified"] else 1
    if (args.image is None or args.capacity_bytes is None or args.sha256 is None or
            args.manifest_sha256 is not None or args.backup_directory is not None):
        parser.error("single-image verification requires an image, --capacity-bytes and --sha256")
    try:
        failure, verifier_sha256 = inspect_image(args.image, args.capacity_bytes, args.sha256,
                                                 True, args.rc0_api, args.ext4_uuid)
    except ValueError as error:
        parser.error(str(error))

    report = {"format": "phantowd-lun-restore-check-v1", "verified": failure is None}
    if failure is None:
        report.update(capacity_bytes=args.capacity_bytes, sha256=args.sha256)
        if args.rc0_api is None:
            report["filesystem_reports_holes"] = False
        else:
            report.update(allocation_check="rc0-ext4-extents", allocation_verifier_sha256=verifier_sha256)
        if args.ext4_uuid is not None:
            report["filesystem_check"] = "ext4-read-only"
    else:
        report["reason"] = failure
    print(json.dumps(report, sort_keys=True))
    return 0 if failure is None else 1


if __name__ == "__main__":
    sys.exit(main())
