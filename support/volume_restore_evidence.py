#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

"""Verify a restored share and raw LUN set on one quiesced Linux mount."""

import argparse
from contextlib import nullcontext
import json
import os
import sys

from lun_restore_evidence import AllocationVerifierUnavailable, LUNSetFailure, retained_verified_set
from restore_block_devices import BackupBlockDevices, BackupDeviceReview
from share_identity_review import retained_remapped_entries
from share_restore_evidence import (
    DIGEST, compare_restored_entries, manifest_entries, mount_id, opened,
    retained_manifest, stable_metadata, verified_backup_archive, verified_entries,
)


FORMAT = "phantowd-volume-restore-verification-v1"


def directory_name(value):
    if not value or value in {".", ".."} or "/" in value or "\0" in value:
        raise argparse.ArgumentTypeError("expected one directory name directly under the destination root")
    return value


def sha256(value):
    if not DIGEST.fullmatch(value):
        raise argparse.ArgumentTypeError("expected a SHA-256 with 64 lowercase hexadecimal digits")
    return value


def verify_volume(args):
    flags = os.O_PATH | os.O_NOFOLLOW | os.O_DIRECTORY
    root = args.volume.rstrip("/") or "/"
    archive = (args.share_backup_archive, args.share_backup_sha256)
    with opened(root, flags) as volume:
        observed_mount = mount_id(volume)
        observed = os.fstat(volume)
        metadata = stable_metadata(observed)
        separate_filesystems = args.require_separate_backup_filesystems or args.require_separate_backup_devices
        excluded_device = observed.st_dev if separate_filesystems else None
        devices = BackupBlockDevices(observed.st_dev) if args.require_separate_backup_devices else None
        check_device = devices.check if devices is not None else None
        children = f"/proc/self/fd/{volume}"
        with (verified_entries(args.share_manifest, args.share_manifest_sha256,
                               excluded_device=excluded_device, check_device=check_device) as original,
              (retained_remapped_entries(original, args.identity_roster, args.roster_sha256,
                                         args.identity_map, args.identity_map_sha256,
                                         excluded_device=excluded_device, check_device=check_device)
               if args.identity_map else nullcontext(original)) as expected,
              verified_backup_archive(archive, excluded_device=excluded_device, check_device=check_device) as share_backup,
              retained_verified_set(f"{children}/{args.lun_directory}",
                                   args.lun_manifest, args.lun_manifest_sha256,
                                   backup_directory=args.raw_lun_backup_directory, rc0_api=args.rc0_api,
                                   required_restore_mount=observed_mount, exact_roster=True,
                                   excluded_backup_device=excluded_device, check_backup_device=check_device) as luns,
              retained_manifest(f"{children}/{args.share_directory}", observed_mount) as tree):
            share = {
                "source_manifest_sha256": args.share_manifest_sha256,
                **share_backup,
                **compare_restored_entries(expected, manifest_entries(tree)),
            }
        if args.identity_map:
            share.update(identity_roster_sha256=args.roster_sha256, identity_mapping_sha256=args.identity_map_sha256)
        with opened(root, flags) as current:
            if stable_metadata(os.fstat(current)) != metadata or mount_id(current) != observed_mount:
                raise ValueError("destination root changed during verification")
        if devices is not None:
            devices.recheck()
    report = {"format": FORMAT, "verified": share["verified"], "share": share, "lun_set": luns}
    if separate_filesystems:
        report["backup_filesystem_separation"] = "verified"
    if devices is not None:
        report["backup_block_device_separation"] = "verified"
    return report


def parse_args(argv):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("volume", help="quiesced destination directory containing both restored directories")
    parser.add_argument("--share-directory", required=True, type=directory_name)
    parser.add_argument("--share-manifest", required=True)
    parser.add_argument("--share-manifest-sha256", required=True, type=sha256)
    parser.add_argument("--share-backup-archive", required=True)
    parser.add_argument("--share-backup-sha256", required=True, type=sha256)
    parser.add_argument("--identity-roster", help="independently approved numeric destination IDs for the share")
    parser.add_argument("--roster-sha256", type=sha256, help="independently recorded identity roster digest")
    parser.add_argument("--identity-map", help="approved source-to-destination share UID and GID pairs")
    parser.add_argument("--identity-map-sha256", type=sha256, help="independently recorded identity map digest")
    parser.add_argument("--lun-directory", required=True, type=directory_name)
    parser.add_argument("--lun-manifest", required=True)
    parser.add_argument("--lun-manifest-sha256", required=True, type=sha256)
    parser.add_argument("--raw-lun-backup-directory", required=True)
    parser.add_argument("--require-separate-backup-filesystems", action="store_true",
                        help="require the manifests, share archive and raw LUN backups on other filesystems")
    parser.add_argument("--require-separate-backup-devices", action="store_true",
                        help="require different backing disks in the Linux block topology for all backup inputs")
    parser.add_argument("--rc0-api", help="trusted native executable for RC0's ext4 allocation check")
    args = parser.parse_args(argv)
    if not args.volume:
        parser.error("a destination root is required")
    if args.share_directory == args.lun_directory:
        parser.error("the restored share and LUN directories must be distinct")
    identity_options = (args.identity_roster, args.roster_sha256, args.identity_map, args.identity_map_sha256)
    if any(value is not None for value in identity_options) and not all(identity_options):
        parser.error("share identity remapping requires --identity-roster, --roster-sha256, "
                     "--identity-map and --identity-map-sha256 together")
    return args


def main(argv=None):
    args = parse_args(argv)
    try:
        report = verify_volume(args)
    except LUNSetFailure as error:
        report = {"format": FORMAT, "verified": False, "input": error.role, "reason": error.reason}
        if error.entry is not None:
            report["lun"] = error.entry
    except AllocationVerifierUnavailable:
        print("The RC0 allocation check could not be completed", file=sys.stderr)
        return 1
    except BackupDeviceReview as error:
        print(error, file=sys.stderr)
        return 1
    except (OSError, ValueError, RuntimeError, OverflowError):
        print("Volume restore evidence is invalid, changed or unavailable", file=sys.stderr)
        return 1
    print(json.dumps(report, sort_keys=True, separators=(",", ":")))
    return 0 if report["verified"] else 2


if __name__ == "__main__":
    sys.exit(main())
