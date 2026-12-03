#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors
"""Bind retained QEMU and research DTB files to the exact source and attempt."""

import argparse
import hashlib
import os
from pathlib import Path
import re
import subprocess
import sys


QEMU_PAYLOADS = (
    'zImage', 'versatile-pb.dtb', 'rootfs.ext2', 'phantowd-api',
    'buildroot-show-info.json', 'sbom.cdx.json', 'license-manifest.csv',
)
QEMU_LOGS = (
    'qemu-smoke.log', 'qemu-state-reboot.log', 'qemu-md-v10.log',
    'qemu-pending-client-inputs.log', 'qemu-samba-persistent.log',
)
EX4_PAYLOADS = ('kirkwood-wd-mycloud-ex4.dtb',)


def require_directory(path):
    if path.is_symlink() or not path.is_dir():
        raise ValueError(f'expected a directory for {path.name}')


def require_file(path):
    if path.is_symlink() or not path.is_file() or path.stat().st_size == 0:
        raise ValueError(f'expected a nonempty regular file for {path.name}')


def digest(path):
    require_file(path)
    with path.open('rb') as source:
        return hashlib.file_digest(source, 'sha256').hexdigest()


def require_exact(path, expected):
    require_file(path)
    with path.open('rb') as source:
        if source.read(len(expected) + 1) != expected:
            raise ValueError(f'{path.name} differs from the computed record')


def inventory(directory, names):
    lines = ''.join(f'{digest(directory / name)}  {name}\n' for name in names).encode('ascii')
    require_exact(directory / 'SHA256SUMS', lines)
    return hashlib.sha256(lines).hexdigest()


def git(checkout, *args):
    return subprocess.check_output(
        ['git', *args], cwd=checkout, env={**os.environ, 'GIT_NO_REPLACE_OBJECTS': '1'},
        text=True, timeout=15,
    ).strip()


def build_receipt(checkout, qemu, ex4, source, run, attempt):
    if any(not re.fullmatch(r'[1-9][0-9]{0,19}', value) for value in (run, attempt)):
        raise ValueError('run and attempt must be positive decimal integers')
    for path in (qemu, ex4, source):
        require_directory(path)
    commit, tree = git(checkout, 'show', '-s', '--format=%H%n%T', 'HEAD').splitlines()
    if any(not re.fullmatch(r'[0-9a-f]{40}', value) for value in (commit, tree)):
        raise ValueError('expected an exact Git commit and tree')
    if git(checkout, 'rev-parse', '--show-toplevel') != str(checkout.resolve()):
        raise ValueError('use the root of the exact source checkout')
    source_record = (
        f'format=phantowd-qemu-research-source-v1\nrun={run}\n'
        f'checkout={commit}\ntree={tree}\nflashable=no\n'
    ).encode('ascii')
    require_exact(source / 'source.txt', source_record)
    records = [
        'format=phantowd-qemu-artifact-evidence-v1', f'run={run}', f'run_attempt={attempt}',
        f'checkout={commit}', f'tree={tree}', 'flashable=no',
        f'source_sha256={hashlib.sha256(source_record).hexdigest()}',
        f'qemu_inventory_sha256={inventory(qemu, QEMU_PAYLOADS)}',
        f'ex4_dtb_inventory_sha256={inventory(ex4, EX4_PAYLOADS)}',
        f'ex4_scope_sha256={digest(ex4 / "NON-FLASHABLE.txt")}',
        'qemu_logs_sha256=',
    ]
    records.extend(f'{digest(qemu / name)}  {name}' for name in QEMU_LOGS)
    return '\n'.join(records) + '\n'


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('checkout', type=Path)
    parser.add_argument('qemu_artifacts', type=Path)
    parser.add_argument('ex4_dtb_artifacts', type=Path)
    parser.add_argument('source_artifact', type=Path)
    parser.add_argument('run')
    parser.add_argument('attempt')
    args = parser.parse_args()
    try:
        sys.stdout.write(build_receipt(
            args.checkout, args.qemu_artifacts, args.ex4_dtb_artifacts,
            args.source_artifact, args.run, args.attempt,
        ))
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        print(f'QEMU artifact evidence: {error}', file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
