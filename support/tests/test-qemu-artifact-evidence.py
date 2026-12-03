#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

import hashlib
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[2]
TOOL = ROOT / 'support/qemu-artifact-evidence.py'
QEMU = (
    'zImage', 'versatile-pb.dtb', 'rootfs.ext2', 'phantowd-api',
    'buildroot-show-info.json', 'sbom.cdx.json', 'license-manifest.csv',
)
EX4 = ('kirkwood-wd-mycloud-ex4.dtb',)
LOGS = (
    'qemu-smoke.log', 'qemu-state-reboot.log', 'qemu-md-v10.log',
    'qemu-pending-client-inputs.log', 'qemu-samba-persistent.log',
)


def sha256(data):
    return hashlib.sha256(data).hexdigest()


class EvidenceTests(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        root = Path(scratch.name)
        self.qemu, self.ex4, self.source = (root / name for name in ('qemu', 'ex4', 'source'))
        for path in (self.qemu, self.ex4, self.source):
            path.mkdir()
        for directory, names in ((self.qemu, QEMU), (self.ex4, EX4)):
            rows = []
            for name in names:
                data = name.encode('ascii')
                (directory / name).write_bytes(data)
                rows.append(f'{sha256(data)}  {name}\n')
            (directory / 'SHA256SUMS').write_text(''.join(rows), encoding='ascii')
        for name in LOGS:
            (self.qemu / name).write_text(f'checked {name}\n', encoding='ascii')
        (self.ex4 / 'NON-FLASHABLE.txt').write_text('Research only\n', encoding='ascii')
        self.commit, self.tree = subprocess.check_output(
            ['git', 'show', '-s', '--format=%H%n%T', 'HEAD'], cwd=ROOT, text=True,
        ).splitlines()
        self.source_bytes = (
            f'format=phantowd-qemu-research-source-v1\nrun=42\n'
            f'checkout={self.commit}\ntree={self.tree}\nflashable=no\n'
        ).encode('ascii')
        (self.source / 'source.txt').write_bytes(self.source_bytes)

    def run_tool(self, run='42', attempt='2'):
        return subprocess.run(
            [sys.executable, '-B', str(TOOL), str(ROOT), str(self.qemu), str(self.ex4),
             str(self.source), run, attempt], capture_output=True, check=False,
        )

    def accepted(self, **args):
        result = self.run_tool(**args)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stderr, b'')
        return result.stdout.decode('ascii')

    def test_exact_attempt_source_inventories_and_logs(self):
        result = self.accepted()
        self.assertEqual(result, self.accepted())
        fields, logs = result.split('qemu_logs_sha256=\n', 1)
        self.assertEqual(dict(line.split('=', 1) for line in fields.splitlines()), {
            'format': 'phantowd-qemu-artifact-evidence-v1', 'run': '42', 'run_attempt': '2',
            'checkout': self.commit, 'tree': self.tree, 'flashable': 'no',
            'source_sha256': sha256(self.source_bytes),
            'qemu_inventory_sha256': sha256((self.qemu / 'SHA256SUMS').read_bytes()),
            'ex4_dtb_inventory_sha256': sha256((self.ex4 / 'SHA256SUMS').read_bytes()),
            'ex4_scope_sha256': sha256((self.ex4 / 'NON-FLASHABLE.txt').read_bytes()),
        })
        self.assertEqual(logs, ''.join(f'{sha256((self.qemu / name).read_bytes())}  {name}\n' for name in LOGS))
        self.assertNotEqual(result, self.accepted(attempt='1'))
        (self.qemu / LOGS[-1]).write_bytes(b'different guest log')
        self.assertNotEqual(result, self.accepted())

    def refused(self, **args):
        result = self.run_tool(**args)
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertEqual(result.stdout, b'')

    def test_refuses_foreign_run_and_missing_or_changed_artifacts(self):
        self.refused(run='43')
        self.refused(attempt='0')
        for path in (self.qemu / 'rootfs.ext2', self.ex4 / EX4[0], self.ex4 / 'SHA256SUMS',
                     self.qemu / LOGS[0], self.source / 'source.txt'):
            with self.subTest(path=path.name):
                original = path.read_bytes()
                path.unlink()
                self.refused()
                path.write_bytes(original)
        (self.qemu / 'rootfs.ext2').write_bytes(b'changed payload')
        self.refused()


if __name__ == '__main__':
    unittest.main()
