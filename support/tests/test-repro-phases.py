#!/usr/bin/env python3
"""Host-only named independent-build diagnostics; no actual build runs."""

import hashlib
import os
import pathlib
import re
import subprocess
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
DRIVER = ROOT / "support/container/run-repro-phase.sh"


class ReproPhases(unittest.TestCase):
    def invoke(self, phase, code=0):
        with tempfile.TemporaryDirectory() as temporary:
            directory = pathlib.Path(temporary)
            fake = directory / "docker"
            fake.write_text('#!/bin/sh\nprintf "%s\\n" "$@" > "$ARGUMENTS"\n'
                            'exit "$FAKE_EXIT"\n')
            fake.chmod(0o700)
            arguments = directory / "arguments"
            result = subprocess.run(
                ["sh", str(DRIVER), phase, "test-image", "isolated-volume"],
                cwd=directory, capture_output=True, text=True, timeout=3,
                env={**os.environ, "PATH": f"{directory}:{os.environ['PATH']}",
                     "FAKE_EXIT": str(code), "ARGUMENTS": str(arguments)},
            )
            return result, arguments.read_text() if arguments.exists() else ""

    def test_each_phase_has_its_own_budget_and_label(self):
        for phase, seconds in (("toolchain", 3600), ("kernel", 1200),
                               ("userspace", 3600), ("rootfs", 900),
                               ("boot", 2700)):
            with self.subTest(phase=phase):
                result, args = self.invoke(phase)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn(f"PHANTOWD_REPRO_PHASE={phase}\n", args)
                self.assertIn(
                    f"\ntimeout\n--signal=TERM\n--kill-after=10\n{seconds}\n",
                    args)
                self.assertIn(
                    "/external/support/container/build-qemu.sh\n", args)
                self.assertIn(f"PHANTOWD_REPRO_PHASE_DONE phase={phase}",
                              result.stdout)
                self.assertNotIn("FAILED", result.stderr)

    def test_failure_is_named_and_original_status_is_retained(self):
        for phase in ("toolchain", "kernel", "userspace", "rootfs", "boot"):
            for code in (1, 42, 124, 137):
                with self.subTest(phase=phase, code=code):
                    result, _ = self.invoke(phase, code)
                    self.assertEqual(result.returncode, code)
                    self.assertIn(
                        f"PHANTOWD_REPRO_PHASE_FAILED phase={phase}",
                        result.stderr)
                    self.assertIn(f"status={code}", result.stderr)
                    self.assertNotIn("PHANTOWD_REPRO_PHASE_DONE",
                                     result.stdout)

    def test_inner_phase_limits_precede_actions_timeouts(self):
        workflow = (ROOT / ".github/workflows/reproducibility.yml").read_text()
        limits = dict(re.findall(
            r"(?m)^\s+(\w+)\) seconds=(\d+) ;;$", DRIVER.read_text()))
        steps = re.findall(
            r"- name: ([^\n]+)\n\s+timeout-minutes: (\d+)\n"
            r'\s+run: sh support/container/run-repro-phase.sh (\w+) ',
            workflow)
        self.assertEqual({phase for _, _, phase in steps}, set(limits))
        for label, minutes, phase in steps:
            with self.subTest(phase=phase):
                self.assertLess(int(limits[phase]) + 10, int(minutes) * 60)
                self.assertIn(f"({int(limits[phase]) // 60} minute ceiling)",
                              label)
        toolchain = [(label, minutes) for label, minutes, phase in steps
                     if phase == "toolchain"]
        self.assertEqual(toolchain, [
            ("Toolchain and host preflight (60 minute ceiling)", "62")])
        build = workflow.split("  compare:\n", 1)[0]
        self.assertEqual(re.findall(
            r"(?m)^    timeout-minutes: (\d+)$", build), ["150"])

    def test_unknown_phase_refuses_before_docker(self):
        result, args = self.invoke("all")
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(args, "")

    def test_rootfs_invocation_reopens_and_audits_prepared_rpcbind(self):
        # Execute the real driver in a fresh shell. Stub out the expensive
        # build boundaries, but leave the phase's artifact audits in place.
        builder = ROOT / "support/container/build-qemu.sh"
        with tempfile.TemporaryDirectory() as temporary:
            path = pathlib.Path(temporary)
            external, workspace = path / "external", path / "workspace"
            commands = path / "bin"
            commands.mkdir()

            def write(file, contents, executable=False):
                file.parent.mkdir(parents=True, exist_ok=True)
                file.write_text(contents)
                if executable:
                    file.chmod(0o700)

            defconfig = "BR2_arm=y\n"
            digest = hashlib.sha256(defconfig.encode()).hexdigest()[:16]
            output = workspace / "output" / f"2025.02.18-{digest}"
            write(external / "versions.env", "BUILDROOT_VERSION=2025.02.18\n"
                  "LINUX_VERSION=6.18.55\nSMART_REPLAY_VERSION=7.5\n"
                  "OPENSSL_VERSION=3.5.7\nE2FSPROGS_VERSION=1.47.4\n"
                  "BUILDROOT_ARCHIVE_SHA256=fixture\n")
            write(external / "configs/phantowd_qemu_armv5_defconfig",
                  defconfig)
            write(external / "board/qemu/armv5/patches/perl/5.40.5/"
                  "0001-Configure-date-stderr.patch", "fixture patch\n")
            helpers = external / "support/container"
            write(helpers / "build_jobs.py", 'print("2")\n')
            write(helpers / "qemu_kernel_inputs.py",
                  'print("kernel-fixture")\n')
            for helper in ("check-buildroot-openssl-tool.sh",
                           "collect-buildroot-source.sh",
                           "test-volume-probe.sh"):
                write(helpers / helper, "#!/bin/sh\nexit 0\n")
            checker = "check-buildroot-e2fsprogs-tool.sh"
            write(helpers / checker,
                  (ROOT / "support/container" / checker).read_text())
            write(commands / "make", '#!/bin/sh\nprintf "%s\\n" "$*"\n', True)
            write(output / ".config", "prepared workspace\n")
            write(output / "build/host-perl-5.40.5/Configure",
                  'cf_time=`LC_ALL=C; LANGUAGE=C; export LC_ALL; '
                  'export LANGUAGE; $date`\n')
            write(output / "target/etc/mdev.conf",
                  "^sd[a-g]$ root:phantowd-storage-read 0440\n")
            rpcbind = output / "build/rpcbind-1.2.7/src/rpcbind.c"
            checkpoint = (external / "artifacts/qemu-build-checkpoints"
                          / "compile-complete")
            environment = {
                **os.environ,
                "PATH": f"{commands}:{os.environ['PATH']}",
                "PHANTOWD_REPRO_PHASE": "rootfs",
                "PHANTOWD_EXTERNAL_DIR": str(external),
                "PHANTOWD_WORKSPACE_DIR": str(workspace),
            }

            def rootfs():
                return subprocess.run(["sh", str(builder)], env=environment,
                                      capture_output=True, text=True,
                                      timeout=5)

            write(rpcbind, "unpatched fixture\n")
            refused = rootfs()
            self.assertNotEqual(refused.returncode, 0)
            self.assertFalse(checkpoint.exists())
            write(rpcbind, "current.st_ino == lock.st_ino\n")
            mke2fs = output / "host/sbin/mke2fs"

            def install_mke2fs(library):
                write(mke2fs, "#!/bin/sh\n"
                      "printf '%s\\n' 'mke2fs 1.47.4 (fixture)' "
                      f"'Using EXT2FS Library version {library}' >&2\n", True)

            install_mke2fs("1.47.2")
            stale = rootfs()
            self.assertNotEqual(stale.returncode, 0)
            self.assertIn("Expected Buildroot host mke2fs and libext2fs",
                          stale.stderr)
            self.assertFalse(checkpoint.exists())
            install_mke2fs("1.47.4")
            passed = rootfs()
            self.assertEqual(passed.returncode, 0, passed.stderr)
            self.assertIn(f"O={output}", passed.stdout)
            self.assertIn("legal-info", passed.stdout)
            self.assertEqual(checkpoint.read_text(), "complete\n")

    def test_workflow_preserves_qualified_budget_and_full_original_boot(self):
        workflow = (ROOT / ".github/workflows/reproducibility.yml").read_text()
        self.assertIn("timeout-minutes: 150", workflow)
        self.assertIn("fail-fast: false", workflow)
        positions = [workflow.index(
            f'run-repro-phase.sh {phase} "$BUILD_IMAGE" "$BUILD_VOLUME"')
            for phase in (
                "toolchain", "kernel", "userspace", "rootfs", "boot")]
        self.assertEqual(positions, sorted(positions))
        self.assertIn('ref: ${{ github.sha }}', workflow)
        self.assertNotIn("actions/cache", workflow)
        self.assertIn("timeout-minutes: 10", workflow)
        self.assertIn("PHANTOWD_REPRO_COMPARE_FAILED", workflow)
        script = (ROOT / "support/container/build-qemu.sh").read_text()
        # The default lane and the boot phase retain the original fixture tail.
        self.assertIn('repro_phase=${PHANTOWD_REPRO_PHASE:-all}', script)
        self.assertIn('target-finalize\n', script)
        self.assertIn('"$external_dir/support/qemu-smoke.sh"', script)
        self.assertIn('"$external_dir/support/tests/test-qemu-samba-root.sh"',
                      script)


if __name__ == "__main__":
    unittest.main()
