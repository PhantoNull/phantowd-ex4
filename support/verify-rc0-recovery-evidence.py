# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

"""Recheck retained RC0 recovery evidence against two trusted receipts."""

import argparse
import csv
import io
from functools import partial
import hashlib
import json
from pathlib import Path
import re
import runpy
import subprocess
import sys
import tempfile


SUPPORT = Path(__file__).resolve().parent
PHASES = {
    "nfs-interruption": ("nfs-archive-seed", "nfs-archive-interrupt", "nfs-archive-fallback"),
    "smb-interruption": ("smb-upgrade-seed", "smb-upgrade-interrupt", "smb-upgrade-rollback"),
    "iscsi-interruption": ("iscsi-archive-seed", "iscsi-archive-interrupt", "iscsi-archive-fallback"),
}
ROLES = ("candidate", "fallback")
MANAGEMENT_BOOTS = (("seed", "fallback"), ("verify", "candidate"), ("rotated", "fallback"))
MANAGEMENT_MODES = ("management-rollback", "management-interruption", "management-staged-interruption",
                    "management-partial-interruption")
NATIVE_MANAGEMENT_MODES = ("native-xz-rollback", "native-xz-interruption")
NATIVE_TLS_PUBLICATION_MODES = ("native-xz-staged-interruption", "native-xz-partial-interruption")
NATIVE_TRIAL_MODE = "native-xz-trial-interruption"
NATIVE_FALLBACK_TRIAL_MODE = "native-xz-fallback-trial-interruption"
NATIVE_FALLBACK_MANAGEMENT_MODE = "native-xz-fallback-interruption"
NATIVE_FALLBACK_NFS_MODE = "native-xz-fallback-nfs-interruption"
NATIVE_FALLBACK_SMB_MODE = "native-xz-fallback-smb-interruption"
NATIVE_FALLBACK_ISCSI_MODE = "native-xz-fallback-iscsi-interruption"
NATIVE_FALLBACK_SERVICE_MODES = (NATIVE_FALLBACK_NFS_MODE, NATIVE_FALLBACK_SMB_MODE, NATIVE_FALLBACK_ISCSI_MODE)
NATIVE_FALLBACK_CAMPAIGN_MODES = (NATIVE_FALLBACK_TRIAL_MODE, NATIVE_FALLBACK_MANAGEMENT_MODE, *NATIVE_FALLBACK_SERVICE_MODES)
NATIVE_FALLBACK_TLS_PUBLICATION_MODES = ("native-xz-fallback-staged-interruption", "native-xz-fallback-partial-interruption")
SIGNED_TLS_PUBLICATION_MODES = (*NATIVE_TLS_PUBLICATION_MODES, *NATIVE_FALLBACK_TLS_PUBLICATION_MODES)
NATIVE_PASSWORD_MODE = "native-xz-password-interruption"
NATIVE_FALLBACK_PASSWORD_MODE = "native-xz-fallback-password-interruption"
NATIVE_FALLBACK_MODES = (*NATIVE_FALLBACK_CAMPAIGN_MODES, NATIVE_FALLBACK_PASSWORD_MODE, *NATIVE_FALLBACK_TLS_PUBLICATION_MODES)
NATIVE_PASSWORD_MODES = (NATIVE_PASSWORD_MODE, NATIVE_FALLBACK_PASSWORD_MODE)
NATIVE_SERVICE_MODES = tuple(f"native-xz-{mode}" for mode in PHASES)
SIGNED_NATIVE_MODES = (NATIVE_TRIAL_MODE, *NATIVE_FALLBACK_MODES, NATIVE_PASSWORD_MODE,
                       *NATIVE_TLS_PUBLICATION_MODES, *NATIVE_SERVICE_MODES)
NATIVE_MODES = (*NATIVE_MANAGEMENT_MODES, *SIGNED_NATIVE_MODES)
TRIAL_MODES = ("trial-interruption", NATIVE_TRIAL_MODE, NATIVE_FALLBACK_TRIAL_MODE)
NATIVE_XZ_COMPARISON = "candidate-xz-comparison.txt"
NATIVE_XZ_BOOT = "candidate-xz-boot.sha256"
CAMPAIGN_MODES = ("trial-interruption", *MANAGEMENT_MODES, *PHASES)
NATIVE_CAMPAIGN = "native-xz-campaign"
NATIVE_FALLBACK_CAMPAIGN = "native-xz-fallback-campaign"
NATIVE_CAMPAIGNS = (NATIVE_CAMPAIGN, NATIVE_FALLBACK_CAMPAIGN)
CAMPAIGNS = {
    "campaign": CAMPAIGN_MODES,
    NATIVE_CAMPAIGN: (NATIVE_TRIAL_MODE, *NATIVE_MANAGEMENT_MODES, *NATIVE_SERVICE_MODES),
    NATIVE_FALLBACK_CAMPAIGN: NATIVE_FALLBACK_CAMPAIGN_MODES,
}
CAMPAIGN_PIN = re.compile(rb"([a-z-]+) ([0-9a-f]{64})\r?\n")
TLS_PERSISTENCE = "PHANTOWD_RC0_TLS_PERSISTENCE initial=verified replacement=verified"
TLS_INCOMPLETE = "PHANTOWD_RC0_TLS_PERSISTENCE initial=verified replacement=unpublished interruption=verified incomplete=retained"
PASSWORD_READY = "PHANTOWD_RC0_ADMIN_PASSWORD_CUT_READY https=verified rotation=committed other_session=revoked supervisor=live"
PASSWORD_CUT = "PHANTOWD_RC0_ADMIN_PASSWORD_INTERRUPTED guest=armv5 signal=SIGKILL committed=true"
PASSWORD_STATE_MOUNT = re.compile(
    r"EXT4-fs \(sdb\): mounted filesystem ([0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}) r/w .+"
)
SERVICE_ARCHIVE_MOUNT = re.compile(
    r"^EXT4-fs \((sdb|sdc)\): mounted filesystem ([0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}) r/w .+",
    re.MULTILINE,
)
SHA256 = re.compile(r"[0-9a-f]{64}")
KEY_ID = re.compile(r"sha256:[0-9a-f]{64}")
BOOT_FILES = ("zImage", "versatile-pb.dtb", "rootfs.ext2")
SERVICE_BOOT = "PHANTOWD_RC0_SERVICE_ARCHIVE_BOOT"
SHARE_REMAP = "PHANTOWD_RC0_SHARE_REMAP"
SHARE_REMAP_MODE = "nfs-interruption"
APPROVED_MANIFESTS_RECORD = "approved-manifests.sha256"
SAMBA_LICENSE_RECORDS = tuple(f"{role}-samba-license.csv" for role in ROLES)
SAMBA_RECOVERY_MODES = ("smb-interruption", "native-xz-smb-interruption", NATIVE_FALLBACK_SMB_MODE)
HOSTED_SINGLE_ARCHIVES = {
    "reproducibility", "xz-comparison", "source-evidence", "research-release",
    "research-release-checksums", "native-release",
}
HOSTED_LANE_PAYLOADS = {"images", "xz"}
HOSTED_CORE_GUEST_ARCHIVES = {
    "mixed-resources", "update-trial", "network-trial", "cooling-hold",
    "initial-recovery", "tls-persistence", "nas-restore",
}
TRIAL_MARKERS = (
    "PHANTOWD_UPDATE_TRIAL_EXT4 status=verified short_write=verified enospc=verified intent=verified diagnostic=verified normal_unmount=true",
    "PHANTOWD_UPDATE_TRIAL_BOOT_SEED persisted=boot-observed reset=awaited",
    "PHANTOWD_UPDATE_TRIAL_GUEST_RESET kill=SIGKILL same_ext4=true",
    "PHANTOWD_UPDATE_TRIAL_BOOT_REOPEN original_boot=retained replay=refused review=boot-mismatch fallback=confirmed normal_unmount=true",
    "PHANTOWD_UPDATE_TRIAL_BOOT_AUDIT fallback=retained current_boot=different review=required normal_unmount=true",
    "PHANTOWD_REVISIONSTORE_MEDIA_COMPLETE base_unchanged=true authority=false scope=qemu-only",
)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def read(path, limit=8192):
    if path.is_symlink() or not path.is_file():
        raise ValueError(f"a regular {path.name} is required")
    with path.open("rb") as stream:
        content = stream.read(limit + 1)
    if len(content) > limit:
        raise ValueError(f"{path.name} exceeds its size limit")
    return content


def expected_files(mode):
    service_mode = mode.removeprefix("native-xz-").removeprefix("fallback-")
    names = {f"{role}-{suffix}" for role in ROLES for suffix in
             ("source.txt", "comparison.txt", "check.txt", "boot.sha256")}
    names.update(("release-preview.json", "runner.log"))
    if mode in TRIAL_MODES:
        names.add("fallback-review-api.sha256")
    elif mode in (*MANAGEMENT_MODES, *NATIVE_MANAGEMENT_MODES, *SIGNED_TLS_PUBLICATION_MODES,
                  *NATIVE_PASSWORD_MODES, NATIVE_FALLBACK_MANAGEMENT_MODE):
        names.update(f"rc0-management.{phase}.log" for phase, _ in MANAGEMENT_BOOTS)
    else:
        names.update(guest_log_name(phase, role) for phase in PHASES[service_mode] for role in ("server", "client"))
    if service_mode == "iscsi-interruption":
        names.add("initiator.sha256")
    if mode in NATIVE_MODES:
        names.update((NATIVE_XZ_COMPARISON, NATIVE_XZ_BOOT))
    if mode in NATIVE_FALLBACK_MODES:
        names.update(("fallback-xz-comparison.txt", "fallback-xz-boot.sha256"))
    return names


def signed_samba_version(receipt, payload, preview):
    _, _, checksums, _, _, _ = preview["parse_receipt"](receipt)
    expected = f"{digest(payload)}  license-manifest.csv".encode("ascii")
    if checksums.splitlines().count(expected) != 1:
        raise ValueError("the Samba license inventory differs from the approved release")
    entries = csv.reader(io.StringIO(payload.decode("utf-8"), newline=""), strict=True)
    try:
        if next(entries, [])[:2] != ["PACKAGE", "VERSION"]:
            raise ValueError("invalid Buildroot license inventory header")
        rows = [row for row in entries if row and row[0] == "samba4"]
    except csv.Error as error:
        raise ValueError("invalid Buildroot license inventory CSV") from error
    if (len(rows) != 1 or len(rows[0]) < 5
            or not re.fullmatch(r"[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}", rows[0][1])
            or rows[0][4] != f"samba-{rows[0][1]}.tar.gz"):
        raise ValueError("the approved license inventory needs one canonical Samba package")
    return rows[0][1]


def guest_log_name(phase, role):
    return f"rc0-management.{phase}-{role}.log"


def guest_log(content, phase, role):
    return content[guest_log_name(phase, role)].decode("utf-8", errors="replace").replace("\r\n", "\n").replace("\r", "\n")


def verify_records(content, role, trusted, image_receipt, lane_record):
    source = content[f"{role}-source.txt"]
    lane = lane_record.fullmatch(source)
    if lane is None or content[f"{role}-comparison.txt"] != trusted:
        raise ValueError(f"{role} source or comparison receipt differs")
    commit, tree, run, attempt, _ = lane.groups()
    header = (b"format=phantowd-rc0-reproducibility-v2\ncommit=" + commit + b"\ntree=" + tree
              + b"\nrun_id=" + run + b"\nrun_attempt=" + attempt
              + b"\nlanes=one,two\nflashable=no\ninstallable=no\ncomparison=byte-for-byte\nsha256sums=\n")
    if not image_receipt.startswith(header):
        raise ValueError(f"{role} image comparison source identity differs")
    check = (source.replace(b"format=phantowd-rc0-research-source-v2\n",
                            b"format=phantowd-rc0-candidate-check-v1\n", 1) + b"matches_comparison_receipt=yes\n")
    boot = b"".join(image_receipt[len(header):].splitlines(keepends=True)[:len(BOOT_FILES)])
    if content[f"{role}-check.txt"] != check or content[f"{role}-boot.sha256"] != boot:
        raise ValueError(f"{role} verified checkout or boot record differs")
    return boot


def native_boot_checksums(receipt, pin, source, boot):
    if not SHA256.fullmatch(pin) or digest(receipt) != pin:
        raise ValueError("the native XZ comparison differs from its independently approved digest")
    fields = {}
    for row in receipt.splitlines(keepends=True):
        match = re.fullmatch(rb"([a-z0-9_]+)=([a-zA-Z0-9-]+)\n", row)
        if match is None or match[1] in fields:
            raise ValueError("invalid or duplicate native XZ comparison field")
        fields[match[1]] = match[2]
    if (fields.get(b"format") not in {f"phantowd-rc0-native-xz-comparison-v{version}".encode()
                                       for version in (1, 2, 3)}
            or fields.get(b"comparison") != b"byte-for-byte"
            or fields.get(b"read_only_qemu_boots") != b"2"
            or fields.get(b"flashable") != b"no" or fields.get(b"installable") != b"no"):
        raise ValueError("a complete native XZ comparison is required")
    lane_record = runpy.run_path(str(SUPPORT / "qemu-rc0-pair.py"))["RC0_LANE"].fullmatch(source)
    if lane_record is None:
        raise ValueError("a valid RC0 candidate source lane is required")
    lane = lane_record["lane"]
    if fields.get(b"lane_" + lane + b"_source_sha256") != digest(source).encode("ascii"):
        raise ValueError("the native XZ comparison does not match the candidate source lane")
    rows = boot.splitlines(keepends=True)
    if len(rows) != len(BOOT_FILES):
        raise ValueError("the candidate boot checksum roster differs")
    for row, name, key in zip(rows, BOOT_FILES, (b"kernel_sha256", b"dtb_sha256", b"ext2_sha256"), strict=True):
        if not re.fullmatch(rb"[0-9a-f]{64}  " + re.escape(name.encode("ascii")) + rb"\n", row):
            raise ValueError("the candidate boot checksum roster differs")
        if row[:64] != fields.get(key):
            raise ValueError("the native XZ comparison differs from the verified candidate boot files")
    xz_hash = fields.get(b"squashfs_sha256", b"")
    if re.fullmatch(rb"[0-9a-f]{64}", xz_hash) is None:
        raise ValueError("the native XZ root checksum is invalid")
    return b"".join(rows[:2]) + xz_hash + b"  rootfs.squashfs\n"


def verify_manifest(directory, mode, names, expected_digest):
    manifest = read(directory / "evidence.sha256")
    manifest_digest = digest(manifest)
    if expected_digest is not None and manifest_digest != expected_digest:
        raise ValueError("the rehearsal checksum inventory differs from the independently pinned inventory")
    content = {name: read(directory / name, 2 * 1024 * 1024 if name.endswith(".log") else 65536) for name in names}
    expected_names = set(content)
    for row in manifest.splitlines(keepends=True):
        match = re.fullmatch(rb"([0-9a-f]{64})  (?:\./)?([a-zA-Z0-9._-]+)\n", row)
        if match is None:
            raise ValueError("invalid rehearsal checksum row")
        name = match[2].decode("ascii")
        if name not in expected_names or digest(content[name]).encode("ascii") != match[1]:
            raise ValueError("rehearsal checksum or file roster differs")
        expected_names.remove(name)
    preboot_check = "preboot_approved_manifests=matched\n" if APPROVED_MANIFESTS_RECORD in content else ""
    native_check = "native_xz_comparison=matched\n" if mode in NATIVE_MODES else ""
    if mode in NATIVE_FALLBACK_MODES:
        native_check += "native_fallback_xz_comparison=matched\n"
    summary = (f"format=phantowd-rc0-archive-rehearsal-v1\nmode={mode}\nscope=qemu-armv5\n"
               "checkout_records=verified\nboot_files_before_and_after=verified\nflashable=no\ninstallable=no\n"
               f"release_preview=matched\n{preboot_check}{native_check}evidence_sha256={manifest_digest}\n").encode("ascii")
    if expected_names or read(directory / "rehearsal.txt") != summary:
        raise ValueError("rehearsal completion record or file roster differs")
    for record_name, artifact in (("fallback-review-api.sha256", b"fallback-review-api"),
                                  ("initiator.sha256", b"iscsi-initiator")):
        record = content.get(record_name)
        if record is not None and re.fullmatch(rb"[0-9a-f]{64}  " + artifact + b"\n", record) is None:
            raise ValueError(f"{record_name} has an invalid checksum row")
    return content, manifest_digest


def check_management_rollback(content, boot, lines, mode="management-rollback", require_seed_rollback=False):
    interrupted = mode not in ("management-rollback", "native-xz-rollback")
    if require_seed_rollback and interrupted:
        raise ValueError("seed rollback evidence requires a clean management rollback")
    pending = mode.endswith("-staged-interruption")
    incomplete = mode.endswith("-partial-interruption")
    with tempfile.TemporaryDirectory(prefix="phantowd-tls-evidence-") as directory:
        command = ["sh", SUPPORT / "qemu-rc0-check-tls-persistence.sh"]
        if mode in SIGNED_TLS_PUBLICATION_MODES:
            command.append(f"--{mode}")
        elif incomplete:
            command.append("--incomplete-publication")
        elif pending:
            command.append("--pending-publication")
        elif mode in ("native-xz-interruption", NATIVE_FALLBACK_MANAGEMENT_MODE):
            command.append(f"--{mode}")
        elif mode == "native-xz-rollback":
            command.append("--native-xz-seed-rollback" if require_seed_rollback else "--native-xz-rollback")
        elif interrupted:
            command.append("--interrupted")
        elif require_seed_rollback:
            command.append("--seed-rollback")
        expected = []
        for phase, role in MANAGEMENT_BOOTS:
            name = f"rc0-management.{phase}.log"
            path = Path(directory) / name
            path.write_bytes(content[name])
            command.append(path)
            boot_set = digest(boot[ROLES.index(role)])
            expected.append(f"PHANTOWD_RC0_TLS_ARCHIVE_BOOT phase={phase} role={role} boot_set_sha256={boot_set}")
            marker = ("PHANTOWD_RC0_TLS_GUEST_INTERRUPTED " if interrupted and phase == "verify"
                      else "PHANTOWD_RC0_SUPERVISOR_READY ")
            expected.extend(line for line in content[name].decode("utf-8", errors="replace").splitlines()
                            if line.startswith(marker))
        checked = subprocess.run(
            command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=15, check=False,
        )
    summary = TLS_PERSISTENCE + (" interruption=verified" if interrupted else "")
    if incomplete:
        summary = TLS_INCOMPLETE
    elif pending:
        summary += " publication=reviewed"
    if checked.returncode != 0 or checked.stdout != summary + "\n":
        requirement = " and seed rollback evidence" if require_seed_rollback else ""
        raise ValueError("the management logs lack ordered authenticated TLS persistence" + requirement)
    expected.append(summary)
    if [line for line in lines if line.startswith("PHANTOWD_RC0_")] != expected:
        raise ValueError("the management log differs from the verified fallback, candidate and fallback boot order")


def check_password_logs(logs, pair, native, *, native_fallback=False):
    seed, candidate, fallback = (data.decode("utf-8", errors="replace").splitlines() for data in logs)
    candidate_root = pair["SQUASHFS_ROOT"] if native else pair["EXT2_ROOT"]
    fallback_root = pair["SQUASHFS_ROOT"] if native_fallback else pair["EXT2_ROOT"]
    roots = (fallback_root, candidate_root, fallback_root)
    certificate = "PHANTOWD_RC0_TLS_CERTIFICATE phase="
    seed_certificates = [line for line in seed if line.startswith(certificate)]
    original = re.fullmatch(certificate + r"seed sha256=([0-9a-f]{64})", seed_certificates[0]) if len(seed_certificates) == 1 else None
    if original is None:
        raise ValueError("the password rehearsal lacks a unique seed certificate")
    retained = certificate + "admin-password-reopen sha256=" + original[1]
    outcome = ("PHANTOWD_RC0_ADMIN_PASSWORD_FALLBACK old=refused new=authenticated policy=observed" if native else
               "PHANTOWD_RC0_ADMIN_PASSWORD_REOPEN old=refused new=authenticated revision=2 policy=observed")
    unmount = "PHANTOWD_RC0_STATE_UNMOUNTED phase="
    reboot = "reboot: Restarting system"
    recovery = "EXT4-fs (sdb): recovery complete"
    terminal_events = ("PHANTOWD_RC0_ADMIN_PASSWORD_", certificate, unmount, reboot)
    state_disks = []
    for log, root in zip((seed, candidate, fallback), roots, strict=True):
        mounts = [line for line in log if line.startswith("VFS: Mounted root ")]
        if mounts != [root] or any("Kernel panic" in line or "PHANTOWD_RC0_SUPERVISOR_FAILED" in line for line in log):
            raise ValueError("the password rehearsal lacks the recorded read-only root or contains a guest failure")
        state_mounts = [(index, match[1]) for index, line in enumerate(log)
                        if (match := PASSWORD_STATE_MOUNT.fullmatch(line))]
        first_event = next((index for index, line in enumerate(log) if line.startswith(terminal_events)), -1)
        if len(state_mounts) != 1 or not log.index(root) < state_mounts[0][0] < first_event:
            raise ValueError("the password rehearsal lacks an ordered writable ext4 state mount")
        state_disks.append(state_mounts[0][1])
    if len(set(state_disks)) != 1:
        raise ValueError("the password rehearsal did not reopen the original ext4 state disk")
    if ([line for line in seed if line.startswith(terminal_events)] != [original[0], unmount + "seed", reboot]
            or [line for line in candidate if line.startswith(terminal_events)] != [PASSWORD_READY, PASSWORD_CUT]
            or [line for line in fallback if line.startswith(terminal_events) or line.endswith(recovery)]
            != [recovery, retained, outcome, unmount + "rotated", reboot]):
        raise ValueError("the password rehearsal lacks ordered rotation, interruption, recovery or unchanged TLS evidence")
    result = "rollback=verified" if native else "revision=2"
    return f"PHANTOWD_RC0_ADMIN_PASSWORD_RECOVERY cut=verified {result} tls=retained scope=qemu-armv5"


def check_runner(mode, content, boot, pair, require_preparation_boot=False, require_service_boot_sets=False,
                 require_seed_rollback=False, *, require_first_boot_deadline=False, require_fallback_approval=False,
                 require_share_remap=False, samba_versions=None):
    lines = content["runner.log"].decode("utf-8", errors="replace").splitlines()
    if mode in NATIVE_PASSWORD_MODES:
        logs = (content[f"rc0-management.{phase}.log"] for phase, _ in MANAGEMENT_BOOTS)
        summary = check_password_logs(logs, pair, True, native_fallback=mode == NATIVE_FALLBACK_PASSWORD_MODE)
        expected = []
        for phase, role in MANAGEMENT_BOOTS:
            boot_set = digest(boot[ROLES.index(role)])
            expected.append(f"PHANTOWD_RC0_ADMIN_PASSWORD_ARCHIVE_BOOT phase={phase} role={role} boot_set_sha256={boot_set}")
            if phase == "verify":
                expected.append(PASSWORD_CUT)
        if [line for line in lines if line.startswith("PHANTOWD_RC0_")] != [*expected, summary]:
            raise ValueError("the password rehearsal runner has the wrong fallback, candidate and fallback boot order")
        return
    if mode in (*MANAGEMENT_MODES, *NATIVE_MANAGEMENT_MODES, *SIGNED_TLS_PUBLICATION_MODES, NATIVE_FALLBACK_MANAGEMENT_MODE):
        return check_management_rollback(content, boot, lines, mode,
                                         require_seed_rollback and mode in ("management-rollback", "native-xz-rollback"))
    if mode in TRIAL_MODES:
        sets = f"RC0 trial boot sets candidate_sha256={digest(boot[0])} fallback_sha256={digest(boot[1])}"
        markers = (sets, *TRIAL_MARKERS)
        prefix = ("RC0 trial boot sets ", "PHANTOWD_UPDATE_TRIAL_", "PHANTOWD_REVISIONSTORE_MEDIA_COMPLETE ")
        seen = [line for line in lines if line.startswith(prefix) and "PREPARED " not in line]
        if seen != list(markers) or lines[-1:] != [TRIAL_MARKERS[-1]] or any(
                line.startswith(("--- FAIL:", "--- SKIP:", "FAIL")) or "Kernel panic" in line for line in lines):
            raise ValueError("the trial log lacks the ordered interruption and fallback evidence")
        # The schema 4 preview has already checked all four native boots and the full approval sequence.
        if mode != NATIVE_FALLBACK_TRIAL_MODE and (
                require_fallback_approval or require_first_boot_deadline or require_preparation_boot or mode == NATIVE_TRIAL_MODE):
            suffix = "first-boot-deadline" if require_first_boot_deadline else "preparation-boot"
            if require_fallback_approval:
                suffix = "fallback-approval"
            profile = "verify-native-trial" if mode == NATIVE_TRIAL_MODE else "verify-trial"
            checked = subprocess.run(
                ["awk", "-v", f"mode={profile}-{suffix}", "-f",
                 str(SUPPORT / "tests/verify-rc0-update-trial-log.awk")],
                input=content["runner.log"], timeout=15, check=False,
            )
            if checked.returncode != 0:
                if require_fallback_approval:
                    raise ValueError("the trial log lacks the ordered fallback approval recovery and reboot proof")
                if require_first_boot_deadline:
                    raise ValueError("the trial log lacks the ordered first-boot deadline proof")
                raise ValueError("the trial log lacks the fallback reader preflight and ordered preparation evidence")
        return

    native_fallback = mode in NATIVE_FALLBACK_SERVICE_MODES
    native = mode in NATIVE_SERVICE_MODES or native_fallback
    service_mode = mode.removeprefix("native-xz-").removeprefix("fallback-")
    seed, interrupt, fallback = PHASES[service_mode]
    ready = "guests=2 normal_init=true nftables=true host_network=none"
    prefix = pair["INTERRUPTIONS"][interrupt]
    expected = [
        f"PHANTOWD_RC0_{seed.replace('-', '_').upper()}_READY {ready}",
        f"PHANTOWD_RC0_{prefix}_INTERRUPTED signal=SIGKILL guests=2 synced=true clean_shutdown=false",
        f"PHANTOWD_RC0_{fallback.replace('-', '_').upper()}_READY {ready}",
    ]
    seen = [line for line in lines if line.startswith("PHANTOWD_RC0_")]
    remap_records = [line for line in seen if line.startswith(SHARE_REMAP)]
    if require_share_remap or remap_records:
        expected_remap = (f"{SHARE_REMAP} protocol=nfs "
                          "identity_map=verified tree=verified archive=verified")
        if service_mode != SHARE_REMAP_MODE or remap_records != [expected_remap] or seen[:1] != remap_records:
            raise ValueError("the NFS share remap record must precede the archive boots")
        seen = seen[1:]
    if native or require_service_boot_sets or any(line.startswith(SERVICE_BOOT) for line in seen):
        ordered = []
        for phase, role, outcome in zip(
                (seed, interrupt, fallback), ("fallback", "candidate", "fallback"), expected, strict=True):
            boot_set = digest(boot[ROLES.index(role)])
            ordered.extend((f"{SERVICE_BOOT} phase={phase} role={role} boot_set_sha256={boot_set}", outcome))
        if seen != ordered:
            raise ValueError("the runner log lacks the ordered service boot sets and outcomes")
    elif seen != expected:
        raise ValueError("the service log lacks the ordered seed, interruption and fallback evidence")
    if native_fallback:
        original_mounts = None
        for phase in (seed, interrupt, fallback):
            server = guest_log(content, phase, "server")
            mounts = sorted(SERVICE_ARCHIVE_MOUNT.findall(server))
            if ([device for device, _ in mounts] != ["sdb", "sdc"] or mounts[0][1] == mounts[1][1]
                    or (original_mounts is not None and mounts != original_mounts)):
                raise ValueError(f"the {service_mode} rehearsal lacks the same writable state and data disks across all boots")
            original_mounts = mounts
            if phase == fallback:
                lines = server.splitlines()
                if any(lines.count(f"EXT4-fs ({device}): recovery complete") != 1 for device, _ in mounts):
                    raise ValueError(f"the native fallback lacks journal recovery on both data and state disks for {service_mode}")
    candidate_samba, fallback_samba = samba_versions or (None, None)
    for role in ("server", "client"):
        if not pair["has_interruption_checkpoint"](interrupt, role, guest_log(content, interrupt, role),
                                                   squashfs=native, samba_version=candidate_samba):
            raise ValueError(f"the {role} log lacks the retained interruption checkpoint")
        for phase in (seed, fallback):
            guest_lines = guest_log(content, phase, role).splitlines()
            if native_fallback and (guest_lines.count(pair["SQUASHFS_ROOT"]) != 1 or pair["EXT2_ROOT"] in guest_lines):
                raise ValueError(f"the {phase} {role} log lacks the read-only SquashFS fallback mount")
            if native and not native_fallback and (guest_lines.count(pair["EXT2_ROOT"]) != 1 or pair["SQUASHFS_ROOT"] in guest_lines):
                raise ValueError(f"the {phase} {role} log lacks the read-only ext2 fallback mount")
            if not pair["has_clean_guest_markers"](phase, role, guest_lines,
                                                   archive_rollback=service_mode == "smb-interruption",
                                                   samba_version=fallback_samba):
                raise ValueError(f"the {phase} {role} log lacks clean completion evidence")


def load_mode_evidence(mode, directory, expected_evidence_digest):
    if directory.is_symlink():
        raise ValueError("unexpected files in the recovery evidence directory")
    present = {item.name for item in directory.iterdir()}
    names = expected_files(mode) | (present & {APPROVED_MANIFESTS_RECORD})
    if mode in SAMBA_RECOVERY_MODES and present.intersection(SAMBA_LICENSE_RECORDS):
        names.update(SAMBA_LICENSE_RECORDS)
    if present != names | {"evidence.sha256", "rehearsal.txt"}:
        raise ValueError("unexpected files in the recovery evidence directory")
    return verify_manifest(directory, mode, names, expected_evidence_digest)


def verify_mode_records(mode, content, receipts, preview_digest, require_preparation_boot=False,
                        require_service_boot_sets=False, approved_manifests=None, require_seed_rollback=False,
                        approved_xz_sha256=None, *, require_signed_native=False, require_first_boot_deadline=False,
                        require_fallback_approval=False, require_share_remap=False,
                        approved_fallback_xz_sha256=None):
    pair = runpy.run_path(str(SUPPORT / "qemu-rc0-pair.py"))
    preview = runpy.run_path(str(SUPPORT / "verify-rc0-release-preview.py"))
    boot = [verify_records(content, role, receipt, preview["parse_receipt"](receipt)[0], pair["RC0_LANE"])
            for role, receipt in zip(ROLES, receipts, strict=True)]
    if boot[0].splitlines()[-1] == boot[1].splitlines()[-1]:
        raise ValueError("candidate and fallback root filesystems must differ")
    if digest(content["release-preview.json"]) != preview_digest:
        raise ValueError("the retained release preview differs from the independently pinned preview")
    plan = json.loads(content["release-preview.json"].decode("utf-8"), object_pairs_hook=preview["unique_object"])
    if not preview["matches_preview"](plan, content["candidate-comparison.txt"], content["fallback-comparison.txt"],
                                      approved_manifests):
        raise ValueError("the retained release preview differs from the verified receipts or approved manifests")
    if APPROVED_MANIFESTS_RECORD in content:
        candidate = plan["verification"]["manifest_sha256"]
        fallback = plan["fallback"]["verification"]["manifest_sha256"]
        expected = f"{candidate}  candidate-manifest.json\n{fallback}  fallback-manifest.json\n".encode("ascii")
        if content[APPROVED_MANIFESTS_RECORD] != expected:
            raise ValueError("the preboot manifest digests differ from the verified preview")
    if mode in NATIVE_MODES:
        native_inputs = [approved_xz_sha256]
        if mode in NATIVE_FALLBACK_MODES:
            native_inputs.append(approved_fallback_xz_sha256)
        signed = require_signed_native or mode in SIGNED_NATIVE_MODES
        for index, pin in enumerate(native_inputs):
            role = ROLES[index]
            _, embedded = preview["split_native_release"](receipts[index])
            comparison = content[f"{role}-xz-comparison.txt"]
            if (signed and not embedded) or (embedded and embedded != comparison):
                raise ValueError(f"the XZ comparison differs from the signed {role} payload roster")
            native_boot = native_boot_checksums(comparison, pin or "", content[f"{role}-source.txt"], boot[index])
            if content[f"{role}-xz-boot.sha256"] != native_boot:
                raise ValueError(f"the {role} native XZ boot record differs from the approved comparison")
            boot[index] = native_boot
        if signed and (approved_manifests is None
                or APPROVED_MANIFESTS_RECORD not in content or plan.get("rc0_native_trial_images") != {
                    "candidate_sha256": digest(boot[0]), "fallback_sha256": digest(boot[1]),
                }):
            raise ValueError("the native rehearsal differs from the signed candidate and fallback boot sets")
        if mode in NATIVE_FALLBACK_MODES and plan["schema_version"] != 4:
            raise ValueError("the native fallback rehearsal requires a schema 4 preview")
        if mode == NATIVE_FALLBACK_TRIAL_MODE and not preview["matches_native_fallback_log"](plan, content["runner.log"]):
            raise ValueError("the trial log lacks the approved native fallback boot binding and journal evidence")
    samba_versions = None
    if mode in SAMBA_RECOVERY_MODES and all(name in content for name in SAMBA_LICENSE_RECORDS):
        samba_versions = tuple(signed_samba_version(receipt, content[name], preview)
                               for receipt, name in zip(receipts, SAMBA_LICENSE_RECORDS, strict=True))
    check_runner(mode, content, boot, pair, require_preparation_boot, require_service_boot_sets,
                 require_seed_rollback, require_first_boot_deadline=require_first_boot_deadline,
                 require_fallback_approval=require_fallback_approval, require_share_remap=require_share_remap,
                 samba_versions=samba_versions)


def verify(mode, directory, candidate, fallback, preview_digest, expected_evidence_digest=None,
           require_preparation_boot=False, require_service_boot_sets=False, approved_manifests=None,
           require_seed_rollback=False, approved_xz_sha256=None, *, require_first_boot_deadline=False,
           require_fallback_approval=False, signature_check=None, require_share_remap=False,
           approved_fallback_xz_sha256=None):
    content, manifest_digest = load_mode_evidence(mode, directory, expected_evidence_digest)
    receipts = read(candidate), read(fallback)
    signatures = signature_check(receipts) if signature_check is not None else ()
    verify_mode_records(mode, content, receipts, preview_digest,
                        require_preparation_boot, require_service_boot_sets, approved_manifests, require_seed_rollback,
                        approved_xz_sha256, require_first_boot_deadline=require_first_boot_deadline,
                        require_fallback_approval=require_fallback_approval, require_share_remap=require_share_remap,
                        approved_fallback_xz_sha256=approved_fallback_xz_sha256)
    return manifest_digest, signatures


def read_campaign_pins(path, modes):
    approved = {}
    for row in read(path).splitlines(keepends=True):
        match = CAMPAIGN_PIN.fullmatch(row)
        if match is None:
            raise ValueError("invalid campaign inventory approval row")
        mode, pin = (part.decode("ascii") for part in match.groups())
        if mode not in modes or mode in approved:
            raise ValueError("unknown or duplicate campaign inventory approval")
        approved[mode] = pin
    if approved.keys() != set(modes):
        raise ValueError("campaign inventory approvals are incomplete")
    return approved


def verify_release_signatures(verifier, manifest_paths, manifests, receipt_paths, signature_inputs, receipts):
    executable = verifier.resolve(strict=True)
    if not executable.is_file():
        raise ValueError("the trusted host release verifier must be a regular file")
    key_ids = []
    for role, manifest, data, receipt_path, (signature, public_key, key_id), receipt in zip(
            ROLES, manifest_paths, manifests, receipt_paths, signature_inputs, receipts, strict=True):
        receipt_sha256 = digest(receipt)
        checked = subprocess.run(
            [str(executable), "inspect-release", "--metadata-only", "--manifest", str(manifest),
             "--signature", signature, "--public-key", public_key, "--expected-key-id", key_id,
             "--rc0-comparison-receipt", str(receipt_path), "--rc0-comparison-receipt-sha256", receipt_sha256,
             "--model", "phantowd-ex4-research", "--revision", "qemu-armv5-only", "--channel", "nightly"],
            stdin=subprocess.DEVNULL, capture_output=True, timeout=15, check=False,
        )
        if checked.returncode != 0:
            raise ValueError(f"{role} detached release signature or metadata was refused")
        report = json.loads(checked.stdout)
        if not (report["metadata_only"] is True and report["metadata_valid"] is True
                and report["signature_valid"] is True and report["artifacts_checked"] is False
                and report["installation_authorized"] is False
                and report["artifact_checksums_status"] == report["source_commit_status"] == "matched"
                and report["manifest_sha256"] == digest(data) and report["signing_key_id"] == key_id
                and report["expected_rc0_comparison_sha256"] == receipt_sha256):
            raise ValueError(f"{role} signature verification does not match the retained inputs")
        key_ids.append(f"{role}_signing_key_id={key_id}")
    return ("detached_release_signatures=verified", *key_ids)


def verify_hosted_archive_inventory(path, fields, role):
    inventory = read(path, 64 * 1024)
    pin = fields["hosted_archive_inventory_sha256"]
    if digest(inventory) != pin:
        raise ValueError(f"the {role} hosted archive inventory differs from the approved replay digest")
    attempt = re.escape(fields["run_attempt"])
    row_pattern = re.compile(
        rf"([0-9a-f]{{64}})  phantowd-rc0-([a-z0-9]+(?:-[a-z0-9]+)*)-{attempt}(?:-(one|two))?\.zip\n"
    )
    archives = {None: {}, "one": {}, "two": {}}
    for row in inventory.decode("ascii").splitlines(keepends=True):
        match = row_pattern.fullmatch(row)
        if match is None:
            raise ValueError(f"the {role} hosted archive inventory has a malformed or duplicate row")
        checksum, name, lane = match.groups()
        if name in archives[lane]:
            raise ValueError(f"the {role} hosted archive inventory has a malformed or duplicate row")
        archives[lane][name] = checksum
    lane_one, lane_two = archives["one"], archives["two"]
    guest_archives = lane_one.keys() - HOSTED_LANE_PAYLOADS
    if (archives[None].keys() != HOSTED_SINGLE_ARCHIVES or lane_one.keys() != lane_two.keys()
            or any(checksum == lane_two[name] for name, checksum in lane_one.items())
            or not HOSTED_LANE_PAYLOADS <= lane_one.keys() or guest_archives & HOSTED_SINGLE_ARCHIVES
            or not HOSTED_CORE_GUEST_ARCHIVES <= guest_archives
            or str(2 * len(guest_archives)) != fields["guest_reports_verified"]
            or str(sum(map(len, archives.values()))) != fields["hosted_archives_verified"]):
        raise ValueError(f"the {role} hosted archive roster differs from the approved replay scope")
    return f"{role}_hosted_archive_inventory_sha256={pin}"


def verify_hosted_replays(inputs, receipts, inventories=None):
    preview = runpy.run_path(str(SUPPORT / "verify-rc0-release-preview.py"))
    records = []
    inventory_paths = (None, None) if inventories is None else inventories
    for role, (path, pin), native_receipt, inventory in zip(
            ROLES, inputs, receipts, inventory_paths, strict=True):
        report = read(path)
        if digest(report) != pin:
            raise ValueError(f"the {role} hosted replay differs from its independently approved digest")
        image, _, checksums, names, _, _ = preview["parse_receipt"](native_receipt)
        research, xz = preview["split_native_release"](native_receipt)
        if not xz or not set(preview["SOURCE_FILES"]).issubset(names):
            raise ValueError(f"the {role} signed native receipt lacks corresponding-source evidence")
        raw_rows = re.findall(rb"^([a-z0-9_]+)=([a-z0-9,-]+)\n", report, re.MULTILINE)
        fields = {key.decode("ascii"): value.decode("ascii") for key, value in raw_rows}
        if not report.endswith(b"\n") or len(fields) != len(raw_rows) or len(raw_rows) != len(report.splitlines()):
            raise ValueError(f"the {role} hosted replay has missing, malformed or repeated fields")
        payload_digests = {}
        for row in checksums.decode("ascii").splitlines():
            checksum, name = row.split("  ", 1)
            payload_digests[name] = checksum
        image_identity = (line.decode("ascii").split("=", 1) for line in image.splitlines()[1:5])
        required = dict(image_identity)
        required.update(
            format="phantowd-rc0-verified-run-v1", lanes="one,two", flashable="no", installable="no",
            comparison_sha256=digest(image), xz_comparison_sha256=digest(xz),
            research_release_sha256=digest(research), native_release_sha256=digest(native_receipt),
            sbom_lanes_verified="one,two", spdx_schema_sha256=payload_digests["spdx.schema.json"],
        )
        if (any(fields.get(key) != value for key, value in required.items())
                or not SHA256.fullmatch(fields.get("hosted_archive_inventory_sha256", ""))
                or any(not re.fullmatch(r"[1-9][0-9]*", fields.get(key, ""))
                       for key in ("guest_reports_verified", "hosted_archives_verified"))):
            raise ValueError(f"the {role} hosted replay does not verify the exact signed build, source and both SBOM lanes")
        records.append(f"{role}_hosted_replay_sha256={pin}")
        if inventory is not None:
            records.append(verify_hosted_archive_inventory(inventory, fields, role))
    if inventories is not None:
        records.append("hosted_archive_inventories=matched")
    return (*records, "source_and_sbom_replays=matched")


def verify_campaign(campaign, directory, candidate, fallback, preview_digest, approvals, require_preparation_boot=False,
                    require_service_boot_sets=False, approved_manifests=None, require_seed_rollback=False,
                    approved_xz_sha256=None, *, require_first_boot_deadline=False, require_fallback_approval=False,
                    require_password_interruption=False, require_tls_publication_interruptions=False,
                    signature_check=None, approved_fallback_xz_sha256=None, approved_hosted_replays=None,
                    hosted_archive_inventories=None):
    modes = CAMPAIGNS[campaign]
    native = campaign in NATIVE_CAMPAIGNS
    native_fallback = campaign == NATIVE_FALLBACK_CAMPAIGN
    if require_password_interruption:
        if not native:
            raise ValueError("password interruption applies only to the native XZ campaign")
        password_mode = NATIVE_FALLBACK_PASSWORD_MODE if native_fallback else NATIVE_PASSWORD_MODE
        modes = (*modes, password_mode)
    if require_tls_publication_interruptions:
        if not native:
            raise ValueError("TLS publication interruptions apply only to the native XZ campaign")
        tls_modes = NATIVE_FALLBACK_TLS_PUBLICATION_MODES if native_fallback else NATIVE_TLS_PUBLICATION_MODES
        modes = (*modes, *tls_modes)
    approved = read_campaign_pins(approvals, modes)
    if directory.is_symlink() or not directory.is_dir():
        raise ValueError("a recovery campaign evidence directory is required")
    native_records = ()
    if native:
        if approved_manifests is None or not SHA256.fullmatch(approved_xz_sha256 or ""):
            raise ValueError("the native XZ campaign requires the XZ comparison pin and both approved manifests")
        if {entry.name for entry in directory.iterdir()} != set(modes):
            raise ValueError("unexpected recovery campaign evidence roster")
        require_preparation_boot = True
        require_service_boot_sets = True
        native_records = (
            f"native_xz_comparison_sha256={approved_xz_sha256}",
            f"candidate_manifest_sha256={digest(approved_manifests[0])}",
            f"fallback_manifest_sha256={digest(approved_manifests[1])}",
        )
    if native_fallback:
        if signature_check is None or not SHA256.fullmatch(approved_fallback_xz_sha256 or ""):
            raise ValueError("the native fallback campaign requires detached signature verification and the fallback XZ comparison pin")
        require_fallback_approval = True
        native_records += (f"native_fallback_xz_comparison_sha256={approved_fallback_xz_sha256}",)
    receipts = read(candidate), read(fallback)
    if approved_hosted_replays is not None:
        native_records += verify_hosted_replays(approved_hosted_replays, receipts, hosted_archive_inventories)
    signatures = signature_check(receipts) if signature_check is not None else ()
    for mode in modes:
        try:
            content, _ = load_mode_evidence(mode, directory / mode, approved[mode])
            verify_mode_records(mode, content, receipts, preview_digest,
                                require_preparation_boot, require_service_boot_sets, approved_manifests,
                                require_seed_rollback, approved_xz_sha256, require_signed_native=native,
                                require_first_boot_deadline=require_first_boot_deadline,
                                require_fallback_approval=require_fallback_approval,
                                require_share_remap=native_fallback and mode == NATIVE_FALLBACK_NFS_MODE,
                                approved_fallback_xz_sha256=approved_fallback_xz_sha256)
        except (OSError, ValueError) as error:
            raise ValueError(f"{mode}: {error}") from error
    preparation = ("trial_preparation_evidence=verified",) if require_preparation_boot or require_first_boot_deadline or require_fallback_approval else ()
    deadline = ("trial_first_boot_deadline=verified",) if require_first_boot_deadline or require_fallback_approval else ()
    approval = ("trial_fallback_approval=verified",) if require_fallback_approval else ()
    password_interruption = ("admin_password_interruption=verified",) if require_password_interruption else ()
    tls_publication = ("tls_publication_interruptions=verified",) if require_tls_publication_interruptions else ()
    service_boot_sets = ("service_boot_sets=verified",) if require_service_boot_sets else ()
    seed_rollback = ("seed_rollback=verified",) if require_seed_rollback else ()
    manifest_check = ("approved_manifests=matched",) if approved_manifests is not None else ()
    format_version = {
        "campaign": "phantowd-rc0-recovery-campaign-v1",
        NATIVE_CAMPAIGN: "phantowd-rc0-native-xz-recovery-campaign-v1",
        NATIVE_FALLBACK_CAMPAIGN: "phantowd-rc0-native-xz-fallback-campaign-v1",
    }
    return (
        f"format={format_version[campaign]}",
        "scope=qemu-armv5",
        f"candidate_comparison_sha256={digest(receipts[0])}",
        f"fallback_comparison_sha256={digest(receipts[1])}",
        f"release_preview_sha256={preview_digest}",
        *native_records,
        *(f"{mode} {approved[mode]}" for mode in modes),
        *preparation,
        *deadline,
        *approval,
        *password_interruption,
        *tls_publication,
        *service_boot_sets,
        *seed_rollback,
        *manifest_check,
        *signatures,
        "independent_pins=matched",
        "flashable=no",
        "installable=no",
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    if sys.argv[1:2] == ["--admin-password-logs"]:
        parser.add_argument("scope", choices=("ext2", "native-xz", "native-xz-fallback"))
        parser.add_argument("logs", nargs=3, type=Path)
        args = parser.parse_args(sys.argv[2:])
        try:
            pair = runpy.run_path(str(SUPPORT / "qemu-rc0-pair.py"))
            logs = (read(path, 2 * 1024 * 1024) for path in args.logs)
            print(check_password_logs(logs, pair, args.scope != "ext2",
                                      native_fallback=args.scope == "native-xz-fallback"))
        except (OSError, ValueError) as error:
            parser.exit(1, f"RC0 administrator password check failed: {error}\n")
        return
    if sys.argv[1:2] == ["--samba-version"]:
        parser.add_argument("receipt", type=Path)
        parser.add_argument("license_inventory", type=Path)
        args = parser.parse_args(sys.argv[2:])
        try:
            preview = runpy.run_path(str(SUPPORT / "verify-rc0-release-preview.py"))
            print(signed_samba_version(read(args.receipt), read(args.license_inventory, 65536), preview))
        except (OSError, ValueError) as error:
            parser.exit(1, f"RC0 Samba package check failed: {error}\n")
        return
    if sys.argv[1:2] == ["--native-xz-input"]:
        for name in ("comparison", "approved_sha256", "source", "boot"):
            parser.add_argument(name, type=str if name == "approved_sha256" else Path)
        args = parser.parse_args(sys.argv[2:])
        try:
            sys.stdout.buffer.write(native_boot_checksums(read(args.comparison), args.approved_sha256,
                                                           read(args.source), read(args.boot)))
        except (OSError, ValueError) as error:
            parser.exit(1, f"RC0 native XZ input check failed: {error}\n")
        return
    parser.add_argument("mode", choices=(*CAMPAIGN_MODES, *NATIVE_MODES, *CAMPAIGNS))
    for name in ("evidence", "candidate_receipt", "fallback_receipt"):
        parser.add_argument(name, type=Path)
    parser.add_argument("approved_preview_sha256", help="SHA-256 recorded separately when approving the paired preview")
    parser.add_argument("--require-preparation-boot", action="store_true",
                        help="require the fallback reader preflight and preparation evidence in the trial log")
    parser.add_argument("--require-first-boot-deadline", action="store_true",
                        help="require ordered evidence of a missed first boot observation in the trial log")
    parser.add_argument("--require-fallback-approval", action="store_true",
                        help="require the first-boot deadline, exact fallback approval recovery and refusal after reboot")
    parser.add_argument("--require-password-interruption", action="store_true",
                        help="require a separately pinned administrator password interruption in the native XZ campaign")
    parser.add_argument("--require-tls-publication-interruptions", action="store_true",
                        help="require separately pinned staged and partial TLS publication interruptions in the native XZ campaign")
    parser.add_argument("--require-service-boot-sets", action="store_true",
                        help="require the recorded boot set for each phase of a service interruption")
    parser.add_argument("--require-share-remap", action="store_true",
                        help="require the verified share restore and identity mapping before the NFS boots")
    parser.add_argument("--require-seed-rollback", action="store_true",
                        help="require seed persistence evidence in all three management rollback boots")
    parser.add_argument("--approved-manifests", nargs=2, type=Path, metavar=("CANDIDATE", "FALLBACK"),
                        help="exact bytes of the two independently signature-verified manifests")
    parser.add_argument("--verify-signatures-with", type=Path, metavar="PHANTOWD_LAB",
                        help="trusted host binary for an offline check of both detached signatures")
    for role in ROLES:
        parser.add_argument(f"--{role}-signature", nargs=3, metavar=("SIGNATURE", "PUBLIC_KEY", "KEY_ID"),
                            help=f"detached {role} signature, raw Ed25519 key and independently approved fingerprint")
    parser.add_argument("--approved-xz-sha256",
                        help="independently approved comparison digest for native XZ recovery")
    parser.add_argument("--approved-fallback-xz-sha256",
                        help="independently approved fallback comparison digest for native XZ fallback")
    parser.add_argument("--approved-hosted-replays", nargs=4,
                        metavar=("CANDIDATE_REPORT", "CANDIDATE_SHA256", "FALLBACK_REPORT", "FALLBACK_SHA256"),
                        help="independently pinned source and SBOM replay reports for the signed native fallback pair")
    parser.add_argument("--hosted-archive-inventories", nargs=2, type=Path,
                        metavar=("CANDIDATE_INVENTORY", "FALLBACK_INVENTORY"),
                        help="check the retained archive checksum rosters against the two pinned hosted replays")
    pins = parser.add_mutually_exclusive_group()
    pins.add_argument("--expected-evidence-sha256", help="SHA-256 of evidence.sha256 recorded separately after the rehearsal")
    pins.add_argument("--approved-inventories", type=Path, help="file of independently approved MODE SHA256 rows for the campaign")
    args = parser.parse_args()
    if not SHA256.fullmatch(args.approved_preview_sha256):
        parser.error("the approved preview SHA-256 must be 64 lowercase hex digits")
    if args.expected_evidence_sha256 is not None and not SHA256.fullmatch(args.expected_evidence_sha256):
        parser.error("--expected-evidence-sha256 must be 64 lowercase hex digits")
    if (args.mode in CAMPAIGNS) != (args.approved_inventories is not None):
        parser.error("--approved-inventories is required for campaign modes and applies only to those modes")
    if args.require_preparation_boot and args.mode not in (*TRIAL_MODES, *CAMPAIGNS):
        parser.error("--require-preparation-boot applies to journal trial and campaign modes")
    if args.require_first_boot_deadline and args.mode not in (*TRIAL_MODES, *CAMPAIGNS):
        parser.error("--require-first-boot-deadline applies to journal trial and campaign modes")
    if args.require_fallback_approval and args.mode not in (*TRIAL_MODES, *CAMPAIGNS):
        parser.error("--require-fallback-approval applies to journal trial and campaign modes")
    if args.require_password_interruption and args.mode not in NATIVE_CAMPAIGNS:
        parser.error("--require-password-interruption applies only to the native XZ campaign")
    if args.require_tls_publication_interruptions and args.mode not in NATIVE_CAMPAIGNS:
        parser.error("--require-tls-publication-interruptions applies only to the native XZ campaign")
    if args.require_service_boot_sets and args.mode not in (*PHASES, *NATIVE_SERVICE_MODES, *NATIVE_FALLBACK_SERVICE_MODES, *CAMPAIGNS):
        parser.error("--require-service-boot-sets applies to service interruption and campaign modes")
    if args.require_share_remap and args.mode.removeprefix("native-xz-").removeprefix("fallback-") != SHARE_REMAP_MODE:
        parser.error("--require-share-remap applies to individual NFS interruption modes")
    if args.require_seed_rollback and args.mode not in ("management-rollback", "native-xz-rollback", "campaign", NATIVE_CAMPAIGN):
        parser.error("--require-seed-rollback applies to management rollback and campaign modes")
    if args.mode in (*NATIVE_MODES, *NATIVE_CAMPAIGNS):
        if not SHA256.fullmatch(args.approved_xz_sha256 or ""):
            parser.error("--approved-xz-sha256 is required for native XZ recovery")
    elif args.approved_xz_sha256 is not None:
        parser.error("--approved-xz-sha256 applies only to native XZ recovery")
    if args.mode in (*NATIVE_FALLBACK_MODES, NATIVE_FALLBACK_CAMPAIGN):
        if not SHA256.fullmatch(args.approved_fallback_xz_sha256 or ""):
            parser.error("--approved-fallback-xz-sha256 is required for native XZ fallback")
    elif args.approved_fallback_xz_sha256 is not None:
        parser.error("--approved-fallback-xz-sha256 applies only to native XZ fallback")
    if args.mode in (*SIGNED_NATIVE_MODES, *NATIVE_CAMPAIGNS) and args.approved_manifests is None:
        parser.error("--approved-manifests is required for the native XZ campaign and signed native interruption modes")
    if args.approved_hosted_replays is not None:
        if args.mode != NATIVE_FALLBACK_CAMPAIGN or not all(SHA256.fullmatch(pin) for pin in args.approved_hosted_replays[1::2]):
            parser.error("--approved-hosted-replays requires the native fallback campaign and both SHA-256 pins")
    elif args.hosted_archive_inventories is not None:
        parser.error("--hosted-archive-inventories requires both pinned hosted replays")
    signatures = args.candidate_signature, args.fallback_signature
    if args.mode == NATIVE_FALLBACK_CAMPAIGN and args.verify_signatures_with is None:
        parser.error("the native fallback campaign requires verification of both detached release signatures")
    if args.verify_signatures_with is not None or any(signatures):
        if args.verify_signatures_with is None or args.approved_manifests is None or not all(signatures):
            parser.error("signature verification requires --verify-signatures-with, --approved-manifests and both detached signatures")
        if any(not KEY_ID.fullmatch(items[2]) for items in signatures):
            parser.error("each approved key ID requires sha256: followed by 64 lowercase hexadecimal digits")
    requirements = {
        "require_preparation_boot": args.require_preparation_boot,
        "require_first_boot_deadline": args.require_first_boot_deadline,
        "require_fallback_approval": args.require_fallback_approval,
        "require_service_boot_sets": args.require_service_boot_sets,
        "require_seed_rollback": args.require_seed_rollback,
    }
    try:
        if args.approved_hosted_replays is not None:
            first, first_pin, second, second_pin = args.approved_hosted_replays
            requirements["approved_hosted_replays"] = ((Path(first), first_pin), (Path(second), second_pin))
            requirements["hosted_archive_inventories"] = args.hosted_archive_inventories
        if args.approved_xz_sha256:
            requirements["approved_xz_sha256"] = args.approved_xz_sha256
        if args.approved_fallback_xz_sha256:
            requirements["approved_fallback_xz_sha256"] = args.approved_fallback_xz_sha256
        if args.approved_manifests is not None:
            requirements["approved_manifests"] = tuple(read(path, 65536) for path in args.approved_manifests)
        if args.verify_signatures_with is not None:
            requirements["signature_check"] = partial(
                verify_release_signatures,
                args.verify_signatures_with, args.approved_manifests, requirements["approved_manifests"],
                (args.candidate_receipt, args.fallback_receipt), signatures,
            )
        if args.mode in CAMPAIGNS:
            report = verify_campaign(args.mode, args.evidence, args.candidate_receipt, args.fallback_receipt,
                                     args.approved_preview_sha256, args.approved_inventories,
                                     require_password_interruption=args.require_password_interruption,
                                     require_tls_publication_interruptions=args.require_tls_publication_interruptions,
                                     **requirements)
            print("\n".join(report))
            return
        manifest_digest, signature_report = verify(
            args.mode, args.evidence, args.candidate_receipt, args.fallback_receipt,
            args.approved_preview_sha256, args.expected_evidence_sha256, require_share_remap=args.require_share_remap,
            **requirements,
        )
    except (OSError, ValueError, RuntimeError, KeyError, TypeError, RecursionError,
            subprocess.TimeoutExpired) as error:
        parser.exit(1, f"RC0 recovery evidence check failed: {error}\n")
    print(f"Verified RC0 {args.mode} records and guest logs against both comparison receipts (QEMU only).")
    for record in signature_report:
        print(record)
    native_fallback = args.mode == NATIVE_FALLBACK_TRIAL_MODE
    if (args.require_preparation_boot or args.require_first_boot_deadline or args.require_fallback_approval
            or args.mode == NATIVE_TRIAL_MODE or native_fallback):
        print("trial_preparation_evidence=verified")
    if args.require_first_boot_deadline or args.require_fallback_approval or native_fallback:
        print("trial_first_boot_deadline=verified")
    if args.require_fallback_approval or native_fallback:
        print("trial_fallback_approval=verified")
    if args.require_service_boot_sets:
        print("service_boot_sets=verified")
    if args.require_share_remap:
        print("share_remap=verified")
    if args.require_seed_rollback:
        print("seed_rollback=verified")
    if args.approved_xz_sha256 is not None:
        print("native_xz_comparison=verified")
    if args.mode in NATIVE_FALLBACK_MODES:
        print("native_fallback_xz_comparison=verified")
    if args.approved_manifests is not None:
        print("approved_manifests=matched")
    pin = "matched" if args.expected_evidence_sha256 is not None else "unprovided"
    print(f"evidence_sha256={manifest_digest} independent_pin={pin}")


if __name__ == "__main__":
    main()
