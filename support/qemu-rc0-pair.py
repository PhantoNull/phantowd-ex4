#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors
"""Run an RC0 normal-init file service over a private Ethernet socketpair."""
from contextlib import ExitStack
from pathlib import Path
import re
import signal
import socket
import subprocess
import sys
import time


MARKERS = {
    "server": (
        "PHANTOWD_RC0_NFS_SERVER boot=init nftables=verified mounted_stop=refused "
        "https=preserved write=verified squash=verified drain=confirmed release=verified",
        "PHANTOWD_RC0_STATE_UNMOUNTED phase=nfs-server",
    ),
    "client": (
        "PHANTOWD_RC0_NFS_CLIENT transport=nfs3-tcp unlisted=dropped "
        "read=verified fsync=verified unmount=verified",
        "PHANTOWD_RC0_NFS_RESTORED_ACL ownership=matched mode=matched "
        "read=verified denied=verified",
    ),
}
SMB_CLIENT = (
    "PHANTOWD_RC0_SMB_CLIENT read=verified write=verified authenticated=verified "
    "new_connection=dropped fenced_read=verified"
)
SMB_LOSS_CLIENT = "PHANTOWD_RC0_SMB_LOSS_CLIENT read=verified write=verified new_connection=dropped"
ISCSI_LOSS_CLIENT = "PHANTOWD_RC0_ISCSI_LOSS_CLIENT original_io=verified new=dropped established=dropped"
SMB_ENROLLMENT = (
    "PHANTOWD_RC0_SMB_ENROLLMENT cli=verified early_enable=refused "
    "replacement=refused live_state=refused"
)
SMB_STOP = (
    "PHANTOWD_RC0_SMB_SERVER boot=init storage=approved busy_stop=refused "
    "https=preserved drain=verified release=verified"
)
MIXED_LISTENING = "PHANTOWD_RC0_MIXED_LISTENING scope=qemu-armv5"
SMB_INTERRUPTION = "smb-upgrade-interrupt"
PAIRS = {
    "nfs": MARKERS,
    "nfs-storage-loss": {
        "server": (
            "PHANTOWD_RC0_STORAGE_REVIEW service=nfs reason=storage_unverified",
            "PHANTOWD_RC0_NFS_STORAGE_LOSS_SERVER approved_source=replaced original_bind=retained "
            "nfsd=retained ingress=quarantined source_restored=review data=preserved https=preserved",
        ),
        "client": ("PHANTOWD_RC0_NFS_STORAGE_LOSS_CLIENT write=verified new=dropped mounted_io=blocked",),
    },
    "smb": {
        "server": (
            SMB_ENROLLMENT,
            SMB_STOP,
            "PHANTOWD_RC0_STATE_UNMOUNTED phase=smb-server",
        ),
        "client": (
            SMB_CLIENT,
            "PHANTOWD_RC0_SMB_RESTORED_ACL read=verified denied=verified",
            "PHANTOWD_RC0_SMB_RESTORED_DEFAULT_ACL new_file=verified read=verified denied=verified",
        ),
    },
    "smb-upgrade-seed": {
        "server": (
            SMB_ENROLLMENT,
            SMB_STOP,
            "PHANTOWD_RC0_SMB_UPGRADE_SEED version=4.22.11 passdb=created ownership=verified original_data=recorded",
            "PHANTOWD_RC0_STATE_UNMOUNTED phase=smb-upgrade-seed-server",
        ),
        "client": (SMB_CLIENT,),
    },
    "smb-upgrade-reopen": {
        "server": (
            "PHANTOWD_RC0_SMB_UPGRADE_ACCOUNT reprovisioning=skipped live_state=refused",
            SMB_STOP,
            "PHANTOWD_RC0_SMB_UPGRADE_REOPEN version=4.25.1 passdb=retained ownership=verified original_data=preserved",
            "PHANTOWD_RC0_STATE_UNMOUNTED phase=smb-upgrade-reopen-server",
        ),
        "client": (SMB_CLIENT, "PHANTOWD_RC0_SMB_UPGRADE_CLIENT pre_upgrade_file=verified"),
    },
    "smb-upgrade-rollback": {
        "server": (
            "PHANTOWD_RC0_SMB_UPGRADE_ACCOUNT reprovisioning=skipped live_state=refused",
            SMB_STOP,
            "PHANTOWD_RC0_SMB_UPGRADE_ROLLBACK version=4.22.11 passdb=retained ownership=verified both_checkpoints=preserved",
            "PHANTOWD_RC0_STATE_UNMOUNTED phase=smb-upgrade-rollback-server",
        ),
        "client": (SMB_CLIENT, "PHANTOWD_RC0_SMB_ROLLBACK_CLIENT pre_upgrade_file=verified upgraded_file=verified"),
    },
    SMB_INTERRUPTION: {
        "server": (
            "PHANTOWD_RC0_SMB_UPGRADE_ACCOUNT reprovisioning=skipped live_state=refused",
            "PHANTOWD_RC0_SMB_INTERRUPT_SERVER version=4.25.1 auth=verified data=synced state=synced session=held",
        ),
        "client": (
            "PHANTOWD_RC0_SMB_INTERRUPT_CLIENT authenticated=verified both_checkpoints=read session=held",
        ),
    },
    "smb-legacy": {
        "server": (
            SMB_ENROLLMENT,
            "PHANTOWD_RC0_SMB_LEGACY_SERVER boot=init storage=approved "
            "busy_stop=refused https=preserved unqualified=refused",
        ),
        "client": (SMB_CLIENT,),
    },
    "smb-loss": {
        "server": (
            SMB_ENROLLMENT,
            "PHANTOWD_RC0_SMB_LOSS_SERVER boot=init leader=lost ingress=quarantined "
            "https=preserved stop=review grant=retained",
        ),
        "client": (SMB_LOSS_CLIENT,),
    },
    "smb-storage-loss": {
        "server": (
            SMB_ENROLLMENT,
            "PHANTOWD_RC0_STORAGE_REVIEW service=smb reason=storage_unverified",
            "PHANTOWD_RC0_SMB_STORAGE_LOSS_SERVER boot=init approved_source=replaced "
            "original_bind=retained leader=settled ingress=quarantined source_restored=review "
            "data=preserved https=preserved",
        ),
        "client": (SMB_LOSS_CLIENT,),
    },
    "iscsi": {
        "server": (
            "PHANTOWD_RC0_ISCSI_SERVER boot=init storage=approved chap=retained "
            "busy_stop=refused https=preserved write=verified release=verified",
            "PHANTOWD_RC0_ISCSI_RESTORE_SERVER backup=unchanged restored_checkpoints=retained protocol_writes=verified",
            "PHANTOWD_RC0_STATE_UNMOUNTED phase=iscsi-server",
        ),
        "client": ("PHANTOWD_LIO_NETWORK_CLIENT unlisted=dropped chap=verified "
                   "new_fenced=dropped original_io=verified logout=verified",
                   "PHANTOWD_RC0_ISCSI_RESTORE_CLIENT lun_0=read lun_7=read before_write=true"),
    },
    "iscsi-loss": {
        "server": ("PHANTOWD_RC0_ISCSI_LOSS_SERVER boot=init supervisor=terminated ingress=quarantined "
                   "data=preserved mounts=retained grant=retained",),
        "client": (ISCSI_LOSS_CLIENT,),
    },
    "iscsi-storage-loss": {
        "server": (
            "PHANTOWD_RC0_STORAGE_REVIEW service=iscsi reason=storage_unverified",
            "PHANTOWD_RC0_ISCSI_STORAGE_LOSS_SERVER approved_source=replaced original_bind=retained "
            "configfs=retained ingress=quarantined source_restored=review data=preserved https=preserved",
        ),
        "client": (ISCSI_LOSS_CLIENT,),
    },
    "mixed": {
        "server": (
            MIXED_LISTENING,
            "PHANTOWD_RC0_MIXED_ROUNDS count=2 management_each_round=true original_backings=verified",
            "PHANTOWD_RC0_MIXED_SERVER boot=normal https=authenticated admitted=smb,nfs,iscsi "
            "writes=verified stop_without_drain=refused release=verified",
            "PHANTOWD_RC0_STATE_UNMOUNTED phase=mixed-server",
        ),
        "client": (
            "PHANTOWD_RC0_MIXED_CLIENT sessions=concurrent nfs=fsynced smb=readback iscsi=readback "
            "disconnect=verified",
        ),
    },
    "lio": {
        "server": (
            "PHANTOWD_LIO_PLATFORM_READY occupied=preserved foreign=preserved mounted=owned roles=released anchor=restored",
            "PHANTOWD_LIO_PLATFORM_ROLLBACK backend=refused anchor=restored",
            "PHANTOWD_LIO_ALLOCATION_READY ext4_unwritten=admitted "
            "same_size_hole=refused preflight_drift=refused",
            "PHANTOWD_LIO_ALLOCATION_PRESERVED discard_disabled=verified coverage_after_io=verified",
            "PHANTOWD_LIO_NETWORK_SERVER portal=verified busy_transport=observed "
            "fence=verified retryable_drain=verified data=verified teardown=verified",
        ),
        "client": ("PHANTOWD_LIO_NETWORK_CLIENT unlisted=dropped chap=verified "
                   "new_fenced=dropped original_io=verified logout=verified",),
    },
}

MIXED_OBSERVATION_PREFIX = "PHANTOWD_RC0_MIXED_OBSERVATION "
MIXED_OBSERVATION = re.compile(
    MIXED_OBSERVATION_PREFIX + r"scope=qemu-armv5 init_us=([0-9]{1,20})"
    r" transfer_window_us=([0-9]{1,20}) system_request_us=([0-9]{1,20})"
    r" memory_total_bytes=([0-9]{1,20}) memory_before_bytes=([0-9]{1,20})"
    r" memory_round1_bytes=([0-9]{1,20}) memory_round2_bytes=([0-9]{1,20})"
    r" cpu_active_ticks=([0-9]{1,20}) cpu_total_ticks=([0-9]{1,20})"
)


def mixed_observation_valid(lines):
    observations = [line for line in lines if line.startswith(MIXED_OBSERVATION_PREFIX)]
    if len(observations) != 1:
        return False
    observed = MIXED_OBSERVATION.fullmatch(observations[0])
    if observed is None:
        return False
    start, transfer, request, memory, before, first, second, active, ticks = map(int, observed.groups())
    return (start > 0 and 0 < request <= transfer and memory > 0
            and max(before, first, second) <= memory
            and 0 < ticks < (1 << 64) and active <= ticks)


def check_guest(protocol, role, code, log):
    lines = log.read_text(errors="replace").splitlines()
    if (code or any(lines.count(marker) != 1 for marker in PAIRS[protocol][role])
            or not any("reboot: Restarting system" in line for line in lines)
            or any("PHANTOWD_RC0_SUPERVISOR_FAILED" in line or "PHANTOWD_LIO_ERROR" in line or
                   "PHANTOWD_LIO_CLIENT_ERROR" in line or
                   "Kernel panic" in line for line in lines)):
        print("\n".join(lines[-32:]), file=sys.stderr)
        raise RuntimeError(f"RC0 {protocol} {role} fixture failed")
    if protocol == "mixed" and role == "server" and not mixed_observation_valid(lines):
        raise RuntimeError("RC0 mixed server resource observation is missing or invalid")


def wait_for_mixed_listener(worker, log, deadline):
    marker = MIXED_LISTENING.encode("ascii")
    while time.monotonic() < deadline:
        code = worker.poll()
        if code is not None:
            check_guest("mixed", "server", code, log)
            raise RuntimeError("RC0 mixed server exited before the client started")
        lines = log.read_bytes().splitlines(keepends=True)
        if lines.count(marker + b"\n") + lines.count(marker + b"\r\n") == 1:
            return
        time.sleep(0.1)
    raise RuntimeError("RC0 mixed server listener deadline expired")


def smb_interruption_ready(role, log):
    lines = log.read_text(errors="replace").splitlines()
    forbidden = ("PHANTOWD_RC0_SUPERVISOR_FAILED", "PHANTOWD_RC0_STATE_UNMOUNTED",
                 "PHANTOWD_RC0_SMB_SERVER boot=init", "PHANTOWD_RC0_SMB_CLIENT read=",
                 "reboot: Restarting system", "Kernel panic")
    if any(marker in line for line in lines for marker in forbidden):
        raise RuntimeError(f"RC0 SMB interruption {role} passed the intended stop boundary")
    counts = [lines.count(marker) for marker in PAIRS[SMB_INTERRUPTION][role]]
    if any(count > 1 for count in counts):
        raise RuntimeError(f"RC0 SMB interruption {role} repeated its observation")
    return all(counts)


def interrupt_smb_upgrade(workers, deadline):
    while time.monotonic() < deadline:
        ready = []
        for role, (worker, log) in workers.items():
            if worker.poll() is not None:
                raise RuntimeError(f"RC0 SMB interruption {role} stopped before the controller")
            ready.append(smb_interruption_ready(role, log))
        if all(ready):
            for worker, _ in workers.values():
                worker.kill()
            for role, (worker, log) in workers.items():
                if worker.wait(timeout=10) != -signal.SIGKILL or not smb_interruption_ready(role, log):
                    raise RuntimeError(f"RC0 SMB interruption {role} lacks confirmed abrupt termination")
            print("PHANTOWD_RC0_SMB_UPGRADE_INTERRUPTED signal=SIGKILL guests=2 synced=true clean_shutdown=false")
            return
        time.sleep(0.1)
    raise RuntimeError("RC0 SMB interruption readiness deadline expired")


def run(qemu, kernel, root, state, data, output, protocol="nfs"):
    workers = {}
    deadline = time.monotonic() + (95 if protocol == "nfs" else 205)
    try:
        with ExitStack() as stack:
            endpoints = tuple(stack.enter_context(endpoint) for endpoint in socket.socketpair())
            for index, (role, endpoint) in enumerate(zip(PAIRS[protocol], endpoints), 1):
                # A mixed server completes provisioning and admission on its
                # own. Keep the peer socket open and defer the second guest
                # until the fixture's rendezvous listener is accepting peers.
                if protocol == "mixed" and role == "client":
                    wait_for_mixed_listener(*workers["server"], deadline)
                fd = endpoint.fileno()
                log = Path(f"{output}.{protocol}-{role}.log")
                capture = stack.enter_context(log.open("wb"))
                init = f"init=/rc0-fixture/init phantowd.state={protocol}-{role}"
                if protocol == "lio":
                    init = "init=/usr/libexec/phantowd-lio-fixture-init phantowd.lio_idle=guarded " \
                           f"phantowd.lio_mutual=default phantowd.lio_network={role}"
                args = [
                    qemu, "-M", "versatilepb", "-cpu", "arm926", "-m", "256M",
                    "-display", "none", "-serial", "stdio", "-monitor", "none",
                    "-no-reboot", "-nic", "none",
                    "-kernel", str(kernel / "zImage"),
                    "-dtb", str(kernel / "versatile-pb.dtb"),
                    "-drive", f"file={root},if=none,id=root,format=raw,readonly=on",
                    "-device", "lsi53c895a,id=scsi0",
                    "-device", "scsi-hd,bus=scsi0.0,drive=root,serial=RC0-ROOT",
                    "-object", "rng-random,id=rng,filename=/dev/urandom",
                    "-device", "virtio-rng-pci,rng=rng",
                    "-netdev", f"socket,id=peer,fd={fd}",
                    "-device", f"rtl8139,netdev=peer,mac=52:54:00:12:34:0{index},romfile=",
                    "-append", "console=ttyAMA0 root=/dev/sda rootwait ro panic=-1 " + init,
                ]
                if role == "server":
                    if protocol != "lio":
                        args.extend([
                            "-drive", f"file={state},if=none,id=statedisk,format=raw,cache=writethrough",
                            "-device", "scsi-hd,bus=scsi0.0,drive=statedisk,serial=RC0-STATE",
                        ])
                    args.extend([
                        "-drive", f"file={data},if=none,id=datadisk,format=raw,cache=writethrough",
                        "-device", "scsi-hd,bus=scsi0.0,drive=datadisk,"
                        "serial=PHANTOWD-RC0-FIXTURE-DATA,wwn=0x500f000000000003,device_id=PHANTOWD-RC0-DATA",
                    ])
                workers[role] = (
                    subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=capture,
                                     stderr=subprocess.STDOUT, pass_fds=(fd,)),
                    log,
                )
        if protocol == SMB_INTERRUPTION:
            interrupt_smb_upgrade(workers, deadline)
            return
        pending = set(workers)
        while pending:
            for role in tuple(pending):
                worker, log = workers[role]
                code = worker.poll()
                if code is not None:
                    check_guest(protocol, role, code, log)
                    pending.remove(role)
            if pending:
                if time.monotonic() >= deadline:
                    raise RuntimeError(f"RC0 {protocol} guest deadline expired")
                time.sleep(0.1)
        prefix = protocol.replace("-", "_").upper()
        if protocol == "lio":
            print("PHANTOWD_LIO_NETWORK_READY guests=2 nftables=true host_network=none")
        else:
            print(f"PHANTOWD_RC0_{prefix}_READY guests=2 normal_init=true nftables=true host_network=none")
    finally:
        for worker, _ in workers.values():
            if worker.poll() is None:
                worker.kill()
            worker.wait(timeout=10)


if __name__ == "__main__":
    _, executable, images, rootfs, state_disk, data_disk, logs, *mode = sys.argv
    protocol = mode[0] if mode else "nfs"
    if len(mode) > 1 or protocol not in PAIRS:
        sys.exit("Invalid RC0 network fixture")
    try:
        run(executable, Path(images), rootfs, state_disk, data_disk, logs, protocol)
    except (OSError, RuntimeError, subprocess.SubprocessError) as error:
        sys.exit(str(error))
