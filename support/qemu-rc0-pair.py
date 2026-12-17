#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors
"""Run an RC0 normal-init file service over a private Ethernet socketpair."""
from contextlib import ExitStack
import hashlib
import json
import os
from pathlib import Path
import re
import runpy
import signal
import socket
import subprocess
import sys
from tempfile import TemporaryDirectory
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
        "PHANTOWD_RC0_NFS_RESTORED_DEFAULT_ACL new_file=verified ownership=matched "
        "mode=matched read=verified denied=verified write_denied=verified",
    ),
}
SMB_CLIENT = (
    "PHANTOWD_RC0_SMB_CLIENT read=verified write=verified authenticated=verified "
    "new_connection=dropped fenced_read=verified"
)
SMB_LOSS_CLIENT = "PHANTOWD_RC0_SMB_LOSS_CLIENT read=verified write=verified new_connection=dropped"
ISCSI_LOSS_CLIENT = "PHANTOWD_RC0_ISCSI_LOSS_CLIENT original_io=verified new=dropped established=dropped"
ISCSI_CLIENT = (
    "PHANTOWD_LIO_NETWORK_CLIENT unlisted=dropped chap=verified "
    "new_fenced=dropped original_io=verified logout=verified"
)
SMB_ENROLLMENT = (
    "PHANTOWD_RC0_SMB_ENROLLMENT cli=verified early_enable=refused "
    "replacement=refused live_state=refused"
)
SMB_STOP = (
    "PHANTOWD_RC0_SMB_SERVER boot=init storage=approved busy_stop=refused "
    "https=preserved drain=verified release=verified"
)
SMB_LISTENING = "PHANTOWD_RC0_SMB_LISTENING scope=qemu-armv5"
MIXED_LISTENING = "PHANTOWD_RC0_MIXED_LISTENING scope=qemu-armv5"
MIXED_SOCKET_DRAIN = (
    "PHANTOWD_RC0_MIXED_SOCKET_DRAIN tcp_listeners=zero bound_udp=zero before_start=verified after_drain=verified"
)
MIXED_SAMBA_DISABLE = "mixed-samba-disable"
MIXED_SAMBA_DISABLE_RESULT = {
    "server": ("PHANTOWD_RC0_MIXED_SAMBA_DISABLE_SERVER target_before=1 target_after=0 "
               "journal=9 smb_data=retained nfs_backing=verified iscsi_luns=2 https=admitted"),
    "client": ("PHANTOWD_RC0_MIXED_SAMBA_DISABLE_CLIENT smb_fresh=refused original_nfs_mount=fsynced "
               "original_iscsi_socket=flushed luns=2"),
}
DEFERRED_CLIENT_MARKERS = {
    "smb": SMB_LISTENING,
    "mixed": MIXED_LISTENING,
    MIXED_SAMBA_DISABLE: MIXED_LISTENING,
    "mixed-cooling-loss": MIXED_LISTENING,
    "mixed-storage-read-only": MIXED_LISTENING,
    "mixed-disk-detach": MIXED_LISTENING,
}
SQUASHFS_ROOT = "VFS: Mounted root (squashfs filesystem) readonly on device 8:0."
EXT2_ROOT = "VFS: Mounted root (ext2 filesystem) readonly on device 8:0."
REBOOT = "reboot: Restarting system"
GUEST_REBOOT = re.compile(r"(?:\[\s*[0-9]+\.[0-9]+\]\s*)?" + re.escape(REBOOT))
SMB_INTERRUPTION = "smb-upgrade-interrupt"
SMB_PACKAGE_VERSION = "PHANTOWD_RC0_SMB_PACKAGE_VERSION version="
ISCSI_INTERRUPTION = "iscsi-archive-interrupt"
NFS_INTERRUPTION = "nfs-archive-interrupt"
NFS_LOCK_INTERRUPTION = "nfs-lock-interrupt"
NFS_LOCK_RECLAIM = "nfs-lock-live"
NFS_BOOT_RECOVERY = "nfs-lock-recovery-boot"
NFS_BOOT_UNREACHABLE = "nfs-lock-recovery-unreachable"
NFS_BOOT_PROMOTED = "nfs-lock-boot-promoted"
NFS_BOOT_RETRY_REVIEW = "nfs-lock-boot-retry-review"
NFS_RECLAIM_PROTOCOLS = (NFS_LOCK_RECLAIM, NFS_BOOT_RECOVERY, NFS_BOOT_UNREACHABLE)
NFS_SERVER_CUT = "PHANTOWD_RC0_NFS_LOCK_SERVER_INTERRUPTED signal=SIGKILL client=alive"
NFS_PREPARATION_CUT = "PHANTOWD_RC0_NFS_PREPARATION_INTERRUPTED signal=SIGKILL journal=empty client=alive"
NFS_PEER_UNREACHABLE = "PHANTOWD_RC0_NFS_LOCK_RECOVERY_UNREACHABLE_READY client=isolated ingress=fenced"
NFS_LIVE_CLIENT = "PHANTOWD_RC0_NFS_LOCK_LIVE_CLIENT release=waiting"
NFS_RECLAIM_DRAIN = "PHANTOWD_RC0_NFS_LOCK_RECLAIM_DRAIN release=verified reacquire=verified drain=verified"
NFS_RECOVERY_PHASES = {
    NFS_BOOT_RECOVERY: (
        "driver", "nfs-lock-original-server", "nfs-lock-boot-preparation-server",
        "nfs-lock-boot-recovery-server", NFS_BOOT_PROMOTED + "-server", NFS_BOOT_RECOVERY + "-client",
    ),
    NFS_BOOT_UNREACHABLE: (
        "driver", "nfs-lock-original-server", "nfs-lock-boot-recovery-unreachable-server",
        NFS_BOOT_RETRY_REVIEW + "-server", NFS_BOOT_UNREACHABLE + "-client",
    ),
}
INTERRUPTIONS = {
    SMB_INTERRUPTION: "SMB_UPGRADE", ISCSI_INTERRUPTION: "ISCSI_ARCHIVE",
    NFS_INTERRUPTION: "NFS_ARCHIVE", NFS_LOCK_INTERRUPTION: "NFS_LOCK",
}
PAIRS = {
    "nfs": MARKERS,
    NFS_LOCK_INTERRUPTION: {
        "server": ("PHANTOWD_RC0_NFS_LOCK_INTERRUPT_SERVER lock=conflict state=fsynced data=verified",),
        "client": ("PHANTOWD_RC0_NFS_LOCK_INTERRUPT_CLIENT lock=held data=fsynced",),
    },
    NFS_INTERRUPTION: {
        "server": ("PHANTOWD_RC0_NFS_INTERRUPT_SERVER policy=retained ownership=verified "
                   "data=synced state=synced active=verified",),
        "client": ("PHANTOWD_RC0_NFS_INTERRUPT_CLIENT prior_files=verified new_write=fsynced "
                   "readback=verified mount=held",),
    },
    NFS_LOCK_RECLAIM: {
        "server": (
            "PHANTOWD_RC0_NFS_DELIVERY attempt=durable acknowledgement=durable replay=refused",
            "PHANTOWD_RC0_NFS_LOCK_RECLAIM_SERVER before=free notification=acknowledged after=conflict",
            NFS_RECLAIM_DRAIN,
            "PHANTOWD_RC0_STATE_UNMOUNTED phase=nfs-lock-reclaim-server",
        ),
        "client": ("PHANTOWD_RC0_NFS_LOCK_RECLAIM_CLIENT original_descriptor=released mount=unmounted",),
    },
    NFS_BOOT_RECOVERY: {
        "server": (
            "PHANTOWD_RC0_NFS_BOOT_RECOVERY grant=matched stale=refused ordinary=refused reclaim=verified",
            NFS_RECLAIM_DRAIN,
            "PHANTOWD_RC0_NFS_BOOT_RECOVERY_END acknowledgement=retained originals=matched monitor=promoted",
            "PHANTOWD_RC0_NFS_BOOT_PROMOTION_STAGED exchange=retained archive=pending synced=true",
            "PHANTOWD_RC0_STATE_UNMOUNTED phase=nfs-lock-boot-recovery-server",
        ),
        "client": ("PHANTOWD_RC0_NFS_LOCK_RECLAIM_CLIENT original_descriptor=released mount=unmounted",),
    },
    NFS_BOOT_PROMOTED: {
        "server": (
            "PHANTOWD_RC0_NFS_BOOT_PROMOTED ordinary=admitted counter=matched archive=matched previous_boot=verified settlement=completed",
            "PHANTOWD_RC0_STATE_UNMOUNTED phase=nfs-lock-boot-promoted-server",
        ),
    },
    NFS_BOOT_RETRY_REVIEW: {
        "server": (
            "PHANTOWD_RC0_NFS_RETRY_PREPARED previous_boot=verified counter=advanced original=retained stale=refused ordinary=fenced",
            NFS_RECLAIM_DRAIN,
            "PHANTOWD_RC0_STATE_UNMOUNTED phase=nfs-lock-boot-retry-review-server",
        ),
        "client": ("PHANTOWD_RC0_NFS_LOCK_RECLAIM_CLIENT original_descriptor=released mount=unmounted",),
    },
    NFS_BOOT_UNREACHABLE: {
        "server": (
            "PHANTOWD_RC0_INIT_REVIEW_REASON reason=startup-nfs-recovery",
            "PHANTOWD_RC0_NFS_BOOT_RECOVERY_FAILED delivery=uncertain ingress=fenced originals=matched",
        ),
        "client": (),
    },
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
            "PHANTOWD_RC0_SAMBA_SESSION_COUNTS writer=1 peer=0 complete=verified "
            "https=authenticated anonymous=refused fields=matched",
            "PHANTOWD_RC0_SAMBA_CONTROL_PING writer=1 peer=0 owned_pid=verified generation=qualified reply=confirmed",
            SMB_STOP,
            "PHANTOWD_RC0_SAMBA_SESSION_COUNTS writer=0 peer=1 complete=verified "
            "https=authenticated anonymous=refused fields=matched",
            "PHANTOWD_RC0_SAMBA_CONTROL_PING writer=0 peer=1 owned_pid=verified generation=qualified reply=confirmed",
            "PHANTOWD_RC0_SMB_DISABLED_BOOT boot=init registry_revision=5 samba_revision=11 "
            "policy=original peer=verified drain=verified",
            "PHANTOWD_RC0_SAMBA_OWNED_LOGOFF target_before=2 target_after=0 peer_before=1 peer_after=1 "
            "stale=refused unknown=refused journal=unchanged",
            "PHANTOWD_RC0_SAMBA_MANAGED_DISABLE target_before=2 target_after=0 peer_before=1 peer_after=1 "
            "anonymous=refused csrf=refused stale=refused unknown=refused journal=15 replay=refused",
            "PHANTOWD_RC0_SMB_ROTATION_SERVER live=refused stale=refused disabled=verified "
            "replacement_while_disabled=verified explicitly_enabled=verified boot=init https=preserved",
            "PHANTOWD_RC0_SMB_REVIEW_BOOT boot=init https=authenticated anonymous=refused "
            "account=review-required service=withheld storage=unbound passdb=unchanged journal_revision=9",
            "PHANTOWD_RC0_SMB_PASSDB_REVIEW boot=withdrawn enabled=observed disabled=observed "
            "stale=refused journals=unchanged passdb=unchanged",
            "PHANTOWD_RC0_SMB_RECOVERY_CONSOLE menu=verified masked=verified terminal=restored "
            "no_terminal=refused mismatch=refused state_unchanged_on_refusal=verified",
            "PHANTOWD_RC0_SMB_REVIEW_DISABLE same_identity=verified disabled=verified quarantine=preserved "
            "stale=refused repeated=unchanged reset=verified",
            "PHANTOWD_RC0_SMB_REVIEW_PASSWORD reset=verified enabled_peer=refused stale=refused "
            "disabled_before_enable=verified new_login=verified drain=verified",
            "PHANTOWD_RC0_STATE_UNMOUNTED phase=smb-server",
        ),
        "client": (
            "PHANTOWD_RC0_SMB_RESTORED_ACL read=verified denied=verified",
            "PHANTOWD_RC0_SMB_RESTORED_DEFAULT_ACL new_file=verified read=verified denied=verified",
            "PHANTOWD_RC0_SMB_DISABLED_CLIENT previous_password=refused replacement_password=refused "
            "peer=authenticated peer_file=verified",
            "PHANTOWD_RC0_SMB_ROTATION_CLIENT old_password=refused new_password=authenticated prior_file=verified acl=retained",
            "PHANTOWD_RC0_SAMBA_OWNED_LOGOFF_CLIENT original_peer_read=verified fresh_writer_login=verified",
            "PHANTOWD_RC0_SAMBA_MANAGED_DISABLE_CLIENT original_peer_read=verified fresh_writer_login=refused",
            "PHANTOWD_RC0_SMB_REVIEW_DISABLE_CLIENT recovered_peer_login=refused",
            "PHANTOWD_RC0_SMB_REVIEW_PASSWORD_CLIENT previous=refused replacement=authenticated original_file=verified",
            SMB_CLIENT,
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
            "PHANTOWD_RC0_SMB_UPGRADE_REOPEN version=4.25.3 passdb=retained ownership=verified original_data=preserved",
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
            "PHANTOWD_RC0_SMB_INTERRUPT_SERVER version=4.25.3 auth=verified data=synced state=synced session=held",
        ),
        "client": (
            "PHANTOWD_RC0_SMB_INTERRUPT_CLIENT authenticated=verified both_checkpoints=read session=held",
        ),
    },
    ISCSI_INTERRUPTION: {
        "server": ("PHANTOWD_RC0_ISCSI_INTERRUPT_SERVER policy=retained data=synced state=synced session=held",),
        "client": ("PHANTOWD_RC0_ISCSI_INTERRUPT_CLIENT chap=verified prior_blocks=verified new_blocks=flushed session=held",),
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
    "smb-storage-read-only": {
        "server": (
            SMB_ENROLLMENT,
            "PHANTOWD_RC0_STORAGE_REVIEW service=smb reason=storage_unverified",
            "PHANTOWD_RC0_SMB_STORAGE_READ_ONLY_SERVER boot=init approved_source=read-only "
            "same_mount=verified original_bind=writable leader=settled ingress=quarantined "
            "source_writable=review data=preserved https=preserved",
        ),
        "client": (SMB_LOSS_CLIENT,),
    },
    "iscsi": {
        "server": (
            "PHANTOWD_RC0_ISCSI_SERVER boot=init storage=approved chap=retained "
            "busy_stop=refused https=preserved write=verified release=verified",
            "PHANTOWD_RC0_ISCSI_RESTORE_SERVER backup=unchanged restored_checkpoints=retained "
            "protocol_writes=verified extents=verified",
            "PHANTOWD_RC0_ISCSI_ROTATION_STAGE approved=published original_inode=retained intent=preserved retry=verified",
            "PHANTOWD_RC0_ISCSI_ROTATION_RECOVERY pre_rename=refused mismatch=refused pending=refused "
            "published_inode=retained retry=verified",
            "PHANTOWD_RC0_ISCSI_ROTATION live=refused old_grant=refused stale=refused intent=retained retry=verified "
            "revision=2 original_luns=verified",
            "PHANTOWD_RC0_STATE_UNMOUNTED phase=iscsi-server",
        ),
        "client": ("PHANTOWD_RC0_ISCSI_ROTATION_CLIENT old_chap=refused new_chap=authenticated "
                   "prior_blocks=verified logout=verified",
                   ISCSI_CLIENT,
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
            "PHANTOWD_RC0_MIXED_DRAIN nfs=unmounted smb=disconnected iscsi=busy "
            "stop=pending https=preserved logout=verified retry=stopped",
            "PHANTOWD_RC0_MIXED_SERVER boot=normal https=authenticated admitted=smb,nfs,iscsi "
            "writes=verified stop_without_drain=refused release=verified",
            "PHANTOWD_RC0_STATE_UNMOUNTED phase=mixed-server",
        ),
        "client": (
            "PHANTOWD_RC0_MIXED_CLIENT sessions=concurrent nfs=fsynced smb=readback iscsi=readback "
            "disconnect=verified",
        ),
    },
    "mixed-cooling-loss": {
        "server": (
            MIXED_LISTENING,
            "PHANTOWD_RC0_MIXED_COOLING_SERVER admitted=smb,nfs,iscsi runtime_loss=latched "
            "model_restored=verified ingress=quarantined data=preserved https=authenticated",
        ),
        "client": (
            "PHANTOWD_RC0_MIXED_COOLING_CLIENT sessions=held original_writes=verified smb_new=dropped "
            "nfs_new=dropped nfs_mounted_io=blocked iscsi_new=dropped",
        ),
    },
    "mixed-storage-read-only": {
        "server": (
            MIXED_LISTENING,
            "PHANTOWD_RC0_MIXED_STORAGE_SERVER admitted=smb,nfs,iscsi source=read-only same_mount=verified "
            "original_bind=writable source_restored=review cooling=verified ingress=quarantined data=preserved https=authenticated",
        ),
        "client": (
            "PHANTOWD_RC0_MIXED_STORAGE_CLIENT sessions=held original_writes=verified smb_new=dropped "
            "nfs_new=dropped nfs_mounted_io=blocked iscsi_new=dropped",
        ),
    },
    "mixed-disk-detach": {
        "server": (
            MIXED_LISTENING,
            "PHANTOWD_RC0_FIXTURE_DISK_DETACHED device=absent mount_id=unchanged prior_io=synced",
            "PHANTOWD_RC0_MIXED_DISK_SERVER admitted=smb,nfs,iscsi device=detached mounts=retained "
            "ingress=quarantined https=authenticated",
        ),
        "client": (
            "PHANTOWD_RC0_MIXED_DISK_ISCSI_READ session=original request=sent result=timeout reconnect=disabled",
            "PHANTOWD_RC0_MIXED_DISK_CLIENT sessions=held original_writes=verified smb_new=dropped "
            "nfs_new=dropped nfs_mounted_io=blocked iscsi_new=dropped",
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

PAIRS[MIXED_SAMBA_DISABLE] = {
    "server": (*PAIRS["mixed"]["server"][:-1], MIXED_SAMBA_DISABLE_RESULT["server"],
               f"PHANTOWD_RC0_STATE_UNMOUNTED phase={MIXED_SAMBA_DISABLE}-server"),
    "client": (*PAIRS["mixed"]["client"], MIXED_SAMBA_DISABLE_RESULT["client"]),
}

for index, stage in enumerate(("seed", "candidate", "fallback")):
    protocol = f"nfs-archive-{stage}"
    PAIRS[protocol] = {
        "server": (
            MARKERS["server"][0],
            f"PHANTOWD_RC0_NFS_ARCHIVE_SERVER phase={protocol}-server prior={index} "
            "saved_policy=verified ownership=verified checkpoint=verified",
            f"PHANTOWD_RC0_STATE_UNMOUNTED phase={protocol}-server",
        ),
        "client": (
            *MARKERS["client"],
            f"PHANTOWD_RC0_NFS_ARCHIVE_CLIENT phase={protocol}-client prior={index} new_write=verified",
        ),
    }
    protocol = f"iscsi-archive-{stage}"
    PAIRS[protocol] = {
        "server": (
            PAIRS["iscsi"]["server"][0],
            f"PHANTOWD_RC0_ISCSI_ARCHIVE_SERVER phase={protocol}-server stage={index} "
            "saved_policy=verified retained_chap=verified backing_bytes=verified",
            f"PHANTOWD_RC0_STATE_UNMOUNTED phase={protocol}-server",
        ),
        "client": (
            ISCSI_CLIENT,
            f"PHANTOWD_RC0_ISCSI_ARCHIVE_CLIENT phase={protocol}-client stage={index} "
            "prior_blocks=verified new_blocks=flushed",
        ),
    }

MIXED_OBSERVATION_PREFIX = "PHANTOWD_RC0_MIXED_OBSERVATION "
MIXED_PRESSURE_PREFIX = "PHANTOWD_RC0_MIXED_MEMORY_PRESSURE "
MIXED_OOM_PREFIX = "PHANTOWD_RC0_MIXED_OOM "
MIXED_OOM_MARKER = MIXED_OOM_PREFIX + "oom_kill=0"
MIXED_FULL_VOLUME = {
    "server": "PHANTOWD_RC0_MIXED_FULL_VOLUME ext4=exhausted https=authenticated "
              "retained_backings=verified resumed_writes=verified",
    "client": "PHANTOWD_RC0_MIXED_FULL_CLIENT nfs_write=enospc nfs_read=verified "
              "smb_read=verified resumed_writes=verified",
}
MIXED_FULL_ISCSI = {
    "server": "PHANTOWD_RC0_MIXED_FULL_ISCSI_SERVER preallocated_luns=2 no_available_blocks=verified backing_bytes=verified",
    "client": "PHANTOWD_RC0_MIXED_FULL_ISCSI_CLIENT same_socket=verified luns=2 writes=flushed readback=verified",
}
MIXED_OBSERVATION = re.compile(
    MIXED_OBSERVATION_PREFIX + r"scope=qemu-armv5"
    r" init_us=(?P<init_us>[0-9]{1,20})"
    r" transfer_window_us=(?P<transfer_window_us>[0-9]{1,20})"
    r" system_request_us=(?P<system_request_us>[0-9]{1,20})"
    r" memory_total_bytes=(?P<memory_total_bytes>[0-9]{1,20})"
    r" memory_before_bytes=(?P<memory_before_bytes>[0-9]{1,20})"
    r" memory_round1_bytes=(?P<memory_round1_bytes>[0-9]{1,20})"
    r" memory_round2_bytes=(?P<memory_round2_bytes>[0-9]{1,20})"
    r" cpu_active_ticks=(?P<cpu_active_ticks>[0-9]{1,20})"
    r" cpu_total_ticks=(?P<cpu_total_ticks>[0-9]{1,20})"
)
MIXED_PRESSURE = re.compile(
    MIXED_PRESSURE_PREFIX + r"allocated_bytes=(?P<allocated_bytes>[0-9]{1,20})"
    r" before_bytes=(?P<before_bytes>[0-9]{1,20})"
    r" released_bytes=(?P<released_bytes>[0-9]{1,20})"
)
RC0_LANE = re.compile(
    rb"format=phantowd-rc0-research-source-v2\ncommit=(?P<commit>[0-9a-f]{40})"
    rb"\ntree=(?P<tree>[0-9a-f]{40})\nrun_id=(?P<run_id>[1-9][0-9]{0,19})"
    rb"\nrun_attempt=(?P<run_attempt>[1-9][0-9]{0,19})\nlane=(?P<lane>one|two)"
    rb"\nflashable=no\ninstallable=no\n"
)


def mixed_observation(lines):
    observations = [line for line in lines if line.startswith(MIXED_OBSERVATION_PREFIX)]
    if len(observations) != 1:
        return None
    observed = MIXED_OBSERVATION.fullmatch(observations[0])
    if observed is None:
        return None
    fields = {name: int(value) for name, value in observed.groupdict().items()}
    start, transfer, request, memory, before, first, second, active, ticks = fields.values()
    if (max(fields.values()) >= (1 << 64) or start == 0
            or not 0 < request <= transfer or memory == 0
            or max(before, first, second) > memory or ticks == 0 or active > ticks):
        return None
    pressure = [line for line in lines if line.startswith(MIXED_PRESSURE_PREFIX)]
    if pressure:
        match = MIXED_PRESSURE.fullmatch(pressure[0])
        if len(pressure) != 1 or match is None:
            return None
        samples = {name: int(value) for name, value in match.groupdict().items()}
        allocated, baseline, released = samples.values()
        if (allocated != 128 << 20 or baseline < allocated + (48 << 20)
                or min(baseline, released) < second + (96 << 20)
                or max(baseline, released) > memory):
            return None
        fields["memory_pressure"] = samples
    return fields


def observes_samba_version(role, lines, version):
    observed = [line for line in lines if line.startswith(SMB_PACKAGE_VERSION)]
    expected = [SMB_PACKAGE_VERSION + version] if role == "server" and version else []
    return observed == expected


def has_clean_guest_markers(protocol, role, lines, archive_rollback=False, *, samba_version=None):
    if not observes_samba_version(role, lines, samba_version):
        return False
    markers = PAIRS[protocol][role]
    if archive_rollback and protocol in ("smb-upgrade-seed", "smb-upgrade-rollback"):
        markers = tuple(marker.replace(" version=4.22.11 ", f" version={samba_version or '4.25.1'} ")
                        for marker in markers)
    elif samba_version and protocol == "smb-upgrade-reopen":
        markers = tuple(marker.replace(" version=4.25.3 ", f" version={samba_version} ") for marker in markers)
    failures = ("PHANTOWD_RC0_SUPERVISOR_FAILED", "PHANTOWD_LIO_ERROR", "PHANTOWD_LIO_CLIENT_ERROR", "Kernel panic")
    return (all(lines.count(marker) == 1 for marker in markers)
            and any(REBOOT in line for line in lines)
            and not any(marker in line for line in lines for marker in failures))


def check_mixed_oom(lines, terminal, *, required):
    results = [line for line in lines if line.startswith(MIXED_OOM_PREFIX)]
    if not results and not required:
        return False
    if results != [MIXED_OOM_MARKER] or lines.index(MIXED_OOM_MARKER) >= lines.index(terminal):
        raise RuntimeError("RC0 mixed fixture lacks a valid guest OOM counter")
    return True


COOLING_ISCSI_READ = (
    "PHANTOWD_RC0_MIXED_COOLING_ISCSI_READ session=original request=sent result=timeout reconnect=disabled"
)
STORAGE_ISCSI_READ = (
    "PHANTOWD_RC0_MIXED_STORAGE_ISCSI_READ session=original request=sent result=timeout reconnect=disabled"
)
SAMBA_STATE_RECOVERY = (
    "PHANTOWD_RC0_SAMBA_STATE_RECOVERY ordinary=refused absent=refused "
    "unknown=retained nonempty=retained unsafe=refused published=original retry=verified used=refused collision=refused"
)
SAMBA_STATE_DIAGNOSTICS = (
    "PHANTOWD_RC0_SAMBA_STATE_DIAGNOSTICS absent=verified partial=verified "
    "published_empty=verified published_data=verified unsafe=reported collision=reported"
)


def check_guest(protocol, role, code, log, archive_rollback=False, squashfs=False,
                *, require_full_volume=False, require_memory_pressure=False, require_cooling_iscsi_read=False,
                require_samba_state_recovery=False, require_no_oom=False, require_socket_drain=False,
                samba_version=None):
    lines = log.read_text(errors="replace").splitlines()
    if code or not has_clean_guest_markers(protocol, role, lines, archive_rollback, samba_version=samba_version):
        print("\n".join(lines[-32:]), file=sys.stderr)
        raise RuntimeError(f"RC0 {protocol} {role} fixture failed")
    if squashfs and lines.count(SQUASHFS_ROOT) != 1:
        raise RuntimeError(f"RC0 {protocol} {role} did not confirm a read-only SquashFS root")
    if protocol == "smb" and role == "server" and require_samba_state_recovery:
        recovery = (SAMBA_STATE_DIAGNOSTICS, SAMBA_STATE_RECOVERY, SMB_ENROLLMENT)
        recovery_names = {marker.partition(" ")[0] for marker in recovery}
        if [line for line in lines if line.partition(" ")[0] in recovery_names] != list(recovery):
            raise RuntimeError("RC0 Samba state recovery did not precede account enrollment")
    if protocol in ("mixed-cooling-loss", "mixed-storage-read-only"):
        read_only_source = protocol == "mixed-storage-read-only"
        prefix = "PHANTOWD_RC0_MIXED_STORAGE_" if read_only_source else "PHANTOWD_RC0_MIXED_COOLING_"
        read_marker = STORAGE_ISCSI_READ if read_only_source else COOLING_ISCSI_READ
        sequence = []
        for line in lines:
            if line in (EXT2_ROOT, SQUASHFS_ROOT, MIXED_LISTENING) or line.startswith(prefix):
                sequence.append(line)
            elif GUEST_REBOOT.fullmatch(line):
                sequence.append(REBOOT)
        expected = [EXT2_ROOT, *PAIRS[protocol][role], REBOOT]
        if role == "client" and (read_only_source or require_cooling_iscsi_read or read_marker in lines):
            expected.insert(1, read_marker)
        if sequence != expected:
            raise RuntimeError(f"RC0 {protocol} {role} lacks the ordered ext2 boot, quarantine and reboot markers")
    if protocol == "mixed-disk-detach":
        expected = [EXT2_ROOT, *PAIRS[protocol][role], REBOOT]
        sequence = []
        for line in lines:
            if line in (EXT2_ROOT, SQUASHFS_ROOT, MIXED_LISTENING) or line.startswith(
                    ("PHANTOWD_RC0_MIXED_DISK_", "PHANTOWD_RC0_FIXTURE_DISK_DETACHED")):
                sequence.append(line)
            elif GUEST_REBOOT.fullmatch(line):
                sequence.append(REBOOT)
        if sequence != expected:
            raise RuntimeError(f"RC0 disk detach {role} lacks the ordered quarantine evidence")
    mixed_workload = protocol in ("mixed", MIXED_SAMBA_DISABLE)
    if mixed_workload and require_full_volume and lines.count(MIXED_FULL_VOLUME[role]) != 1:
        raise RuntimeError(f"RC0 mixed {role} lacks the full data volume result")
    if mixed_workload:
        iscsi = [line for line in lines if line.startswith("PHANTOWD_RC0_MIXED_FULL_ISCSI_")]
        if (require_full_volume or iscsi) and iscsi != [MIXED_FULL_ISCSI[role]]:
            raise RuntimeError(f"RC0 mixed {role} lacks the full-volume iSCSI result")
        terminal = PAIRS["mixed"]["server"][-2] if role == "server" else PAIRS["mixed"]["client"][0]
        check_mixed_oom(lines, terminal, required=require_no_oom)
        if protocol == MIXED_SAMBA_DISABLE:
            end = MIXED_SOCKET_DRAIN if role == "server" else terminal
            if end not in lines or lines.index(MIXED_SAMBA_DISABLE_RESULT[role]) >= lines.index(end):
                raise RuntimeError(f"RC0 mixed {role} did not verify Samba disable before drain")
    if mixed_workload and role == "server":
        drain = [line for line in lines if line.startswith("PHANTOWD_RC0_MIXED_SOCKET_DRAIN")]
        if (require_socket_drain or drain) and (
                drain != [MIXED_SOCKET_DRAIN] or lines.index(MIXED_SOCKET_DRAIN) >= lines.index(terminal)):
            raise RuntimeError("RC0 mixed server lacks the socket drain result")
        observation = mixed_observation(lines)
        if observation is None:
            raise RuntimeError("RC0 mixed server resource observation is missing or invalid")
        if require_memory_pressure and "memory_pressure" not in observation:
            raise RuntimeError("RC0 mixed server lacks the guest memory pressure result")
        return observation
    return None


def verify_service_evidence(server, client, protocol):
    for role, log in (("server", server), ("client", client)):
        lines = log.read_text(errors="replace").splitlines()
        markers = PAIRS[protocol][role]
        if role == "server" and protocol == "smb":
            enrollment, *after_listening = markers
            markers = (SAMBA_STATE_DIAGNOSTICS, SAMBA_STATE_RECOVERY, enrollment, SMB_LISTENING, *after_listening)
        expected = [EXT2_ROOT, *markers, REBOOT]
        recognized = set(expected) | {SQUASHFS_ROOT}
        result_names = {marker.partition(" ")[0] for marker in markers} if protocol == "iscsi" else set()
        if role == "server" and protocol == "smb":
            result_names.update(marker.partition(" ")[0] for marker in (SAMBA_STATE_DIAGNOSTICS, SAMBA_STATE_RECOVERY))
        sequence = []
        for line in lines:
            if GUEST_REBOOT.fullmatch(line):
                sequence.append(REBOOT)
            elif line in recognized or line.partition(" ")[0] in result_names:
                sequence.append(line)
        if sequence != expected or not has_clean_guest_markers(protocol, role, lines):
            raise RuntimeError(f"RC0 {protocol} {role} lacks the ordered ext2 boot, service and reboot evidence")


def report_mixed_observation(server, client, lane_source, checksums):
    observation = check_guest("mixed", "server", 0, server)
    check_guest("mixed", "client", 0, client)
    logs = {"server": server.read_text(errors="replace").splitlines(),
            "client": client.read_text(errors="replace").splitlines()}
    if any(SQUASHFS_ROOT in lines for lines in logs.values()):
        raise RuntimeError("The archived build receipt requires its ext2 mixed fixture")
    full_iscsi = [MIXED_FULL_ISCSI[role] in lines for role, lines in logs.items()]
    if any(full_iscsi) and not all(full_iscsi):
        raise RuntimeError("The archived mixed fixture lacks a matching full-volume iSCSI result")
    oom = [MIXED_OOM_MARKER in lines for lines in logs.values()]
    if any(oom) and not all(oom):
        raise RuntimeError("The archived mixed fixture lacks a matching guest OOM counter")
    source = RC0_LANE.fullmatch(lane_source.read_bytes())
    if source is None:
        raise RuntimeError("RC0 mixed resource report requires a valid build lane record")
    identity = {name: value.decode("ascii") for name, value in source.groupdict().items()}
    roster = checksums.read_bytes()
    if not roster:
        raise RuntimeError("RC0 mixed resource report requires the image checksums")
    report = {
        "format": "phantowd-rc0-mixed-resource-v1",
        "scope": "qemu-armv5",
        "installable": False,
        "hardware_validated": False,
        "source": identity,
        "image_checksums_sha256": hashlib.sha256(roster).hexdigest(),
        "observations": observation,
    }
    if all(full_iscsi):
        report["full_volume_iscsi_luns"] = 2
    if all(oom):
        report["guest_oom_kills"] = {"server": 0, "client": 0}
    return report


def wait_for_peer_listener(worker, log, deadline, protocol):
    marker = DEFERRED_CLIENT_MARKERS[protocol].encode("ascii")
    while time.monotonic() < deadline:
        code = worker.poll()
        if code is not None:
            check_guest(protocol, "server", code, log)
            raise RuntimeError(f"RC0 {protocol} server exited before the client started")
        lines = log.read_bytes().splitlines(keepends=True)
        if lines.count(marker + b"\n") + lines.count(marker + b"\r\n") == 1:
            return
        time.sleep(0.1)
    raise RuntimeError(f"RC0 {protocol} server listener deadline expired")


def interruption_ready(protocol, role, log, *, squashfs=False, samba_version=None):
    return has_interruption_checkpoint(protocol, role, log.read_text(errors="replace"), squashfs=squashfs,
                                       samba_version=samba_version)


def has_interruption_checkpoint(protocol, role, evidence, *, squashfs=False, samba_version=None):
    forbidden = ("PHANTOWD_RC0_SUPERVISOR_FAILED", "PHANTOWD_RC0_STATE_UNMOUNTED",
                 "PHANTOWD_RC0_SMB_SERVER boot=init", "PHANTOWD_RC0_SMB_CLIENT read=",
                 "PHANTOWD_RC0_NFS_SERVER boot=init", "PHANTOWD_RC0_NFS_CLIENT transport=",
                 "PHANTOWD_RC0_ISCSI_SERVER boot=init", "PHANTOWD_LIO_NETWORK_CLIENT unlisted=",
                 "PHANTOWD_LIO_CLIENT_ERROR", "PHANTOWD_LIO_ERROR",
                 "reboot: Restarting system", "Kernel panic")
    if any(marker in evidence for marker in forbidden):
        raise RuntimeError(f"RC0 {protocol} {role} passed the intended stop boundary")
    lines = [line.rstrip("\n") for line in evidence.splitlines(keepends=True) if line.endswith("\n")]
    if squashfs and (lines.count(SQUASHFS_ROOT) != 1 or EXT2_ROOT in lines):
        return False
    if not observes_samba_version(role, lines, samba_version):
        return False
    markers = PAIRS[protocol][role]
    if protocol == SMB_INTERRUPTION and samba_version:
        markers = tuple(marker.replace(" version=4.25.3 ", f" version={samba_version} ") for marker in markers)
    counts = [lines.count(marker) for marker in markers]
    if any(count > 1 for count in counts):
        raise RuntimeError(f"RC0 {protocol} {role} repeated its observation")
    return all(counts)


def interrupt_rehearsal(protocol, workers, deadline, squashfs, *, samba_version=None):
    while time.monotonic() < deadline:
        ready = []
        for role, (worker, log) in workers.items():
            if worker.poll() is not None:
                raise RuntimeError(f"RC0 {protocol} {role} stopped before the controller")
            ready.append(interruption_ready(protocol, role, log, squashfs=squashfs, samba_version=samba_version))
        if all(ready):
            for worker, _ in workers.values():
                worker.kill()
            for role, (worker, log) in workers.items():
                if worker.wait(timeout=10) != -signal.SIGKILL or not interruption_ready(
                        protocol, role, log, squashfs=squashfs, samba_version=samba_version):
                    raise RuntimeError(f"RC0 {protocol} {role} lacks confirmed abrupt termination")
            print(f"PHANTOWD_RC0_{INTERRUPTIONS[protocol]}_INTERRUPTED "
                  "signal=SIGKILL guests=2 synced=true clean_shutdown=false")
            return
        time.sleep(0.1)
    raise RuntimeError(f"RC0 {protocol} readiness deadline expired")


def interrupt_nfs_server(workers, deadline):
    server, server_log = workers["server"]
    client, client_log = workers["client"]
    while time.monotonic() < deadline:
        if server.poll() is not None or client.poll() is not None:
            raise RuntimeError("NFS lock reclaim guest exited before the checkpoint")
        if (interruption_ready(NFS_LOCK_INTERRUPTION, "server", server_log)
                and interruption_ready(NFS_LOCK_INTERRUPTION, "client", client_log)
                and client_log.read_bytes().splitlines().count(NFS_LIVE_CLIENT.encode("ascii")) == 1):
            server.kill()
            if server.wait(timeout=10) != -signal.SIGKILL or client.poll() is not None:
                raise RuntimeError("NFS reclaim did not preserve the original client")
            print(NFS_SERVER_CUT, flush=True)
            return
        time.sleep(0.1)
    raise RuntimeError("NFS lock reclaim checkpoint deadline expired")


def nfs_preparation_checkpoints(log):
    return re.findall(r"^PHANTOWD_RC0_NFS_BOOT_PREPARATION_CHECKPOINT "
                      r"(monitor=[1-9][0-9]{0,19} journal=[1-9][0-9]{0,19})$",
                      log.read_text(errors="replace"), re.MULTILINE)


def interrupt_nfs_preparation(workers, deadline):
    server, log = workers["server"]
    client, _ = workers["client"]
    while time.monotonic() < deadline:
        if server.poll() is not None or client.poll() is not None:
            raise RuntimeError("NFS preparation guest exited before the checkpoint")
        matches = nfs_preparation_checkpoints(log)
        if len(matches) == 1:
            server.kill()
            if server.wait(timeout=10) != -signal.SIGKILL or client.poll() is not None:
                raise RuntimeError("NFS preparation cut did not preserve the original client")
            print(NFS_PREPARATION_CUT)
            return matches[0]
        time.sleep(0.1)
    raise RuntimeError("NFS preparation checkpoint deadline expired")


def verify_nfs_reclaim_record(original, restarted):
    captured = re.findall(r"^PHANTOWD_RC0_NFS_LOCK_FINGERPRINT peer=([a-f0-9]{64}) state=([a-f0-9]{64})$",
                          original.read_text(errors="replace"), re.MULTILINE)
    inputs = re.findall(r"^PHANTOWD_RC0_NFS_LOCK_RECLAIM_INPUT peer=([a-f0-9]{64}) "
                        r"state=([a-f0-9]{64}) old_state=([0-9]{1,10}) new_state=([0-9]{1,10})$",
                        restarted.read_text(errors="replace"), re.MULTILINE)
    if len(captured) != 1 or len(inputs) != 1 or captured[0] != inputs[0][:2]:
        raise RuntimeError("NFS reclaim did not use the exact retained peer record")
    _, _, previous, new = inputs[0]
    if int(previous) < 1 or int(previous) % 2 != 1 or int(new) != int(previous) + 2:
        raise RuntimeError("NFS reclaim did not advance the exact retained state counter")
    return new


def verify_unreachable_nfs_recovery(workers, original, deadline):
    server, server_log = workers["server"]
    client, _ = workers["client"]
    while time.monotonic() < deadline:
        if client.poll() is not None:
            raise RuntimeError("NFS unreachable-peer fixture lost the original client")
        code = server.poll()
        if code is not None:
            check_guest(NFS_BOOT_UNREACHABLE, "server", code, server_log)
            counter = verify_nfs_reclaim_record(original, server_log)
            print(NFS_PEER_UNREACHABLE)
            return counter
        time.sleep(0.1)
    raise RuntimeError("NFS unreachable-peer recovery deadline expired")


def verify_nfs_retry_delivery(server, client, abandoned):
    matches = re.findall(r"^PHANTOWD_RC0_NFS_RETRY_COMPLETE abandoned=([0-9]{1,10}) delivered=([0-9]{1,10}) "
                         r"reclaim=verified archives=verified republish=verified$",
                         server.read_text(errors="replace"), re.MULTILINE)
    if len(matches) != 1 or matches[0][0] != abandoned or int(matches[0][1]) != int(abandoned) + 2:
        raise RuntimeError("NFS retry did not deliver exactly one later state")
    verify_nfs_client_notification(client, matches[0][1])
    return matches[0][1]


def verify_nfs_client_notification(client, expected):
    peer = client.read_text(errors="replace")
    deliveries = re.findall(r"^rpc.statd: Received SM_NOTIFY from rc0-nfs-server, state: ([0-9]+)$",
                            peer, re.MULTILINE)
    if deliveries != [expected]:
        raise RuntimeError("The surviving NFS client did not receive exactly the approved counter")


def nfs_recovery_files(campaign):
    return [f"rc0-management.{campaign}.{phase}.log" for phase in NFS_RECOVERY_PHASES[campaign]]


def require_nfs_log_order(log, *markers):
    lines = log.read_text(errors="replace").splitlines()
    observed = [REBOOT if GUEST_REBOOT.fullmatch(line) else line for line in lines]
    if [line for line in observed if line in markers] != list(markers):
        raise RuntimeError(f"NFS recovery observations are missing, repeated or out of order in {log.name}")


def verify_nfs_recovery_evidence(directory):
    for campaign in NFS_RECOVERY_PHASES:
        driver, original, *servers, client = [directory / name for name in nfs_recovery_files(campaign)]
        for log in (driver, original, *servers, client):
            if log.is_symlink() or not log.is_file() or not 0 < log.stat().st_size <= 256 * 1024:
                raise RuntimeError(f"NFS recovery requires a bounded regular {log.name}")
        state_disks = set()
        for log in (original, *servers, client):
            lines = log.read_text(errors="replace").splitlines()
            if lines.count(EXT2_ROOT) != 1 or SQUASHFS_ROOT in lines:
                raise RuntimeError(f"NFS recovery requires the archived ext2 root in {log.name}")
            state_mounts = re.findall(r"^EXT4-fs \(sdb\): mounted filesystem "
                                      r"([0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}) r/w ",
                                      "\n".join(lines), re.MULTILINE)
            if len(state_mounts) != int(log != client):
                raise RuntimeError(f"NFS recovery has unexpected state media in {log.name}")
            state_disks.update(state_mounts)
        if len(state_disks) != 1:
            raise RuntimeError(f"NFS {campaign} did not retain the same state disk")
        if not interruption_ready(NFS_LOCK_INTERRUPTION, "server", original):
            raise RuntimeError(f"NFS {campaign} lacks the original server cut checkpoint")

        if campaign == NFS_BOOT_RECOVERY:
            checkpoint, recovered, promoted = servers
            require_nfs_log_order(driver, NFS_SERVER_CUT, NFS_PREPARATION_CUT,
                                  "PHANTOWD_RC0_NFS_LOCK_RECOVERY_BOOT_READY guests=2 normal_init=true "
                                  "nftables=true host_network=none")
            prepared = nfs_preparation_checkpoints(checkpoint)
            if len(prepared) != 1 or any(marker in checkpoint.read_text(errors="replace") for marker in (
                    REBOOT, "Kernel panic", "PHANTOWD_RC0_SUPERVISOR_FAILED", "PHANTOWD_RC0_STATE_UNMOUNTED")):
                raise RuntimeError("NFS recovery lacks a clean preparation cut checkpoint")
            check_guest(campaign, "server", 0, recovered)
            start, drain, end, staged, unmounted = PAIRS[campaign]["server"]
            require_nfs_log_order(recovered, EXT2_ROOT, start, drain,
                                  "PHANTOWD_RC0_NFS_BOOT_PREPARATION_RESUMED " + prepared[0],
                                  end, staged, unmounted, REBOOT)
            check_guest(NFS_BOOT_PROMOTED, "server", 0, promoted)
            require_nfs_log_order(promoted, EXT2_ROOT, *PAIRS[NFS_BOOT_PROMOTED]["server"], REBOOT)
            counter = verify_nfs_reclaim_record(original, recovered)
            verify_nfs_client_notification(client, counter)
            client_protocol = campaign
        else:
            unreachable, retry = servers
            require_nfs_log_order(driver, NFS_SERVER_CUT, NFS_PEER_UNREACHABLE)
            check_guest(campaign, "server", 0, unreachable)
            require_nfs_log_order(unreachable, EXT2_ROOT, *PAIRS[campaign]["server"], REBOOT)
            abandoned = verify_nfs_reclaim_record(original, unreachable)
            check_guest(NFS_BOOT_RETRY_REVIEW, "server", 0, retry)
            if verify_nfs_reclaim_record(original, retry) != abandoned:
                raise RuntimeError("NFS retry did not retain the original uncertain state")
            counter = verify_nfs_retry_delivery(retry, client, abandoned)
            prepared, drain, unmounted = PAIRS[NFS_BOOT_RETRY_REVIEW]["server"]
            require_nfs_log_order(retry, EXT2_ROOT, prepared, drain,
                                  f"PHANTOWD_RC0_NFS_RETRY_COMPLETE abandoned={abandoned} delivered={counter} "
                                  "reclaim=verified archives=verified republish=verified", unmounted, REBOOT)
            client_protocol = NFS_BOOT_RETRY_REVIEW

        check_guest(client_protocol, "client", 0, client)
        require_nfs_log_order(client, EXT2_ROOT, *PAIRS[NFS_LOCK_INTERRUPTION]["client"], NFS_LIVE_CLIENT,
                              f"rpc.statd: Received SM_NOTIFY from rc0-nfs-server, state: {counter}",
                              *PAIRS[client_protocol]["client"], REBOOT)


def run(qemu, kernel, root, state, data, output, protocol="nfs",
        archive_rollback=False, evaluation_kernel=None, native_fixture=None,
        *, samba_state_recovery=False, samba_version=None):
    workers = {}
    squashfs = evaluation_kernel is not None or native_fixture is not None
    budget = 205
    if protocol in ("nfs", NFS_LOCK_INTERRUPTION) or protocol.startswith("nfs-archive-"):
        budget = 95
    elif protocol in (NFS_BOOT_RECOVERY, NFS_BOOT_UNREACHABLE):
        budget = 180
    elif protocol in NFS_RECLAIM_PROTOCOLS:
        budget = 120
    elif protocol == MIXED_SAMBA_DISABLE:
        # Allow the 260s guest budget plus boot and reaping of both guests.
        budget = 300
    elif protocol == "smb":
        # Allow 600s for the guest fixture, 30s for the final recovery reserve
        # and 45s for guest startup and reaping.
        budget = 675
    deadline = time.monotonic() + budget
    try:
        with ExitStack() as stack:
            endpoints = tuple(stack.enter_context(endpoint) for endpoint in socket.socketpair())
            def start_guest(role, index, endpoint, phase, log_name, resources):
                fd = endpoint.fileno()
                log = Path(f"{output}.{log_name}.log")
                capture = resources.enter_context(log.open("wb"))
                fixture_args = f"phantowd.state={phase}"
                if protocol in ("nfs", NFS_LOCK_INTERRUPTION, *NFS_RECLAIM_PROTOCOLS):
                    grace = 45 if phase in (
                        "nfs-lock-reclaim-server", "nfs-lock-boot-recovery-server",
                        "nfs-lock-boot-recovery-unreachable-server", "nfs-lock-boot-retry-review-server",
                    ) else 1
                    fixture_args += f" lockd.nlm_grace_period={grace} lockd.nlm_timeout=3"
                if archive_rollback:
                    fixture_args += " phantowd.smb_archive_rollback=1"
                    if samba_version and role == "server":
                        fixture_args += f" phantowd.smb_version={samba_version}"
                if samba_state_recovery and role == "server":
                    fixture_args += " phantowd.samba-state-recovery=1"
                init = f"init=/rc0-fixture/init {fixture_args}"
                if protocol == "lio":
                    init = "init=/usr/libexec/phantowd-lio-fixture-init phantowd.lio_idle=guarded " \
                           f"phantowd.lio_mutual=default phantowd.lio_network={role}"
                root_type = "rootfstype=squashfs " if squashfs else ""
                args = [
                    qemu, "-M", "versatilepb", "-cpu", "arm926", "-m", "256M",
                    "-display", "none", "-serial", "stdio", "-monitor", "none",
                    "-no-reboot", "-nic", "none",
                    "-kernel", str(evaluation_kernel or kernel / "zImage"),
                    "-dtb", str(kernel / "versatile-pb.dtb"),
                    "-drive", f"file={root},if=none,id=root,format=raw,readonly=on",
                    "-device", "lsi53c895a,id=scsi0",
                    "-device", "scsi-hd,bus=scsi0.0,drive=root,serial=RC0-ROOT",
                    "-object", "rng-random,id=rng,filename=/dev/urandom",
                    "-device", "virtio-rng-pci,rng=rng",
                    "-netdev", f"socket,id=peer,fd={fd}",
                    "-device", f"rtl8139,netdev=peer,mac=52:54:00:12:34:0{index},romfile=",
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
                if native_fixture is not None:
                    args.extend([
                        "-drive", f"file={native_fixture},if=none,id=fixturedisk,format=raw,readonly=on",
                        "-device", "scsi-hd,bus=scsi0.0,drive=fixturedisk",
                    ])
                    device = "/dev/sdd" if role == "server" else "/dev/sdb"
                    init = (f'init=/bin/sh {fixture_args} -- -c '
                            f'"mount -t ext2 -o ro,nosuid,nodev {device} /media && exec /media/init"')
                args.extend(["-append", "console=ttyAMA0 root=/dev/sda rootwait ro panic=-1 " + root_type + init])
                return (subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=capture,
                                         stderr=subprocess.STDOUT, pass_fds=(fd,)), log)

            for index, (role, endpoint) in enumerate(zip(PAIRS[protocol], endpoints), 1):
                if role == "client" and protocol in DEFERRED_CLIENT_MARKERS:
                    wait_for_peer_listener(*workers["server"], deadline, protocol)
                phase = log_name = f"{protocol}-{role}"
                if protocol in NFS_RECLAIM_PROTOCOLS:
                    if role == "server":
                        phase, log_name = "nfs-lock-interrupt-server", "nfs-lock-original-server"
                    else:
                        phase = "nfs-lock-live-client"
                workers[role] = start_guest(role, index, endpoint, phase, log_name, stack)
            if protocol in NFS_RECLAIM_PROTOCOLS:
                interrupt_nfs_server(workers, deadline)
                # Keep the original cable connected to the client across the server cut.
                if protocol == NFS_BOOT_UNREACHABLE:
                    phase = "nfs-lock-boot-recovery-unreachable-server"
                    isolated, _ = (stack.enter_context(endpoint) for endpoint in socket.socketpair())
                    workers["server"] = start_guest("server", 1, isolated, phase, phase, stack)
                    original = Path(f"{output}.nfs-lock-original-server.log")
                    abandoned = verify_unreachable_nfs_recovery(workers, original, deadline)
                    name = NFS_BOOT_RETRY_REVIEW + "-server"
                    workers["server"] = start_guest("server", 1, endpoints[0], name, name, stack)
                    for role, (worker, log) in workers.items():
                        code = worker.wait(timeout=max(deadline - time.monotonic(), 0.1))
                        check_guest(NFS_BOOT_RETRY_REVIEW, role, code, log)
                    if verify_nfs_reclaim_record(original, workers["server"][1]) != abandoned:
                        raise RuntimeError("NFS retry did not retain the original uncertain state")
                    verify_nfs_retry_delivery(workers["server"][1], workers["client"][1], abandoned)
                    return
                if protocol == NFS_BOOT_RECOVERY:
                    isolated, _ = (stack.enter_context(endpoint) for endpoint in socket.socketpair())
                    checkpoint = "nfs-lock-boot-preparation-server"
                    workers["server"] = start_guest("server", 1, isolated, checkpoint, checkpoint, stack)
                    prepared = interrupt_nfs_preparation(workers, deadline)
                phase = "nfs-lock-boot-recovery-server" if protocol == NFS_BOOT_RECOVERY else "nfs-lock-reclaim-server"
                workers["server"] = start_guest("server", 1, endpoints[0], phase, phase, stack)
        if protocol in INTERRUPTIONS:
            interrupt_rehearsal(protocol, workers, deadline, squashfs, samba_version=samba_version)
            return
        pending = set(workers)
        while pending:
            for role in tuple(pending):
                worker, log = workers[role]
                code = worker.poll()
                if code is not None:
                    mixed_workload = protocol in ("mixed", MIXED_SAMBA_DISABLE)
                    check_guest(protocol, role, code, log, archive_rollback, squashfs=squashfs,
                                samba_version=samba_version,
                                require_full_volume=mixed_workload, require_memory_pressure=mixed_workload,
                                require_no_oom=mixed_workload, require_socket_drain=mixed_workload,
                                require_cooling_iscsi_read=protocol == "mixed-cooling-loss",
                                require_samba_state_recovery=samba_state_recovery)
                    pending.remove(role)
            if pending:
                if time.monotonic() >= deadline:
                    raise RuntimeError(f"RC0 {protocol} guest deadline expired")
                time.sleep(0.1)
        if protocol in NFS_RECLAIM_PROTOCOLS:
            counter = verify_nfs_reclaim_record(Path(f"{output}.nfs-lock-original-server.log"), workers["server"][1])
        if protocol == NFS_BOOT_RECOVERY:
            verify_nfs_client_notification(workers["client"][1], counter)
            recovery_log = workers["server"][1].read_text(errors="replace")
            marker = "PHANTOWD_RC0_NFS_BOOT_PREPARATION_RESUMED " + prepared
            if recovery_log.splitlines().count(marker) != 1:
                raise RuntimeError("NFS recovery failed to retain the staged monitor and journal after the cut")
            with ExitStack() as reboot_resources:
                solo, _ = (reboot_resources.enter_context(endpoint) for endpoint in socket.socketpair())
                name = NFS_BOOT_PROMOTED + "-server"
                workers["server"] = start_guest("server", 1, solo, name, name, reboot_resources)
                server, log = workers["server"]
                code = server.wait(timeout=max(deadline - time.monotonic(), 0.1))
                check_guest(NFS_BOOT_PROMOTED, "server", code, log)
        if protocol == "mixed-disk-detach":
            verify_detached_disk_data(data, Path(f"{output}.mixed-disk-detach-checkpoints.txt"))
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


MIXED_DISK_PAYLOAD = b"RC0 concurrent transfer round-1\n"
MIXED_DISK_CHECKPOINTS = (
    ("/documents/round-1", len(MIXED_DISK_PAYLOAD), 0, MIXED_DISK_PAYLOAD),
    ("/fixture-export/round-1", len(MIXED_DISK_PAYLOAD), 0, MIXED_DISK_PAYLOAD),
    ("/iscsi/first", 4096, 512, b"Z" * 512),
    ("/iscsi/second", 8192, 4096, b"W" * 4096),
)


def disk_checkpoint_row(name, size, offset, content):
    return f"{hashlib.sha256(content).hexdigest()} {size} {offset} {len(content)} {name}\n"


def verify_detached_disk_data(data, report_path):
    rows = []
    for name, size, offset, expected in MIXED_DISK_CHECKPOINTS:
        body = subprocess.run(["debugfs", "-R", f"cat {name}", str(data)], capture_output=True,
                              check=True, timeout=15).stdout
        content = body[offset:offset + len(expected)]
        if len(body) != size or content != expected:
            raise RuntimeError(f"RC0 disk detach did not preserve the synchronized data at {name}")
        rows.append(disk_checkpoint_row(name, len(body), offset, content))
    with report_path.open("x", encoding="ascii") as record:
        record.writelines(rows)
        os.fchmod(record.fileno(), 0o644)
    print("PHANTOWD_RC0_MIXED_DISK_DATA offline=smb,nfs,iscsi synced_writes=verified")


def verify_disk_detach_evidence(server, client, report):
    check_guest("mixed-disk-detach", "server", 0, server)
    check_guest("mixed-disk-detach", "client", 0, client)
    expected = "".join(disk_checkpoint_row(*checkpoint) for checkpoint in MIXED_DISK_CHECKPOINTS)
    with report.open("rb") as record:
        if record.read(len(expected) + 1) != expected.encode("ascii"):
            raise RuntimeError("RC0 disk detach checkpoint hashes or ranges differ")


def run_compressed_mixed(qemu, images, root, state, data, output, evaluation_kernel):
    report_path = Path(f"{output}.mixed-squashfs.json")
    if report_path.exists() or report_path.is_symlink():
        raise ValueError("choose a new path for the mixed SquashFS report")
    if evaluation_kernel.is_symlink() or not evaluation_kernel.is_file() or evaluation_kernel.stat().st_size == 0:
        raise ValueError("a regular evaluation kernel is required for the mixed SquashFS fixture")
    tools = runpy.run_path(str(Path(__file__).with_name("build-rc0-squashfs.py")))
    sha256 = tools["sha256"]
    inputs = {
        "archived_ext2": images / "rootfs.ext2", "fixture_ext2": root,
        "kernel": evaluation_kernel, "dtb": images / "versatile-pb.dtb",
    }
    original = {name: sha256(path) for name, path in inputs.items()}
    with TemporaryDirectory(prefix="mixed-squashfs-", dir=root.parent) as temp:
        scratch = Path(temp)
        image = scratch / "rootfs.squashfs"
        verified_paths = tools["pack_ext"](root.absolute(), image, "xz", "0", scratch)
        packed_digest = sha256(image)
        run(qemu, images, image, state, data, output, "mixed", evaluation_kernel=evaluation_kernel)
        if sha256(image) != packed_digest or any(sha256(path) != original[name] for name, path in inputs.items()):
            raise RuntimeError("the mixed SquashFS fixture inputs changed during the rehearsal")
        server = Path(f"{output}.mixed-server.log")
        client = Path(f"{output}.mixed-client.log")
        report = {
            "format": "phantowd-rc0-mixed-squashfs-v1", "scope": "qemu-armv5",
            "input_sha256": original, "squashfs_sha256": packed_digest, "squashfs_bytes": image.stat().st_size,
            "verified_paths": verified_paths, "codec": "xz", "read_only_root_guests": 2,
            "server_log_sha256": sha256(server), "client_log_sha256": sha256(client),
            "observations": mixed_observation(server.read_text(errors="replace").splitlines()),
            "flashable": False, "installable": False,
        }
        with report_path.open("x", encoding="ascii") as record:
            json.dump(report, record, sort_keys=True)
            record.write("\n")


if __name__ == "__main__":
    try:
        if sys.argv[1:] == ["--nfs-recovery-files"]:
            for campaign in NFS_RECOVERY_PHASES:
                print(*nfs_recovery_files(campaign), sep="\n")
        elif sys.argv[1:2] == ["--nfs-recovery-evidence"]:
            if len(sys.argv) != 3:
                sys.exit("Usage: qemu-rc0-pair.py --nfs-recovery-evidence DIRECTORY")
            verify_nfs_recovery_evidence(Path(sys.argv[2]))
        elif sys.argv[1:2] == ["--mixed-evidence"]:
            if len(sys.argv) != 6:
                sys.exit("Usage: qemu-rc0-pair.py --mixed-evidence "
                         "SERVER_LOG CLIENT_LOG SOURCE_RECORD IMAGE_CHECKSUMS")
            print(json.dumps(report_mixed_observation(*map(Path, sys.argv[2:])),
                             sort_keys=True))
        elif sys.argv[1:2] in (["--smb-evidence"], ["--smb-read-only-evidence"], ["--iscsi-evidence"]):
            if len(sys.argv) != 4:
                sys.exit(f"Usage: qemu-rc0-pair.py {sys.argv[1]} SERVER_LOG CLIENT_LOG")
            protocol = {
                "--smb-evidence": "smb",
                "--smb-read-only-evidence": "smb-storage-read-only",
                "--iscsi-evidence": "iscsi",
            }[sys.argv[1]]
            verify_service_evidence(*map(Path, sys.argv[2:]), protocol)
        elif sys.argv[1:2] == ["--mixed-samba-disable-evidence"]:
            if len(sys.argv) != 4:
                sys.exit("Usage: qemu-rc0-pair.py --mixed-samba-disable-evidence SERVER_LOG CLIENT_LOG")
            for role, log in zip(("server", "client"), map(Path, sys.argv[2:]), strict=True):
                lines = log.read_text(errors="replace").splitlines()
                if lines.count(EXT2_ROOT) != 1 or SQUASHFS_ROOT in lines:
                    raise RuntimeError(f"RC0 mixed Samba disable {role} lacks the ext2 boot")
                check_guest(MIXED_SAMBA_DISABLE, role, 0, log, require_full_volume=True,
                            require_memory_pressure=True, require_no_oom=True, require_socket_drain=True)
        elif sys.argv[1:2] == ["--mixed-storage-read-only-evidence"]:
            if len(sys.argv) != 4:
                sys.exit("Usage: qemu-rc0-pair.py --mixed-storage-read-only-evidence SERVER_LOG CLIENT_LOG")
            server, client = map(Path, sys.argv[2:])
            check_guest("mixed-storage-read-only", "server", 0, server)
            check_guest("mixed-storage-read-only", "client", 0, client)
        elif sys.argv[1:2] == ["--mixed-disk-detach-evidence"]:
            if len(sys.argv) != 5:
                sys.exit("Usage: qemu-rc0-pair.py --mixed-disk-detach-evidence SERVER_LOG CLIENT_LOG CHECKPOINTS")
            verify_disk_detach_evidence(*map(Path, sys.argv[2:]))
        elif sys.argv[1:2] == ["--mixed-cooling-loss-evidence"]:
            operands = sys.argv[2:]
            require_read = operands[:1] == ["--require-held-iscsi-read"]
            if require_read:
                operands = operands[1:]
            if len(operands) != 2:
                sys.exit("Usage: qemu-rc0-pair.py --mixed-cooling-loss-evidence [--require-held-iscsi-read] SERVER_LOG CLIENT_LOG")
            server, client = map(Path, operands)
            check_guest("mixed-cooling-loss", "server", 0, server)
            check_guest("mixed-cooling-loss", "client", 0, client, require_cooling_iscsi_read=require_read)
        else:
            operands = sys.argv[1:]
            native_fixture = None
            if operands[:1] == ["--native-fixture"]:
                if len(operands) != 9:
                    sys.exit("A native fixture disk and the guest inputs are required")
                native_fixture = Path(operands[1])
                if native_fixture.is_symlink() or not native_fixture.is_file() or not native_fixture.stat().st_size:
                    sys.exit("A regular native fixture disk is required")
                operands = operands[2:]
            executable, images, rootfs, state_disk, data_disk, logs, *mode = operands
            protocol = mode[0] if mode else "nfs"
            if len(mode) > 1 or protocol not in PAIRS or protocol in (NFS_BOOT_PROMOTED, NFS_BOOT_RETRY_REVIEW):
                sys.exit("Invalid RC0 network fixture")
            archive_rollback = os.environ.get("PHANTOWD_RC0_SMB_ARCHIVE_ROLLBACK", "0")
            if archive_rollback not in ("0", "1") or (archive_rollback == "1" and protocol not in (
                "smb-upgrade-seed", "smb-upgrade-reopen", "smb-upgrade-rollback", SMB_INTERRUPTION,
            )):
                sys.exit("Invalid RC0 archive rollback phase")
            samba_version = os.environ.get("PHANTOWD_RC0_SAMBA_VERSION") or None
            if samba_version and (archive_rollback != "1"
                                  or not re.fullmatch(r"[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}", samba_version)):
                sys.exit("Invalid Samba version for an archive rollback phase")
            samba_state_recovery = os.environ.get("PHANTOWD_RC0_SAMBA_STATE_RECOVERY", "0")
            if samba_state_recovery not in ("0", "1") or (samba_state_recovery == "1" and protocol != "smb"):
                sys.exit("Invalid RC0 Samba state recovery phase")
            evaluation_kernel = os.environ.get("PHANTOWD_RC0_MIXED_SQUASHFS_KERNEL")
            native_profiles = ("mixed", SMB_INTERRUPTION, ISCSI_INTERRUPTION, NFS_INTERRUPTION,
                               "nfs-archive-seed", "nfs-archive-fallback",
                               "iscsi-archive-seed", "iscsi-archive-fallback")
            if archive_rollback == "1":
                native_profiles += ("smb-upgrade-seed", "smb-upgrade-rollback")
            if native_fixture is not None and (evaluation_kernel or protocol not in native_profiles):
                sys.exit("The native fixture requires a mixed or recovery profile and its Buildroot kernel")
            if evaluation_kernel:
                if protocol != "mixed":
                    sys.exit("The SquashFS evaluation kernel requires the mixed fixture")
                run_compressed_mixed(executable, Path(images), Path(rootfs), state_disk, data_disk, logs,
                                     Path(evaluation_kernel))
            else:
                run(executable, Path(images), rootfs, state_disk, data_disk, logs, protocol,
                    archive_rollback == "1", native_fixture=native_fixture,
                    samba_state_recovery=samba_state_recovery == "1", samba_version=samba_version)
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        sys.exit(str(error))
