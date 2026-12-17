# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

from pathlib import Path
import signal
import subprocess
import sys
import time

STAGED = b"PHANTOWD_RC0_INITIAL_RECOVERY_STAGE roles=complete synced=true shutdown=awaited"
INTERRUPTED = "PHANTOWD_RC0_INITIAL_RECOVERY_INTERRUPTED guest=armv5 signal=SIGKILL synced=true"
TLS_READY = b"PHANTOWD_RC0_TLS_INTERRUPT_READY replacement=authenticated synced=true supervisor=live"
TLS_INTERRUPTED = "PHANTOWD_RC0_TLS_GUEST_INTERRUPTED guest=armv5 signal=SIGKILL synced=true"
TLS_STAGE_READY = b"PHANTOWD_RC0_TLS_STAGE_READY previous=authenticated approved=separate-volume stage=synced publication=pending"
TLS_PARTIAL_READY = b"PHANTOWD_RC0_TLS_PARTIAL_READY previous=authenticated approved=separate-volume stage=synced publication=incomplete"
ADMIN_READY = b"PHANTOWD_RC0_ADMIN_PASSWORD_CUT_READY https=verified rotation=committed other_session=revoked supervisor=live"
ADMIN_INTERRUPTED = "PHANTOWD_RC0_ADMIN_PASSWORD_INTERRUPTED guest=armv5 signal=SIGKILL committed=true"
NFS_INTENT_READY = b"PHANTOWD_RC0_NFS_INTENT_CUT_READY intent=synced originals=retained"
NFS_INTENT_INTERRUPTED = "PHANTOWD_RC0_NFS_INTENT_GUEST_INTERRUPTED guest=armv5 signal=SIGKILL synced=true"


def interrupt_guest(log, command, ready=STAGED):
    with log.open("wb") as output, subprocess.Popen(
        command, stdin=subprocess.DEVNULL, stdout=output, stderr=subprocess.STDOUT
    ) as guest:
        try:
            deadline = time.monotonic() + 75
            while time.monotonic() < deadline:
                if guest.poll() is not None:
                    raise RuntimeError(f"stage guest exited before interruption ({guest.returncode})")
                lines = log.read_bytes().splitlines()
                if any(b"Kernel panic" in line or b"PHANTOWD_RC0_SUPERVISOR_FAILED" in line for line in lines):
                    raise RuntimeError("stage guest reported a failure")
                if lines.count(ready) == 1:
                    guest.kill()
                    if guest.wait(timeout=5) != -signal.SIGKILL:
                        raise RuntimeError("stage guest did not exit from SIGKILL")
                    return
                time.sleep(0.1)
            raise RuntimeError("guest did not report the synced interruption checkpoint")
        finally:
            if guest.poll() is None:
                guest.kill()
                guest.wait(timeout=5)


def main():
    arguments = sys.argv[1:]
    ready, interrupted = STAGED, INTERRUPTED
    checkpoints = {
        "--tls-replacement": (TLS_READY, TLS_INTERRUPTED),
        "--tls-staged-replacement": (TLS_STAGE_READY, TLS_INTERRUPTED),
        "--tls-incomplete-replacement": (TLS_PARTIAL_READY, TLS_INTERRUPTED),
        "--admin-password": (ADMIN_READY, ADMIN_INTERRUPTED),
        "--nfs-recovery-intent": (NFS_INTENT_READY, NFS_INTENT_INTERRUPTED),
    }
    if arguments and arguments[0] in checkpoints:
        ready, interrupted = checkpoints[arguments.pop(0)]
    if len(arguments) < 2:
        sys.exit("usage: qemu-rc0-initial-interrupt.py [CHECKPOINT] LOG COMMAND [ARGUMENT ...]")
    log = Path(arguments[0])
    try:
        interrupt_guest(log, arguments[1:], ready)
        with log.open("ab") as output:
            output.write(f"\n{interrupted}\n".encode("ascii"))
    except (OSError, RuntimeError, subprocess.TimeoutExpired) as error:
        if log.is_file():
            print("\n".join(log.read_text(errors="replace").splitlines()[-25:]), file=sys.stderr)
        sys.exit(str(error))
    print(interrupted)


if __name__ == "__main__":
    main()
