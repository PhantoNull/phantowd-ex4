# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

from pathlib import Path
import signal
import subprocess
import sys
import time

STAGED = b"PHANTOWD_RC0_INITIAL_RECOVERY_STAGE roles=complete synced=true shutdown=awaited"
INTERRUPTED = "PHANTOWD_RC0_INITIAL_RECOVERY_INTERRUPTED guest=armv5 signal=SIGKILL synced=true"


def interrupt_guest(log, command):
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
                if lines.count(STAGED) == 1:
                    guest.kill()
                    if guest.wait(timeout=5) != -signal.SIGKILL:
                        raise RuntimeError("stage guest did not exit from SIGKILL")
                    return
                time.sleep(0.1)
            raise RuntimeError("stage guest did not report synced roles")
        finally:
            if guest.poll() is None:
                guest.kill()
                guest.wait(timeout=5)


def main():
    log = Path(sys.argv[1])
    try:
        interrupt_guest(log, sys.argv[2:])
        with log.open("ab") as output:
            output.write(f"\n{INTERRUPTED}\n".encode("ascii"))
    except (OSError, RuntimeError, subprocess.TimeoutExpired) as error:
        if log.is_file():
            print("\n".join(log.read_text(errors="replace").splitlines()[-25:]), file=sys.stderr)
        sys.exit(str(error))
    print(INTERRUPTED)


if __name__ == "__main__":
    main()
