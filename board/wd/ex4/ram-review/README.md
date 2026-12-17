# EX4 diskless RAM review

This directory preserves the offline experiment based on
`5e4d23bac52e9bd1e9b08c956dad6a9b604ac484`. The output is an unqualified
research image for WD My Cloud EX4. **No physical boot, installation or NAND
operation is approved.** The Stage B3 target and its size limits remain
unchanged. This larger build has no verified bootloader memory map.
See [hardware qualification](../HARDWARE-QUALIFICATION.md) and
[the recovery decision](../../../../ROADMAP.md#g8-qualifying-m10-while-preserving-the-only-ex4).

The image combines a Kirkwood kernel, the unchanged B3 device tree, BusyBox
and the ARMv5 RC0 binary. Init runs only the cooling status command, observes
two Ethernet links over four samples, lowers both links and requests a halt.
No IP address, web dashboard, file services, block layer or MTD are available.
The 60 °C cutoff and the 20-second userspace timer limit the experiment.
Neither provides hardware protection. A kernel hang can defeat the timer.

The [fan evidence](../LEGACY-HARDWARE-COMPATIBILITY.md#fan-tachometer-evidence)
identifies a possible input on MPP39. The separate kernel observer reads a
disabled GPIO bank directly after checking the device tree, clock, pin mux
and direction. Access to these registers remains unqualified on hardware.
It does not drive the line, enable a clock or command the fan. Missed edges
are possible. A sample count cannot establish RPM, cooling or a safe boot.
The observer is absent from the ordinary B3 and RC0 builds.

## Reproduce the frozen experiment offline

Run `bash board/wd/ex4/ram-review/check.sh` from the checkout for 13 simulated
clock and GPIO cases and seven init fixtures. This requires Bash, GCC and
Python 3 on Linux. The fixtures replace hardware operations and omit the
background timer. No attached device is needed.

For a matching build use a clean checkout containing this directory, Debian
13 amd64, standard kernel host dependencies and the following inputs.

* The extracted `phantowd-ex4-stage-b3-compile-only` directory from
  [run 49849559447](https://github.com/PhantoNull/phantowd-ex4/actions/runs/49849559447)
  or a rebuild with matching files in `stage-b3.sha256`. Retain the seed
  privately because hosted artifacts expire.
* The Linux 6.18.68 source archive and Go 1.26.12 Linux amd64 SDK archive.
  The script checks the hashes before extraction.
* A directory of Debian packages matching `packages.sha256`. Only these
  checked packages are unpacked into the disposable build tree.

From this directory, pass absolute paths and an unused output path outside
the checkout. Allow several GiB for temporary files.

```sh
bash reproduce.sh "$STAGE_B3" "$LINUX_TAR_XZ" "$GO_TAR_GZ" "$DEBS" "$OUTPUT"
```

The script verifies the embedded configuration, initramfs, API, DTB and both
uImage CRCs before retaining output. It requires the original image hash.
Later API or toolchain changes can intentionally break this historical check.
The local reference was 8,161,164 bytes with SHA-256
`03ea599df572ae626be7a789170b3151b136312367d627775f22c89406a0972f`.
No signing keys, firmware binaries or device data belong in Git.

## Optional offline checks

* `python3 -I qemu.py "$VERSATILE_PB_DTB" "$OUTPUT/zImage"` checks that the
  same kernel with a foreign board tree refuses to start the EX4 probe
  and halts. Set `QEMU_SYSTEM_ARM` to select the emulator. This exercises
  neither the EX4 device tree nor the register access.
* `bash transfer.sh "$OUTPUT/ex4-ram.uImage"` checks two TFTP block sizes
  over IPv4 loopback only. It needs curl and atftpd (see `tftp.sha256`).
  Set `ATFTPD` to the executable if needed. No LAN service stays running.
