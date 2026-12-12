<p align="center">
  <img src=".github/assets/phantowd-ex4-banner.png" alt="PhantoWD EX4: a four-bay NAS with orange ghost branding" width="700">
</p>

# PhantoWD EX4

Community replacement firmware research for the **WD My Cloud EX4**.
The goal is a maintained NAS with local web management, modern file sharing
and recoverable updates.

[![QEMU integration](https://github.com/PhantoNull/phantowd-ex4/actions/workflows/qemu-armv5.yml/badge.svg?branch=develop)](https://github.com/PhantoNull/phantowd-ex4/actions/workflows/qemu-armv5.yml?query=branch%3Adevelop)

## Status

**Research firmware (`flashable=no`). The WD My Cloud EX4 has zero
release-qualified board revisions.** Keep research images off the physical EX4
and use disposable media for ARMv5 emulation and recovery rehearsals.
[Signed research release](https://github.com/PhantoNull/phantowd-ex4/releases/tag/v0.1.0-research.1)

| Area | Current scope |
| --- | --- |
| Software in QEMU | RC0 exercises persistent settings, mounted-volume checks and concurrent SMB, NFS and iSCSI sessions. |
| Web management in QEMU | RC0 exercises authenticated HTTPS, certificate management, NAS configuration restore and live Samba account disable while NFS and iSCSI stay active. The stopped console reviews interrupted Samba operations and supports a reviewed password reset and explicit re-enable. |
| EX4 hardware | Stage B3 is a compile-only board build with historical diskless observations. The physical storage, network, cooling and recovery tests require a dedicated EX4. |
| Installation and migration | The host tools verify signed research images and rehearse staging, rollback and restores with disposable media. Physical installation and disk migration require release qualification. |

See [implementation status](IMPLEMENTATION-STATUS.md) for component evidence,
[hardware qualification](board/wd/ex4/HARDWARE-QUALIFICATION.md) for the physical revision and capability matrix,
[storage compatibility](STORAGE-COMPATIBILITY.md) for disk-layout limits and
[the roadmap](ROADMAP.md) for remaining work.

## Verify the research artifacts

Start with the exact source commit and run attempt named by the artifact.
Recheck the comparison receipts, the images and both build lanes' SBOMs.
For a source export, verify the corresponding source archive with the image
receipt. [Build and source verification](support/REPRODUCIBILITY.md#recheck-a-retained-rc0-build)
· [Source export checks](support/REPRODUCIBILITY.md#check-the-retained-source-bundle-with-the-build-receipt)

Verify a signed bundle on Linux using an independently trusted research key.
Use the paired candidate and fallback procedure for QEMU rollback rehearsals.
Physical installation and recovery qualification follow the dedicated-unit
procedure in G8. [Host verification and rollback](board/wd/ex4/HOST-REHEARSAL.md)
· [G8 hardware gate](ROADMAP.md#g8-qualifying-m10-while-preserving-the-only-ex4)

## Development

Use `develop` for integration and `main` for promoted research snapshots.
Read [CONTRIBUTING.md](CONTRIBUTING.md) for prerequisites and validation rules;
source versions are pinned in [versions.env](versions.env).

```powershell
git clone --branch develop https://github.com/PhantoNull/phantowd-ex4.git
cd phantowd-ex4
.\support\test-api.ps1
.\support\test-lab-tools.ps1
```

These host checks need no NAS or Docker. For ARMv5 integration, use
`support/build-qemu.ps1` with Docker Linux containers; see the
[build and cache guide](support/QEMU-FAST-TESTS.md) before starting a build.

## Technical documentation

- [Management API and dashboard](src/phantowd-api/README.md)
- [Storage probe](src/phantowd-volume-probe/README.md)
- [Host research tools](tools/phantowd-lab/README.md)
- [EX4 board research](board/wd/ex4/README.md)

## License

Original code is Apache-2.0; kernel-derived and third-party code retain their
licenses. See [LICENSE-POLICY.md](LICENSE-POLICY.md).
This project is unofficial and is not affiliated with Western Digital.
Do not contribute proprietary firmware, device dumps, credentials or private keys.
