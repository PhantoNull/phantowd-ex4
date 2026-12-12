# Independent clean-build diagnostics

`reproducibility.yml` builds the exact selected commit twice, without a compiler
cache or shared workspace. Outputs remain research / compile-only / flashable=no.
The comparator checks artifact equality byte for byte against a fixed allowlist.
Installation, recovery, hardware and licensing completeness have separate gates.

Each lane must provide separate file objects. The comparison rejects an inode
present in both validated artifact sets, even if the paths and lane metadata
differ. The pre-boot RC0 hash comparison also requires separate manifest files.
Keep the two downloaded archives in their own directories for a local replay.
The build workflow records the provenance of each independent compilation.

The diagnostic lane uses five sequential steps in each unique build volume:

| Phase | Build boundary | Inner wall-clock ceiling |
| --- | --- | --- |
| toolchain | Source verification, original host preflight, explicit toolchain | 60 min |
| kernel | Existing kernel-input checks and the Linux target | 20 min |
| userspace | Buildroot `target-finalize` (selected packages and host finalization) | 60 min |
| rootfs | Original default make, metadata/license/probe checks | 15 min |
| boot | Original smoke, reboot, runtime and complete service fixtures; export | 45 min |

These are diagnostic ceilings, not performance claims or an additive allocation.
The **whole job is limited to 150 minutes**, including setup and exports.
The toolchain Actions step is limited to 62 minutes, allowing its inner
60-minute timeout and 10-second termination grace to report the original error.
An inner timeout runs in the container before the Actions step ceiling. Each
failure names the phase, original exit status, elapsed time and ceiling; no retry,
proof omission, original fixture deadline relaxation or repair is introduced.
The qualified hosted run 39835254944 spans 30 min 12 s from rootfs table
generation (19:28:54Z) to the final fixture result (19:59:06Z); the boot ceiling
leaves diagnostic margin rather than treating that single observation as a
performance guarantee. It is not a change to any individual guest deadline.
The ordinary QEMU lane runs the build in a single invocation. Check the
separate clean-build workflow on the candidate tree before promotion.
Changes to the generic smoke, state-reboot or MD v1.0 entrypoint also start
the clean comparison when they reach `develop`.

Linux source verification uses the stable release public key in
`support/container/keys/linux-stable-release.asc`. Its fingerprint is published
in the [Kernel.org release-signature guide](https://www.kernel.org/signature.html).
The build checks both the key file SHA-256 and the fingerprint, then verifies
the detached signature over the uncompressed Linux archive. The compressed
archive also has its own SHA-256 pin. A key rotation requires matching changes
to the public key file and `versions.env` and verification of the pinned release
signature with the replacement key.

Run [47148479398](https://github.com/PhantoNull/phantowd-ex4/actions/runs/47148479398)
generated both root filesystems at `a9b4071`. Both separate `rootfs` invocations
then exited 2 before metadata export because the `rpcbind_source` path had
only been defined in the toolchain phase. The driver now derives the shared
paths from tracked inputs in each shell. The host regression runs the resumed
phase against prepared fixture files and requires the `rpcbind` source check
to pass before recording compilation success.

Run [47162531234](https://github.com/PhantoNull/phantowd-ex4/actions/runs/47162531234)
passed both clean phased builds with the fix at `72aff62`. The two independent
root filesystem and metadata steps finished in 67 and 53 seconds. Both
original boot fixture steps completed. The local replay verified both
archive digests and reproduced the byte-for-byte comparison of the
allowlisted outputs, including the generic ARMv5 image and EX4 research DTB.

On the earlier `develop` checkout `e906d397`, both lanes of
[47177065611](https://github.com/PhantoNull/phantowd-ex4/actions/runs/47177065611)
still reached the same unset `rpcbind_source` failure just after creating the
root filesystem. Both clean builds and the independent comparison passed on the
original PR #345 head `212bc2f`. The local replay verified both downloaded
archive digests and matched all 11 allowlisted paths, including the generic
ARMv5 filesystem and the EX4 research device tree. Both clean builds of
the later `229432a` head and their comparison also passed. Local replay
checked both archive digests and matched all 11 paths.
[Original PR head](https://github.com/PhantoNull/phantowd-ex4/actions/runs/47189893699) ·
[Updated PR head](https://github.com/PhantoNull/phantowd-ex4/actions/runs/47208876850)

On `develop` at `2d1d34f5`, the first clean lane stopped in the smoke guest
during RAID1 rebuild after a tagged SCSI reselection stall. The second clean
lane finished. Its downloaded archive matched all 11 allowlisted files from
the successful ordinary ARMv5 baseline at the same commit, including the
image, SBOM and EX4 research device tree. This comparison checks the one
successful clean lane against the ordinary baseline. The independent-build
workflow still records a failure because its first lane did not finish and
the two-lane comparison was skipped.
[Independent workflow](https://github.com/PhantoNull/phantowd-ex4/actions/runs/48433848629) ·
[Ordinary baseline](https://github.com/PhantoNull/phantowd-ex4/actions/runs/48433848551)

PR #355 disabled tagged SCSI commands in the generic smoke guest. Its
hosted run completed RAID1 rebuild and readback after re-adding the member.
A local replay matched all four archive digests and the hosted receipt.
The packaged API, ext2 image and SBOM hashes matched the prior baseline.
The promoted `d6144f9f` commit has the tested merge's tree and parents.
[PR #355](https://github.com/PhantoNull/phantowd-ex4/pull/355) ·
[Verified ARMv5 baseline](https://github.com/PhantoNull/phantowd-ex4/actions/runs/48441408255)


## Toolchain ceiling evidence

Hosted step elapsed times in seconds on 2026-11-11:

| Run / clean leg | Toolchain | Kernel | Userspace | Rootfs | Boot |
| --- | ---: | ---: | ---: | ---: | ---: |
| [42934455097](https://github.com/PhantoNull/phantowd-ex4/actions/runs/42934455097) / one, success | 2355 | 473 | 1934 | 70 | 1969 |
| Same run / two, success | 2230 | 435 | 1870 | 70 | 1951 |
| [42991501876](https://github.com/PhantoNull/phantowd-ex4/actions/runs/42991501876) / one, success | 2349 | 456 | 1955 | 71 | 1972 |
| Same run / two, failure | 2400 | skipped | skipped | skipped | skipped |
| [43072794935](https://github.com/PhantoNull/phantowd-ex4/actions/runs/43072794935) / two, failure | 2400 | skipped | skipped | skipped | skipped |

Both failures report status 124 at the inner 2400-second ceiling while
host-gcc-final 13.4.0 is compiling. The 42-minute Actions step and 120-minute
job have time remaining at that failure. Two successful toolchain samples
finish within a minute of that old inner ceiling.

With the other measured phase maxima totaling about 75 minutes, a 60-minute
toolchain allowance plus setup can exceed the former 120-minute job limit.
The 150-minute job gives that measured path bounded headroom. Other phase
limits, clean-workspace isolation and comparison policy retain their contracts.
Both clean legs and the comparison must pass twice on the same changed head
before this ceiling adjustment is qualified.


`Compare independent outputs` retains its 10-minute whole-job budget: first and
second downloads each have a 3-minute ceiling, then comparison has an inner
90-second timeout under a 2-minute step. Local comparison of two copies of the
existing 11-file, 99,151,997-byte qualified set took 0.584 seconds at one CPU.
This supports the CPU/I/O comparator budget only: it is **not** independent-build
equality or evidence about hosted artifact-download latency. Record the actual
successful hosted download/comparison durations before claiming that whole-job
budget qualified. Failure logs are retained separately for one day, not compared
as image outputs. No rescue inputs, proprietary binaries or physical devices
are used by this diagnostic flow.

## SDK package downloads

The build container verifies the pinned Debian snapshot metadata before
fetching packages. The package transfer helper can retry a transient download
once within the existing 480-second install deadline. APT checks each transfer
against the SHA-256 from the signed metadata. Package installation starts only
after all transfers pass and runs with downloads disabled. Metadata verification
keeps its 120-second deadline. QEMU, boot and artifact comparison deadlines are
unchanged.

The [Stage B3 first attempt](https://github.com/PhantoNull/phantowd-ex4/actions/runs/46636170563/attempts/1)
stopped fetching the pinned `make` package before compilation. A loopback
test in the pinned Debian base reproduced the interrupted transfer using its
APT 2.6.1. With one retry, a complete second transfer passed, a second
interruption failed, and a complete response with the wrong SHA-256 failed.


## Recheck a retained QEMU baseline

For an available successful GitHub Actions run, replay the four hosted
archives from an exact, clean checkout. Use an authenticated `gh`, Python 3,
Git and GNU coreutils.

```sh
python3 -B support/verify-hosted-rc0-run.py --profile qemu-baseline \
  "$QEMU_CHECKOUT" "$RUN_ID" "$RUN_ATTEMPT"
```

The command checks each archive's GitHub size and SHA-256, reconstructs the
receipt, compares it byte for byte and removes the temporary downloads.

For runs that publish `phantowd-qemu-artifact-evidence`, retain that archive,
`phantowd-qemu-research-source`, `phantowd-qemu-armv5` and
`phantowd-ex4-dtb-research` from the same successful run attempt. Use the exact
Git checkout recorded in `phantowd-qemu-research-source/source.txt`. For a
pull request this is usually the merge commit tested by the workflow.
From that checkout, with `QEMU_RUN_ARTIFACTS` pointing to the extracted
directories under their original artifact names, run the following.

```sh
set -e
python3 -B support/qemu-artifact-evidence.py "$PWD" \
  "$QEMU_RUN_ARTIFACTS/phantowd-qemu-armv5" \
  "$QEMU_RUN_ARTIFACTS/phantowd-ex4-dtb-research" \
  "$QEMU_RUN_ARTIFACTS/phantowd-qemu-research-source" "$RUN_ID" "$RUN_ATTEMPT" \
  > "$RECONSTRUCTED_RECEIPT"
cmp "$RECONSTRUCTED_RECEIPT" \
  "$QEMU_RUN_ARTIFACTS/phantowd-qemu-artifact-evidence/qemu-artifact-evidence.txt"
```

The command recomputes the two payload inventories, the source receipt, the
EX4 non-flashable label and the hashes of the five retained guest logs. Those
logs cover the normal smoke boot, state and NFS reboot, MD v1.0, pending client
inputs and Samba persistence. Record the matched receipt with the run ID and
attempt. The evidence covers the generic ARMv5 boot and separately compiled
EX4 device tree. Physical qualification still follows the
[EX4 hardware matrix](../board/wd/ex4/HARDWARE-QUALIFICATION.md).

For PR #337 at head `a5b6cf1`, the first attempt tested merge `ad8c2db` and
tree `9126af7`. A local replay checked all four archive digests and reproduced
the hosted receipt byte for byte. It verified the seven QEMU payload files,
one EX4 device tree and five guest logs. The state-reboot log reached the NFS
reboot marker and the persistent-state reboot marker.
[ARMv5 baseline](https://github.com/PhantoNull/phantowd-ex4/actions/runs/47014389055)

For PR #337 at head `1cd2c85`, run `47025291840` tested merge `2ac951d`
and tree `9095dd2`. The offline replay verified all four artifact digests
and reproduced the hosted receipt byte for byte. The state log records
two clean NFSv3 boots with verified writes and teardown, and two boots with
the committed policy retained and stale writes refused.
[ARMv5 baseline](https://github.com/PhantoNull/phantowd-ex4/actions/runs/47025291840)

On the exact promoted `develop` commit `bd83f7a`, the offline replay checked
all four ZIP digests and reproduced the hosted baseline receipt. The generic
QEMU payload inventory and the separate EX4 device-tree inventory both
match the previously verified PR #345 checkout. The five guest logs are
bound to this run's receipt, and the packaged API's Go modules match its
SBOM. The replayed receipt has SHA-256
`08da51542f925eefb0e6b6ccd53f87df20b46fa91f875c4f8990d3f4c431d80a`.
[Exact develop baseline](https://github.com/PhantoNull/phantowd-ex4/actions/runs/47225435128)

## Recheck an EX4 Stage B3 build

```sh
python3 -B support/verify-hosted-rc0-run.py --profile ex4-stage-b3 \
  "$EX4_CHECKOUT" "$RUN_ID" "$RUN_ATTEMPT"
```

With `fdtget` on `PATH`, the replay verifies the hosted archive and exact
source record, audits the kernel configuration and compiled device tree,
and matches the embedded configuration, initramfs and tracked overlay.
The receipt binds the
compile-only package to the GitHub attempt and its archive inventory.
The eight Stage B3 payloads on promoted `develop` at `3b98b431` match the
audited PR #347 merge tree, including the wrapped and appended images.
[Exact develop Stage B3 build](https://github.com/PhantoNull/phantowd-ex4/actions/runs/47305919037)

## Read the hosted RC0 build duration

The hosted RC0 build step includes root filesystem generation and the
guest campaign. Use the job timestamps and serial milestones to locate
the elapsed time. The lane-one job for PR #361 reached ext2 generation
after about 54 minutes and spent about 30 more minutes after the
first authenticated guest result. The integrated `6ccfa97b` pair reached
ext2 generation in 48 to 73 minutes, with 26 to 36 minutes after the
first authenticated result. These samples describe hosted wall-clock
time. [PR #361 lane one](https://github.com/PhantoNull/phantowd-ex4/actions/runs/48909975275/job/150422540078) ·
[Integrated RC0 build](https://github.com/PhantoNull/phantowd-ex4/actions/runs/48903615179)

## Recheck a retained RC0 build

To recheck both lanes and their guest records together, download and
extract the two `phantowd-rc0-images` artifacts, the full comparison and the
small guest artifacts from one successful workflow attempt. The verifier
uses the recorded workflow to select the required guest records, including
[cooling loss during active sessions](#check-rc0-cooling-loss-during-active-sessions)
and [state recovery](#check-the-state-recovery-records) when those checks
are present.
Keep the original artifact names as subdirectories of `RC0_RUN_ARTIFACTS`.
Supply a trusted checkout at the exact commit named by the full receipt.

For runs with the native XZ comparison, also retain
`phantowd-rc0-xz-ATTEMPT-one`, `phantowd-rc0-xz-ATTEMPT-two` and
`phantowd-rc0-xz-comparison-ATTEMPT`. The same verifier reconstructs the
comparison for the exact checkout. It checks both XZ files byte for byte
and binds each read-only QEMU boot to that lane's ext2 source, kernel, DTB
and serial log. The offline check uses `debugfs` and `unsquashfs` on
`PATH` to independently compare the filesystem contents, inode metadata,
links and reported path count against ext2. The XZ files are retained in
their own artifacts alongside the signed research bundle's image inventory.

On runs with a version 2 or later XZ comparison, each lane also retains the three
management boot logs. QEMU boots the Buildroot image read-only and uses a
separate test disk for the guest runner. The three boots share a disposable
state disk and check initial TLS identity, certificate replacement, boot-state
resumption and persistent random seed handling. The normal serial login is
checked in a separate boot.

Version 3 also retains the mixed service logs from both guests per lane.
Both guests boot the Buildroot XZ image read-only and use a private QEMU link.
The verifier checks authenticated management, concurrent SMB, NFS and iSCSI
transfers, the resource observation, and service drain and unmount.
Each required guest log must have a distinct digest from its counterpart in the
other lane. The native comparison and release verification both check this.

Runs that publish `phantowd-rc0-xz-retained-ATTEMPT` retain the small native XZ
reports and guest logs beyond the image archive expiry. Use the same attempt's
base RC0 comparison receipt and XZ comparison. Supply the approved XZ digest
recorded when the full image and evidence comparison was checked.

```sh
python3 -B support/compare-rc0-xz.py --verify-retained-evidence \
  "$RC0_COMPARISON" "$XZ_COMPARISON" "$XZ_RETAINED/one" "$XZ_RETAINED/two" \
  "$APPROVED_XZ_SHA256"
```

This rechecks the source records, boot reports and guest logs against the
approved comparison, including the management and mixed-service evidence
required by its format. To recheck the image bytes and filesystem contents,
use the full lane archives with `verify-rc0-run.sh`.

Run `47030067319` reached the post-build artifact staging step after the
native XZ boot, guest tests and legal inventory. The hosted runner could
read the container-owned report directory and received a permission error
when it tried to add the source record there. Artifact collection now copies
the files into a runner-owned directory and adds the source record there.
[Hosted XZ build](https://github.com/PhantoNull/phantowd-ex4/actions/runs/47030067319)

Both clean lanes of run `47037145621` completed with that fix at
`bd793fe85d649934f9d4acecacee61dc4b0acc7e`. The two independent Buildroot
SquashFS/XZ images matched byte for byte at 19,070,976 bytes, alongside
the 117,440,512-byte ext2 images. The comparison recorded XZ image
SHA-256 `0cfb35f3ab38c9f7851518dce724acac3040bc0abb44a8538471d44341672c59`.
A local replay rechecked 1,137 filesystem paths and reproduced the hosted
XZ comparison with SHA-256
`5099bf0e5a9de7b3ac08d855c5d13d48cba9235e5c5d6bb9d52c9847477702bd`.
The replay checked both cold boots, six management boots, the four mixed
service guests and all fourteen reports for the companion ext2 builds.
Both packaged ARMv5 APIs matched the Go dependency records in their SBOMs.
The source bundle recheck matched the exact Git tree, the pinned SPDX schema
and 398 legal inventory files. The locally reproduced source-inclusive
receipt had SHA-256
`b5d6f200793d7bb1f4118cb02684587d9f6041373d4f491f8bffdcc8a015bdc1`.
[Independent native XZ builds](https://github.com/PhantoNull/phantowd-ex4/actions/runs/47037145621)

Run `47042750656`, attempt 1, passed both clean lanes and the hosted
comparison at `7dc6c1a93da8d98dc8bf2b94d55dbbfa37379d4d`, tree
`8e9e7c95dffd24924340031f7e326d2108bafdbd`. The local replay verified the
downloaded archive digests, then independently compared both 19,075,072-byte
SquashFS/XZ files and 1,137 filesystem paths against the companion ext2
images. The native image SHA-256 was
`360ef8a758ffa66ab37aeab645aa2398b8757c6baf781a06c54c1681133bacee`.
All fourteen ext2 guest reports passed. The two network trial guests retained
the previous IPv4 policy and withheld an interrupted confirmation after
reboot. The packaged ARMv5 API matched the Go SBOM records in both lanes.
The source-inclusive replay verified 398 legal inventory files and reproduced
the hosted comparison receipt, XZ comparison and native release receipt with
SHA-256 digests `5c049e39bf753f53ef92655fc04fac7342e0aca955b9124b132d20d71455c628`,
`174f860566606094baf22e52dac724ca215e4e71a574658fbb5be5ac6b5f0b98`
and `b701b7614b0aa61d4e5ce90eeb0c332dd64406e1a0a8e7d7ba90dcc63fa7af75`,
respectively. This run records research images for ARMv5 QEMU.
[Independent build and source replay](https://github.com/PhantoNull/phantowd-ex4/actions/runs/47042750656)

```sh
sh support/verify-rc0-run.sh "$RC0_RUN_ARTIFACTS" "$RC0_CHECKOUT" "$RUN_ID" "$RUN_ATTEMPT"
```

The command reproduces the hosted comparison byte for byte and invokes the
checkout's own guest verifiers, including the management boot comparison
specified by that checkout's workflow. It prints a run record after both
lanes and all guest records pass.

For an available successful GitHub Actions run, the hosted replay downloads
the required archives by artifact ID, checks their size and SHA-256 against
GitHub, and calls the same offline verifier in the exact checkout.
Use Linux with an authenticated `gh`, Python 3, Git and GNU coreutils.
For native XZ checks, provide runnable `unsquashfs` and `debugfs` on
`PATH`. SBOM checks also require `debugfs`, the pinned host Go toolchain
and the pinned SPDX schema. The replay checks filesystem tools before
downloading.

```sh
python3 -B support/verify-hosted-rc0-run.py "$RC0_CHECKOUT" "$RUN_ID" "$RUN_ATTEMPT" \
  --with-source --with-sbom "$HOST_GO" "$SPDX_SCHEMA"
```

Use `--with-source` for runs that exported corresponding-source evidence.
The hosted replay validates the run attempt and its archive names before
downloading. It extracts one verified ZIP at a time into a private directory
under `TMPDIR` and removes the workspace when replay ends. The report adds the
verified archive count and a digest over the ordered archive checksum list.
Individual archive IDs, sizes and checksums are reported on stderr.

After the image archives expire, use `--guest-reports-only` to validate the
retained ext2 QEMU reports against the original hosted comparison. Every guest
report from both lanes and the comparison archive must still be available.
The exact checkout's report verifiers check the recorded source, lane,
checksums and assertions. The command emits a separate
`phantowd-rc0-verified-guest-reports-v1` record with
`image_payloads_verified=no`. Full image, native XZ and SBOM verification
still require their respective binaries and the normal replay.

```sh
python3 -B support/verify-hosted-rc0-run.py "$RC0_CHECKOUT" "$RUN_ID" "$RUN_ATTEMPT" \
  --guest-reports-only
```

The host artifact evidence suite covers changes to the offline replay commands.
The firmware workflows still compare new images and verify guest reports before
publishing their build receipts.

On the current `2d1d34f5` and `f859f870` research checkouts, the report-only
replay reproduced the full replay's comparison digest and verified all 28
guest reports per run. Each replay downloaded less than 450 KiB, compared
with about 118 MiB for the full check with images and SBOMs.
[Develop comparison](https://github.com/PhantoNull/phantowd-ex4/actions/runs/48433848545)
· [PR #354 comparison](https://github.com/PhantoNull/phantowd-ex4/actions/runs/48434885369)

For a native XZ research run with corresponding-source evidence, add
`--export-native-release "$NEW_DIRECTORY"` to retain the verified inputs for
signing and rollback rehearsal. The option enables source verification and
requires an existing parent directory and an unused output name. The temporary
downloads go into that parent so the verified payloads can be retained without
copying large images or source archives. The output appears after all checks
pass.

The output includes `payloads/` for the manifest builder, `archive/` for the
rollback runner and `rc0-native-release.txt` for both. The two directories
share the common image files through hard links. Treat both views as read-only
inputs. The run report and checksum inventories stay beside them.

```sh
(cd "$NEW_DIRECTORY/payloads" && sha256sum -c ../payloads.sha256)
```

[Match signed metadata to the retained build](#match-signed-metadata-to-the-retained-build)
and [rehearse a rollback](../board/wd/ex4/HOST-REHEARSAL.md#record-a-rollback-rehearsal-with-verified-images).

For workflows that collect the read-only save log, each lane's state
recovery archive must prove a save refusal on a read-only filesystem,
an explicit save after writes are restored and both out-of-space recoveries.
Workflows with the repeated interrupted save check also require the NAS
restore archive to show that both operations at the same revision were
retained independently. The offline replay selects each check from the
recorded checkout's workflow.

For workflows that collect NFS lock recovery, keep both
`phantowd-rc0-nfs-recovery-ATTEMPT-LANE` archives. The comparison and offline
replay require the serial and controller logs from both ext2 campaigns per lane.
They check the lane's commit, tree, run, attempt and payload checksums against
the comparison receipt. The guest checks follow the retained state disk,
preparation checkpoint and interrupted or retried notification through the
surviving client and final shutdown.

Add `--with-sbom` to include both packaged API and package-license checks
in the same replay. Supply the pinned host Go SDK and the SPDX schema whose
SHA-256 is recorded in the exact checkout's `versions.env`. Include
`debugfs` on `PATH`.

```sh
sh support/verify-rc0-run.sh --with-sbom "$HOST_GO" "$SPDX_SCHEMA" \
  "$RC0_RUN_ARTIFACTS" "$RC0_CHECKOUT" "$RUN_ID" "$RUN_ATTEMPT"
```

The verifier checks each packaged API's Go module entries against the
compiled binary, reconstructs the Buildroot license coverage for host and
target packages, and checks the retained source and license inventory.
It records both lane names and the schema digest after both lanes pass.

Run `47120013359`, attempt 1, passed both clean lanes at `ce786e6`, tree
`a713be2a47bb6c1cf62b167caf4700276377f548`. The local replay verified
all 27 ZIP digests from GitHub, reconstructed the image and native XZ
comparison receipts byte for byte, and checked 18 ext2 guest reports.
The two native roots matched at 19,128,320 bytes and the comparison
verified 1,137 filesystem paths. Both packaged APIs matched the two Go
module entries, and each Buildroot inventory covered 76 required source
records and 136 license copies. The additional startup review logs in
both lanes verified authenticated HTTPS, the retained IPv4 policy and
the refusal to advance an interrupted trial.
[Independent RC0 build comparison](https://github.com/PhantoNull/phantowd-ex4/actions/runs/47120013359)

For a successful source export, also keep the original
`phantowd-rc0-source-evidence`, `phantowd-rc0-research-release` and
`phantowd-rc0-research-release-checksums` artifacts from the same attempt.
For runs that publish a native release receipt, also keep
`phantowd-rc0-native-release-ATTEMPT`.

```sh
sh support/verify-rc0-run.sh --with-source \
  "$RC0_RUN_ARTIFACTS" "$RC0_CHECKOUT" "$RUN_ID" "$RUN_ATTEMPT"
```

This mode independently verifies the source bundle, the SPDX schema and the
collected license inventory against the compared images. It reconstructs the
hosted research release receipt and its checksum list byte for byte and adds
the release receipt digest to the run record. On new runs it also reproduces
the native release receipt linking the same source export to the XZ image.
Keep the two image archives and the source archive stable throughout the check.

After the RC0 comparison job succeeds, keep its full version 2 receipt
and one extracted lane archive from the same workflow attempt. Obtain
the receipt and archive from that exact GitHub run while they are still
available. Check out the Git commit identified by the receipt. For a pull
request build this is usually the workflow's merge commit.

```sh
sh support/rc0-reproducibility-receipt.sh --verify-candidate \
  "$RC0_ARCHIVE" "$RC0_RECEIPT" "$RUN_ID" "$RUN_ATTEMPT" "$BUILD_LANE"
```

Set `BUILD_LANE` to `one` or `two` as recorded on the retained archive.
Success produces a small record with the verified source and lane. The
tool rechecks the archive inventory, Git identity, kernel and root
filesystem digests, SBOM, build configuration and license records. It
requires exact agreement with the full receipt. It refuses receipts
from the pre-boot hash fallback. Use a trusted copy of the full receipt
and keep the archive stable while checking it. The receipt does not
carry a release signature. The result retains `flashable=no` and
`installable=no`.

After the archive matches the full receipt, compare the Go portion of its
CycloneDX SBOM with the API binary inside that archive. Use the Go SDK from
`versions.env`, a trusted host `debugfs`, and `GO_VERSION` from the exact
source checkout.

```sh
python3 -B support/container/augment-cyclonedx.py "$HOST_GO" "$DEBUGFS" \
  "$RC0_ARCHIVE/rc0-armv5/rootfs.ext2" --verify-archived \
  --expected-go-version "$GO_VERSION" < "$RC0_ARCHIVE/rc0-armv5/sbom.cdx.json"
```

The host tools extract the packaged API and read its build metadata without
executing it. Both QEMU profiles require the locked Go compiler version and
Linux ARMv5 target with CGO disabled before exporting a CycloneDX SBOM.
The archived check applies the same build settings and compares the compiled
Go modules with their recorded dependency edges.
It refuses a second component with the API's BOM reference or with a linked
module's package URL. Each other component must declare its Buildroot role as
host or target. Go package references and dependency records must belong to
the compiled modules, with Go dependencies coming only from the API or those
modules. The same check applies before the build augments Buildroot's output.
[CycloneDX 1.6 reference](https://cyclonedx.org/docs/1.6/json/)

Run `46906518520`, attempt 1, compared merge commit
`62b7826c25f792dd47e357cb8c00add037528dd0` and tree
`fd9001732242bd9515dad9c203d30dcbc605dafc`. A local replay matched all 12
allowlisted paths and reproduced the hosted receipt with SHA-256
`935cd2e285d152eb2851f5b429bf065acfabd7dd0cc5044c72b71139ef29792f`.
Both image archives matched that receipt. The replay verified each lane's
network and update trials, mixed service transfers and cooling hold. The
archived API matched the Go module entries in both SBOMs. Each legal index
contained the 71 source and 125 license entries required by the package
graph. This checkpoint covers the compared research images.
[RC0 build comparison](https://github.com/PhantoNull/phantowd-ex4/actions/runs/46906518520)

For PR #337 at head `1cd2c85`, run `47025291813` tested merge `2ac951d`
and tree `9095dd2`. Both build lanes passed. An offline replay verified
the 17 archive digests and all 14 guest reports, and reproduced the hosted
comparison byte for byte. The packaged ARMv5 API matched both SBOMs and
the legal inventory in each archive recorded 71 source and 125 license
entries. [RC0 build comparison](https://github.com/PhantoNull/phantowd-ex4/actions/runs/47025291813)

## Rebuild the packaged RC0 management executable

Use the extracted `phantowd-rc0-images-ATTEMPT-LANE` archive, the full
comparison receipt from the same attempt, and a checkout at the receipt's
commit. Provide the Linux Go SDK version pinned in that checkout, an ARM
GNU `strip` executable, and `debugfs` on `PATH`.

```sh
cd "$RC0_CHECKOUT"
sh "$VERIFIER_CHECKOUT/support/verify-rc0-api-rebuild.sh" \
  "$RC0_LANE_DIRECTORY" "$RC0_COMPARISON" "$RUN_ID" "$RUN_ATTEMPT" "$LANE" \
  "$HOST_GO" "$ARM_STRIP"
```

The verifier checks the lane against the comparison receipt, builds the API
from the commit's vendored sources with a fresh Go cache, applies Buildroot's
strip flags, and compares the executable byte for byte with the one in ext2.
The resulting record includes the commit, run, attempt, lane and SHA-256.
Go downloads are disabled. The verifier can run in a network-isolated Linux
environment after the inputs and tools have been staged. This check covers
the packaged management executable.

## Check the retained source bundle with the build receipt

The workflow runs this check when source export is enabled. To repeat it,
keep the source artifact, its lane-one image archive and the full comparison
receipt from the same attempt. Check out the commit named by the receipt and
run the verifier from a trusted copy of the tools. Set `BUILDROOT_VERSION`
to the value in that checkout's `versions.env`.

```sh
python3 -B support/container/rc0-source-evidence.py --verify-bundle \
  "$SOURCE_ARTIFACT" "$RC0_ARCHIVE" "$RECEIPT_CHECKOUT" \
  --comparison-receipt "$RC0_RECEIPT" --run-id "$RUN_ID" \
  --run-attempt "$RUN_ATTEMPT" --lane one \
  --require-spdx-schema --require-local-sources &&
python3 -B support/container/rc0-license-coverage.py \
  "$RC0_ARCHIVE/rc0-armv5" "$BUILDROOT_VERSION" \
  "$SOURCE_ARTIFACT/spdx.schema.json" --check-collected
```

The verifier first rechecks the complete image archive against the retained
comparison receipt. It then checks the exact configuration and license
metadata bytes used for source verification against that same receipt.
The source check matches the Git tree, Buildroot and Linux configurations
and legal files. It computes the compressed archive's SHA-256 while reading
the same stream to check its members.
`--require-local-sources` also checks
that the nested local API and code-hash archives carry every tracked source
file from their exact Git trees. It compares file contents, executable bits
and symlink targets without unpacking the archives. New exports include the
SPDX schema as a separate file beside the archive. The verifier checks the schema against
the pinned hash from the same Git commit, so the license metadata check uses
the exact Buildroot and CycloneDX evidence without a network download. The
success marker records the source archive, schema and full comparison receipt
SHA-256 values and retains `flashable=no` and `installable=no`. Keep both
archives stable for the check.
Source distribution and hardware qualification remain separate release steps.

A local replay of [run 46698480870](https://github.com/PhantoNull/phantowd-ex4/actions/runs/46698480870)
matched 1,373 API files and two code-hash files to commit `7c8dc8d`. The
combined research receipt matched the original workflow receipt byte for byte.

For commit `2606af7`, the independent replay checked all 33 hosted ZIP
sizes and digests, both ext2 and native image comparisons, 20 ext2 guest
reports and both packaged SBOMs and license inventories. The source stream
matched 398 legal files, 1,447 tracked API entries and two code-hash entries.
The exact image and source research receipt has SHA-256
`2f4f7a7c3165dc81622e70ca7c38859555eaa69c4f97a6d10fedf8973ecf0f68`.
The native release receipt also reproduced byte for byte with SHA-256
`f647fa2e3f6172e2011d5660f014c8bee015bba1e62fe1d4d490ddfec79cff75`.
[Source export and independent builds](https://github.com/PhantoNull/phantowd-ex4/actions/runs/47222842582)

The source export on promoted `develop` commit `bd83f7a` passed both
independent image builds. A replay using that exact checkout verified 33
hosted ZIPs, 20 ext2 guest reports, the native test logs and both SBOMs and
license inventories. The source stream matched 398 legal files and both
tracked local package trees. The reconstructed research and native release
receipts match the hosted bytes. The native receipt has SHA-256
`702c0da120ee2076d42a58f573bad1741bfc62768b61f3e4872bfc25d949c6b7`.
The ext2 and native image payloads match the separate standard run
`47225435396` on the same commit.
[Exact develop source export](https://github.com/PhantoNull/phantowd-ex4/actions/runs/47225569535)

With `--release-checksums`, the same verifier requires the full comparison
receipt and the pinned SPDX schema. It writes one `sha256sum` inventory for
the ten image and metadata artifacts, `rc0-source.tar.gz` and
`spdx.schema.json`. It writes the human-readable verification result to
stderr. A source-export workflow retains the verified list as
`phantowd-rc0-research-release-checksums-ATTEMPT` for 30 days.

The exported source from [run 46657294496](https://github.com/PhantoNull/phantowd-ex4/actions/runs/46657294496)
passed hosted and independent local verification. Both image lanes matched
across the 12 allowlisted paths, and the same-attempt comparison receipt and
the local replay yielded SHA-256
`cf5b13feb897d7bd12059a67dab9224bfd422b4175f93fd2fd851ba814acd31e`.
The verified source archive contained 376 legal inventory files and had
SHA-256 `e63c97201185dec52d717406ca12126166b28e7994d48b146bd888835055e6d9`.
Buildroot's warning about its missing source remains in the upstream report.
The verifier checked the original Buildroot archive in the supplemental
directory against the source checkout's pin. For this older export, run the
first command without `--require-spdx-schema` to verify its two-file artifact.

A local re-export used the verified legal tree from that run and its exact
Git checkout. The compressed source archive matched the hosted bytes. The
re-export also included the pinned schema, and the offline metadata check
verified 30 target packages, 39 host packages, 71 sources and 125 license
files against the retained image lane.

Run `46932714177`, attempt 1, compared checkout
`e69be8a9ebe2e88b78cf03325a9a7662162b1861` and tree
`3c8737da480ca2f8178e80745377213c02855a10`. The two independent clean
builds matched on all 12 allowlisted paths. The local replay verified both
archived API binaries against their SBOMs and checked the same seven guest
records in each lane. The source verifier matched 1,396 API entries and
two code-hash entries to that checkout and checked 376 legal inventory files.
The locally regenerated full comparison receipt had SHA-256
`846ff3c1164847406e0e4c0862cc543887b4d83d0ce8c010109dbe99a7d3d091`.
The combined release receipt had SHA-256
`bfa13cd14f2cd785fd993b41644c007b7120d9e6a7666c1d39b3ef9b2bf8a0bb`.
Both and the release checksum list matched GitHub byte for byte.
[Independent RC0 build and source export](https://github.com/PhantoNull/phantowd-ex4/actions/runs/46932714177)

A disposable Ed25519 key authenticated all 12 research payloads named by
that combined receipt, including the source archive and SPDX schema.
The host preview copied, verified and removed the 1,069,236,282-byte set
using that exact staging limit. It refused installation and left every
destination unassigned. A physical model request and a same-version
upgrade request both stopped before payload reads.

Run `46943566111`, attempt 1, repeated the independent build and source
export at `ea684022c425470ae1a2daf24d717200f88f710c` (tree
`55af0e683cce41e0693e2101d79eaca909e2fd60`). The offline comparison matched
all 12 paths and all seven guest records per lane. Both archived API binaries
and the collected license inventories matched the SBOM and source evidence.
The source bundle verification checked 1,401 API entries, two code-hash
entries and 376 legal inventory files. The locally reproduced image comparison,
combined release receipt and checksum list all matched GitHub byte for byte.
The image comparison receipt had SHA-256
`b54a990830928fad10af236e6922df7f8aa6ab70e9de77352a5426a0756eaf50`.
The combined release receipt had SHA-256
`6b3990b758f0c8c9599364e433b90798f9f0f13e4e6b1c17579a6d4af26ad970`.
A disposable Ed25519 test key authenticated all 12 payloads. The host preview
staged and reread 1,069,271,577 bytes, removed its temporary copies and
refused installation. Physical-model and same-version requests were refused
before payload verification.
[Repeated clean RC0 build and source export](https://github.com/PhantoNull/phantowd-ex4/actions/runs/46943566111)

The pull-request check for that source used merge commit
`8e3d944adbf9ccb7f7ee95fffb825d79d83ba71c` with the same tree. A second local
comparison verified all 12 allowed paths and seven guest records per lane.
The comparison receipt matched the hosted copy and the ten payload digests
matched the manual run. The merge receipt has SHA-256
`ff04b6e19920272b7d7947e34315e267f7c0d5081d81e74e2ec1b3649eb134df`.
[PR 337 RC0 build pair for ea68402](https://github.com/PhantoNull/phantowd-ex4/actions/runs/46947714832)

Run `46975697005`, attempt 1, verified the source export at
`f4a4e392692cd7eb30c41ca48abf3a451ad73ed0` (tree
`b4c726b28a78dbb9144b0ae0d23620ca2f9f8ddc`). The independent host replay
matched all 12 compared paths, checked all 14 guest reports and verified the
packaged API against both SBOMs. Each update-trial report retained the
fallback reader, preparation boot, separate fallback boot and read-only
reboot observations. The source verifier matched 1,403 API files, two
code-hash files and 376 legal inventory files. The locally reproduced
image comparison, source-inclusive receipt and checksum list matched
the hosted bytes.
[Clean RC0 comparison and source export](https://github.com/PhantoNull/phantowd-ex4/actions/runs/46975697005)

The image comparison receipt had SHA-256
`98de1622bf35df5167b6bbde0988da3cca55f799bfea3255b13c3671cf81dd15`.
The source-inclusive receipt had SHA-256
`4e58b691b384fbcfcc3f31677d8cb5854fb3d64af85e22a69112e12428ef1976`.
A disposable Ed25519 test key authenticated all 12 research payloads. The
host preview staged and verified 1,069,299,627 bytes, removed its temporary
copies and reported installation refused with every destination unassigned.
Requests for the physical model and for a same-version upgrade were
refused before payload inspection.

Run `46991216548`, attempt 1, verified the source export at
`b91b0f7d32d4796a37a2164df27151c5dd2f90e5` (tree
`55a07e960c7669d7609129ca6900a7d6022f3352`). The offline replay matched
20 GitHub ZIP checksums, compared 12 paths across both builds, verified
14 guest reports and checked both ARMv5 API binaries against their SBOMs.
The source bundle matched 1,403 API files, two code-hash files and 376 legal
inventory files. The locally reproduced comparison receipt had SHA-256
`05dab77bbeb62f5ca9bce7325cebe043100828eef6a2f067c88077fa2d708877`.
The source-inclusive receipt had SHA-256
`2626abdc29ae2227d29caf2babe922c7929a9b9f83eb8389a7dd06a42badb963`.
A disposable Ed25519 key authenticated all 12 payloads. The host preview
staged and reread 1,069,300,503 bytes with that exact limit. A limit one byte
smaller refused before payload access. Both previews refused installation.
[Clean RC0 comparison and source export](https://github.com/PhantoNull/phantowd-ex4/actions/runs/46991216548)

## Replay the Buildroot download cache without network access

Start with the exact source checkout, a [verified source bundle](#check-the-retained-source-bundle-with-the-build-receipt)
and its matched image lane. Record the verified source archive SHA-256
independently. Prepare Buildroot with the RC0 maintenance patches so its
`package/go/go.hash` supplies the exact Go source and binary SDK pins.
Use a new private cache path.

```sh
python3 -B support/container/rc0-license-coverage.py \
  "$IMAGE_LANE/rc0-armv5" "$BUILDROOT_VERSION" "$SOURCE_ARTIFACT/spdx.schema.json" \
  --materialize-download-cache "$SCRATCH/cache" \
  --source-archive "$SOURCE_ARTIFACT/rc0-source.tar.gz" \
  --source-archive-sha256 "$VERIFIED_SOURCE_ARCHIVE_SHA256" \
  --go-sdk "$GO_BINARY_SDK_ARCHIVE" \
  --go-sdk-hash-file "$PREPARED_BUILDROOT/package/go/go.hash"
```

The command reconstructs the download plan from the retained image. It checks
the source archive against the independent pin, copies only the planned regular
members, then checks every staged file and its destination before publishing
the cache. The Go source pin in the prepared recipe must match the retained
Go source archive before the checker accepts the separate binary SDK pin.
Keep the emitted cache inventory digest with the offline build record. Buildroot
uses the project checkout directly for the local API and code-hash packages.

For an already staged cache, run the same checker with `--verify-download-cache`
and `--go-sdk-hash-file`. Run this check before Buildroot adds bookkeeping
entries to the cache. Use `--emit-download-plan` to review the input mapping.

Use the retained Buildroot archive and the patch order from the RC0 build
recipe, including the Linux license hash and OpenSSL changes applied by the
QEMU preparation step. Resolve `phantowd_rc0_armv5_defconfig` with the same
host tools as CI, then compare `show-info` with the retained package graph
after normalizing the checkout path. The available host `tar` and CMake can
change the package graph. Use the same checkout and output path shape as the
clean CI build. It mounts the checkout at `/external` and uses an output
directory under `/workspace/rc0-build.XXXXXX/output`, where the scratch suffix
has six characters. In a native XZ replay, a 17-byte shorter output path left
shorter ELF runpath padding in the packaged binaries. The kernel and device
tree matched, while the filesystem digests differed despite identical listed
paths, modes and sizes. Record the path shape with the comparison evidence.
Run the following in a fresh network namespace
on a Linux host that supports unprivileged user namespaces. A build
container with networking disabled can provide the same network isolation.

```sh
unshare -Un --map-current-user make -C "$PREPARED_BUILDROOT" O="$OUTPUT" \
  BR2_EXTERNAL="$CHECKOUT" BR2_DL_DIR="$SCRATCH/cache" source
```

For [run 46698480870, attempt 1, lane one](https://github.com/PhantoNull/phantowd-ex4/actions/runs/46698480870),
the 87-entry package graph matched when using the pinned Debian SDK's
`tar` 1.34 and CMake 3.25.1. The source bundle supplied 54 cache entries.
The Go package source target refused the missing binary SDK. With the
hash-verified SDK in place, the full `make source` completed with network
access disabled and all 55 cache entries retained their expected hashes.
[Buildroot manual](https://buildroot.org/downloads/manual/manual.html#offline-builds)

Run `46975697005` also supplied all 54 planned archive members. An independent
cache assembly verified those bytes and the separately pinned Go 1.26.11 SDK.
The host checker reproduced the retained source receipt and verified all 55
cache files with inventory SHA-256
`aa71bd7fe0fa014660ee20d0bec4f901b13dcdb3b1a351e8128147d9020ae895`.
It rejected a replaced SDK and reproduced the same digest after restoration.
This replay covers cache materialization.
[RC0 source export](https://github.com/PhantoNull/phantowd-ex4/actions/runs/46975697005)

An independent clean replay of `7c8dc8d6138bb4c6b9eb3ddcaeb3d67074dbdca7`
used those cached inputs and the authenticated Debian SDK. Buildroot `make all`
completed in a network namespace with only loopback as an unprivileged user.
The Buildroot config, Linux config and resolved package graph matched the hosted
evidence byte for byte. The generated `zImage`, `versatile-pb.dtb` and
`rootfs.ext2` also matched that run's full comparison. The read-only QEMU profile
boot reached the normal login. A post-build audit compared the bytes, link
targets and roster of all 2,065 project archive entries with the exact Git tree.
This replay covers the compiled research images and baseline boot. The outer
wrapper's signing and optional fixture inputs and the corresponding-source
distribution review remain separate.
[Hosted comparison](https://github.com/PhantoNull/phantowd-ex4/actions/runs/46698480870)

The materialization command replayed run `48436883102` from `6eaa6b2c`.
It staged 62 files, including the separately pinned Go SDK. An independent
cache check reproduced its inventory digest. Buildroot completed `make source`
in a loopback-only network namespace and all 62 cache digests still matched.
Selecting the retained `host-tar` dependency reproduced all 96 package-graph
entries after normalizing the checkout path. This replay covers source
preparation and the package graph.
[Verified RC0 source run](https://github.com/PhantoNull/phantowd-ex4/actions/runs/48436883102)

The source export for `5c6ffa42` also replayed `make source` in a loopback-only
network namespace. All 62 staged cache digests matched after the run. The
replayed graph matched all 96 retained entries after normalizing the checkout
path. The source inventory records the original Buildroot archive, Binutils,
GCC, glibc, Linux headers and the Go source. The build configuration selects
the internal Buildroot toolchain with glibc. The exported `legal-info/README`
retains the upstream warning about Buildroot's source, and the separately
verified archive supplies that input. The Go binary bootstrap is checked
against the prepared recipe alongside the Go source. [RC0 source export](https://github.com/PhantoNull/phantowd-ex4/actions/runs/48889969147)

An independent preflight of `6ccfa97b` rebuilt the download cache from that
verified source export and the pinned Linux, Samba, OpenSSL and Go inputs.
Buildroot completed `make source` in a loopback-only namespace and all 62 cache
files retained their expected hashes. The 96-entry package graph matched the
verified integrated lane-two graph byte for byte after normalizing the checkout
path. [Integrated RC0 lane two](https://github.com/PhantoNull/phantowd-ex4/actions/runs/48903615179/job/150400713830)

The subsequent source-inclusive replay for exact commit `6ccfa97b` verified
40 hosted archives, 30 guest reports, both packaged SBOMs and all 14 native
bundle payloads. The corresponding-source SHA-256 is
`f47d647b32212abe8979e484efd2120111c6ab431a42208afec1b63441a6afca`.
The ordinary push build and this source-inclusive build both reproduced the ten
compared payloads and seven stable XZ fields from the tested PR #360 merge.
[Integrated RC0 build](https://github.com/PhantoNull/phantowd-ex4/actions/runs/48903615179) · [Integrated source export](https://github.com/PhantoNull/phantowd-ex4/actions/runs/48903619785)

A second offline replay materialized the cache directly from the exported
`6ccfa97b` source bundle with the separately pinned Go SDK. Buildroot
`make source` succeeded in a loopback-only namespace. All 62 download
hashes still matched, and the 96-entry package graph matched the shipped
graph after normalizing checkout paths. The API source archive contained
1,501 files, all byte-identical to the files at the exact Git checkout.
[Integrated source export](https://github.com/PhantoNull/phantowd-ex4/actions/runs/48903619785)

An offline preflight of the PR #365 checkout `8f2b9de4` reused the verified
`6ccfa97b` dependency export and the separately pinned Go SDK. Buildroot
completed `make source` with only loopback networking. All 62 download hashes
still matched afterward, and all 96 package-graph entries matched after checkout
path normalization. A fresh configuration replay identified the candidate Git
version and the local host GCC 13 and 14 capability flags as the only remaining
configuration differences. These results cover dependency preparation for the
prospective merge. The corresponding source archive is verified separately
against the exact integrated image build.
[Dependency source export](https://github.com/PhantoNull/phantowd-ex4/actions/runs/48903619785)
· [PR #365 build](https://github.com/PhantoNull/phantowd-ex4/actions/runs/48950187953)

A full offline rebuild of the same PR #365 checkout used the pinned Debian
SDK with 270 matching package versions and the same 62 verified download
inputs. Buildroot ran as an unprivileged user in a loopback-only network
namespace at the same output path as CI. The resolved Buildroot and Linux
configurations, the package graph, and the native packing report matched.
The kernel, DTB, ext2 root and SquashFS/XZ root matched the verified lane-two
image archive byte for byte. Both roots reached a read-only ARMv5 QEMU login
with management waiting for admitted state. The integrated commit `8bcd80e5`
has the tested checkout’s tree and ordered parents.
[PR #365 RC0 comparison](https://github.com/PhantoNull/phantowd-ex4/actions/runs/48950187953)

A clean offline replay of `7dc6c1a93da8d98dc8bf2b94d55dbbfa37379d4d`
used the source export from run `47042750656`, its 60 verified download
inputs and the pinned Debian SDK. Buildroot ran as an unprivileged user in
a network namespace with only loopback. The shorter output path described
above reproduced the kernel and DTB but changed ELF runpath padding in the
filesystem. A fresh build at `/workspace/rc0-build.000000/output` matched the
hosted kernel, DTB, ext2 root and native SquashFS/XZ root byte for byte. It
also matched both resolved configurations, the package graph and the native
packing report. Both roots reached the ordinary read-only ARMv5 QEMU boot
and waited for admitted management state.
[Native XZ source export and comparison](https://github.com/PhantoNull/phantowd-ex4/actions/runs/47042750656)

A fresh offline build of `180984e5ca666447f935d95cb312462803dab8d0`
used 62 verified cache files, a pinned Debian SDK and a read-only checkout.
The build ran with only loopback networking at the same output path shape
as CI. A minimal SDK needs `/dev/fd` linked to `/proc/self/fd` for
Buildroot's account table generation. Adding that link let packaging resume
from the independently compiled objects. Both the native XZ and baseline
ARMv5 QEMU boots passed. The kernel, DTB, both root filesystems, both
configurations, the resolved package graph and the native packing report
matched the hosted build. The reproduced XZ root had SHA-256
`108ba79aae3b1cdd9e3a8a336e07d524705f38d900af8e1dc060d24ae15a0b1a`.

For the legal replay, seed `cyclonedx/spdx-1.6.schema.json` in the Buildroot
download cache with the schema from the verified source evidence. Check it
against `CYCLONEDX_SPDX_SCHEMA_SHA256` in the exact checkout before invoking
the generator. The independently generated SBOM, target and host license
manifests, and legal file inventory matched the hosted digests. The SBOM
had SHA-256
`2dcea91b9cd2394f10fbdaa14b8dc5d1e78b4f5f23cdc6babf43acd0e1b75bf4`.
[Hosted build and source evidence](https://github.com/PhantoNull/phantowd-ex4/actions/runs/47287762525)

## Replay the package patch inventory

A replay used run [46648892766](https://github.com/PhantoNull/phantowd-ex4/actions/runs/46648892766),
attempt 1, lane one. The complete comparison receipt identified checkout
`bd63a9efdbbb1e067f3815317db0c888ed09803e` and tree
`9861836bb9b82b7c17e5a49ef31075a9d26b2793`. All lane checksums passed.
The augmented legal inventory has SHA-256
`42126f86352603645816abdd6999315795e44e28c9ef9756e4b0fba5de280966`.

The replay started with the pinned Buildroot 2025.02.18 archive. It applied
the project changes selected by the RC0 recipe, including those inherited from
QEMU's prepare-only path, and resolved the RC0 defconfig. Buildroot supplied
the package versions and patch directories. The replay followed directory and
series order, including the GCC and local Linux patch hooks, then computed a
digest for each selected patch and each reconstructed series.

For the 68 packages with downloaded sources, all 137 patch entries and
38 series entries agreed with the retained inventory. The 175 matching lines
in their original inventory order have SHA-256
`f95f848561abab8a481a55372b8279989132f07dbf8bccb8fc9b0b684c36e15e`.
This establishes that the package patch inventory can be reconstructed from
the recorded inputs. The clean-build check separately reads each lane's
actual Buildroot application records. Whole-profile patch application evidence
with that check requires a complete new build.

## Check the RC0 update-trial evidence

Each hosted RC0 lane runs the update-trial fixture after creating its image
checksum file. It uses that lane's kernel, DTB and root filesystem and copies
the root into its own tmpfs before adding the test binary. The original image
is checked before and after the fixture. The test reopens the journal on
synthetic ext4, resets the first QEMU guest with the journal disk mounted,
and confirms the simulated fallback using fresh evidence from a distinct
kernel boot. Before uploading the full comparison receipt, CI requires
the retained records from both lanes to match that receipt. The ordinary
one-day log archive includes the trial log and lane source record after a
failure, when available.
[Trial test scope](../src/phantowd-api/internal/updatetrial/README.md#reproduce-the-tests)

The small `phantowd-rc0-update-trial-ATTEMPT-LANE` archive keeps the successful
log, `source.txt`, and the lane's `SHA256SUMS` for 30 days. Download them and
the full comparison receipt from the same workflow attempt. With that exact
Git checkout and the trusted receipt, check the archived files, lane identity,
image checksums and ordered trial completion markers.

```sh
sh support/rc0-reproducibility-receipt.sh --verify-trial-fallback-approval \
  "$TRIAL_ARTIFACT" "$RC0_RECEIPT" "$RUN_ID" "$RUN_ATTEMPT" "$LANE"
```

The current check requires the fallback reader's format preflight, the
preparation boot, deadline review after a distinct boot, fallback confirmation,
and the final read-only reboot for the trial without a candidate observation.
It also checks the interrupted fallback publication, exact approval recovery
on the original fallback boot, and refusal to reuse that approval after reboot.
Use the exact source checkout and the check named in its workflow for earlier
archives. `--verify-trial-first-boot-deadline` covers deadline runs recorded
before approval recovery. `--verify-trial-preparation-boot` covers preparation and recovery in
earlier three-boot artifacts. `--verify-trial-post-reboot` requires the third
boot to preserve the fallback confirmation as historical evidence and request
review of the running boot. `--verify-trial` also accepts older two-boot
artifacts.

The retained checksums identify the test inputs after the image archive
expires. Rechecking the actual image bytes requires the image archive.

The fallback health recheck at `5d82092` passed both independent lanes. The
offline replay matched all 29 ZIP digests, both ext2 and native XZ comparisons,
20 guest reports, both packaged SBOMs and both license inventories. Both
trial logs kept the fallback decision as historical evidence after reboot.
The comparison receipt has SHA-256
`05a28d778e34f047b44a1d907f333d742c040e82eaf8f22997b3ab82a4ff049a`.
[Independent builds](https://github.com/PhantoNull/phantowd-ex4/actions/runs/47201567038)

Both independent lanes at `7723503` passed the fallback publication check.
The local replay verified all 29 ZIP digests, reconstructed the exact ext2 and
native XZ comparisons, and checked 20 guest reports, both packaged API SBOMs
and both license inventories. Both trial logs proved that the original fallback
boot retained and completed its approval and that a later kernel boot refused
to reuse it. The comparison receipt has SHA-256
`b55561beee9659a057b089ee41431e1aab85f888457b69e2ec057885cad5657e`.
[Independent builds](https://github.com/PhantoNull/phantowd-ex4/actions/runs/47202923393)

The successor `54b3be0` also passed both independent lanes. The offline replay
matched all 29 ZIP digests, the ext2 and native XZ comparisons, 20 guest
reports, both packaged SBOMs and both license inventories. Both authenticated
status fixtures distinguished the expired candidate from current and previous
fallback confirmations. The comparison receipt has SHA-256
`40751898a8638325a1fd00b933105a67904d4e1c9d5aaf00930da2788a9a22c8`.
[Independent builds](https://github.com/PhantoNull/phantowd-ex4/actions/runs/47204222969)

## Check the RC0 network trial across two boots

Each clean lane retains `phantowd-rc0-network-trial-ATTEMPT-LANE` for 30 days.
It includes the serial log, lane source record, compared image checksum list
and evidence inventory. From the exact workflow checkout, verify the record
against the full comparison receipt for that attempt.

```sh
sh support/rc0-reproducibility-receipt.sh --verify-network-trial \
  "$NETWORK_TRIAL_EVIDENCE" "$RC0_RECEIPT" "$RUN_ID" "$RUN_ATTEMPT" "$BUILD_LANE"
```

The checker verifies both guest test results, both controlled reboots, the
retained interrupted confirmation, selection of the previous policy and the
refusal to replay the change. It also checks the final runner record that
the base images stayed unchanged. This test exercises the RC0 journal on
synthetic ext4 in ARMv5 QEMU. The current prepare guest also checks the
live address lifetime across trial and confirmation on a guest-only
Ethernet hub. The recovery guest enumerates the approved MAC at a different
kernel interface index. It must keep the original address, leave the
unconfirmed alias absent and restore the confirmed alias with permanent
lifetime and the approved route flags. The live rehearsal requires a
`PHANTOWD_NETWORK_TRIAL_KERNEL_REPLAY` record before the recovery result.
Physical port and network change behavior still requires the dedicated
EX4 campaign.

## Verify recovery of interrupted initial provisioning

Each clean RC0 build retains separate staging and recovery guest logs with
its source record and image checksums. The staging log includes the synced
state marker and the host's confirmed interruption. The recovery log must
show ext4 journal replay before checking the preserved incomplete attempts, then review,
authenticated HTTPS and an unmounted reboot. The comparison job checks both
archives before keeping the full receipt. Recheck one archived lane from the
exact source checkout named by the receipt.

```sh
sh support/rc0-reproducibility-receipt.sh --verify-initial-recovery-repeated-retention \
  "$INITIAL_RECOVERY_ARCHIVE" "$RC0_RECEIPT" "$RUN_ID" "$RUN_ATTEMPT" "$BUILD_LANE"
```

Use the artifact `phantowd-rc0-initial-recovery-ATTEMPT-LANE` for that run.
The result covers the two QEMU boots on disposable state media.
The first boot must provision the administrator through the guest's private
terminal before syncing state. The second boot
must resume and retry through the same terminal interface. Each action
checks the terminal settings before supplying credentials and after the
command exits. The checker requires both console confirmations before the
original-state and HTTPS recovery markers. The repeated-retention record
requires three original directories with their bytes intact and refusal
when the retained sequence has a gap or all its slots are occupied.
Both guests must boot the archived read-only ext2 root and mount the same
ext4 state filesystem.
Use the option selected by the exact checkout for older runs.

## Verify the management certificate across boots

Each clean RC0 build retains three management boot logs with its source
record and image checksums. The verifier checks the fingerprint of the
original certificate after a reboot, the explicit offline replacement, and
the replacement certificate served on the next boot. Each boot must report
authenticated HTTPS, a clean unmount and a reboot. The comparison job checks
both archives before keeping the full receipt.
The middle boot exhausts the disposable state volume during two separate
TLS replacement attempts. It records both refused writes, preserves each
empty stage under its original inode, repeats retention and returns to
authenticated HTTPS with the original certificate. The verifier checks the
recovered fingerprint against the first boot and requires the repeated
recovery record before rotation.
The comparison also requires exactly one completed publication recovery
followed by one completed withdrawal recovery in the third boot, before
the replacement certificate is reported.

```sh
sh support/rc0-reproducibility-receipt.sh --verify-tls-repeated-media \
  "$TLS_PERSISTENCE_ARCHIVE" "$RC0_RECEIPT" "$RUN_ID" "$RUN_ATTEMPT" "$BUILD_LANE"
```

Use the artifact `phantowd-rc0-tls-persistence-ATTEMPT-LANE` for that run.
For an older archive, use the verification mode named in its workflow.
The result covers the local certificate and management boot lifecycle in
the three QEMU boots.

## Verify NAS configuration restore across a reboot

Each clean RC0 build retains its NAS restore guest logs with the source
record and image checksums. The first boot must report an unchanged preview,
an explicit save over authenticated HTTPS and refusal of a stale write. The
second boot must report refusal of stale confirmation and exact readback at
the saved revision. The third boot reproduces the missing receipt after policy
publication on the disposable state disk. It requires refusal before exact
offline confirmation, then reads the same saved revision over authenticated
HTTPS after ordinary startup. Each boot must unmount the state and reboot.
The comparison job checks both archives before keeping the full receipt.

```sh
sh support/rc0-reproducibility-receipt.sh --verify-nas-restore-recovery \
  "$NAS_RESTORE_ARCHIVE" "$RC0_RECEIPT" "$RUN_ID" "$RUN_ATTEMPT" "$BUILD_LANE"
```

Use the artifact `phantowd-rc0-nas-restore-ATTEMPT-LANE` for that run.
Use `--verify-nas-restore` for older attempts that retained only two boots.
The result covers the saved configuration on disposable QEMU state media.

Both clean lanes of [run 47195233358](https://github.com/PhantoNull/phantowd-ex4/actions/runs/47195233358)
passed at `79421a9`. The local replay verified all 29 downloaded archive
digests, both ext2 and native SquashFS/XZ comparisons, 20 ext2 guest reports
and both API SBOMs and license inventories. The image comparison receipt
has SHA-256 `8615fe306dd53532ace54f015232e08f53fa7269bc45a41b7802b78db0ba9073`.
The newer `--verify-nas-restore-repeated-unpublished` check accepts both
archived lanes. Each left the two original attempts on disk, resumed an
interrupted move and retained authenticated HTTPS at the saved revision.

## Check volume registry recovery across two boots

Each clean build retains its two registry logs for 30 days under
`phantowd-rc0-volume-registry-ATTEMPT-LANE`. Keep both archives with the
same-attempt comparison receipt and use the exact checkout named there.
Run the check for `one` and `two` with the corresponding archive directory.

```sh
sh support/rc0-reproducibility-receipt.sh --verify-volume-registry-capacity \
  "$REGISTRY_EVIDENCE" "$RC0_RECEIPT" "$RUN_ID" "$RUN_ATTEMPT" "$LANE"
```

The logs must report the same writable ext4 state disk on both boots, each
with an ordered read-only ext2 root, registry result, state unmount and
reboot. The kernel unmount message and the init completion marker must both
appear once between the registry result and the reboot. They can arrive in
either order because kernel console delivery can follow the init message.
The first boot checks retention of the incomplete stage, starts the original
volume and resumes a separately approved complete stage. The second verifies
the original stage inode, reviews the remaining publication intent, confirms
the approved registry and verifies HTTPS and the data on both volumes.

The two seed checks must each match the ext4 counters for one admitted
volume over HTTPS. The reopen check must match the counters for both
volumes. Each capacity check precedes the final result of its boot. The
comparison binds both logs to the workflow run, attempt, source, image
checksums and build lane. The complete offline replay requires these
archives when the recorded workflow checks them.
For earlier runs use `--verify-volume-registry-resume` or
`--verify-volume-registry` according to the recorded workflow.

In run `47109387958`, attempt 1, lane two recorded the same state UUID and
completed both registry boots. The reopen boot printed the two unmount
messages in the opposite order and the older checker rejected the lane. The
updated checker accepts those archived guest logs. The failed run still has
no successful image-comparison receipt for that lane.

Run `47082586445`, attempt 1, tested commit `6db013f` with the earlier
registry markers. A local replay verified 22 artifact digests, reproduced
the independent ext2 and XZ comparisons, and checked the 14 required guest
reports. Both packaged APIs matched their Go SBOM records. The additional
registry serial logs from both lanes confirmed the same writable state UUID
across their two boots and recorded the reopened volume data and HTTPS.
[Independent build comparison](https://github.com/PhantoNull/phantowd-ex4/actions/runs/47082586445)

## Check the state recovery records

Each clean build retains its state recovery logs for 30 days under
`phantowd-rc0-state-recovery-ATTEMPT-LANE`. Use both lane archives,
the same-attempt comparison receipt and the exact checkout it names.
The workflow and verifier use the same fixed list of required logs.

```sh
sh support/rc0-reproducibility-receipt.sh --verify-state-recovery \
  "$STATE_RECOVERY_EVIDENCE" "$RC0_RECEIPT" "$RUN_ID" "$RUN_ATTEMPT" "$LANE" state-block-save
```

The state-media guest must exhaust inodes while blocks remain available,
observe the read-only state mount, refuse writes and restore the writable
mount with authenticated management and the original policy. Both save
routes must refuse with no free inodes or no blocks outside the reserve.
Those refusals leave the policy readable and the stage absent. The
guest also starts two writes when some blocks are available and the
confirmed policy exceeds the remaining capacity. It retains the two
interrupted first stages and verifies an explicit save after recovery.
The stopped NAS checks require review for both retained stages, a stopped
result after the original policy recovers, and review for the old grant
after the explicit save updates the policy. A grant that confirms the new
policy returns to stopped status.
The IPv4
guest must preserve policy and refuse to advance an interrupted trial.
The current layout also requires the stopped IPv4 trial checks in order.
The guest reports review for a missing journal, stopped for an empty journal,
and review for an intent or stage. The status and reason lines precede the
retention result and the authenticated HTTPS rehearsal result.
The CHAP guest must publish the independently approved exact stage at its
original inode while retaining the intent, refuse mismatched and aliased
approvals, and complete the separate confirmation before restart.
The complete archive also proves retention of an interrupted IPv4
publication, recovery of the original boot grant, masked administrator
password recovery and authentication across distinct boots on the same
state disk, and maintenance stop with an explicit NFS drain.
Each log must show the read-only ext2 root, the writable state mount, the
exact result, both unmount markers on the original state filesystem and
the final reboot. The kernel unmount and init markers may appear in
either order. The check matches the log checksums, source identity,
workflow attempt and build lane to the independent image comparison.
The current layout also requires proof that both the complete NAS save and the
SMB/NFS save were refused over authenticated HTTPS while state was read-only.
The record places the refusal before the final policy check and shutdown.

When checking a retained older attempt with the current verifier, choose the
layout from that attempt's workflow. Use `legacy` for the first three
logs, `boot-publication` when it added boot grant recovery,
`network-publication` when it also added IPv4 publication recovery, or
`admin-console` when it added both administrator console boots and excluded
maintenance stop. Later layouts use `complete` for maintenance stop,
`read-only-save` for the whole NAS save on read-only state,
`file-services-read-only-save` when both saves were tested, and
`file-services-staged-chap` when they also include staged CHAP publication,
`stopped-network-review` for the additional stopped IPv4 checks, and
`state-inode-save` for both no-free-inode save refusals, and
`stopped-nas-review` for the additional stopped policy checks. List an exact layout with
`sh support/qemu-rc0-check-state-recovery.sh --files LAYOUT`.

Both clean lanes of [run 47196173615](https://github.com/PhantoNull/phantowd-ex4/actions/runs/47196173615)
passed at `e025188`. Each lane refused a save on read-only state, kept the
original NAS policy readable over authenticated HTTPS and accepted an
explicit retry after write access returned. Both verified the two retained
unpublished attempts as well. The local replay checked all 29 ZIP digests,
20 guest reports, both packaged API SBOMs and both license inventories. The
reproduced image comparison receipt has SHA-256
`de2963b43193d0bb57a2f3ec4ac95ba765b40c0f40e4b2ce98472eaca636b59a`.

## Keep the mixed-load measurements

The RC0 workflow keeps one small `phantowd-rc0-mixed-resources-ATTEMPT-LANE`
archive per successful lane for 30 days. It contains the reported measurements,
the mixed server and client serial logs, `source.txt` and the lane's
`SHA256SUMS`. The comparison job checks both archives before uploading the full
reproducibility receipt.

With the exact Git checkout and trusted full receipt for the same attempt, check
the lane identity and image inventory and reconstruct the report byte for byte
from the two guests' logs.

```sh
sh support/rc0-reproducibility-receipt.sh --verify-mixed \
  "$MIXED_ARTIFACT" "$RC0_RECEIPT" "$RUN_ID" "$RUN_ATTEMPT" "$LANE"
```

The times, available memory and CPU ticks describe the fixed two-round QEMU
workload. Current runs exhaust the 16 MiB ext4 data disk between rounds and
require a full-volume marker from each guest. The client observes NFS `ENOSPC`
on a new write and reads the first-round SMB and NFS files. The iSCSI
initiator writes, flushes and rereads both preallocated LUNs on the original
socket. The server verifies both backing files, authenticated HTTPS and zero
available data blocks. The report records `full_volume_iscsi_luns=2` when
both guest logs contain the result. Both guests complete the second round on
their original sessions after removing
the filler. During that round the server holds 128 MiB of resident anonymous
memory. The report's `memory_pressure` samples record the allocation and the
available bytes before allocation and after release. The second-round sample
must be at least 96 MiB below both. The measured transfer window includes the
disk and memory checks. Rechecking the actual image bytes requires the
separate image archive.
The physical resource limits require the dedicated EX4 campaign.

## Recheck live Samba disable during mixed service I/O

Keep each `phantowd-rc0-mixed-samba-disable-ATTEMPT-LANE` archive with the
full comparison receipt from the same run and attempt. The archive holds
both ext2 guest logs and their checksums, the source record and the image
checksum inventory. Both the comparison job and the hosted replay check
the two reports against the exact source tree and lane.

```sh
sh support/rc0-reproducibility-receipt.sh --verify-mixed-samba-disable \
  "$MIXED_DISABLE_ARTIFACT" "$RC0_RECEIPT" "$RUN_ID" "$RUN_ATTEMPT" "$LANE"
```

The pair verifies the drop from one Samba session to zero, refusal of a
fresh login, preservation of the old SMB file, a successful NFS fsync on
the original mount and writes to both LUNs on the original iSCSI socket.
Both reports must show the expected completion before drain and reboot.

## Recheck the Samba credential rotation

Keep each `phantowd-rc0-smb-ATTEMPT-LANE` archive with the full comparison
receipt from the same workflow attempt. The archive retains both ext2 guest
serial logs, the lane identity, the image checksums and their evidence
inventory for 30 days. Its server log records Samba state recovery,
enrollment, first startup, drain, credential rotation and shutdown. Its
client log confirms restored ACLs, rejection of the old credentials and
authenticated readback after the second startup.

For the Samba provisioning retry, the server must confirm the same published
empty directories, refuse data in either persistent role and refuse a
second retained stage. The diagnostic fixture requires observations of absent,
partial, empty and populated state and reports unsafe and conflicting layouts
before starting account enrollment. Use the verifier from the checkout
recorded in the receipt when replaying earlier comparisons.

Current archives also contain a separate server and client pair for the
read-only source trial. The approved source keeps its mount ID while the
distinct service bind stays writable. The verifier requires evidence that
the original write survives, new SMB connections are dropped and the
supervisor still reports storage review over HTTPS when the source becomes
writable again.

```sh
sh support/rc0-reproducibility-receipt.sh --verify-smb-with-read-only \
  "$SMB_ARTIFACT" "$RC0_RECEIPT" "$RUN_ID" "$RUN_ATTEMPT" "$LANE"
```

The comparison job requires both records before publishing its full receipt.
The offline run verifier also requires them when replaying a workflow that
collected them. Use `--verify-smb` on older two-log Samba archives.

## Recheck staged iSCSI credential recovery

Keep the `phantowd-rc0-iscsi-ATTEMPT-LANE` archive for each lane with
the comparison receipt from the same run and attempt. The archive keeps
both ext2 guest logs, source identity and image checksums for 30 days.
The ordered evidence checks publication of the original staged inode,
recovery while the intent is retained, and shutdown. The initiator must
refuse the old CHAP value, authenticate with the replacement, read the
previous checkpoints on both LUNs and log out.

```sh
sh support/rc0-reproducibility-receipt.sh --verify-iscsi \
  "$ISCSI_ARTIFACT" "$RC0_RECEIPT" "$RUN_ID" "$RUN_ATTEMPT" "$LANE"
```

The comparison requires the archive from each lane before publishing its
receipt. The offline verifier follows the requirements of the exact
workflow checkout when replaying current or earlier runs.

## Check the RC0 cooling startup hold

The independent builds retain a serial log under
`phantowd-rc0-cooling-hold-ATTEMPT-LANE` for 30 days. Keep it with the
same-attempt comparison receipt and use the exact checkout named there.

```sh
sh support/rc0-reproducibility-receipt.sh --verify-cooling-trial-history \
  "$COOLING_EVIDENCE" "$RC0_RECEIPT" "$RUN_ID" "$RUN_ATTEMPT" "$LANE"
```

The verifier matches the lane identity, log checksum and image inventory
to the receipt. The guest log records authenticated HTTPS, the cooling hold,
the root console observations, the listener census, state unmount and a clean
reboot from the isolated Versatile PB test. The verifier also requires the authenticated
`candidate_boot_unrecorded` status, the distinction between an expired
candidate and current or historical fallback confirmation, and the fixture's
unchanged-journal evidence. Recheck earlier archives with the
checkout recorded in their receipt so the required markers match that test.
Physical fan and temperature qualification remains in
the [dedicated EX4 cooling procedure](../board/wd/ex4/THERMAL-QUALIFICATION.md).

## Check RC0 cooling loss during active sessions

Each build lane retains the server and client serial logs for 30 days under
`phantowd-rc0-cooling-runtime-ATTEMPT-LANE`. Keep both archives with the
same-attempt comparison receipt and use the exact checkout named there.
Run the check for `one` and `two` with the corresponding archive directory.

```sh
sh support/rc0-reproducibility-receipt.sh --verify-cooling-runtime-iscsi \
  "$COOLING_RUNTIME_EVIDENCE" "$RC0_RECEIPT" "$RUN_ID" "$RUN_ATTEMPT" "$LANE"
```

Both logs must have an ext2 boot, role-specific completion and a clean
reboot, in order. The server must also record readiness before completion.
The pair records retained ingress quarantine after restoring the emulated
board observation, refused connections, a blocked lookup on the original
NFS mount, preserved backing data and authenticated HTTPS. The original
iSCSI connection also submits a READ after quarantine. The fixture checks
that the request reached TCP and timed out awaiting a response, with the
same socket identity and reconnection disabled. The verifier requires that
result before the client completion marker. Use `--verify-cooling-runtime`
for earlier archives that cover the original NFS lookup and new connections.
The verifier matches the log checksums, source commit, run, attempt, lane and image
inventory to the workflow evidence. The test exercises the generic ARMv5
research profile. Physical qualification follows the EX4 cooling procedure above.

Both clean builds of `8d33411` passed the cooling startup and runtime
checks. Independent replay checked all 29 downloaded archive digests,
reproduced the ext2 and native SquashFS/XZ comparisons and checked 20 ext2
guest reports and both packaged SBOMs and license inventories. Both
cooling pairs record the original iSCSI socket timing out after quarantine
while authenticated HTTPS and the stored data stay available. The reproduced
RC0 comparison receipt has SHA-256
`e929b9727e58db1ada21ab3edd8dbe6741b93500cef781aea67490c0a06b5eb0`.
[Clean cooling build pair](https://github.com/PhantoNull/phantowd-ex4/actions/runs/47217819664)

Run `47085183429` lane two, run `47087589362` lane one and both lanes of run
`47088815441` and lane one of `47097434861` completed the cooling checks
before failing during cleanup. Each client log recorded the
client's quarantine result followed by `owned-session-command`. Closing the
idle iSCSI helper's input first let it interpret EOF as a missing second
write command. The fixture now terminates the helper while holding its input
open and waits for exit before the pipe closes. Before printing the cooling
completion marker, the current client requires the expected signal exit
status from the original held helper. The log verifier still rejects the
original failed records. The runs retain provisional matching
boot hashes. The independent clean comparison remains required.
[First run](https://github.com/PhantoNull/phantowd-ex4/actions/runs/47085183429) ·
[Second run](https://github.com/PhantoNull/phantowd-ex4/actions/runs/47087589362) ·
[Third run](https://github.com/PhantoNull/phantowd-ex4/actions/runs/47088815441) ·
[Fourth run](https://github.com/PhantoNull/phantowd-ex4/actions/runs/47097434861)

## Check RC0 storage changing to read-only during active sessions

Each build lane keeps its server and client serial logs for 30 days under
`phantowd-rc0-storage-read-only-ATTEMPT-LANE`. Replay both lanes with the
exact checkout and the same-attempt comparison receipt.

```sh
sh support/rc0-reproducibility-receipt.sh --verify-storage-read-only \
  "$STORAGE_READ_ONLY_EVIDENCE" "$RC0_RECEIPT" "$RUN_ID" "$RUN_ATTEMPT" "$LANE"
```

The ARMv5 server remounts the approved source read-only with the same mount ID
and a separate writable service bind. It checks that SMB, NFS and iSCSI
quarantine ingress together while the board observation stays healthy. The
client checks blocked new connections, an uncached lookup on the original NFS
mount and a timed-out READ on the original iSCSI socket with reconnection
disabled. The server verifies the original writes, retained review after the
source returns to writable and authenticated HTTPS. The verifier binds the
ordered logs to the lane, run, attempt and image inventory. The fixture uses
disposable ext4 media under QEMU. Selective per-volume recovery and physical
storage behavior still require their own qualification.

## Check RC0 after detaching a data disk

Each lane keeps the two ARMv5 serial logs and the checkpoint records from a
read-only `debugfs` pass over the stopped guest's disposable ext4 image. The
record lists the SHA-256 digest, file size, starting byte and byte count for
the synchronized SMB and NFS files and the written extent in each iSCSI LUN.
The virtual disk itself is discarded after the test.

The `phantowd-rc0-storage-detach-ATTEMPT-LANE` archive includes the lane's
source record and image checksums. The comparison replays both lanes before
publishing its receipt. To replay a retained lane with the recorded checkout,
run the following command.

```sh
sh support/rc0-reproducibility-receipt.sh --verify-storage-detach \
  "$STORAGE_DETACH_EVIDENCE" "$RC0_RECEIPT" "$RUN_ID" "$RUN_ATTEMPT" "$LANE"
```

Replay checks the order of the guest observations, the checkpoint digests
and the run, attempt and lane identifiers against the comparison image
inventory. The checkpoint records come from the original QEMU run. They
cover the disposable disk fixture under ARMv5 emulation.

## Start the SMB rotation peer after server admission

Lane two of `47098606554` and lane one of `47100664431` both completed the
original SMB write, the restored ACL checks and the first service stop. The
client's control read expired during the subsequent account rotation and
restart. The normal SMB fixture now starts the client guest after the server
has provisioned state, admitted Samba and recorded the live listener. A local
run with this ordering reached the second managed startup as the original
180-second fixture budget expired. The normal SMB test now uses at most
240 seconds per guest and 270 seconds for the pair. The firmware deadlines
are unchanged. The fixture checks stale rotation refusal, the new credential,
the saved data and ACLs, and teardown of the restarted service.
[First run](https://github.com/PhantoNull/phantowd-ex4/actions/runs/47098606554) ·
[Second run](https://github.com/PhantoNull/phantowd-ex4/actions/runs/47100664431)

Lane one of [47176530652](https://github.com/PhantoNull/phantowd-ex4/actions/runs/47176530652)
completed the first drain and reported that a child was killed during the
second startup near the existing guest deadline. Lane two passed with the
same compiled artifact hashes. The fixture now reports elapsed time for
offline rotation and the second startup separately. The offline console
refuses stale revisions and password replacements in the wrong phase
from an already checked stable journal, before loading the credential
backend. The original guest and pair deadlines still apply.

The second lane of PR #345's [run 47181005549](https://github.com/PhantoNull/phantowd-ex4/actions/runs/47181005549)
also completed the first SMB transfer, ACL checks and drain. Its second
HTTPS startup appeared at guest time 3:58, followed by a killed server
process and EOF on the client control stream before the second SMB
admission was verified. The first lane passed. A separate local replay
matched the two compiled image manifests and reproduced the hosted
kernel, DTB and ext2 checksum comparison. The full comparison job was
skipped. The offline rotation preflight in `229432a` passed the normal
two-guest fixture locally with the existing deadlines.

In [run 47193499394](https://github.com/PhantoNull/phantowd-ex4/actions/runs/47193499394),
both `229432a` lanes completed SMB and the full RC0 comparison. Lane two
recorded 37.87 seconds for offline rotation and 12.71 seconds for the second
startup. The local replay checked all 29 downloaded archive digests, matched
both ext2 and native SquashFS/XZ builds, verified 20 ext2 guest reports and
checked both packaged API SBOMs and license inventories. The reproduced
image comparison receipt has SHA-256
`e53459cb6725ce67b83d0a50d04cc7a2ecd6290ad079efd91c8be2ad707113d5`.

The PR checkout `6e89a9e` passed both independent lanes and the comparison.
The replay checked the 29 archive digests, reproduced the ext2 and native
XZ receipts and checked 20 ext2 guest reports, the retained native guest
logs, both packaged SBOMs and both license inventories. Both ordinary Samba
pairs also passed the independent rotation check. The promoted `bd83f7a`
commit has the same tree. The verified image comparison receipt for the PR
checkout has SHA-256
`2b5b9edc0555f4b58f3a952e41e067ba571079a42ab7ebeb131848f246a06dc5`.
[PR comparison](https://github.com/PhantoNull/phantowd-ex4/actions/runs/47208774571) ·
[Promoted commit](https://github.com/PhantoNull/phantowd-ex4/commit/bd83f7a18698f62dc20508e1a411002b179d20ce)

Both clean builds on the promoted `develop` commit `bd83f7a` also passed.
Independent replay checked all 29 ZIP sizes and SHA-256 digests, reproduced
both comparison receipts and verified 20 ext2 guest reports, the retained
native guest logs, both packaged Go SBOM records and both license inventories.
The ext2 image inventories and the native image, kernel, device tree and
packing report match the audited PR checkout. The reproduced comparison
receipt has SHA-256
`78014d9963be29a56e9839b921f3c0289440b6a63d337d0d712b4f3991005e21`.
[Exact develop comparison](https://github.com/PhantoNull/phantowd-ex4/actions/runs/47225435396)

Initial account setup now records a separate interval. The offline console
checks the stable journal for requests to set an initial password or enable
an account before it prepares Samba. In one sequential local comparison with
the same archived ARMv5 kernel, root filesystem and test harness, the
enrollment interval went from 27.30 to 18.81 seconds. Each run used a
separately compiled API in a private copy of that filesystem. The same guest
and pair deadlines apply. The local timing is a sample from emulation.

Both clean lanes of `eb79395` completed the revised initial enrollment,
offline rotation and second startup. The independent replay matched all 29
archive digests, the ext2 and native XZ comparisons, 20 guest reports and
both packaged SBOMs and license inventories. Both Samba server and client
records passed the ordinary lifecycle verifier, including retained account
state before enrollment. The comparison receipt has SHA-256
`37713fb176ee444c9273c9475f591a293317d7b637068d708ba38c1b30e09405`.
[Independent builds](https://github.com/PhantoNull/phantowd-ex4/actions/runs/47207151759)

## Match signed metadata to the retained build

To prepare a research bundle containing both image and source assets, gather
the 12 explicitly listed files in a private directory. With the opt-in source
export, the comparison job retains `phantowd-rc0-research-release-ATTEMPT`
for 30 days. Its `rc0-research-release.txt` embeds the full image comparison
with its digest and adds the verified source archive and pinned SPDX schema
checksums. It records the Buildroot and kernel versions after matching the
compared configurations with the Git checkout's source locks. Supply that single file to
`build-release-manifest --rc0-comparison-receipt FILE` and to inspection after
signing. The builder derives the commit and those two versions from the
receipt and checks all 12 measured hashes before emitting unsigned metadata.
Inspection checks the signed versions before opening, staging or downloading
payloads. Use the same RC0 research model, revision and channel shown below.

`rc0-source-evidence.py --verify-bundle --release-receipt` can regenerate
the receipt from the original source bundle, verified lane and comparison.
Use the full checkout and matching run, attempt and lane arguments shown
above. Obtain the receipt from the verified workflow attempt or reproduce
it independently. Its embedded digest checks that the image comparison
was carried over intact. Record the SHA-256 of the entire accepted receipt
in the independent build evidence. Supply it with
`--rc0-comparison-receipt-sha256` when preparing unsigned metadata or
checking a signed bundle. This checks the recorded workflow attempt even
when another receipt would match the same payloads.

New manifests built with an RC0 receipt also carry that receipt's SHA-256 in
the signed schema 2 metadata. Inspection requires the exact receipt and
refuses missing or different bytes before opening, staging or downloading any
payload. A successful inspection records `rc0_comparison_status=matched`.
The original schema 1 release continues to use its independently checked
signing key, source commit and payload roster.

For a research bundle containing the ten compared files, pass the full receipt
to `phantowd-lab build-release-manifest --rc0-comparison-receipt FILE` with an
explicit payload list. The builder uses the receipt's source commit and checks
the measured payload hashes before producing unsigned metadata. Use the same
verified lane and trusted copy of the receipt when preparing the signature.
[Manifest builder](../tools/phantowd-lab/README.md)

Pass the same full image or combined release receipt and separately trusted
signing key to inspection.

```sh
phantowd-lab inspect-release \
  --manifest "$SIGNED_BUNDLE/manifest.json" \
  --signature "$SIGNED_BUNDLE/manifest.sig" \
  --public-key "$TRUSTED_RESEARCH_KEY" --expected-key-id "$EXPECTED_RESEARCH_KEY_ID" \
  --rc0-comparison-receipt "$RC0_RECEIPT" \
  --rc0-comparison-receipt-sha256 "$RC0_RECEIPT_SHA256" \
  --artifacts "$SIGNED_BUNDLE" \
  --model phantowd-ex4-research --revision qemu-armv5-only --channel nightly
```

The verifier requires exact agreement on names and SHA-256 values before
opening payloads. For a native XZ release receipt, use that receipt with the
14 explicit payloads, including `rootfs.squashfs` and `rc0-xz-comparison.txt`.
The builder checks their sizes from filesystem metadata before hashing the
bundle. Local and GitHub inspection check the authenticated manifest sizes
against the image length and the exact embedded comparison length before
opening or requesting payloads. The offline preview recheck uses the same
lengths from the approved receipt. Keep the report with the checked receipt.
The report records the signed manifest digest, the required checksum roster digest and the
complete expected receipt digest. If published assets are repacked, obtain an
independently verified checksum list for the final asset set.

For an immutable GitHub tag, pass the same receipt to
`inspect-github-release`. That command verifies the signed roster before
requesting any payload and records the result under `verification`.
