<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors -->

# Dependency review and update qualification

## Linux 6.18.68 stable update (2026-12-16)

The upstream archive matches SHA-256
`9d7f704852de64d324b3583de3c639762895dfb4a00ef788a7109ac6591e340b`.
Its detached signature verifies over the uncompressed tar stream with the
pinned Linux stable-release key. The GPL-2.0 text digest is unchanged. The RC0
LIO, EX4 reference device-tree and Stage B3 thermal patches pass a dry run
with zero fuzz against this source.
[Stable release changelog](https://cdn.kernel.org/pub/linux/kernel/v6.x/ChangeLog-6.18.68)
· [Kernel signature verification](https://www.kernel.org/category/signatures.html)

This stable update changes code in the RC0 kernel's enabled iSCSI, ext4,
NFS client and IP subsystems. All six profiles select 6.18.68. The kernel
and kernel-header archive locks use the verified digest. The new pin requires
fresh ARMv5 boots, reproducibility receipts and EX4 Stage B3 compilation.
EX4 hardware and installation qualification remain open.

## Buildroot 2025.02.20 LTS update (2026-12-12)

The Buildroot release key already pinned by the project authenticates the
2025.02.20 archive digest
`fa79fa606387b3d485a6cfd30eb2302b2cc30775ffb668f2a1269ff4c9674b6b`.
The preparation tests validate the pristine recipes, repeat application and
reject mixed or unknown files. The Go recipe preserves the qualified 1.26.12
SDK and its cgo compiler-flag adaptation. Host OpenSSL retains 3.5.10 on
the three authenticated package patches shipped by Buildroot 2025.02.20.
Linux and Samba retain their selected versions.

The prepared RC0, baseline QEMU and EX4 Stage B3 configurations resolve on
the new source. RC0 now selects the upstream backports for glibc and newer
nfs-utils, zlib, and host Python and Expat. Requalify the native output, NFS
client behavior, source export and persisted-state rollback against the
previous candidate before promotion.
[Buildroot release announcement](https://buildroot.org/news.html)

## Linux 6.18.67 stable update (2026-12-11)

The upstream archive matches SHA-256
`5101aecb9198c8153f6915b5f5186333b8e5f01b7f19ae465f39c14dc3a0a54c`.
Its detached signature verifies over the uncompressed tar stream with the
existing stable-release key. The GPL-2.0 text digest is unchanged. The RC0
LIO, EX4 reference device-tree and Stage B3 thermal patches pass a dry run
with zero fuzz against the signed source. [Stable release changelog](https://cdn.kernel.org/pub/linux/kernel/v6.x/ChangeLog-6.18.67)
· [Kernel signature verification](https://www.kernel.org/category/signatures.html)

All six profile and release-version locks match 6.18.67. Both the kernel and
kernel-header recipes expect the same archive digest. The #360 candidate
booted Linux 6.18.67 in ARMv5 QEMU. The retained configuration passed the
RC0 kernel audit, and the package graph and SBOM agree on the kernel and
headers. Its EX4 Stage B3 archive passed the separate compile-only checks.
[RC0 ARMv5 comparison](https://github.com/PhantoNull/phantowd-ex4/actions/runs/48892708042) ·
[Stage B3 audit](https://github.com/PhantoNull/phantowd-ex4/actions/runs/48892708195)

## Host OpenSSL 3.5.10 maintenance (2026-12-11)

The signed 3.5.10 archive matches the published SHA-256
`809c73022dfbda5dc7c6c6908cb838d59cbbace61c02f4e6b5cbf0b3c456ca03`.
The detached signature verifies against the published OpenSSL release
certificate. The four pinned Buildroot patches apply with zero fuzz and
`LICENSE.txt` keeps its previous digest. [OpenSSL 3.5 release notes](https://openssl-library.org/news/openssl-3.5-notes/)
· [Release archive and signing certificate](https://openssl-library.org/source/)

Pristine Buildroot and the cached 3.5.9 recipe converge to the same 3.5.10
inputs. Mixed recipe files and changes to the upstream patch roster are
refused before patching. A standalone shared-library host build passes the
CLI and loaded-library version check and reproduces the license digest
with the installed SHA-256 command. The clean Buildroot runs exercise the
packaged host dependency in the full build. The verified #360 RC0 package
graph and SBOM both record OpenSSL 3.5.10 as a host tool. The target package
graph and SBOM omit OpenSSL. [RC0 ARMv5 comparison](https://github.com/PhantoNull/phantowd-ex4/actions/runs/48892708042)

## e2fsprogs 1.47.4 maintenance

The common Buildroot recipe selects e2fsprogs 1.47.4 for host and target
filesystem tools. The source archive matched the published digest and maintainer
signature. The three configured profiles resolved only the e2fsprogs version
changes in RC0 and QEMU. The Linux and Stage B3 package selections retained
their resolved versions. [Upstream e2fsprogs release notes](https://e2fsprogs.sourceforge.net/e2fsprogs-release.html)
· [Buildroot recipe update](https://lists.buildroot.org/pipermail/buildroot/2026-March/798489.html)

Native and ARMv5 tests checked disposable ext2 and ext4 files created with
1.47.2 and 1.47.4. The ARMv5 tools also created images that the old host
checker could read. The checks preserved the sample data and image digests.
Buildroot installed the 1.47.4 `mke2fs` executable and matching `libext2fs`.
The 1.47.2 checker read an ext4 sample made by those tools in verify-only mode.
Clean hosted builds and physical-media qualification remain separate evidence.

## Samba 4.25.3 maintenance (2026-12-11)

Samba 4.25.3 includes upstream SMB session and signing fixes. The downloaded
source matches SHA-256
`c16093f019b82c36b18e261d7719e6ccb3a9cbe4c86da3c94f2474f7629f0f34`.
Its detached signature verifies against the existing distribution fingerprint
`81F5E2832BD2545A1897B713AA99442FB680B620` and its `COPYING` text matches the
Buildroot license hash. [Samba 4.25.3 release notes](https://www.samba.org/samba/history/samba-4.25.3.html)
· [Distribution key fingerprint](https://lists.samba.org/archive/samba-announce/2021/000553.html)

Both fresh and cached Buildroot recipes converge to the same 4.25.3 inputs.
The Buildroot and PhantoWD patches apply in order to the signed source with
zero fuzz. The management API retains the existing complete-census checks
for the newly selected version. The verified #360 RC0 SBOM and package graph
both record Samba 4.25.3. The inspected ext2 image contains `smbd`. The AD
domain controller is disabled in the resolved build configuration, and the
image omits the `samba` daemon and `samba-tool`. The archived 4.25.1 fallback
rehearsal remains part of qualification. [RC0 ARMv5 comparison](https://github.com/PhantoNull/phantowd-ex4/actions/runs/48892708042)

## Go 1.26.12 maintenance (2026-12-11)

Go 1.26.12 includes upstream HTTP and MIME fixes. The Buildroot recipe uses
the official hashes for the source archive and six Linux SDK variants. The
downloaded source and Linux/amd64 SDK match their published hashes and carry
the same license text as the previous recipe. [Go release history](https://go.dev/doc/devel/release#go1.26.minor)
· [Official archive hashes](https://go.dev/dl/?mode=json&include=all)

The upstream recipe, the cached Go 1.26.8 recipe and the cached Go 1.26.11
recipe converge to the same checked Go 1.26.12 recipe. The checks reject mixed
inputs before modifying them. The new SDK passes the host API and toolkit
tests and produces the normal Linux ARMv5 API. Its embedded build information
reports Go 1.26.12 and `GOARM=5`. Clean image builds and QEMU boot checks
passed for the #360 candidate. [RC0 build comparison](https://github.com/PhantoNull/phantowd-ex4/actions/runs/48892708042)

An offline source scan of `6ccfa97b` used `govulncheck` 1.11.0, vendored
dependencies and the Go database snapshot modified at 21:51:05 UTC on
2026-12-11. The production API scan used Linux/ARM, `GOARM=5` and disabled
cgo. On the same source, Go 1.26.11 reported five standard-library advisories,
including one at symbol level. Go 1.26.12 cleared all five. The remaining
module-level report concerns OpenPGP, whose affected packages are absent from
the production import graph. The Linux/amd64 host toolkit scan reported zero
advisories with Go 1.26.12. [Go vulnerability database](https://go.dev/doc/security/vuln/database)
· [OpenPGP advisory](https://pkg.go.dev/vuln/GO-2026-5932)

## Corresponding source and license inventory at `6ccfa97b`

The exact `develop` export contains declarations for 46 host and 31 target
packages. Compared with `5c6ffa42`, the declared license expressions and
license-file lists match for every package. The 138 collected license files
have identical hashes after normalizing package-version directory names.
The upstream Buildroot source warning remains in the archive and the
supplemental Buildroot tarball matches its separate lock. The corresponding
sources for Go, Linux, Samba, OpenSSL and the in-tree toolchain also match
their pins. The packaged API source at both checkpoints matches the
respective Git tree file for file. [Integrated source export](https://github.com/PhantoNull/phantowd-ex4/actions/runs/48903619785) · [Previous source export](https://github.com/PhantoNull/phantowd-ex4/actions/runs/48889969147)

## Linux 6.18.66 stable update (2026-12-04)

The Linux 6.18.66 archive matches SHA-256
`ec20b4abccab56c0656ae93aa869d650b3436edb6a88cf557b66fb44911811a9`.
The detached release signature verified on the uncompressed tar stream
against the pinned stable-signing fingerprint
`647F28654894E3BD457199BE38DBBDC86092693E`. The GPL-2.0 text digest is
unchanged. The RC0 LIO, Stage B3 thermal and EX4 reference device-tree
patches dry-run against these sources with zero fuzz.
[Stable change log](https://www.kernel.org/pub/linux/kernel/v6.x/ChangeLog-6.18.66) ·
[Kernel release signature instructions](https://www.kernel.org/category/signatures.html)

The six build profiles and their release metadata select the same kernel
version. The matching Buildroot kernel and kernel-header hash entries cover
both consumers of this archive. RC0 keeps NFSv3 and leaves NFSv4 disabled,
outside the NFSv4.1/4.2 server scope recorded for CVE-2026-99362.
Clean ARMv5 boots, reproducibility and Stage B3 compilation require new
results for this source. Physical EX4 and release qualification are open.
[Advisory scope](https://access.redhat.com/security/cve/cve-2026-99362)

## RC0 Go security maintenance (2026-11-29)

The matched RC0 archive from [run 46213492716](https://github.com/PhantoNull/phantowd-ex4/actions/runs/46213492716)
contains a Go 1.26.8 ARMv5 API. A comparison of the same production API
source at `1fbb1770558dd3574f5d161fea9f943cb5f4fca9` used the vendored
dependencies, Linux/ARM, GOARM=5, CGO disabled and govulncheck v1.1.4. Both
scans used the same [Go vulnerability database](https://go.dev/doc/security/vuln/database)
snapshot, modified 2026-11-24 at 15:56 UTC.

On Go 1.26.8 the source checker reported symbol paths for nine standard
library advisories. The reported IDs were GO-2026-6603, 6607, 6608,
6611, 6612, 6613, 6617, 6809 and 6859. Go 1.26.11 clears those nine in
the same ARMv5 source scan. This provides a reason to select the
[Go 1.26.11 security release](https://go.dev/doc/devel/release#go1.26.minor).
Symbol paths identify code to review. Deployment preconditions require
their own evidence.

Both source scans retain the module-level
[GO-2026-5932](https://pkg.go.dev/vuln/GO-2026-5932) record for x/crypto.
The production ARMv5 dependency graph includes Argon2 and has no
OpenPGP package. The stripped archived binary confirms its toolchain
and module identities and supplies a separate version-level check.

The Buildroot change pins the official source archive and six host SDK
variants in the existing recipe and checks the installed SDK before
RC0 boots. A verified pristine recipe and the exact cached Go 1.26.8
recipe both converge to the same Go 1.26.11 inputs. Unknown and mixed
recipe files are refused without writes. The two clean builds of
`ba79adf` matched byte for byte. The retained ARMv5 root filesystem's
management executable records Go 1.26.11, GOARM=5, and the expected
x/crypto v0.57.0 and x/sys v0.48.0 modules. Review of the other target and
build dependencies remains a release gate.
[Clean ARMv5 build comparison](https://github.com/PhantoNull/phantowd-ex4/actions/runs/46239076232)

## Samba 4.25.1 source preflight (2026-11-29)

The candidate and the pinned 4.22.11 control both passed the Samba
release signature check against
`81F5E2832BD2545A1897B713AA99442FB680B620`. The 4.22.11 archive also
matched the Buildroot hash. The compressed 4.25.1 archive has SHA-256
`7f367545bca69aa96897628f82f0f04d4b66b3bcb36cb978b9bb952c4b4c428d`.
[Samba 4.25.1 release](https://www.samba.org/samba/history/samba-4.25.1.html) ·
[Distribution key fingerprint](https://lists.samba.org/archive/samba-announce/2021/000553.html).

All three Buildroot source patches and five PhantoWD source patches
apply to the signed 4.22.11 control with zero fuzz. Five also apply
to the signed 4.25.1 candidate. The Buildroot Heimdal build-tool patch,
the Buildroot LDAP test include patch and the PhantoWD per-user session
logoff patch need source review. A successful context check leaves
compilation, session revocation and persistent-state compatibility to
the corresponding qualification tests.

The RC0 recipe now uses 4.25.1 in a disposable Buildroot tree. It uses
the upstream Heimdal patch, drops the LDAP include patch already in Samba
and refreshes the context of PhantoWD's per-user logoff patch. All seven
remaining patches apply with zero fuzz. Buildroot validated the signed
archive's pinned hash, the license file and the selected package metadata.
The independent 4.22.11 QEMU fixtures remain version-bound for their ABI
and VFS probes. [Buildroot maintenance change](https://github.com/buildroot/buildroot/commit/66f318bff6b691f468d762177907b63be1b2b1b7).

An isolated x86 QEMU guest built from the patched Samba source produced
the complete JSON census and authenticated two SMB clients. The per-user
logoff removed one account's session, preserved the other session and
allowed a subsequent read over it. The API admits the two exact census
versions and still requires the completeness marker before a clean stop.
The RC0 ARMv5 image and persistent-state compatibility need separate
qualification.

Both clean ARMv5 builds compiled Samba and failed while assembling the
isolated code for `smbd`. The install log places the required
`libsamba-util`, `libsamba-passdb` and `libsamba-errors` in `/usr/lib64`.
The RC0 recipe now selects `/usr/lib` explicitly. A native staged install
preserves the three library aliases and resolves the 94-object Samba
dependency graph before and after the pinned Buildroot RPATH sanitizer.
The clean ARMv5 build must verify this layout and boot the packaged image.
An unresolved edge now reports its needing ELF, library and searched paths.
[ARMv5 build](https://github.com/PhantoNull/phantowd-ex4/actions/runs/46221886576/job/141218204351)

Both clean ARMv5 builds of `ba79adf` subsequently booted with Samba
4.25.1 recorded in the Buildroot package graph and CycloneDX inventory.
Both serial logs verify concurrent SMB, NFS and iSCSI with HTTPS, as well
as allowed and denied SMB reads through restored POSIX ACLs. The comparison
job matched the artifacts byte for byte.
[Clean ARMv5 build comparison](https://github.com/PhantoNull/phantowd-ex4/actions/runs/46239076232)

### Rehearse preserved Samba state in ARMv5 QEMU

Use the retained RC0 image archives for
[Samba 4.22.11](https://github.com/PhantoNull/phantowd-ex4/actions/runs/46213492716)
and [Samba 4.25.1](https://github.com/PhantoNull/phantowd-ex4/actions/runs/46239076232).
Verify each image archive against its independent build receipt. Set
`OLD_IMAGES` and `NEW_IMAGES` to the archives' `rc0-armv5` directories.
Use the pinned host Go SDK and a new directory for the serial logs.

```sh
PHANTOWD_RC0_SMB_UPGRADE_FROM="$OLD_IMAGES" \
  sh support/qemu-rc0-management.sh "$NEW_IMAGES" "$HOST_GO" "$LOG_DIR/samba-upgrade" smb-upgrade
```

The first pair boots the older package and provisions one fixture account.
An authenticated SMB client writes a file. After a normal drain and
unmount, the second pair boots the newer package with the same disposable
state and data disks. It reuses the existing account; the SMB client reads
the original file and writes a separate file. The second server checks the
original file and passdb inode identities before startup and after shutdown.
Both pairs require authenticated management, an active-session drain
refusal, successful drain and clean unmount. The controller checks the
archived image hashes before and after the run.

The ARMv5 rehearsal passed for old image commit `1de0974` and new image
commit `ba79adf`. It covered one RC0 account and one share across a clean
upgrade.

Use `smb-rollback` in place of `smb-upgrade` to add a third boot. The
server returns to the older package with the same disposable disks and
reopens the original account database. The client must read files with
distinct content from both earlier boots before it can verify a new write.
The fixture checks the earlier files' inode identities and numeric
ownership before startup and after shutdown, and verifies the new write's
ownership. Vendor-format migration and physical recovery require separate
campaigns.

The three-boot rehearsal passed for the same two host-retained images.
Returning to 4.22.11 preserved the existing account and both distinct files.
The client read both files and verified a new write through the restored
server. All three runs used normal RC0 startup, authenticated management,
service drain and clean filesystem unmounts.

To rehearse a switch between two distinct current RC0 archives that both
contain Samba 4.25.1, verify the full receipt for each archive first. Use the
same three-boot file and account checks with the archive rollback flag.

```sh
PHANTOWD_RC0_SMB_ARCHIVE_ROLLBACK=1 PHANTOWD_RC0_SMB_UPGRADE_FROM="$OLD_IMAGES" \
  sh support/qemu-rc0-management.sh "$NEW_IMAGES" "$HOST_GO" "$LOG_DIR/archive-rollback" smb-rollback
```

This mode requires different archived root bytes, checks the installed Samba
version in each server boot and reuses the same disposable disks across the
three boots. It tests recovery across complete RC0 builds with one Samba
version. The image artifacts retain their own source receipts and checksums.

In the archived-build rehearsal, the earlier RC0 build created the account
and first file. The candidate reused the account and wrote a different file.
After returning to the earlier build, an authenticated client read both files
and verified a third write. The server verified retained ownership, the
existing account database and a normal unmount in each phase.
[Candidate archive](https://github.com/PhantoNull/phantowd-ex4/actions/runs/46661510267) ·
[Fallback archive](https://github.com/PhantoNull/phantowd-ex4/actions/runs/46648892766)

Use `smb-interruption` in either rehearsal for an abrupt stop during the
candidate boot. Keep the archive rollback flag when both builds use Samba
4.25.1. The authenticated client reads the old and new files while its SMB
session remains open. The server checks management readiness and syncs the
disposable ext4 state and data filesystems. The QEMU controller requires
evidence from both guests and terminates them before service drain or
unmount. The fixture selects the fallback image, which reopens the same disks
and verifies both files, their numeric ownership and a fresh authenticated
write. This exercises one synced boundary with host-backed storage.

With the same two verified RC0 archives, the test terminated both ARMv5
guests while the authenticated SMB session remained open. The fallback boot
replayed both ext4 journals, retained the account and ownership, and read
both writes. The client verified a new authenticated write before normal
service drain and unmount.

A repeat used the verified 112 MiB candidate at `82fb07c` and the 128 MiB
fallback at `d386c2c`. The guest kernels reported those distinct root sizes.
The fallback replayed both ext4 journals after the synced stop of the
candidate, kept the account and ownership, and verified both existing files
and a new authenticated write. Both original build archives matched their
full comparison receipts again after the rehearsal.
[112 MiB candidate](https://github.com/PhantoNull/phantowd-ex4/actions/runs/46675423255) ·
[128 MiB fallback](https://github.com/PhantoNull/phantowd-ex4/actions/runs/46661510267)

The later Samba advisory CVE-2026-109411 covers the Ceph RGW VFS module
introduced in the 4.25 series. The reproduced RC0 archive from
[run 46213492716](https://github.com/PhantoNull/phantowd-ex4/actions/runs/46213492716)
contains Samba 4.22.11 and its 39 installed VFS libraries exclude
`ceph_rgw.so`. The 4.25.1 recipe disables CephFS and RGW and the RC0
build checks that no Ceph VFS module was installed.
[Samba advisory](https://www.samba.org/samba/security/CVE-2026-109411.html).

## Samba update follow-up (2026-10-14)

The rebuilt target remains4.22.11. Upstream lists stable4.25.0 (September24) and
the4.24-series update4.24.8 (October12); these are candidate inputs, not adopted versions.
[Upstream releases](https://www.samba.org/samba/latest_news.html).
4.25's persistent handles remain experimental, impose additional durable-write
cost and require SMB-exclusive access incompatible with NFS/POSIX sharing.
Keep them disabled for the general-purpose NAS profile.
[4.25 release notes](https://www.samba.org/samba/history/samba-4.25.0.html).

Before selecting a replacement: verify lifecycle/advisory coverage and signed
archives; disposition all six current patches individually, including the
disabled-password adapter and JSON support; rebuild private VFS/reader code
against that exact upstream source; inspect real ELF/charset/module closure
and measure ARMv5 resource usage. Re-run actual enrollment/authentication,
revocation, ACL/streams/Unicode/CP850, status/read/open and source-loss proofs.
Then qualify state/configuration migration, complete image/legal/SBOM matching
and own hosted checks. No old private layouts or copied state are acceptance
evidence. New features do not establish safe recovery or cross-protocol use.

The release-planning wiki returned429 during this review; exact4.22 end-of-life
status is not established here. Do not turn the July security-release date into
a current maintenance or blanket safety claim. Version pins and cache output
remain unchanged while the separate source-loss diagnosis is in progress.

## Current combined cached qualification (2026-10-14)

Frozen code `5245ada6ce5e195ab3d4bdc9594e405944a33acd`, API tree
`60f85bf6f3e49cba0395013cfce4aa525b061d45`, passes the original complete
cached host/ARMv5 lane, all ten fresh Samba campaigns and their strict union,
and both synthetic SMART lanes. The independent post-terminal audit matches
all 1,472 frozen tracked inputs, 1,067 API source/package/archive inputs,
11,510 installed Go 1.26.8 SDK files and 25,611 regular input rechecks.
No stale/generated-source exemption is added. Actual source/license/SBOM,
Linux/header/release, configured strip/image/export, OpenSSL 3.5.9 patch and
RPATH objects and the real Python certificate/private-loopback TLS 1.3 consumer
pass with unchanged predicates. The publication adds only five public Markdown
files; this is qualification of the frozen code checkpoint, not a claim that
the publication head already passed its own hosted checks.

| Artifact | SHA-256 |
| --- | --- |
| API (10,708,276 bytes) | `bd31261344a18b58c2f92d79c49a0308614a868b550bc5d87c5c176ac349b945` |
| rootfs.ext2 (83,886,080 bytes) | `8c4bb843e21eb0998a4afa5b4d8fa22df6f251e30b3000a0199840c59bb69f83` |
| API source archive | `b199337a313847313f69cca36dc133b7ef143010ff35aff2a8065e4fa82035e9` |
| SHA256SUMS | `94651dbf42bb7e874e49c0df0a9740119ab52d3d098710a308397abf20f7343e` |

Seven complete guest logs are saved with explicit LF normalization and pass
independent strict replay. The remaining held/file/file-source logs were
accepted by the original controller but not preserved for independent replay;
a post-disposal capture refusal is not a new runtime failure. The stale saved
failure artifact belongs to the earlier `5b90e22` run, not this successful one.
That earlier final source-loss deadline remains unexplained. Bounded failure-
only checkpoint diagnostics do not fire on healthy proof and do not establish
a repair. Keep the historical failure and hosted deadline gates open.

Existing pinned image/two caches are reused, with no new Docker storage or
physical device operations. Independent clean reproduction, full compliance,
own-head hosted qualification, complete faults, recovery, product services,
physical EX4 support and installation remain unqualified.

## Earlier combined cached qualification (2026-10-11)

<a id="current-combined-cached-qualification-2026-10-11"></a>

Frozen `3ccc2df78cced5c58c05319fedf04f2a32b82180`, API tree
`13d2597f04fcb876c6a8d6dc22fdd9ece6dba877`, passes the original complete cached
host/ARMv5 lane, all ten Samba campaigns and both synthetic SMART lanes.
An independent post-terminal audit retains the previous guards: all 1,370
tracked witnesses, 1,026 API package/archive inputs, 11,510 installed Go 1.26.8
SDK files and 25,468 regular audit inputs match and remain unchanged. Configured
strip/installed/image/export, Linux/header 6.18.55, legal sources/licenses,
release metadata, selected OpenSSL 3.5.9 and seven hashes agree. Actual Buildroot
Python loads the same configured-RPATH libraries and verifies a certificate and
private-loopback TLS 1.3 exchange.

| Artifact | SHA-256 |
| --- | --- |
| API (10,708,276 bytes) | `fa012dd74fc69277cf42a1ffe8579110e973a1d06fdc62872b1bc3eda8038a42` |
| rootfs.ext2 (83,886,080 bytes) | `8d52ef40af338d93b080d22ba24eb8b5b1c13aaf1254d76e9cd4cd8cd9f6fc85` |
| API source archive | `0ee73fbc6fc68ffe8b3ec501b20a07356c08b91532b7d4e6cab51ab305cff95a` |
| SHA256SUMS | `20cb14c4350848577be95e98b3bd75fa763cedd13031617c753ebce16cdc242b` |

The original startup-fault exact-proof failure no longer reproduces after
trusted-context-only worker timing opt-in. Fixed proof bytes, output caps and
deadlines remain unchanged. This checkpoint includes sanitized report export and
the CI staging correction that honors a qualified supplied TMPDIR. Seven intact
saved Samba logs independently pass strict replay and 28 negative controls;
all ten pass the original controller and union verifier. Lifecycle/file/file-source
logs were not independently preserved/replayed; truncated capture is excluded.
This does not resolve the separate earlier hosted live-session deadline or
qualify pending-I/O loss,
recovery, production services, physical EX4 support or an installer. Require
the publication head's own hosted checks. Existing image/two project volumes
are reused; independent clean reproduction and full compliance remain open.

## Earlier OpenSSL 3.5.9 complete cached qualification (2026-10-09)

Frozen `1be0b320b78cf1ea9c9a98d04e6ccd7096cdab76`, API tree
`ceb0729febf311c3f1b055b3d9b452259b73bb18`, passes the original complete cached
host/ARMv5 lane, all ten Samba campaigns and both synthetic SMART lanes.
Independent post-terminal auditing preserves all previous source/package/SDK/
kernel/image/legal guards: all 1,273 tracked witnesses, 980 API source inputs,
11,510 installed Go 1.26.8 SDK files and 25,325 regular audit inputs agree.
Configured strip/installed/rootfs/export, kernel AND headers 6.18.55, source
archives, release bindings, legal metadata and all seven artifact hashes match.

| Artifact | SHA-256 |
| --- | --- |
| API (10,708,180 bytes) | `edbafb68a8e4c42535403b13c1b5aacc9bf65dcd27c5fc4d1a2d4ce610a0c035` |
| rootfs.ext2 (83,886,080 bytes) | `b5faf0b108a059a6e7bdd4ba1678a8964a26c77900b87694182dfa8efd47393f` |
| API source archive | `6155515cabd22157ec9a8af0a9226144fda60816ed22b1951fd665d058d531a9` |
| SHA256SUMS | `efb2d88cdd9e79856a951c603b918e4e8445259dc64e8e07dae159bd9510a7e4` |

The ninth guest qualifies original-open-file continuity and accepted
cancellation/closure; the tenth qualifies source-alias loss with that original
idle opening. Neither qualifies pending I/O, physical disk failure or recovery. The fixed
idle exit request now runs inside the exclusive supervisor after its first
complete scan. A controlled actual ARM timing probe reproduces the previous
competing-request race; this does not explain all older uninstrumented failures.
Existing proofs, deadlines, sticky review and no-restart semantics remain.

The selected host OpenSSL 3.5.9 recipe/source/license/four-patch roster and SBOM
agree. Its three installed CLI/library objects match their built objects
byte-for-byte after the exact configured RPATH change, authenticated against
the original Buildroot Makefile/fix-rpath source; altered bytes are not exempted.
Actual Buildroot Python 3.12.14 loads those same host libraries and passes exact
runtime version/number binding, certificate verification and a private loopback
TLS 1.3 exchange. An initial raw-object comparison omitted normal RPATH
finalization, and a private Python check misread its legacy five-field version
tuple. Corrected full auditing passes without changing artifacts or waiving
byte equality; these were audit expectations, not runtime defects.

This supersedes the earlier host3.5.8 cached image below, not its dated evidence.
The core Go/reviewed-Close checkpoint passed its own hosted checks and merged
into `develop`; this separate host update needs its own hosted checks.

The update PR's earlier own hosted QEMU run fails native Enable at its shared
60-second fixture deadline. An unchanged-source CPU differential reproduces
the outer expiry locally, not the identical inner boundary. Actual-call-site
RED/GREEN now qualifies separate preparation20/enrollment60 contexts with the
original parent retained, and exact-sentinel revocation refusal diagnostics.
The aggregate allowance becomes80, not a speedup; live45/worker/guest limits
are unchanged. A low-quota guest finishes enrollment but still refuses a later
live deadline. Normal-quota native and the complete current lane pass. This is
not proof of every hosted failure cause; new-head hosted checks remain required.
Independent clean reproduction, a fresh host-Python header rebuild, full upstream regression
coverage, remaining advisory dispositions and EX4 host-consumer/hardware/release
qualification remain separate. No target OpenSSL, NAS HTTPS exposure, physical
disk operation or vulnerability-free/licensing-complete assertion.

## Current cached962 Go 1.26.8 integration and exact artifact audit (2026-10-08)

Frozen `cea5e0a66d8fed7acec6f5ab63aefec9fa8178b0`, API tree
`8eae4e2b1fa4a9832428c26d2e7e5ace3a06a706`, passes the complete original
cached host/ARMv5 lane and a separate independent post-terminal read-only audit.
All original campaigns, seven independently enrolled Samba guests and both
synthetic SMART lanes pass. Lifecycle preparation (20 seconds) and revocation
(45 seconds) have separate contextual budgets (combined allowance 45 becomes
65); all original worker, service, readiness, stop and guest limits remain
unchanged. Normal exclusive composed
supervision, idle source-alias loss and original-owned idle exit with retained
review qualify. Mid-transfer/session loss, uncertain constructor/teardown and
recovery remain separate work.

The restored-source fault proof now also requires two normal coordinator Close
refusals with the same runtime inputs and both original authorities retained.
Fixed, redacted QEMU diagnostics do not change proof equality or resolve the
intermittent failure's cause.

All **962** API inputs match compiled package AND legal source archive, without
stale extras or generated-marker exemptions. Configured strip/installed/rootfs/
export, seven ordered hashes, actual kernel AND headers 6.18.55 bindings and
linked Go 1.26.8/CGO0/ARM5 agree. The selected recipe, official SDK/source
hashes, all **11,510** installed SDK files, host source/license manifest and
SBOM agree. All 1,250 tracked source witnesses remain unchanged; **25,263**
regular audit inputs are rechecked.

| Artifact | SHA-256 |
| --- | --- |
| API (10,708,180 bytes) | `3262712f6a62dd0b7f4723290ab8134ee516592b7f4762ec293db688232e8127` |
| rootfs.ext2 (83,886,080 bytes) | `9bc5707171ed06d2a5a51e3979c649bf3451db0e90f06505926da78c07db81fd` |
| API source archive | `37f777994a226e403c4b0395c67243588398983391e07d8ef493478e1f545689` |
| SHA256SUMS | `5673e3fa96920a91cace444636a6556e8f75e5ab77da407e3ce283f1498cba1e` |

These identities are measured from this checkpoint, not adopted from the
earlier950 image or candidate-only probes. Existing image/two project volumes
are reused. This is not independent clean, exact-head hosted, advisory-complete,
EX4, migration, recovery, product activation or install qualification. It does
not demonstrate a speedup or resolve the intermittent hosted timeout. Require
the publication head's own hosted checks before merge. This supersedes the
earlier960 current-summary scope; its exact identities remain in Git history.

## Earlier cached950 integration and exact artifact audit (2026-10-08)

Frozen `5355a5cb033ecd1106294c4fcd4bb256fe2e3e2a`, API tree
`82955d54b74934ae4fcf1351339a39483a5fa40f`, passes the complete cached
host/ARMv5 lane and a separate independent post-terminal read-only audit.
All original campaigns, six independently enrolled Samba guests, normal
composed supervision, planned-stop observation, the idle source-alias-loss
fault and both synthetic SMART lanes pass with unchanged original limits.

All **950** API inputs match compiled package AND legal source archive without
stale extras or generated-marker exemptions. Configured strip/installed/rootfs/
export, seven ordered hashes, actual kernel AND headers 6.18.55 source/license/
SBOM/legal/release and linked Go 1.26.6/CGO0/ARM5 agree. All 950 pre-build source
hashes remain unchanged; 1,923 regular audit inputs are rechecked.

| Artifact | SHA-256 |
| --- | --- |
| API (10,708,180 bytes) | `09d721ecefc9f437fa34b55858846b8b5b8a4e08fe747b352e9784a45da2dfef` |
| rootfs.ext2 (83,886,080 bytes) | `3bfa05401f5d0a92d8e86cdb85f149c77ce49bfaa805b3778843560725b6de2f` |
| API source archive | `1f1ff6fde616e28627a739bf6618f6fe6f1fdea5fad41a0d49650376472db05a` |
| SHA256SUMS | `c5c0d93e742cbf6b633dcd075a6528347c639793d398a733e0e1f78edbd36c16` |

These are measured from this checkpoint, not adopted from the earlier946
image. Existing image/two project volumes are reused. This is not independent
clean, hosted, advisory-complete, EX4, migration, product activation or install
qualification. Source-alias replacement is not physical disk failure or full
fault coverage. The prior `2c2c04c` hosted coordinator continuity failure stays
unexplained; require the new publication head's own hosted checks before merge.
The dependency candidates and incomplete advisory review below remain separate.

## Earlier cached946 integration and exact artifact audit (2026-10-08)

Frozen `1e68966f91d27c6d449a7624212720cf3d7da86b`, API tree
`0280c9719f3ac808b5a5d25c077492a81e6bc954`, passes the complete cached
host/ARMv5 lane and independent post-terminal read-only audit. All six Samba
guests, the new normal composed-supervision proof, original checks and both
synthetic SMART lanes pass. This is not composed fault qualification.

All **946** API inputs match compiled package and legal source archive without
stale extras or generated-marker exemptions. Configured strip/installed/rootfs/
export, seven ordered hashes, actual kernel AND headers 6.18.55 source/license/
SBOM/legal/release and linked Go 1.26.6/CGO0/ARM5 agree. All946 before/after source
hashes match; 1,915 regular audit inputs are rechecked.

Stripped API: 10,708,180 bytes, SHA256
`1bee0443b5dc5d239ef8352a2fa0d3dbce9a966cf15f092317f2044b3492c63c`.
Source archive SHA256:
`2da6abd51a9ab8935dd6792c1317b437c99da0767e3fdf200c340e0e092a6eb0`.
Ordered artifact manifest SHA256:
`efbc4d5a2c2c500bd58ee2a4b7950165d1248480ad4b6973fa02595e0265e357`.
These are new measured identities, not the older945 image/archive hashes.

Only the existing image/two volumes are reused. This is not independent clean,
hosted, advisory-complete, EX4, migration, product activation or installation
qualification. The earlier `2c2c04c` hosted run fails during identity-coordinator
disable/peer continuity at its fixed45-second deadline; cause remains unproven.

## Earlier cached945 integration and exact artifact audit (2026-10-08)

Frozen `5a087ed1c5e6cda9957a2554038bfd4303c485fa`, API tree
`dccdc1fd2722097520f18b263ac0558c1a4e4c2c`, passes one complete cached
host/ARMv5 lane and an independent post-terminal read-only audit. All original
host/guest checks, six independently enrolled Samba scenarios and both
synthetic SMART lanes pass. Every original proof and complete runtime census
remain required; no state or authority is borrowed across boots.

All **945** API inputs match compiled package AND legal source archive, with
no stale extras or generated-marker exemptions. Declared licenses, configured
strip/installed/rootfs/export, seven ordered hashes, actual kernel AND headers
6.18.55 source/license/SBOM/legal/release bindings and linked Go 1.26.6/CGO0/ARM5
agree. All 945 before/after source hashes match; 1,913 regular inputs recheck.
Stripped API: 10,708,180 bytes, SHA256
`66286bb8edd1c65ca9e13cb177f0fdc9272e6c8dd7da26cf7a50f488bcfdec78`.
NEW source archive SHA256:
`c4e2778265e3ad1f9f830652fdeb3153ba8f6ec7b0255805ab990c0f33001c1d`.
Ordered artifact manifest SHA256:
`5782dcf6b2d487d4eee4d420fb0bbb3fae68121b37e7df6fcad3eec7b591d2cd`.
QEMU-only changes leave installed product/image bytes unchanged; the new
source archive is independently checked, not borrowed from the older audit.

The existing image/two project volumes are reused. This is cached local
qualification, not a fresh advisory review, independent clean reproduction,
exact-head hosted, physical EX4, migration, product activation or installation
qualification. The old prepared941 hosted failure stays failed and its natural
post-admission cause is not established by this pass. Earlier advisory
inventories/open package reviews below remain dated evidence.

## Earlier cached943 integration and exact artifact audit (2026-10-08)

Frozen `2ce88f03ee2211f03e1efb73426aab0bccf0efe3`, API tree
`aa88877c1336c4d20f9eeb0def51ea8daf8de84a`, passes the complete cached
host/ARMv5 lane, including standard smoke, MD/state, launcher/runtime/loader/
atomic, all four Samba guests and both synthetic SMART lanes. The new normal
planned startup/data tracer retains its SAME identity/backend/storage/share
authorities; this is not full grant/ACL, fault or supervision qualification.

An independent post-terminal read-only audit matches all **943** API inputs
against compiled package AND legal source archive, with no stale extras or
generated-marker exemptions. Declared licenses, configured strip/installed/
rootfs/export, seven ordered hashes, actual kernel AND headers 6.18.55
source/license/SBOM/legal/release bindings and linked Go 1.26.6/CGO0/ARM5 agree.
All 943 before-build source hashes remain unchanged; 1,909 regular audit
inputs are rechecked. The stripped API is 10,708,180 bytes, SHA256
`66286bb8edd1c65ca9e13cb177f0fdc9272e6c8dd7da26cf7a50f488bcfdec78`.
Its source archive SHA256 is
`631fd2d67ff4756c52a5f68098c7aee423a0ac2d3f64ca4e71af288abe873521`;
the ordered artifact-manifest SHA256 is
`5782dcf6b2d487d4eee4d420fb0bbb3fae68121b37e7df6fcad3eec7b591d2cd`.

This is cached local qualification, not independent clean reproducibility,
complete advisory/licensing compliance, physical EX4, migration, installation
or product activation. The earlier prepared941 own hosted run
[37734668729](https://github.com/PhantoNull/phantowd-ex4/actions/runs/37734668729)
fails at planned candidate construction, worker post-admission/deadline;
the cause remains unproven and this local pass is not a hosted fix.
Existing image/two project volumes and bounded disposable scratch are reused.
Earlier advisory inventories and their open package reviews below remain
dated evidence, not a fresh vulnerability review of this newer checkpoint.

## Scope of the 2026-10-07 review

This is a **partial advisory review**, not a vulnerability-free assertion or
release approval. It examines the local cached QEMU image built from
`d2320541dd67c56ad17c7a6bcaae38fe686be03f`, with unchanged API inputs at
documentation checkpoint `842a222d481e076776fbd00e91b3f4ee656fd273`.
It does not describe a newer public branch, all selected packages, physical
EX4 behavior or a supported installation.

All seven local artifact hashes were rechecked before using the inventory.
CycloneDX contains 80 components; `buildroot-show-info.json` contains 88
package records, including virtual packages, with 31 non-virtual target
records. These are different inventories, not interchangeable counts.

| Input | Observed version / scope | Review outcome |
| --- | --- | --- |
| Buildroot | 2025.02.18 build system | Still listed in the selected LTS line; individual packages require their own review |
| Linux and headers | Earlier advisory inventory: 6.18.54; current selected and locally rebuilt image: 6.18.55 | Authenticated source, complete cached ARMv5 integration and exact metadata/source/image audit pass; hosted/EX4/release gates remain |
| Samba | 4.22.11 target, six declared patches | Upstream's July security release; no complete Samba advisory/configuration review claimed |
| OpenSSL | 3.5.8 **host only**, four declared patches | September advisory requires evaluating an update to 3.5.9; affected host call paths remain unassessed |
| Go | Dated inventory: 1.26.6; current complete cached954 audit: 1.26.8 SDK/runtime | Locally qualified maintenance update, not a demonstrated security or QEMU-timeout fix |
| x/crypto | v0.57.0 target API module | Reviewed SSH records [6354](https://vuln.go.dev/ID/GO-2026-6354.json)/[6355](https://vuln.go.dev/ID/GO-2026-6355.json) are fixed at v0.56.0; this API uses Argon2, not an SSH server |
| x/sys | v0.48.0 target API module | Reviewed Windows record [5024](https://vuln.go.dev/ID/GO-2026-5024.json) is fixed at v0.44.0; this is not an ARMv5 exposure finding |
| BusyBox / util-linux | 1.37.0 / 2.40.4 target, 20 / 15 declared patches | Upstream base-version matching alone loses backport information; dispositions remain to be reviewed |
| glibc | 2.41-161-g5dd252cf1d113644b3679f5a158e9ef20217865e target | Review the exact stable-branch commit, not only the base 2.41 CPE |
| libtirpc / zlib / nfs-utils | 1.3.6 / 1.3.2 / 2.8.6 target | Inventoried; complete advisory review not performed |

Source facts: [Buildroot downloads](https://buildroot.org/download.html),
[kernel releases](https://www.kernel.org/releases.json),
[Samba 4.22.11](https://www.samba.org/samba/history/samba-4.22.11.html),
[OpenSSL September advisory](https://openssl-library.org/news/secadv/20260929.txt),
[Go release history](https://go.dev/doc/devel/release),
[Go database API](https://go.dev/doc/security/vuln/database).
Refresh these dated observations before choosing update inputs.

## Linux 6.18.55 focused qualification (2026-10-07)

The kernel.org archive was authenticated on its uncompressed tar stream with
the pinned stable-release signer. Its compressed SHA-256 is
`f410638061a165c12f42ab871d2f3fcd525515359b5faeee80969cff84524df9`.
`COPYING`, GPL-2.0 and Linux-syscall-note match the previously qualified
license hashes. The unchanged EX4 Stage B3 DTS compiles to byte-identical
DTBs against both authenticated source versions; existing warnings remain.
The generic research patch dry-run passes with zero fuzz, with a reported
binding-file offset. This is not resolved board Kconfig or hardware proof.

An actual Linux 6.18.55 QEMU kernel build uses the existing ARMv5 toolchain and
baseline resolved configuration. Every configuration symbol retains its
previous value, including ACL, RAID and no-MD-autodetection requirements.
Its standard ARMv5 smoke test passes with the original 240-second budget and
all original assertions, including the storage, identity, SMB and NFS fixtures.
Only the expected-kernel field was changed in a disposable rootfs copy:
the API and guest readiness script remain byte-identical to the base.
All seven original artifact hashes verify both before and after the test.
Sources, compilation and QEMU snapshot files live in bounded RAM scratch;
no new Docker image or named volume is created by this focused probe.

Two initial harness refusals are accounted for, not erased: read-only
`/var/tmp` prevented QEMU snapshot creation before guest execution; after
adding bounded tmpfs there, the guest correctly refused a 6.18.54 metadata /
6.18.55 running-kernel mismatch. Paused-QEMU and metadata readback controls
isolate those issues before the successful original smoke replay. Neither
refusal demonstrates a kernel regression; neither correction removes a check.

Current source pins now update all five firmware configurations/release files,
kernel/header archive hashes and the version-qualified GPL hash patch/driver
together. Version/workflow locks, kernel-input predicates, shell checks,
dashboard DOM tests and actual zero-fuzz GPL-patch application against the
authenticated original Buildroot recipe pass locally. The old image, headers,
SBOM and compiler metadata remain evidence only for their original build.
The later complete-image evidence below extends this focused scope; neither
proof establishes clean reproducibility, EX4 kernel build/boot or release
qualification. The hosted native timeout and physical-device safety gates
remain open.

## Linux 6.18.55 complete local qualification (2026-10-07)

The unchanged complete driver passes on frozen source
`fb2f68c6cded66db1a118c21fa99ca8fad2bfc6d`, API tree
`5d819e6b9ad72b849f2fb3c3c27c1b2c47a114ff`, using a newly initialized
configuration-derived output in the existing project workspace. The full
toolchain/kernel/header/userspace build, host ordinary/race/fixed fuzz,
standard smoke, MD comparisons, state reboot, launcher/runtime/loader/atomic,
all three original Samba campaigns and synthetic SMART lanes pass. No guest
deadline or assertion is relaxed and no previous output is adopted as 6.18.55.

The independent post-terminal read-only audit verifies all 935 tracked API
files against compiled package and collected source archive, rejects stale
extras and uses zero generated-marker exemptions. Declared licenses match;
configured stripping reproduces installed/image/exported API bytes. All seven
actual artifacts hash correctly. Kernel AND header package versions/namespaces,
source downloads, SBOM project/components, source/installed/image release and
non-flashability, output/export zImage/DTB/rootfs, exact legal manifest, BOTH
authenticated kernel source archives and six legal license copies agree.
The actual API confirms linked Go 1.26.6, CGO disabled, Linux/ARM/GOARM5.
Twenty-one regular-file witnesses are re-read unchanged; alias/generation drift
and special files refuse. Preparatory controls refuse the actual old image as
6.18.55 and duplicate metadata; they are not substituted for this final audit.

Selected artifact hashes:

| Artifact | SHA-256 |
| --- | --- |
| zImage | `870a75a25fc5de6126c049fcca85075d5cc7ba9c7f4a393ccf96da7fb42f3111` |
| rootfs.ext2 | `8f37bfa289f7e260853c20705bdcf6341beffded9c50986676501cb74899fb5d` |
| API source archive | `43f00ae652137031047933c0ece4117b2de01544dc5d05f9703d19876d02765d` |
| SHA256SUMS | `f972c23375ff1432cdc9c75ea9993e7cb867a6ac321c69cd0050419f7fe161eb` |

This is local complete integration in an existing development environment,
NOT independent clean reproduction, complete component/backport/CVE or release
licensing review, hosted-head or resolved EX4/physical qualification. Go and
host OpenSSL update packets remain separate. A successful local Samba run does
not demonstrate a fix for historical hosted timeouts or authorize deployment.

## Earlier cached parent requalification (2026-10-08)

Frozen `4ca65d557c746eec08d36dadf72a97bdcbce9757`, API tree
`677a3f8f76122ab310c5763d6cd0ee631ace4543`, passes the complete cached
host/ARMv5 driver and independent strict post-terminal audit. The normal driver
applies a four-job ceiling to all Buildroot parallel consumers. All original
guest campaigns, deadlines and assertions remain, including three Samba and
synthetic SMART lanes. Fixed phase diagnostics are QEMU-only, nonqualifying
observations; no timeout resolution or measured speedup is inferred.

The audit now matches exactly **937** tracked API sources against compiled
package and legal source archive, with zero stale extras/generated-marker
exemptions. All earlier license/strip/image/export, seven-artifact, kernel AND
header, metadata/SBOM/release, authenticated legal-source/license and linked-Go
checks pass, with 21 unchanged regular-file witnesses. The new source archive
SHA-256 is `0325799ef3ce9eca78a78141a8948e717d79b4a3ffb4c400ec0232ca414488f9`.
Normal product API and all seven final artifact hashes remain exactly those
above; the two new source files are QEMU-tagged diagnostics/tests. The earlier
935-input proof remains a historical observation, not the current census.

This cached pass does not re-run the complete advisory review, establish clean
reproducibility, waive failed hosted checks, qualify physical EX4 peripherals,
activate product services or authorize installation. Other dependency update
packets and all release gates remain separate.

## Current planned-input cached qualification (2026-10-08)

Frozen `0d12dca66bcaa41f80666aeebcac0145f64e92c2`, API tree
`599446ec8424e9622683cea9a156d4a347759c8f`, passes the complete cached
host/ARMv5 driver. Original ordinary/race/fixed fuzz, smoke, MD/state,
launcher/runtime/loader/atomic, all three Samba campaigns and both synthetic
SMART lanes remain mandatory and pass with unchanged limits and privileges.
The paired-role prerequisite prepares original configuration/state/share inputs;
it admits no planned daemon or product activation.

The independent post-terminal read-only audit matches exactly **939** tracked
API files against compiled package AND collected source archive. It rejects
stale extras and uses zero generated-marker exemptions. All original license,
configured-strip, installed/image/export, seven-artifact, actual Linux/header
6.18.55, metadata/SBOM/release, authenticated legal-source/license and linked
Go 1.26.6 checks pass. Twenty-one regular-file witnesses recheck unchanged.
The preceding 935/937 source and artifact hashes describe their own frozen
parents, not this new image.

| Artifact | SHA-256 |
| --- | --- |
| Normal API (10,708,180 bytes) | `e383bca363eb5c5204c3d3f4cfae262f62afdbc57e655839749a5f82a4e85be5` |
| rootfs.ext2 | `1e98047cf1876d249da9bb06ddc6edaa36814293549d930f2dfe44837c5155fb` |
| API source archive | `dcf8eedfe8e9d3c775604ce99381f865506897944d3b8bf24856d5a9ca15e351` |
| SHA256SUMS | `d8f5cf650bc0da3cc7fff15df890812b987d2d430e7f08bb50900d869c273fbc` |

This extends local complete qualification only. It does not renew complete
advisory/backport or release licensing review, establish independent clean
reproducibility, resolve hosted timeouts, qualify physical EX4 peripherals or
installation, or complete paired-role service supervision. Constructor and
late-uncertainty faults, other dependency packets and all release gates remain.

## Prepared same-authority coordinator complete qualification (2026-10-08)

Frozen `19d189178d155bb6a721d775495b45136809c96f`, API tree
`e8ba603a77553d715564e155789d2525ce4a1e59`, passes ONE complete cached
host/ARMv5 build: ordinary/race/fixed fuzz, standard smoke, MD/state,
launcher/runtime/loader/atomic, all three Samba campaigns and both synthetic
SMART lanes. Existing resource ceilings, assertions and deadlines remain.

The independent post-terminal read-only audit verifies all **941** API inputs
against compiled package AND source archive, with no stale extras or generated
marker exemptions. Declared licenses, configured strip/installed/image/export,
seven hashes, actual kernel AND headers 6.18.55, legal source/license/SBOM/
release bindings and linked Go 1.26.6/CGO0/Linux ARMv5 agree. Twenty-one regular
inputs recheck unchanged; all thirteen component-tested code hashes also match
before and after. The earlier 939-input image is not adopted as this proof.

| Artifact | SHA-256 |
| --- | --- |
| API (10,708,180 bytes) | `a8ef0ccd990c37eb4fccaf2df0f3ff57194c856e811cc4c51ca13d88e45713de` |
| rootfs.ext2 (83,886,080 bytes) | `40e7f9478afbadf7806f5d65302fbba2e93152eca0c578e00e65ce126fd61d7c` |
| API source archive | `fce983ec5226cbf774f5f66ce992b4b557c26e15729b7f3bea67f479973c764b` |
| SHA256SUMS | `0a05c4c44c16d5e0bd226a225f834346369f02a522a94a35bb47b464e54aa6cb` |

This qualifies cached local preparation only, not planned daemon Start,
continuous identity/storage service supervision, exact-head hosted checks,
independent clean reproduction, a causal timeout fix, complete advisory/license
review, EX4 behavior or installation. Constructor/late-close faults and all
product/hardware/recovery/release gates remain open.

## Important interpretation boundaries

- OpenSSL CVE-2026-84782 has a DTLS-specific path and is fixed in 3.5.9.
  This image's SBOM contains `host-libopenssl`, not target `libopenssl`.
  That does **not** establish a vulnerable NAS HTTPS listener, nor exempt the
  build environment from review. Record affected host applications/configuration
  before assigning an exposure disposition.
- `host-go-bin` being a host package does not make Go findings host-only:
  `go version -m` on the dated inventory's exported API confirms Go 1.26.6, CGO disabled,
  Linux/ARM/GOARM=5 and the two module versions above. Its standard library
  is part of the target executable. Module manifests alone do not prove this.
- The reviewed recent stdlib/toolchain records GO-2026-5026, 5942, 5972,
  6088–6091, 6218, 6179 and 6180 specify a 1.26-branch fix at 1.26.6.
  For example, inspect [the full HTTP record](https://vuln.go.dev/ID/GO-2026-6089.json).
  The module index can instead summarize a later 1.27 prerelease: inspect
  each record's full version ranges, not only its highest `fixed` field.
- Go 1.26.7 fixes issue [80927](https://github.com/golang/go/issues/80927),
  involving unencrypted HTTP/2 timeout handoff. The current API sets a nonzero
  `ReadTimeout` and does not enable unencrypted HTTP/2. That inspected issue
  does not establish the cause of the independent Samba/QEMU timeout.
- Buildroot's `ignore_cves` lists are upstream metadata, **not** our product
  waivers. BusyBox, util-linux and glibc have 9, 6 and 19 listed dispositions
  respectively in this inventory. Each needs an attributed patch/configuration
  rationale before a release-level security claim. No blanket suppression.
- Matching an upstream fixed version does not prove patch application, code
  reachability, exploit absence or complete advisory coverage. A CPE does not
  replace exact source/configuration and binary evidence.

## Required update work packets (M0.4)

1. **Linux 6.18.55 selected update:** review the
   [stable changelog](https://www.kernel.org/pub/linux/kernel/v6.x/ChangeLog-6.18.55),
   finish configuration-relevant change review and exact-head hosted, independent
   clean and EX4 profile qualification. The complete cached QEMU build/audit
   above now pass from authenticated, coherent kernel/header/hash consumers.
   They do not replace resolved EX4 configurations or device-write/thermal
   fences. A compile does not authorize a physical boot or disk operation.
2. **Host OpenSSL 3.5.9 selected update:** retain the Buildroot LTS baseline unless a
   concrete requirement calls for a branch change. Review its exact recipe and
   four patches, source/license hashes and host reverse dependencies. Qualify the
   actual host consumers and regenerated package/SBOM metadata. Do not add target
   OpenSSL merely to satisfy a scanner or expose new crypto services.
   **Focused candidate proof (2026-10-08):** upstream 3.5.9 archive SHA-256
   `603f5602e2eef00d77fbd429d34dcd5822bb301757a1bc9cdb24c670f1eb859a`
   and its PGP signature match the [official release key](https://openssl-library.org/source/),
   primary fingerprint `B146647E45A7B33947AB226B2A2C87D161692D40`.
   All four existing Buildroot patches apply with fuzz0; LICENSE.txt is unchanged.
   A bounded disposable-RAM host build using the current host configure options
   passes actual 3.5.9 CLI/shared-library/default-provider binding, SHA-256,
   certificate and signature verification, and a private loopback TLS1.3 exchange.
   This is not the complete upstream test suite or actual Buildroot installation.
   The new exact-state maintenance applicator and shell tests qualify coherent
   application/idempotence and no-effect rejection of mixed/unknown/missing/
   symlink inputs and changed/incomplete/extra upstream patch rosters. The actual
   changed-patch regression first fails, then passes after whole-roster checks.
   **Selection guards (2026-10-09):** versions.env now selects 3.5.9 and that
   archive hash; the applicator precedes the shared board-only preparation return.
   QEMU and research builders build/check host-libopenssl before expensive work;
   QEMU repeats the check after full make. The installed CLI and loaded library
   must both match, with inherited configuration/library/module environment
   removed. Selected-version and wrong-library RED/GREEN tests, complete refusal/
   shell checks and refusal of the actual old cached3.5.8 installation pass.
   The complete cached qualification above now binds actual installed3.5.9,
   configured RPATH transform, original/legal source/license/SBOM and actual host
   Python mapped-library/certificate/TLS1.3 behavior. Own hosted, independent clean,
   EX4 consumers, full upstream tests and complete advisory review remain open.
   No target crypto package, NAS HTTPS or product security claim.
3. **Go 1.26.8 candidate:** authenticate the exact SDK/source inputs, update the
   Buildroot recipe without unpinned toolchain downloads and preserve the module
   vendor set. Run ordinary/race/fuzz checks and the original ARMv5 campaigns;
   verify the compiler version embedded in the exported API, source/license
   collection and image equality. Do not infer a speedup, drop revalidation or
   change test budgets to obtain a pass.
   **Focused host proof (2026-10-08):** official source and Linux/amd64 SDK
   archives pass SHA-256 verification from [Go download metadata](https://go.dev/dl/?mode=json).
   Source and SDK licenses agree with the current recipe's license hash.
   Frozen `c995c6e`, API tree `7b612fe2`, passes ordinary/vet/tagged-vet,
   all-package race, all 22 existing fixed-count API fuzz campaigns, seven
   tagged authority packages and their race-count3 checks, ARMv5 cross-build
   and all 64 Linux Samba-driver verifier tests. All 954 tracked API inputs
   have matching before/after hashes. The temporary cross-built probe reports
   Go 1.26.8, CGO0/Linux ARM5 and the exact unmodified source revision.
   SDK/source/cache live in bounded disposable RAM scratch using the existing
   container image; no new image or named volume is created.
   **Focused ARMv5 component proof (2026-10-08):** successor `01e6045`, with
   the same API tree, passes toolkit vet/ordinary/race and all five original
   fixed-count fuzz campaigns, then all six freshly enrolled Samba guest
   campaigns using Go 1.26.8-compiled probes. The complete original proof union,
   matching 114-file runtime census and unchanged-base checks pass without
   changing guest or worker limits. A separate read-only replay of the six
   complete traces verifies the union again. All 1,083 API/toolkit/harness
   inputs match their pre-run hashes; temporary scratch and the container are
   removed. No new image or volume is created.
   **Candidate Buildroot inputs:** the feature selects Go 1.26.8 with a
   versioned common recipe patch covering the source archive, all six host
   SDK archives and the unchanged license hash. The authenticated 1.26 cgo
   workaround is preserved. The applicator accepts only exact complete
   original/patched states, dry-runs without fuzz and rejects mixed, unknown,
   missing or symlinked inputs before writes. RAM fixtures exercise the real
   package and prove idempotence and no-effect refusal. The actual installed
   Linux SDK must match the selected pin before native tests or target builds;
   automatic Go toolchain downloads are disabled.
   **Complete cached image qualified (2026-10-08):** frozen `ab5f4d1` now passes
   one complete Buildroot/host/ARMv5 lane, all original campaigns and the exact
   960-input image/source/package/archive/Go/license/SBOM audit recorded above.
   Actual installed SDK/source/recipe and exported runtime bind Go 1.26.8;
   candidate-only proofs are not substituted for this new image qualification.
   Independent clean reproduction, exact-head hosted checks, complete advisory
   review and EX4/release qualification remain required. This is neither an
   observed speedup nor a fix for the intermittent hosted timeout.
4. **Complete the review:** cover every selected host/target component and linked
   Go package, actual backport contents and disabled/compiled features. Record
   advisory ID, upstream affected/fixed ranges, source/patch identity, exact
   exposure rationale, reviewer/date and unresolved actions. Distinguish fixed,
   not affected, mitigated and unassessed; revisit on dependency/config changes.

Perform focused local validation before one necessary complete integration run.
Keep only the existing project cache volumes; no broad Docker cleanup or
repeated hosted reruns. Publish an updated SBOM and source/license bundle only
from the exact qualified candidate. The Linux pin changes above do not change
service activation, installation claims or hardware authorization.
