# Licensing policy

PhantoWD EX4 uses per-file licensing recorded with SPDX metadata and the
[REUSE specification](https://reuse.software/spec/). The repository's original
source code, build tooling, and documentation are licensed under the Apache
License 2.0 unless a file says otherwise. The complete text is available in
`LICENSE` and `LICENSES/Apache-2.0.txt`.

Linux kernel changes, device trees derived from Linux or other GPL-2.0-only
inputs, and the corresponding patch files remain licensed under
GPL-2.0-only. Their complete license text is in
`LICENSES/GPL-2.0-only.txt`. SPDX headers in those files take precedence over
the repository default.

The Buildroot archive-helper cleanup patch retains upstream's
GPL-2.0-or-later licensing; its license text is in
`LICENSES/GPL-2.0-or-later.txt`. It is not an Apache-2.0 upstream derivative.

The Samba integration patches declare GPL-3.0-or-later. Their license text is
in `LICENSES/GPL-3.0-or-later.txt`. The vendored Go modules
`golang.org/x/crypto` and `golang.org/x/sys` retain their upstream BSD-3-Clause
license, copyright notices and patent grants. Their license text is also
available in `LICENSES/BSD-3-Clause.txt`.

Third-party material retains its upstream copyright and license. Contributions
must not remove or weaken upstream notices. Generated images may contain
separately licensed components; the presence of an Apache-2.0 repository
license does not relicense those components.

Proprietary WD firmware, binaries, signing material, and device dumps are not
accepted into this repository. Hardware observations and independently written
interoperability code must be documented with their provenance.

The future mascot and other original artwork are not licensed by this policy
until an explicit artwork license is added.

This file describes the project's intended licensing structure; it is not
legal advice.

## Development source collection

The QEMU build runs Buildroot `legal-info` to collect package source archives,
applied patches, license texts, manifests and the build configuration. It then
retains the original Buildroot archive already authenticated by the build
driver at `legal-info/phantowd-build-inputs/buildroot-<version>.tar.xz` in the
build output directory. The collector verifies the pinned SHA-256 before and
after copying, refuses symlinked inputs/outputs and does not replace a different
existing archive. It does not download sources or change firmware images.

The upstream `legal-info/README` and its warnings are preserved, including its
warning that Buildroot itself did not save its source. The supplemental archive
addresses that particular missing input; it is not a complete corresponding-
source bundle or a legal-compliance determination. An exact project revision,
all Buildroot modifications, toolchain/package source coverage, configurations,
license notices and distribution obligations still require release review.
The collected tree stays in the build workspace; the current binary CI artifact
upload is not a publication of that source bundle.

The immutable research release `v0.1.0-research.1` includes a signed
`source-receipt` asset, `phantowd-qemu-research-source.zip`. It contains
one `source.txt` file identifying the QEMU run, its checkout and its Git
tree. The signed manifest names the promoted commit. Both commits resolve
to the same Git tree. Use the retained source bundle, configurations and
legal inventory for the corresponding-source review of a future release.
[Published research assets](https://github.com/PhantoNull/phantowd-ex4/releases/tag/v0.1.0-research.1)
· [Retained source bundle verification](support/REPRODUCIBILITY.md#check-the-retained-source-bundle-with-the-build-receipt)

For the QEMU and RC0 images, the CycloneDX step extracts the packaged
`phantowd-api` from the ext image and matches its bytes to the installed
Buildroot executable. It reads embedded Go module metadata without running the
target executable. The inventory gives the linked versions of `golang.org/x/crypto`
and `golang.org/x/sys` and records both as API dependencies. A missing, additional,
replaced or mismatched module requires review before the build can publish the
SBOM. The embedded metadata covers linked Go modules. Buildroot's package and
legal inventories still require source-coverage and distribution review.

In the signed `v0.1.0-research.1` archive, the ARMv5 binary, its source
requirements and both CycloneDX component records agree on the versions of
`golang.org/x/crypto` and `golang.org/x/sys`. The historical API dependency row
reaches `golang.org/x/sys` through `golang.org/x/crypto`. The current RC0 archive
check requires both direct edges and rejects that earlier graph. The signed
artifact and source identity checks for the research release passed separately.
[Research release](https://github.com/PhantoNull/phantowd-ex4/releases/tag/v0.1.0-research.1)

The RC0 ARMv5 clean-build workflow verifies Buildroot's generated
`legal-info.sha256` against the collected files, adds the authenticated
Buildroot archive, and compares an augmented `legal-files.sha256` between its
two independent builds. The inventory fingerprints target and host sources,
applied patches and their order, license texts, the Buildroot configuration
and the original Buildroot warnings.

The RC0 build also checks the Buildroot package graph, the host and target
license manifests and the SBOM together. It matches package roles, names,
versions and declared license files. Each Buildroot component's CycloneDX
license entries must preserve every declared term, including qualifiers
with commas, and use the identifier or name form from the pinned SPDX
schema. Components supplied by the Buildroot
tree without their own source download are listed separately, alongside
the Buildroot archive already collected above. The build also requires each
declared license file and source archive in the verified legal inventory.
Additional package downloads such as gettext are required there. Packages that
share a Buildroot download cache path must have matching collected source
digests. Buildroot archives the local API and code-hash sources from the
checkout. The Go compiler records its upstream source archive separately from
its downloaded binary SDK. The local packages require their expected source
declaration and a completed Buildroot sync. Downloaded packages require the
completed patch phase. The
check hashes each recorded patch and reconstructs the ordered `series`
digest. This confirms that the collected package source
directories carry the applied patch bytes and order. The original Buildroot
archive and the patches to Buildroot itself remain covered by their own inputs.
The opt-in RC0 source export also verifies the contents of both local package
archives against their tracked Git trees before retaining the research receipt.
Upstream notices and the sufficiency of the files for distribution still
require review.

A manual run with `export_source` enabled additionally retains one provisional
artifact for one day. It contains the generated legal-info tree, the exact Git
source archive with its commit and tree, the resolved Linux configuration and
the augmented inventory. It also retains the pinned SPDX schema used to check
the image metadata. The project tar includes the original CycloneDX license
text for that schema. Keep the upstream license with the schema when updating
the CycloneDX version pin. [CycloneDX 1.6 license](support/licenses/CycloneDX-1.6.txt)

The collector reads the checked-out commit and tree
from Git and creates the project archive itself. It refuses a mismatch or
uncommitted source files before packaging. After downloading, use a retained
image archive checked against its [full comparison receipt](support/REPRODUCIBILITY.md#recheck-a-retained-rc0-build)
and a Git checkout at the exact recorded commit.

```sh
python3 -B support/container/rc0-source-evidence.py --verify-bundle \
  "$RC0_SOURCE_ARTIFACT" "$RC0_ARCHIVE" "$RC0_CHECKOUT" --require-spdx-schema
```

The verifier reads the compressed source archive without extracting it.
It regenerates the project tar hash from Git, compares the resolved
kernel configuration and each legal file against the retained image
metadata, and checks the original Buildroot archive's pinned digest.
It refuses a missing, changed or repeated member even if the outer
archive checksum was regenerated. For new source exports, the workflow checks
the schema against the exact Git checkout and repeats the package and license
metadata check from the retained image and source artifacts.
The offline verifier also recomputes Buildroot's inner inventory and matches
each host and target patch series to the patch files in its package directory.
The original applied patch order remains bound to the compared series bytes.
[Offline verification](support/REPRODUCIBILITY.md#check-the-retained-source-bundle-with-the-build-receipt)

Preserve the source artifact, image archive and full comparison receipt
together. Release distribution still
requires review of the collected package and toolchain coverage and
resolution of the upstream warnings. The RC0 image remains a research artifact.

The optional Samba handle-observer fixture compiles original adapter/test code
with the pinned upstream GPL-3.0-or-later translation unit and private headers.
Those combined artifacts retain Samba's upstream license and notices; the
Apache headers on the original adapter do not relicense upstream material.
The fixture borrows the existing source collection and publishes no binary or
source bundle. Any future distribution requires its own corresponding-source
and license review; compile/guest success does not qualify that distribution.
