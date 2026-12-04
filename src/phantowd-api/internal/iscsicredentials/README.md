# Retained CHAP material

First-release storage policy permits **recoverable plaintext CHAP secrets** in
an exclusively provisioned root-owned directory (`0700`), with a root-owned
single-link regular document (`0600`). Encryption at rest is deferred. Root or
offline-media access can disclose the credentials.

The Linux-only wrapper requires effective UID 0, trusted parent directories,
stable process credentials and a suitable local filesystem. It reuses
`revisionstore` for the retained directory lock, fixed-name no-follow reads,
bounded strict JSON, metadata/content checks, mutation watch and revision claims.
Opening retains the existing engine's reopen fsync boundary, not a promise of
zero filesystem effects. Missing/corrupt/pending/unsafe state is not initialized,
promoted or repaired. The descriptor opener maintains the original mount and
retains its observation epoch independently of the caller's file handle.

An RC0 root launcher can provision the initial vault from private stdin while
holding the admitted state directory and the independently confirmed NAS
policy lease. The revision-one document covers the exact set of initiator
and target secret references. The transaction initializes a private staging
role, syncs the document and publishes the role by rename. Interrupted stages
remain for review. Management retains the committed role through shutdown and
checks its original location and store epoch before releasing it.

The offline launcher rotates the vault only after normal target teardown
and withdrawal of the boot grant. It retains the policy lease and checks
the current and replacement reference sets against that same policy.
The credential transaction requires the expected prior revision, preserves
pending or interrupted publication for review, and can confirm an exact
retry after successful commit. A new boot approval must bind the replacement
revision before LIO can admit the credentials.
An explicit offline recovery operation can confirm an already published
replacement under the same policy lease and filesystem exclusion. It
matches the supplied replacement's canonical bytes against the current
file, then makes the matching file and directory durable before removing
the empty intent. A pending file or inconsistent evidence requires review.
An offline staged publication can first move a complete replacement when two
independently approved vaults match the previous revision and the intended
successor. Both vaults must match the confirmed policy. The operation retains
the original replacement inode and leaves the existing intent in place until
the separate confirmation succeeds.

The private document is versioned separately from desired NAS policy; policy
contains only `SecretRef`. The wrapper never exposes the disk document or a
generic snapshot/commit API. A claim resolves all policy references before
selecting a target. Missing refs, unsupported LIO `NULL`-prefix values/usernames
and duplicate bytes anywhere in the store refuse without partial material.
Printable 16–128-octet tokens are a bounded backend eligibility profile, **not
an entropy test**, protocol-wide password rule or security qualification.
Random generation/import provenance and client compatibility remain gates.
[RFC 7143 §9.2.1](https://www.rfc-editor.org/rfc/rfc7143.html#section-9.2.1)
requires strong randomly generated secrets and disjoint authentication roles;
CHAP by itself does not encrypt traffic and weak secrets permit dictionary attacks.

The trusted consumer is captured at claim acquisition; `Prepare` never accepts
a replacement backend and cannot be repeated after uncertain preparation.
Credentials/owners/claims reject JSON and redact all normal `fmt` formatting for
values and pointers. Opaque borrowed buffers expose only `WriteTo` to a trusted
credential sink, never a string/byte-return method. A sink still receives secret
bytes: it must obey `io.Writer`'s no-modification/no-retention contract and may
not log or make independent copies. These are trusted in-process boundaries,
not protection against malicious code/reflection/root.

The containing private lifecycle retains its **own** policy and credential
claims. Verified backend stop/join (including any kernel credential borrowers),
RW closure and metadata/mount reference closure must precede release. Drift or
uncertain preparation/stop permanently enters review; no implicit retry,
rotation, reset or restart occurs. Uncertain teardown retains buffers and claims.
Explicit release wipes owned buffers and invalidates all their borrowed handles;
it does not itself stop a consumer. Wiping is best effort for owned buffers only,
not guaranteed erasure of JSON, Go runtime, kernel, backend or crash-dump copies.

The current composition includes a private
[complete-target resource lifetime prototype](../backingpin/README.md#private-complete-target-resource-lifetime):
one credential bundle remains retained with every selected LUN's Pin/file and
the coherent policy until verified whole-backend teardown and reference closure.
This is not a qualified LIO adapter, entropy source, durable rotation/recovery
or product state placement. Product activation still needs
code/storage/access/allocation/global-use/session/network authority and actual
credential installation/readback/teardown qualification. Host synthetic sinks
and the mounted QEMU child do not prove iSCSI protocol authentication; the
separate [LIO research fixture](../../../../support/ISCSI-LIO-RESEARCH.md) covers
that different boundary.

The additional private [typed configfs sink](../backingpin/README.md#private-typed-lio-credential-sink-prerequisite)
now supplies a disabled-state install/readback prerequisite. Its separate
root-only-vault, zero-data-LUN fixture verifies actual CHAP/reciprocal exchange
and configfs-object teardown before claim release. It does not complete the
target backend, active-state/session authority or product provisioning/recovery.
