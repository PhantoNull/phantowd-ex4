<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors -->

# Network policy and recoverable IPv4 trials

The platform-independent validator checks untrusted schema-1 desired
configuration. A positive revision establishes document validity. The Linux
journal and link owner provide separate runtime checks before applying a trial.

## Input and authority

The document contains a hostname, exactly two logical slots (`lan-1`, `lan-2`),
IPv4/IPv6 policies, bounded static routes and DNS. Slots are NOT Linux interface
names, factory MAC identities or a qualified mapping to EX4 sockets. Future
board admission must bind them independently; user input cannot name a device.

IPv4 modes are `disabled`, `dhcp`, `static`; IPv6 modes are `disabled`, `auto`,
`static`. `auto` expresses desired automatic IPv6 addressing, not a qualified
RA/DHCPv6 implementation. At least one family on one slot must be enabled.
Disabled/dynamic families cannot carry static addresses. Static aliases are
limited to four per family. Addresses must be canonical unzoned, unmapped
unicast literals; static IPv4 excludes 0/8, link-local and reserved 240/4.
IPv4 network/broadcast hosts are rejected for prefixes /1–/30; /31 endpoints
are allowed, /32 is allowed without a default gateway. IPv6 static addresses
are global/ULA, not manually configured link-local addresses. No /24 assumption.

A default route is opt-in, with metric 1–65535. Static default gateways must
be on-link and not any local address; IPv6 link-local gateways are allowed
because their logical slot supplies scope. Dynamic defaults have no manual
gateway. Non-default routes require a static family and a canonical, masked,
unicast destination with an on-link gateway and bounded metric. Equal default
metrics per family and equal destination/metric route ties are refused.

Manual DNS has 1–3 canonical unicast servers (including loopback for a separately
managed local resolver); automatic DNS names one slot with
a dynamic family. Empty arrays are explicit. Optional search domains are bounded
ASCII lowercase DNS names. Neither resolver reachability nor the correctness of
leased DNS is established here. No kernel zone, shell text or hostname lookup
is accepted as an address.

## State and failure

Validation has no transitions or owned resources. It does not normalize input,
resolve DNS or mutate the document. Decode returns a zero policy on failure and
a constant redacted error. The shared strict JSON envelope rejects duplicates,
unknown/miscased keys, nulls, invalid UTF-8/surrogates, excessive size/nesting,
wrong field types and trailing documents. Missing semantic fields fail closed;
omitted optional boolean defaults remain false (never implicit route enable).

Known duplicate addresses and overlapping configured static subnets across slots
are refused; aliases within one slot are allowed. This is conservative desired
policy, NOT a duplicate-address detection protocol, global-use census or proof
that DHCP/RA addresses will not conflict. Runtime interface identity, routes,
address conflicts and management reachability must be separately observed.

## Change boundary and acceptance

Reuse `internal/configjson`; do not add another network owner or address parser.
Tests cover dual-stack DHCP/static/disabled modes, /16,/31,/32 and IPv6 scope,
routes/default priorities, DNS, aliases/conflicts, strict JSON and input bounds.
Add a fixed-count malformed-input property test and a same-boot ARMv5 QEMU
self-test with explicit positive/negative assertions, no network syscall.

## Trial persistence and fallback selection

The Linux journal retains the previous and candidate policies and the local
boot identity in a private directory under one exclusive lock. Each candidate
must be the next policy revision. The owner records that the exact candidate
was observed, then supplies a separate authenticated management observation
for that candidate. Both observations must belong to the original boot and
precede the deadline. Linux uses elapsed boot time, which includes suspension.

Before releasing the publication intent for an IPv4 confirmation, the owner
checks the boot identity and elapsed time again, after syncing the replacement.
If the deadline has passed or the boot identity changed, the journal durably
selects the previous policy and the confirmation is refused. An unavailable or
regressed clock preserves the publication intent for review. The stopped
console treats a named confirmation with an active intent as incomplete.
With a separate exact copy of the named record, it durably selects the
original policy. An interrupted recovery stage can be retained while the
active intent still fences the confirmation. The normal owner reconciles the
selected address at its next startup.

A new kernel boot before confirmation or an elapsed deadline selects the previous
policy. Only a durable confirmation selects the candidate on future boots.
A retained partial stage or publication intent requires review of the
journal. A retained record must match the admitted proposal's duration,
both policies and the approved port. The boot supervisor can reconcile the
selected policy when the launcher supplies an independently qualified binding.
To record or report the previous configuration as restored, the owner observes
its address on the selected link and confirms that the candidate address
is absent. If the addresses do not match, recovery preserves the journal
for review.
Status leaves the journal unchanged. Hardware identity and the physical
two-port campaign remain release requirements.
[M6](../../../../ROADMAP.md#m6-network-and-system-services)

The first link rehearsal adds one static IPv4 alias on the existing subnet.
The trial validator requires every other policy field to match, including
routes, DNS and the previous address. Two private Linux network namespaces
connect the client and the usual RC0 management binary through a virtual
Ethernet pair. The API runs as a non-root user with no effective capabilities.
The client verifies the trial certificate, logs in through each address with
the locally provisioned account and reads authenticated system diagnostics.
At expiry the fixture removes the alias and checks that the previous address
still answers. A separate case confirms the alias before the deadline and
checks that it stays usable. The fixture supplies the interface binding and
decides when to apply and remove the alias in those two scenarios.

The Linux owner can also stage a lease with a binding supplied by the caller
from trusted appliance configuration. It matches the slot, ifindex, MAC and
original IPv4 prefix against the live link, checks both addresses across local
interfaces, and records the pending policy before asking the kernel for one
secondary IPv4 address. The request uses exclusive creation, the remaining
whole seconds of a trial of at most five minutes, and suppresses a new subnet
route. Before starting that clock or writing the journal, the owner probes
the single candidate on the bound Ethernet link. It uses the initial ARP
probe timing and conflict rules in [RFC 5227, section 2.1](https://www.rfc-editor.org/rfc/rfc5227.html#section-2.1).
A peer claiming the candidate or probing for it prevents installation.
The owner also refuses when the packet socket cannot observe the requested
window without receive loss. The same check precedes replay of an absent
confirmed alias. Independent LAN allocation remains with the platform.
The owner rereads both addresses before recording the candidate as
observed. A failure after the request leaves at most a finite lease. Preserve
the journal for review if its state is uncertain.

The owner-loss rehearsal starts the ordinary RC0 HTTPS API on the private
link, verifies the new address and reads its finite lifetime from the kernel.
After killing the lease owner, it observes the alias expire without running
an address deletion, reopens the journal, selects the original policy and
proves the old address and main routes still work.

The confirmation handler requires a live TLS administrator session, the exact
origin, a session CSRF token and the proposed policy's SHA-256 digest. The
listener supplies the accepted connection's local destination. The owner
requires it to match the still-installed candidate address and records
confirmation before extending the kernel lease. A kernel failure after
publication requires reconciling the durable confirmed policy. The original
address stays available. The HTTPS fixture rejects the wrong digest, an
unauthorized request and a request through the original address. After a
valid request through the candidate address, the fixture opens fresh TLS
connections at both addresses after the original deadline and reopens the
journal.

The recorded MAC remains part of each transition. On startup the privileged
supervisor resolves the trusted MAC to a unique current ifindex and reads the
confined journal. An unfamiliar entry in that dedicated directory requires
review and preserves both the current record and the additional evidence.
The existing management listener can still start. When startup recovery
requires review, the supervisor reports that outcome over its authenticated
HTTPS status route. It preserves any retained stage and withholds start and
confirmation until a later successful startup reconciliation. The supervisor
replays a confirmed alias on the original port only after observing the
original IPv4 prefix and checking for local conflicts.
The startup path can restore an absent alias or reconcile an existing
matching address after an interrupted promotion. A journal from another
boot with an unconfirmed candidate records the previous selection. Older
journals that lack a port MAC retain their readable policy history. Their
records cannot authorize kernel changes. The fixture resets the alias in a
private link, checks repeated replay, proves HTTPS at both addresses, and
refuses a different port or a conflicting prefix. Enabling this path on an
EX4 requires a qualified launcher, network ownership and physical testing.

With that owner admitted, the supervisor accepts the confirmation over the
same private stream as policy and service status. The management process
keeps its existing unprivileged identity. It sends the observed local IPv4
address and exact digest. The supervisor retains the port binding and the
journal for the lifetime of the stream. The panel can review and start a
proposal whose bytes are pinned by the trusted boot grant. It sends the
reviewed digest. The owner checks the original destination and requires a
pristine journal before adding the leased alias. The panel can inspect the
outcome after a transport interruption. The status check expects both the
original and candidate addresses on the approved link. The candidate must
have a kernel lifetime bounded by the trial deadline and a permanent lifetime
after confirmation. The address must be secondary, have global scope and
carry the no-prefix-route flag. A mismatch requests review while preserving
the journal and original HTTPS address. Startup replay also checks these
properties before promoting an existing lease. A permanent matching lease
needs only verification. On boot the owner validates the approved proposal
before restoring a previously confirmed address. The kernel lease supplies
automatic fallback for an unconfirmed trial.

The RC0 media fixture boots twice with one disposable ext4 journal disk.
The first boot leaves one unconfirmed policy and interrupts a separate
confirmation writer just after rename. The next boot selects the previous
policy for the unconfirmed trial and requires review of the interrupted one,
even though its replacement record is present. Both phases check the
retained publication intent. The first boot also checks the candidate's live
IPv4 lifetime with the real ARMv5 kernel on a guest-only Ethernet hub. It
confirms a finite trial, rejects a premature permanent address and a
confirmed address that still has a finite lease, and restores the permanent
lease from the verified journal. It replaces that lease with a plain address
in the disposable guest and verifies that status and startup replay require
review and leave both addresses present. Once the fixture removes the
unexpected alias, replay restores the confirmed address with the required
flags. The recovery boot checks the interrupted journal on the retained
ext4 disk.

The management fixture's `network-boot-review` mode starts the ordinary init
service with a matched virtual Ethernet port and an interrupted journal stage
on ext4. The TLS login and NAS policy readback succeed. The trial status
requires authentication and reports reconciliation after login. Start and
confirmation are refused through the admitted private channel. After a clean
stop, the fixture verifies the stage's bytes and inode and confirms that no
current record was published.

From the checkout, compile the Linux network-policy test binary and ordinary
management binary with the pinned Go SDK. Pass their paths in that order to
`support/tests/test-network-trial-link.sh`. Optionally pass a third argument,
the compiled management package test binary, to run the HTTPS confirmation
case. With all three paths, add `--root-recovery` to exercise the root-owned
proposal and confirmed journal in a disposable user and network namespace.
This case refuses a replacement duration and tests replay of the original
proposal while keeping the original HTTPS address reachable. The fixture
uses `unshare`, `nsenter`, `setpriv`, `ip` and `curl` inside its private pair.
