# Internal defensive review — 2026-12-28

This is the **local Stalwart 1.3.2 snapshot before the requested 1.4.0 rebase**.
The 1.4.0 source, dependency graphs and runtime behavior require fresh validation.

This review covers the independent Community operations and runtime-secrets
helpers, private-file/state handling in history and provisioning, and the locked
native/companion dependency graphs. It is a local engineering review with synthetic
fixtures, not a security certification, penetration test or deployment approval.
The deployment renderer was reviewed before being moved to its consuming
application; cloud templates and provider-specific deployment evidence are not
published in this Stalwart artifact. No live cloud, mail, DNS, ACME, credentials,
production service operations, upstream contact or remote writes were used.

[REVIEW.json](REVIEW.json) records exact source/affected-file digests, commands,
results, findings and limits. These byte digests identify the reviewed state;
concurrent agent work means no whole-worktree commit is asserted as tested.
[MANIFEST.json](MANIFEST.json) fingerprints the retained evidence.

## Corrected findings

- **Conditional medium: private-file and SQLite identity checks.** History and
  provisioning previously checked filesystem paths separately from opening them;
  ownership, hard-link count, ancestor trust and SQLite sidecar identity were not
  consistently enforced. Their CLI config reads, notification credentials and
  generators now use descriptor-relative private I/O. File-backed stores retain
  the directory/main descriptors and writer lock, check existing WAL/SHM/rollback
  journal entries, and fence the configured parent's identity through connection
  and acquisition. SQLite's supported-version probe remains before file/WAL
  access. State roots must already exist. Root/effective-UID processes remain
  trusted; this is not isolation from another process sharing that identity.
- **Low: operations core-dump hardening.** Backup, repository-check and monitor
  unit templates now explicitly set `LimitCORE=0`. Host dump/swap/storage policy
  and service identities still require deployment validation.

Both companions document the stricter Linux `/proc/self/fd`, effective-UID,
single-link/private-mode, parent-trust and restart requirements in their
`PRIVATE_FILES.md`. Missing/replaced configured state roots fail closed. Drain and
drop all old App/pool handles before an in-process file-backed restart; closing a
pool alone does not revoke a live App's guard. Explicit supplied-pool constructors
remain caller-managed embedding/test APIs.

## Independent checks

- History: **48** tests (29 unit, 19 integration), including seven new private-file,
  descriptor, lock, sidecar and real SQLite WAL/restart tests.
- Provisioning: **22** tests, including the same seven new boundary tests.
- Both standalone workspaces: strict all-target Clippy `-D warnings`, formatting,
  build and real-binary synthetic loopback/restart smoke passed.
- Private configuration/notification generators: **5** functional tests cover both
  adapters, exclusive outputs, links, modes, unsafe parents, bounds, special-file
  rejection and credential redaction.
- Operations **45** unit tests, runtime-secrets **5** unit tests, and actual
  runtime-secret CLI network **5** groups passed independently. The network test
  observed zero proxy requests and zero HTTP requests after untrusted TLS, plus
  a 10.02-second response-body deadline without retries.

The separately owned native remediation is recorded in
[its native report](../../native/SECURITY_REVIEW_20261228.md). Its 26 targeted tests,
strict selected Clippy, formatting and development-server build passed per its
owner. Fresh native startup/API/restart acceptance was **not run**, because the
user prioritized rebasing to 1.4.0. No newly corrected optimized native artifact or
native end-to-end acceptance is claimed. Older optimized artifacts are historical.

## Fresh unsuppressed dependency results

RustSec database `488409539a41dad06af92ce9b896740d80d25e19`, last updated
2026-12-28T23:38:23+01:00, was fetched from the official RustSec advisory repository.
All six raw audit commands exit **1**. No advisory ignores were added. Raw reports
retain full scanner output; ordinary feature-graph inspection supplies the
following qualifications and does not suppress the findings:

- Native lockfile: `ammonia 4.2.6` **RUSTSEC-2026-0716** (patched >=4.2.7 or
  >=4.1.11,<4.2.0), `lz4_flex 0.10.0` **RUSTSEC-2026-0041**, and `rsa 0.9.10`
  **RUSTSEC-2023-0071**. All three flagged versions are absent from the exact
  `-p stalwart --no-default-features --features sqlite` release graph. That graph
  has `lz4_flex 0.14.2` and `rsa 0.10.0`; ammonia belongs to optional Exchange
  dependencies. Optional Exchange remains **unpatched/unreviewed** for this
  advisory; do not interpret inactive as fixed or enable protected features to
  test it. The raw scan also retains six unmaintained and one yanked warning.
- Each of operations, runtime-secrets, history, provisioning and delivery-feedback
  retains `libsqlite3-sys 0.30.1` **RUSTSEC-2026-0459**. Feature graphs use
  `sqlite-unbundled`, with no bundled SQLite enabled. The inspected host engine is
  SQLite **3.54.0**. Database-opening helpers check that minimum with an in-memory
  probe before opening configured databases. The runtime-secrets executable has
  no SQLite linkage and opens no database. This runtime qualification leaves
  each package scan non-clean; another host must independently establish its
  linked library version and package maintenance policy.

## Remaining boundaries

Trusted deployment configuration selects fixed endpoints, executables, source
owners, systemd units and all writers requiring quiescence. A process can read
its own delivered keys, and a shared UID or root compromise crosses that trust
boundary. Private directories and descriptor checks do not replace encrypted
volumes, separate service identities, provider IAM, offline recovery-key custody,
quotas, backups or systemd credential-mount validation.

Verified TLS, no proxy/redirect/retry defaults and bounded bodies/deadlines were
checked in the Rust helpers. Configured backup destinations and external restic/
rclone binaries remain operator trust inputs; OAuth folder/prefix controls do
not downscope an already broader token. Native monitoring/renewal keys remain
object/task-type-wide even when the helper enforces local object allowlists.
Complete writer quiescence, filesystem quotas, host supervision and production
restore rehearsals remain required. Filesystem I/O/SQLite capture does not have
an internal wall-clock deadline; outer supervision plus durable restart state
remains necessary. No current external-binary/OS advisory audit, live manager IAM,
provider authorization, production load/HA, certificate issuance, served TLS chain,
email/legal review or production deployment is claimed here.
