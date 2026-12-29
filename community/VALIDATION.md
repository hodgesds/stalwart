# Local Community validation — 2026-12-22

Permanent worktree: `/home/daniel/git/stalwart-mail-operations-20261222`, branch
`community/mail-operations-20261222`, Stalwart 1.3.2 base
`afc56f6ed00d7cf58a03fff6d44afeff26f24ce4`. Native extensions build on local
companion commit `2fd37488a`. The original `/home/daniel/git/stalwart` checkout
remains clean. These are local implementations and commits; nothing was pushed,
deployed or submitted upstream, and no real email or payments were sent.

| Component | Passed verification | Evidence and limits |
| --- | --- | --- |
| Native SQL blob replicas | 4 disposable PostgreSQL functional tests; PostgreSQL/MySQL checks and strict Clippy | [SQL validation](native/SQL_REPLICA_VALIDATION.json); primary fences, stale/deleted/oversized/missing replicas, timeout/backoff and primary state/writes. MySQL was compiled, not exercised live. |
| Native blob/lookup shards | 22 tests with disposable Valkey 8.1.1, including 4 opt-in Valkey cases; 17-test Redis-free subset; checks/build and strict Clippy both variants | [Shard validation](native/COMMUNITY_SHARDS_VALIDATION.md); anchored mapping, native encodings, durable files, non-evicting byte/count budgets, exact counters/leases and bounded failures. |
| Native directory routing/LDAP peers | 10 directory tests against synthetic TLS peers plus 1 common authentication-selector test; checks and strict Clippy | [Directory validation](native-directories/VALIDATION.md); transport-only failover, TLS/authority/credential refusal, alias/cache boundaries and deadlines. |
| Native retained-mail recovery | 9 encrypted-retention tests, 1 HTTP Origin test; actual native recovery rehearsal in 5 groups | [Recovery acceptance](native/NATIVE_RECOVERY_ACCEPTANCE.json); delete/capture/Inbox restore and metadata, exact receipts, restart, retained-copy erasure, actual account purge and explicit replacement-identity restoration. |
| Native operations console | 6 native functional tests; strict HTTP Clippy/check/fmt; Chromium at 1280px/390px; real native server + real two-source history companion in 6 groups | [Operations acceptance](native/NATIVE_OPERATIONS_ACCEPTANCE.json), [runbook](native/COMMUNITY_OPERATIONS.md); actual API keys/permissions/allowlist, read-only routes, source isolation, branding, bounds and credential clearing. |
| Provisioning and account quotas | 15 Rust tests, strict Clippy/fmt/build and companion restart smoke; 10 real native acceptance checks | [Provisioning validation](provisioning/VALIDATION.md), [native quota acceptance](native/NATIVE_QUOTA_ACCEPTANCE.json); first import succeeds, second distinct email hits `overQuota`, unrelated quota survives reconciliation/deactivation/tombstone, next authenticated HTTP request denied. |
| History/alerts companion | 19 Rust tests, strict Clippy/fmt/build, actual companion HTTP/restart smoke, Chromium at 1280px/390px | [History validation](mail-history/VALIDATION.md); source-scoped observations and durable local alert lifecycle. Native wrapper acceptance above uses this actual companion. |

The integrated native Community binary was built using Rust **1.98.0**, pinned
cached dependencies and two build jobs:

```sh
CARGO_TARGET_DIR=target/native-community-20261222 CARGO_BUILD_JOBS=2 \
  cargo +1.98.0 build --offline --locked -p stalwart \
  --no-default-features --features sqlite,postgres,mysql,redis
```

Default upstream features select Enterprise, so they were explicitly disabled.
The only native Cargo.lock changes add existing dependencies to package metadata
(`serde` for email and `reqwest` for HTTP); no package versions or sources changed.
Formatting checks passed for all 50 changed/new Rust files and `git diff --check`
passed. The [scope check](native/NATIVE_SCOPE_VALIDATION.json) verifies all 2,511
protected snippets in 185 baseline Rust files byte-for-byte, plus protected
implementation paths and generated schemas. This is a byte-preservation check,
not a license opinion or provenance proof.

Strict checks pass for the changed storage, directory, common, email, HTTP and
JMAP components and the companions, as their runbooks record. A broader Clippy
run still encounters five unchanged scheduling `large_futures` diagnostics;
these were reproduced with identical locations and sizes on the clean base
checkout. [Baseline evidence](native/SCHEDULING_CLIPPY_BASELINE.json) records the
command and exit 101. The services booking-timeout consumer has a corresponding
[verified baseline diagnostic](native/SERVICES_CLIPPY_BASELINE.json). No scheduling/worker edits or lint allowances were added;
there is no clean whole-workspace Clippy claim.

Native API acceptance used private new SQLite fixtures, loopback listeners and
generated temporary credentials that were not printed. The fixture seeds a
specific test User role and a disabled native Application to avoid downloading
the upstream WebUI; it does not validate normal default-role provisioning. The
recovery rehearsal begins in native recovery mode, then switches to a normal
loopback HTTP listener and a role enabling only maintenance/task/index services.
Recovery mode intentionally disables background purge workers. No SMTP listener
or outbound-MTA role was enabled. Unoptimized server rehearsals used explicit
stack/thread limits; release resource requirements still need measurement.

The selected business boundary is separate actual instances, processes/OS
identities, databases, blobs, administration credentials and recovery keys.
Shared-instance tenant delegation, transactional business-wide quota pools,
complete SCIM conformance and universal established-session disconnection are not
implemented or proven. Retention is a local single-process encrypted mail store,
limited to 1000 records with explicit one-time initialization. Its scan-based
capture is unsuitable for claims of large-mailbox throughput. It does not recover
identity/settings, contacts/calendar or original mailbox/UID layout. Local memory
leaves are ephemeral. Online resharding, replica promotion, distributed recovery
and migration/key-rotation tooling are not supplied.

Live MySQL/TLS/streaming replicas, real AD/OIDC/IdP deployments, end-to-end native
exporter attribution, remote console TLS, production load/HA/failure drills,
coordinated whole-store restore and live mail migration remain staging work.
History observations are not recipient-delivery receipts; SMTP acceptance does
not prove inbox delivery. Configured LDAP token-routing hints do not replace the
existing issuer/signature/audience/expiry validation.

The [native lockfile audit](native/dependency-audit.json) exits 1. Its two affected
package versions are absent from the exact selected Community graph; active
maintenance warnings remain for bincode, chrono via rxing, and rustls-pemfile.
See [feature triage](native/dependency-audit-triage.json); yanked packages were not
checked. Companion cached-database scans also exit 1 for libsqlite3-sys 0.30.1;
both use `sqlite-unbundled`, link system SQLite 3.54.0 and probe that version in
memory before database/WAL access. This is linkage mitigation, not a clean
package scan or patched binding version. Raw companion reports:
[history](mail-history/dependency-audit.json),
[provisioning](provisioning/dependency-audit.json). No blanket advisory ignores.

Companion systemd units previously passed syntax verification with local build
paths substituted in temporary copies. No units were installed/started; runtime
sandbox enforcement was not established by syntax checking. See the
[feature matrix](mail-history/FEATURE_PLAN.md), [native guide](native/README.md)
and repository [AGENTS.md](../AGENTS.md) for operational boundaries and local-only
upstream-contact rules.


## Operations and durable notification increment — 2026-12-23

The independent [operations helper](operations/README.md) now provides coordinated
quiesced local-store captures into encrypted restic repositories, explicit
initialization/full checks, durable service recovery, staged verified no-overwrite
restores, native certificate inventory/manual renewal scheduling and TCP/disk/inode
observations. Its separate publisher role sends typed, durable-sequenced reports
to mail-history, whose source-bound transactional outbox delivers bounded webhook
notifications. Both remain private-config opt-in; no production rollout occurred.

Validation: **37 operations tests + 41 history tests**, strict Clippy/format/build
for both companions, seven actual encrypted repository/restore groups, five actual
CLI→collector→local receiver groups and five actual native certificate/permission
acceptance groups. Six systemd unit/timer templates passed syntax verification
with a local executable substituted in temporary copies; no unit was installed
or started. See [operations validation](operations/VALIDATION.md), its persisted
acceptance JSON, the [security review](operations/SECURITY_REVIEW.md) and the
[history validation](mail-history/VALIDATION.md).

The refreshed helper audit exits 1 for the existing libsqlite3-sys bundled-version
advisory. Unbundled linkage and system SQLite 3.54.0 were verified, and an in-memory
engine fence precedes source/WAL access. No suppressions were added. Native
licensing/gate byte-preservation validation still passes for 185 protected files
and 2511 snippets against the original companion baseline.

This increment rehearses synthetic local data capture/restoration and API flows.
Remote databases/bucket capture, actual service-control authorization/source
permissions, production S3/TLS credentials, offsite retention/immutability,
independent host monitoring, point-in-time receiver reconciliation, full live-mail
promotion/cutover, load and HA still need deployment-specific staging. Source
owners/all writers remain trusted and quiesced; filesystem/SQLite I/O needs outer
process supervision. Certificate inventory/task creation does not prove served TLS
or issuance. The feature matrix separates these limits from implemented features.
