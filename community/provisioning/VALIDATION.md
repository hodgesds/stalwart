# Provisioning validation — 2026-12-22

Independent workspace `community/provisioning`, local Stalwart baseline 1.3.2.
Tests used only synthetic names, an in-process mock Community JMAP API and
temporary SQLite files. No real Stalwart server, identity provider, mail delivery,
production data, upstream contact, push, commit or deployment was involved.

Passed:

- `cargo test --offline --locked -- --test-threads=4`: **15 functional tests**,
  zero failures; binary/doc test targets contain zero tests.
- `cargo clippy --offline --locked --all-targets -- -D warnings`: passed without
  warning allowances.
- `cargo fmt --all -- --check`: passed.
- `cargo build --offline --locked`: passed; system SQLite **3.54.0**, linked
  through `sqlite-unbundled`. An in-memory runtime-version probe runs before
  creating/opening the configured journal or its WAL; initialization repeats the
  check as defense in depth. Tests ran on 3.54.0, not an older runtime.
- `PYTHONDONTWRITEBYTECODE=1 python3 tests/smoke.py`: private config generator,
  real companion-binary HTTP lifecycle, idempotent create, graceful SIGTERM,
  persisted resource after restart, authentication and token/name-free logs.
- `systemd-analyze verify` passed for a temporary copy of the supplied unit with
  only ExecStart's binary path changed to the locally built executable. The unit
  was not installed or started, and kernel sandbox enforcement was not tested.

The 15 Rust tests cover Users create/read/list/replace/PATCH/deactivate/delete;
If-Match versions; immutable external IDs and typed input; exact filters and SQL
parameter handling; strict field/query rejection and body/pagination caps; lost
create and update replies; marker-based crash reconciliation without duplicate
accounts or adopting unmanaged accounts; preservation of upstream credentials;
durable restart and exclusive single-writer locking; tenant credential isolation;
per-binding and global unauthorized-ingress request limits; lifetime identity
capacity without blocking deactivation/tombstoning at the revision cap; refusal
to edit a mapped account promoted to Admin upstream; API-key syntax and endpoint
allowlist validation; redacted upstream
failures, oversized responses and disabled redirect following; and simultaneous
identical create requests; startup and pre-write fixed native domain verification
(including missing permission, missing domain and rename); bounded configuration-
owned quota updates and preserved unmanaged keys; interrupted-policy retry across
App restart without duplicate operations; five-account policy batches; and the
schema-1 to schema-2 journal upgrade.

This validates the companion and its protocol adapter against the synthetic
Community-shaped mock, not live Stalwart/IdP interoperability or complete RFC
compliance. A real disposable Community instance must verify service-account/API
key authority, permission-grant policy, account get/set/query behavior, default
roles, external-directory behavior, TLS/certificate/network policy and each IdP's
payload subset before any operational use. The generator requires an actual
Stalwart-issued `API_` key; format validation cannot prove validity or authority.
OAuth refresh/automatic key rotation, password enrollment, groups, advanced SCIM,
aggregate business quota enforcement, hard account/mail deletion, erasure, HA and shared-instance
tenant authorization remain unsupported.

Deactivation only writes the Community supported Authenticate-denial permission
and waits for the administration response. Source inspection confirms permissions
changes enqueue AccessToken invalidation and clear local token/HTTP-auth cache
entries in the server. Neither the mocks nor the binary smoke prove disconnect
of existing Stalwart sessions, universal token revocation, cross-node propagation
or suppression of incoming mail. DELETE performs that same deactivation followed
by a local tombstone, leaving upstream account, credentials, mail and backups.

The SQLite journal contains identifiable account information, not anonymized
data. It is protected by local file permissions and a single-writer lock, not
encryption supplied by this companion or a tamper-resistant external audit store.
Durable pending records avoid claiming a distributed HTTP/SQLite transaction;
upstream effects can precede a timeout. Retention, backup/restore, key rotation,
source-network policy and real-session acceptance tests remain operator work.

After moving the worktree to
`/home/daniel/git/stalwart-mail-operations-20261222`, the pre-open version check,
all 15 tests, strict Clippy, formatting, locked build and binary HTTP/restart
smoke were revalidated from that permanent source. Builds reused
`CARGO_TARGET_DIR=/tmp/stalwart-mail-operations-20261222/community/provisioning/target`.
The smoke loaded the permanent script with only its binary path overridden
in memory to that rebuilt cached executable; no source or target symlink was
added for that override.

The quota/domain extension was revalidated from the permanent source with all 15
Rust tests, strict Clippy, formatting, locked build and the updated binary HTTP
smoke. The smoke checks configured native quota creation, restart with changed
policy, explicit reconciliation, preserved quotas through deactivation, domain
startup validation, and journal schema upgrade through ordinary service startup.
The adapter now requires `sysDomainGet`; older service credentials lacking it
fail closed. The mock speaks native-shaped `quotas/<StorageQuota>` patches; root's
separate disposable native-server harness is responsible for real server protocol
acceptance. No claim of instance-wide aggregate quota or shared tenant isolation
is made. Concurrent trusted-native-admin migration remains a preflight/write race.

## Private filesystem correction — 2026-12-28

See [PRIVATE_FILES.md](PRIVATE_FILES.md) and the [internal review evidence](../security-review/2026-12-28/README.md). All-target tests: **22 passed**. Each workspace includes seven new descriptor/locking/WAL/restart tests. Strict all-target Clippy, formatting and build passed. Both real-binary loopback smoke tests passed, and five generator tests exercise both standalone adapters. No production data, external mail, cloud access or advisory suppression was used.
