# Independent native Community extensions

This directory documents independent local extensions to the Stalwart 1.4.0
Community server on `community/mail-operations-v1.4.0`. SQL blob replicas,
filesystem/blob sharding, in-memory sharding, explicit domain directory routing,
LDAP transport failover and mail recovery use native server paths. The existing
history/alert and SCIM companions remain separate processes. A native read-only
operations console displays the fixed history source with its own branding. Each
feature has its own explicit configuration; none is enabled by an HTTP request.

The active compiler is pinned by `rust-toolchain.toml` to Rust 1.100.0, required
by the v1.4.0 lockfile. Historical receipts below target v1.3.2 unless explicitly
labeled otherwise; see [v1.4.0 integration](../REBASE_V1_4_0.md) for current evidence.

The fork defaults to all 13 optional production backend/protocol integrations
and the original AGPL3/SEL datastore edition. Its independent management UI,
operations console, mail recovery and delivery-feedback attribution also run in that build:

```sh
cargo build --release
```

The build defaults to one Cargo job and one CMake job. The release profile keeps
optimization level 3, disables LTO and uses 16 codegen units to reduce peak build
memory. This trades some whole-program optimization for a smaller compiler
working set; it is not a guarantee that the full build fits a particular VM.
Existing environment settings and `-j` can override the checked-in defaults.
No optional backend or management feature is removed.

For an older checkout with the previous memory-heavy profile, retry without
clearing the build cache:

```sh
CARGO_BUILD_JOBS=1 CMAKE_BUILD_PARALLEL_LEVEL=1 CARGO_PROFILE_RELEASE_LTO=off CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16 cargo build --release --locked -p stalwart
```

If one compiler/linker process still exceeds available memory, build on a larger
compatible machine and copy the resulting binary, or provision sufficient swap
on the build host. Check the kernel OOM log and any container/systemd memory
limit to identify the actual constraint. A successful `cargo check` does not test
release optimization or final linking.

The pinned toolchain selects Rust **1.100**. The default `enterprise` Cargo
feature retains the database edition used by the fork before the full-backend
defaults were introduced. It does not bypass upstream license checks. Independent
management and recovery policies work in either build edition, and native
permissions and explicit feature grants remain required. `dev_mode` is still an
explicit opt-in; avoid `--all-features` for production.

### Existing database edition

If startup says the store was created by the **AGPL3/SEL** edition, use the current
default build above. To make the edition choice explicit:

```sh
cargo build --release --locked -p stalwart --features enterprise
```

This compiles the new code with the same edition-specific registry schema and
version marker as the existing store. It neither edits the marker nor disables
the schema check. It is not a cross-edition migration. Before replacing the
service executable, stop the service, install the newly built binary, and start
it with the existing configuration and data paths.

If a store was created by an **AGPL3-only** build, keep that edition instead by
using `--no-default-features` and the required backend features, omitting
`enterprise`. The independent SQL blob-replica extension still requires that
AGPL3-only build; the original build-time restriction is retained. Do not reuse
edition-specific raw backups or recovery state across editions without a tested
migration. Explicit feature lists in packaging recipes override Cargo defaults.

For the smaller AGPL3-only four-backend artifact used in the historical acceptance tests:

```sh
CARGO_BUILD_JOBS=2 cargo +1.100.0 build --locked -p stalwart \
  --no-default-features --features sqlite,postgres,mysql,redis
```

The example build cache is `target/native-v1.4.0`; build outputs are ignored
by Git. Set `CARGO_TARGET_DIR` consistently when using a separate cache. These extensions do not change generated registry schemas, protected
Enterprise implementations or license snippets. Run
`python3 community/native/verify-native-scope.py` before committing. This checks
protected bytes against upstream v1.4.0; it is not a license opinion or a
proof of code provenance. Repository [AGENTS.md](../../AGENTS.md) limits this work
to the local fork: no AI-generated upstream issues, PRs, report drafts or pushes
proposing these changes.

## Native configuration and consistency

| Native path | Configuration | Contract and operational boundary |
| --- | --- | --- |
| SQL blob replica reads | `STALWART_COMMUNITY_SQL_REPLICAS_FILE` | Explicit immutable blob reads only; a primary digest/length fence verifies every replica payload. Other reads and all writes remain primary. The primary still reads/hashes the bytes. See [SQL replicas](COMMUNITY_SQL_REPLICAS.md). |
| Filesystem blob and in-memory shards | `STALWART_COMMUNITY_SHARDS_FILE` | Explicit immutable slot ownership, identity guards and bounded operations. New blob layout requires empty roots; migration and online resharding are not automatic. See [shards](COMMUNITY_SHARDS.md). |
| Domain directories and LDAP peer failover | `STALWART_COMMUNITY_DIRECTORIES_FILE` | Explicit domain authorities, no ambiguous/default authority fallback, verified LDAP TLS and transport-only bounded retries. See [directory routing](../native-directories/README.md). |
| Deleted email and deleted-account mail retention | `STALWART_COMMUNITY_RECOVERY_FILE` | Explicit capture scope, dedicated encryption key, bounded retention/capacity, native operator authorization and durable restore claims. See [mail recovery](COMMUNITY_RECOVERY.md); identity/settings and groupware recovery are outside its scope. |
| Management screens | `STALWART_COMMUNITY_MANAGEMENT_FILE` | Native sign-in plus explicit operator/feature grants, bounded scalar editors, durable fixed-unit jobs and independent branding. See [management](COMMUNITY_MANAGEMENT.md). |
| Operations console | `STALWART_COMMUNITY_OPERATIONS_FILE` | Native operator/API-key authorization, fixed source and read-only companion credential, bounded proxying, public static shell and independent branding. See [console](COMMUNITY_OPERATIONS.md). |

Use protected configuration directories and private files owned by the service
identity. Endpoints and credentials come from those files, never from shoppers,
SCIM user attributes or request parameters. Remote TLS verification is mandatory
for the new native remote-store/LDAP paths; explicit loopback plaintext is used
only where the relevant feature permits it. Review each feature's actual startup,
reload, timeout and capacity behavior before enabling it.

A backend returning an error is part of the contract. Do not add an integration
fallback that converts a missing shard, full counter store or failed recovery
capture into a successful mutation. Expired ephemeral data and process restart
are separate from durability: local in-memory shards are not persistent or HA.
Redis durability depends on the Redis deployment; identity markers detect reset
or wrong leaves but do not replace persistence and recovery controls.

## Business isolation and quotas

The deployment assumption is **one actual Stalwart instance per business**, with
separate OS identities/processes, databases, blob roots, recovery keys,
administration credentials and network access policy. For a stronger host
boundary use separate VMs. Distinct URLs or domains alone do not establish that
separation. A shared provisioning companion process can access every binding
loaded into it; prefer one companion/journal per isolated instance.

The native Community account `quotas` map already supplies disk/object limits.
The isolated provisioning companion applies only its administrator-configured
quota keys and verifies the fixed domain ID/name before writes. A real disposable
native rehearsal verified quota enforcement and immediate HTTP denial after
deactivation; see [quota acceptance](NATIVE_QUOTA_ACCEPTANCE.json). Request-supplied
quota or tenant changes are not accepted. This is not shared-instance tenant delegation, a transactional business-wide quota pool or
complete SCIM conformance. Native ACLs, account credentials and normal server
permission checks still apply; external directory routing is not a replacement
for tenant authorization.

## Backups and recovery

Existing Community native backup/restore supports RocksDB/SQLite data stores;
other databases require their native backup procedure. Whole-store recovery
remains distinct from deleted-item recovery. A snapshot of the data store alone
is insufficient when blobs, sharding anchors, encryption keys, recovery capsules
or companion journals live elsewhere.

Quiesce changes for a coordinated recovery point. Back up the native registry and
mail data, every blob shard with its immutable anchors/markers, the corresponding
key material and configuration, and each companion's consistent SQLite journal.
Keep key backups separately protected. Restore first into a disconnected
instance and verify matching identities, authorization, quota state and sample
messages before reconnecting an IdP or mail traffic. Never point a rehearsal at
an existing database or clear a shard marker to repair a partial deployment.
Online rebalancing, automatic replica promotion and live mailbox migration are
not implemented by these extensions.

Recovery retention necessarily holds message content and identifiers; it is not
anonymized. Configure an explicit approved capture scope and expiry. Removing a
retained recovery copy does not erase active mail, a separate backup or a
recipient's copy. Interrupted restores must be reviewed rather than blindly
reset/replayed. Key rotation, retention changes and cross-instance migration
need the feature-specific documented procedure and a restore drill.

## Validation and dependency status

The SQL, sharding and directory runbooks record completed native functional
tests. Fine-grained recovery is limited to 1000 retained messages in this
scan-based local implementation, with explicit one-time initialization; read its
runbook before enabling capture. Full-server acceptance
uses a disposable private SQLite fixture, loopback-only recovery-mode listener,
synthetic accounts and the real native JMAP/API-key paths:

```sh
cargo +1.100.0 build --locked -p store --no-default-features \
  --features sqlite,postgres,mysql,redis --example community_fixture
python3 community/native/validate-community-server.py \
  --server target/debug/stalwart \
  --fixture target/debug/examples/community_fixture \
  --provisioning community/provisioning/target/debug/stalwart-community-provisioning
```

The historical v1.3.2 server passed [quota/provisioning](NATIVE_QUOTA_ACCEPTANCE.json),
[mail recovery](NATIVE_RECOVERY_ACCEPTANCE.json), and
[operations-console/history](NATIVE_OPERATIONS_ACCEPTANCE.json) rehearsals.
Run recovery separately with the same server/fixture arguments:

```sh
PYTHONDONTWRITEBYTECODE=1 python3 community/native/validate-community-recovery.py \
  --server target/debug/stalwart \
  --fixture target/debug/examples/community_fixture
```

Recovery acceptance starts with a recovery-mode listener, then switches its
private instance to normal mode with only loopback HTTP and maintenance/index
tasks enabled. Native recovery mode deliberately does not run account purge
workers. The harness validates one-time initialization, email deletion/capture,
Inbox restoration and metadata, exact receipt replay, restart/erasure, and
normal account destruction followed by identity-bound replacement restoration.
No SMTP/outbound-MTA listener or role is enabled.

Adjust paths for a selected `CARGO_TARGET_DIR`. The companion argument is
optional. The fixture exclusively initializes a new private direct temporary
directory and seeds a disabled native Application, preventing the default WebUI
download. No SMTP delivery, DNS publication or production service is part of this
rehearsal. HTTP is loopback-only and credentials are generated in memory, never
printed. Results must not be described as production load/HA, live IdP, MySQL TLS
or streaming-replication acceptance.

The 2026-12-22 [raw lockfile scan](dependency-audit.json) exits **1** with two
advisories; their affected versions are absent from the selected Community
`sqlite,postgres,mysql,redis` graph. The [feature-specific triage](dependency-audit-triage.json)
also records active unmaintained dependencies (`bincode`, `chrono` through
`rxing`, and `rustls-pemfile`). Yanked-package checks were not run. There are no
blanket advisory ignores, and this is not a clean whole-lockfile audit.

Strict checks of changed components pass as recorded by their runbooks. Broader
Clippy encounters five unchanged `scheduling` large-future diagnostics that were
reproduced with identical locations/sizes on clean upstream `afc56f6ed`; see
[SCHEDULING_CLIPPY_BASELINE.json](SCHEDULING_CLIPPY_BASELINE.json). This is not a
clean whole-workspace Clippy claim. The unchanged services booking-timeout
consumer is also confirmed in [its baseline](SERVICES_CLIPPY_BASELINE.json).
No lint allowances were introduced.
