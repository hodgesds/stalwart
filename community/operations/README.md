# Community operations helper

Independent AGPL Rust binary for the local Community deployment. It coordinates
encrypted backups, verified restores, certificate metadata, explicit native ACME
task scheduling, TCP acceptance and local disk/inode checks. Operational reports
go to the source-bound mail-history collector; its durable notification outbox
delivers lifecycle events to privately configured receivers.

This tool is Linux-specific (`systemd`, `/proc`, descriptor-relative file access,
process groups and `renameat2`). Nothing is installed, enabled, stopped, sent or
renewed by building it. No Enterprise gates, generated schemas or protected
snippets are changed.

## Build and configuration

```sh
cargo +1.98.0 build --locked --release
target/release/stalwart-community-operations plan --config /etc/stalwart-operations/backup.json
```

Start from [deploy/config.example.json](deploy/config.example.json). Config and
credential files must be regular, owned by the helper's effective UID and private
(0600 or stricter). State, staging and local repository roots must already exist,
be owned by that UID and be private (0700 or stricter). Use absolute canonical
paths without symlink components. Ancestors and executable files must be owned by
root or the helper UID, without group/other write; a root-owned sticky `/tmp` is
accepted for disposable fixtures. Tools must not be set-ID or writable by others.

The config has no embedded credentials. Native API keys, collector tokens,
repository password and optional S3 credentials have separate private files.
The example source UID `1001` is illustrative: replace each source's
`trusted_owner_uid` with its actual service UID.
Use a dedicated OS identity per instance, not one helper shared across mutually
untrusted businesses. Give it read access only to the declared source paths and
service-control authorization only for the declared units. Do not grant generic
passwordless `sudo`/`systemctl` access. Repository credentials and encryption
passwords must be independent per business; generate them from at least 32 random
bytes using an established secret manager. Repository tags are not authorization
boundaries. Keep a recovery copy of the repository password outside this server.

## Commands

Every command takes `--config ABSOLUTE_PATH`; options are strict and duplicates
are rejected. Each invocation holds an OS lock in its private state directory.
Output/errors are bounded structured JSON with static error codes; child stderr,
HTTP bodies, credentials and raw operating-system errors are not logged.

| Command | Behavior |
|---|---|
| `plan` | Validate policy and print fixed expected check IDs/kinds, without contacting services. |
| `backup-init` | Explicitly initialize the configured encrypted restic repository. |
| `backup` | Quiesce known writers, capture local stores, resume writers, verify and upload. |
| `backup-check` | Run full primary `check --read-data`, then check a configured secondary; record results. |
| `secondary-init` / `secondary-copy --snapshot FULL_ID` | Initialize or explicitly copy/verify a separate encrypted repository. |
| `secondary-check` / `secondary-restore --snapshot FULL_ID --target NEW_PATH` | Independently check or restore the secondary, including when primary credentials are lost. |
| `secondary-discard` | Explicitly discard only the owned local encrypted retry relay. |
| `resume-services` | Restart only originally active units retained in the durable journal. |
| `discard-capture` | Explicitly discard this journal's private capture after services resume. |
| `restore --snapshot FULL_ID --target NEW_PATH` | Restore and verify into a new staging destination; never replace live data. |
| `monitor` | Collect checks; optionally publish one durable-sequenced operational report. |
| `certificates` | Read bounded native certificate metadata inventory. |
| `renew-certificate --domain ID` | Explicitly schedule an allowed automatic domain's native ACME renewal task. |
| `sequence-floor --value N` | Raise, never lower, the local report sequence after reviewed recovery. |

`resume-services` validates only the recovery identity/unit policy and journal;
it works when repository, native or publisher credentials are unavailable.
Monitoring does not read repository secrets or require lost backup sources to
exist. Use separate command configs with the same instance/state/backup policy
and omit unused credentials, especially the renewal key from monitor configs.

## Backup coverage and consistency

Requires an independently installed, trusted **restic 0.20.0 or later**. It uses
restic's existing encrypted format; there is no new encryption implementation.
Repositories can be private local directories (including a separately managed
offsite mount), explicitly configured HTTPS S3 destinations with static private
credential files, or a restricted OAuth Drive backend through rclone. See
[DESTINATIONS.md](DESTINATIONS.md) for primary S3-compatible/secondary Drive examples,
independent credential scope, copy/retry and recovery commands. Ambient credentials, proxies, loaders, server config and shell
commands are not inherited. TLS verification remains enabled. No repository
pruning, forgetting, forced unlocking or automatic initialization is provided.
Use separate retention administration and storage immutability/offsite copies.

The initial coordinator supports **local SQLite files, quiesced RocksDB/tree
directories, and regular files**. Remote PostgreSQL/MySQL/FoundationDB databases
and external blob buckets need their own coordinated native backup procedures;
do not represent them as a local tree. Stalwart already has online native
SQLite/RocksDB backups; this helper's offline capture also coordinates the added
recovery store, keys and companion journals. Native online backup delegation is
not implemented here.

Inventory all configured stores, filesystem blobs, recovery data/key,
history/provisioning journals, identity keys, `config.json`, system configuration
and environment files. Declare every writer, including cleanup/replica workers.
Source ancestry is descriptor-pinned and source nodes must not be group/other
writable. Owners must be root, the helper UID or the source's explicitly configured
`trusted_owner_uid` (set the actual service UID for stores owned by another service).
Every such identity and all source writers remain trusted and must be quiesced.
Roles require registry/mail data/blobs/configuration, and recovery data/key must
be paired. These checks cannot discover an omitted store, key or writer. A remote
directory/identity provider remains a separate backup responsibility.

Before stopping anything the helper checks repository access, executable trust,
source roots and loaded service properties (`KillMode=control-group`,
`SendSIGKILL=yes`). It records the original active units durably before stopping
them and requires all configured writers inactive. It copies into a private local
capture, resumes originally active units, then uploads. It never hardlinks source
data into a capture. SQLite uses a bound-parameter `VACUUM INTO`, including
committed WAL, after probing the dynamically linked engine in memory for SQLite
3.54.0+. Do not discard SQLite WAL files or copy only a live main database.

Nodes, depth and aggregate data size are bounded; symlinks/special entries are
rejected. Empty directories are preserved. A manifest binds component IDs/kinds/
roles, each file's size and SHA-256 checksum. The report sequence is included in
`data/operations-state/`; repository secrets and the active service journal are
excluded. Local captures contain plaintext and need a private encrypted staging
volume with capacity/quota limits. Snapshot/restore disk needs include temporary
SQLite copies, metadata, caches and filesystem overhead beyond `max_bytes`.

`timeout_seconds` bounds each restic invocation; unit calls have separate bounded
timeouts. Synchronous copy I/O and SQLite statements do not have an internal
wall-clock deadline. Use an outer systemd/process deadline with the durable
`ExecStopPost` recovery path; filesystem I/O stalls require host intervention.

On capture/upload/restart interruption, inspect `backup-state.json`; alerts remain
critical even if a prior backup was recent. First run `resume-services`, review
the retained capture and then explicitly `discard-capture` before retrying.
Never delete a journal merely to clear an error. The example backup unit has
`ExecStopPost` recovery; arrange independent monitoring for host failure or a full
state disk, where the helper cannot repair or report its own failure.

## Restore procedure

Select a full immutable 64-character snapshot ID, not `latest`. A snapshot must
match this instance's host/tags and component contract. The helper checks its
restoration size/count before extracting into a private temporary directory under
the target parent. Restic verifies restored content; the helper independently
checks the manifest, component contract, links, file set, checksums and bounds.
Linux `RENAME_NOREPLACE` exposes the **new** destination only after verification.
Failed private `.operations-restore-*` directories remain for operator review.
No automatic promotion over live databases, service start or key replacement
occurs. The repository must be trusted; this is not an untrusted archive sandbox.

Restore first to an isolated host with outbound mail and native workers disabled.
Review ownership and settings, promote the individual components while all their
writers are stopped, and validate sign-in, messages/attachments, recovery access,
configuration and a rebuilt search index before cutover. Keep the old stores.

Keep notification workers stopped during point-in-time history restoration.
Unique notification event IDs do **not** prevent old alert IDs/episodes/revisions
from being reused after rollback. Reconcile/reset/reseed receiver alert ordering
and pending deliveries before resuming, or establish a coordinated fresh source
namespace while isolating the old source-bound pending rows. Merely renaming a
source does not migrate its outbox. See the [delivery contract](../mail-history/NOTIFICATIONS.md).
If a collector retains a newer sequence, use `sequence-floor --value N` at least
its last accepted value before the next report. Never silently reset replay state.

## Monitoring and scheduling

`plan` returns the exact `expected_checks` for mail-history's source policy.
Configure a separate source-bound `operations_token`, not its ingest/read/ack
token. `monitor` persists a monotonic sequence **before** a network attempt,
accepts only a matching bounded acknowledgement and never retries an old report.
Failed or lost acknowledgements consume a sequence; the next run advances it.
The collector independently enforces receipt-based freshness and durable replay
protection. A reporter credential can assert its own health; checks are not
independent attestations.

Publisher/native endpoints use literal allowlisted IPs, verified HTTPS, no
redirects or environment proxies. Configure a valid IP-SAN certificate and OS
trust store. Plain HTTP is allowed only through explicit loopback opt-in for
local fixtures. Reports contain fixed IDs/kinds/status codes/numeric values,
without file paths, SANs, addresses or raw error details.

The [systemd templates](deploy/) are examples, not an installer. Review ownership,
paths, narrowly scoped service authorization, writable directories, network
destinations and schedule before installing. Long captures hold the state lock;
monitor invocations can fail during maintenance and the collector may alert stale.
Use an independent host/uptime monitor and preferably a collector on another host.

See [certificate/health limits](CERTIFICATES_HEALTH.md), including native
object/task-wide credential permissions and the requirement to keep native
`includeSecrets=false`. Inventory is not served-TLS validation, and successful
renewal scheduling is not proof of issuance. Live ACME issuance, production S3
delivery, remote database capture, failover and production cutover remain outside
the local acceptance evidence.
