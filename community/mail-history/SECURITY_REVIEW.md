# Local defensive review — 2026-12-23

Scope: `community/mail-history/` operational observations and outbound webhook
increment. This is a source review, dependency audit and synthetic local functional
validation, not an independent external security assessment or a production scan.
No upstream report, exploit reproduction, real mail or external receiver was used.

Reviewed and checked:

- Read, ingest, acknowledgement, operations and outbound destination credentials
  are distinct. Duplicate Authorization headers are rejected. Operations reports
  cannot select a source; read credentials cannot submit reports, acknowledge or
  trigger sends. Source-bound reads do not return another source's state.
- Report bodies/check counts/identifiers/clock skew/sequence and query pages are
  bounded. Durable replay and immutable source/check-kind tombstones survive
  restart and retirement. All runtime SQL values use bound parameters, with
  indexes for source cursors, queue state and bounded retention.
- Egress is private-config-only: literal IP allowlist, verified HTTPS, no URL
  credentials/query/fragment, no redirects or environment proxies. Link-local,
  mapped link-local, multicast and unspecified addresses are rejected. Plaintext
  requires the explicit loopback test flag. A real-binary fixture confirms proxy
  suppression and rejection of a self-signed IP-SAN TLS receiver.
- Private startup and destination-token reads are bounded and validate the opened
  regular inode/permissions. Tokens are never returned by APIs or put in URLs.
  Logs and durable outcomes use static codes, without HTTP bodies/headers/errors.
  Notifications omit free-form details, recipients, messages and queue references.
- Lifecycle and outbox writes commit atomically. Durable claims count interrupted
  attempts, retain stable IDs, time out, retry within bounds and become explicit
  dead letters. Claims begin after acquiring the SQLite writer. Each destination
  has an independent task/queue; pending capacity records a new-event dead letter
  without evicting old pending events or blocking peers/acknowledgements.
- Receiver deduplication and revision-aware ordering are required. Ambiguous
  network/crash outcomes can duplicate a previously accepted request. Terminal
  retention is bounded and cumulative failure counters survive pruning. An opaque
  per-event suffix avoids intentional event-ID reuse after snapshot rollback;
  it does not preserve alert ordering after rollback. It is an identifier, not
  an authentication or cryptographic primitive.
- Both existing dashboard viewport fixtures still pass: safe text rendering,
  memory-only credentials, separate acknowledgement role and stale-response
  guards. No new browser credential or outbound configuration UI was added.

## Dependency audit

`cargo audit --file community/mail-history/Cargo.lock --json` refreshed RustSec
on 2026-12-23. Database commit:
`6c06395c4661f1b5e775137d274fe4a5b7bab578` (updated
`2026-12-23T11:09:34+01:00`). Raw output is
[`dependency-audit.json`](dependency-audit.json); raw exit status is **1**.

One existing finding remains: **RUSTSEC-2026-0459**, `libsqlite3-sys 0.30.1`'s
bundled SQLite version. No new HTTP/TLS findings or informational warnings were
reported. No ignores or advisory suppressions were added. This companion enables
SQLx `sqlite-unbundled`; `cargo tree -e features -i libsqlite3-sys` confirms that
feature and no bundled SQLite feature. `ldd` confirms the built binary links
`/usr/lib/libsqlite3.so.0`, installed version **3.54.0**. Startup verifies SQLite
3.54.0+ with an in-memory probe before touching the configured database/WAL, and
again at initialization. The package-level audit cannot establish that runtime
qualification by itself; keep the maintained system SQLite updated.

`reqwest 0.13.5` uses its maintained rustls integration with default features
disabled. The standalone lockfile retains baseline compatible dependencies;
Stalwart's native lockfile and Enterprise/license gates were not changed.

## Remaining limits

Private host/config/database owners remain trusted. An operations credential can
falsify its own source's observations, and an ingest credential can influence its
own mail observations. The SQLite file, CPU and disk are shared resources;
application scoping is not physical tenant isolation or tamper-resistant auditing.
Monitor process, disk and notification failures through an independent channel.

A point-in-time database restore also rolls back alert IDs, episodes and revisions;
unique event IDs alone cannot prevent receivers from treating new alerts as older
state. Keep notification workers stopped until an operator explicitly reconciles
the restored alert/outbox state with receiver state and resets or reseeds receiver
ordering state as needed. Deduplication history also needs deliberate handling to
avoid repeating accepted actions. Alternatively, establish a coordinated fresh
source namespace under separate configuration/deployment and a new receiver
ordering namespace. Old pending payloads and immutable destination bindings remain
attached to their original source; merely renaming a source does not migrate them
or make them safe. No automated restore reconciliation or generation/epoch
protocol is implemented, and no restore-ordering drill is claimed. See the
[receiver contract](NOTIFICATIONS.md#receiver-contract-and-durability).

Delivery is opt-in, startup-configured and bounded. Dead letters do not mean
delivery. Disabled/removed destinations do not send; enabling later does not
retroactively enqueue old lifecycle events. No automatic redrive, receiver action
guarantee, exactly-once semantics, HA coordination claim, certificate issuance,
backup restoration guarantee, load benchmark or production rollout is included.
Only local synthetic HTTP/TLS receivers were used; successful remote production
TLS delivery and a live native exporter integration remain unproven.
