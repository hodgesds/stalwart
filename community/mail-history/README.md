# Independent Community delivery history

This companion is being built on `community/mail-operations-20261222`, based on
Stalwart 1.3.2 (`afc56f6ed`). It is a separate Rust service consuming the Community
OTLP/HTTP log exporter. It does not modify Stalwart, enable Enterprise code, or
provide full Enterprise feature parity. New companion code uses AGPL-3.0-only.
See the [remaining feature plan](FEATURE_PLAN.md).

`delivery.delivered` means the receiving SMTP/LMTP server accepted the recipient's
message. It does not prove inbox placement, reading, or delivery of a legally
required notice. `delivery.completed` means Stalwart finished the queue item and
can include failed or expired recipients. Events remain raw observations; the
service does not invent a final delivery verdict.

## Implemented

- Direct uncompressed OTLP/HTTP protobuf logs at `POST /v1/logs`; no collector
  transformation or Enterprise APIs are required.
- Explicit allowlist of queue/delivery events; inherited `queueId` attributes
  connect observations across attempts. Messages without queue context are
  counted as unattributed rather than guessed.
- Durable SQLite history with indexes for source, queue reference, recipient
  reference, cursor and expiry. Complete ingestion batches commit atomically.
  Exact telemetry retries deduplicate; attempt references separate attempt spans.
- Separate random ingest, read and optional acknowledgement credentials for each configured source.
  Source identity always comes from credentials; payload resource/domain fields
  cannot choose it. References are independently scoped to that source.
- Queue, recipient and attempt references use HMAC-SHA256 with a dedicated
  server-held key. No bodies, subjects, SMTP response text, sender addresses,
  hostnames, network addresses, message IDs or credentials from mail telemetry
  enter the history DB. Private configured webhook endpoint URLs are separately
  pinned in the database as operational routing metadata.
- Bounded JSON queries and paged NDJSON exports, plus source-specific ingestion
  counters that expose ignored, expired, duplicate and unattributed events.
- A self-contained, source-authenticated operator dashboard with bounded event
  aggregates and local durable alerts. A separate acknowledgement credential
  authorizes alert writes; read credentials remain read-only. Acknowledgement,
  recovery and mail delivery remain separate.
- Opt-in fixed-destination durable operational webhooks with per-destination
  retries, dead letters and source-read-only inspection. See [notification setup
  and delivery limits](NOTIFICATIONS.md).
- Configurable retention, per-source row budgets, DB page ceiling, bounded
  concurrency and timeouts. A full store responds 503 so the exporter can retry;
  another configured source retains its share of the row budget.

These references are **pseudonymous**, not anonymous. Read credentials can derive
references from known addresses or queue IDs. They are operator credentials, not
customer/retailer login tokens. Do not expose one source's read token to different
retailers: this is source isolation, not Stalwart tenant authorization.

## Build and run

The crate has an independent workspace and lockfile. Stalwart's root workspace,
Enterprise dependencies and build remain untouched. Install Rust, pkg-config,
libclang and development headers for a maintained system SQLite **3.54.0+**; the
service fails startup on older SQLite and does not bundle the old SQLite shipped
with SQLx 0.8.6. Keep the operating system SQLite security updates current.

```sh
cargo test --offline --manifest-path community/mail-history/Cargo.toml
cargo build --offline --locked --release --manifest-path community/mail-history/Cargo.toml
python3 community/mail-history/deploy/create-config.py /private/path/config.json
community/mail-history/target/release/stalwart-community-mail-history /private/path/config.json
```

Offline builds need the locked crates already cached. Edit the generated config
before running: choose an existing private database directory (0700), an absolute
DB path, and source IDs. Configuration/DB files must be private regular files
(0600). The generator never prints keys and refuses to overwrite an existing file.
The example intentionally contains invalid secret placeholders. Never commit a
generated config or put credentials in command arguments, URLs or shell history.

The [optional systemd unit](deploy/stalwart-community-mail-history.service) uses
`DynamicUser`, a private `StateDirectory`, `LoadCredential`, loopback network
access, an empty capability set and a 128 MiB memory ceiling. It expects the
binary at `/usr/local/bin/stalwart-community-mail-history`, a root-owned private
config at `/etc/stalwart-mail-history/config.json`, and the example DB path.
Installation and service activation are explicit operator steps. Nothing in this
branch installs, starts or connects to a real mail server.

## Connect Community Stalwart

In Stalwart 1.3.2's tracer configuration, create a dedicated `OtelHttp` tracer:

| Registry field | Setting |
| --- | --- |
| `url` | `http://127.0.0.1:4319` for the same host |
| `httpAuth` | Bearer auth using this source's **ingest** token via Stalwart secret storage |
| `enableLogExporter` | `true` |
| `enableSpanExporter` | `false` (this service does not accept `/v1/traces`) |
| `eventsPolicy` | `Include` |
| `events` | Queue/delivery names below, including `delivery.attempt-start` |
| `level` | Include the configured levels of all selected events |
| `lossy` | `false` |
| `throttle` | Start at 1 second; tune to keep batches within the limits below |
| `allowInvalidCerts` | `false` |

These are the current registry field names, not a legacy TOML configuration block.
Use the supported Stalwart configuration UI/API for your installed version. The
exporter appends `/v1/logs` to the base URL. Configure each independent queue-ID
namespace with its own source credentials; choose a stable source ID across
restarts. Queue IDs reused by a newly initialized mail store need a new source ID.

Allowed event names:

```text
queue.message-queued             queue.authenticated-message-queued
queue.report-queued              queue.dsn-queued
queue.autogenerated-queued       queue.rescheduled
queue.rate-limit-exceeded        queue.concurrency-limit-exceeded
queue.quota-exceeded
delivery.attempt-start           delivery.attempt-end
delivery.completed               delivery.failed
delivery.delivered               delivery.rcpt-to-rejected
delivery.rcpt-to-failed           delivery.message-rejected
delivery.connect-error           delivery.dsn-success
delivery.dsn-temp-fail            delivery.dsn-perm-fail
```

`delivery.attempt-start` provides the context that Stalwart can inherit into its
other delivery records. Verify unattributed counters and a synthetic test message
in staging before relying on history. Events already filtered or lost by the
exporter cannot be reconstructed. Stalwart's exporter queue is bounded in memory;
this service's successful response confirms DB commit, but an exporter crash,
overflow or permanent rejection can still leave gaps. It is not a durable mail
receipt channel or a complete delivery record.

The listener is restricted to loopback. For another host, use a local TLS reverse
proxy with client authentication/network controls and forward to loopback; keep
the source bearer token too. Do not log headers, request bodies or query values.
Source logs can contain sensitive data in transit even though this collector
discards them. Configure the narrow event allowlist at Stalwart as well.

## API

The static dashboard at `/`, `/dashboard.js`, `/dashboard.css` and `GET /healthz`
are public templates with no source data. Every history endpoint requires
`Authorization: Bearer <token>`.
There is no cookie auth or CORS. Responses carry `Cache-Control: no-store`.

| Method/path | Credential | Behavior |
| --- | --- | --- |
| `POST /v1/logs` | Source ingest | OTLP `application/x-protobuf`; empty protobuf response after commit |
| `POST /v1/history/references` | Source read | Derive source-scoped references from `queue_id` (decimal string) and/or `recipient` |
| `POST /v1/history/query` | Source read | JSON events and `next_after_id` |
| `POST /v1/history/export` | Source read | NDJSON page; `x-next-after-id` when another page exists |
| `GET /v1/history/status` | Source read | Scope-specific cumulative counters and row budget; `complete_delivery_record: false` |
| `POST /v1/history/dashboard` | Source read | Bounded aggregates, status, active alerts and recent resolved history |
| `POST /v1/history/alerts/query` | Source read | Four active conditions plus paged resolved history |
| `GET /v1/history/alerts/{id}` | Source read | Owned alert and bounded lifecycle events |
| `GET /v1/history/notifications/status` | Source read | Source-only delivery counts; no URLs or secrets |
| `POST /v1/history/notifications/query` | Source read | Bounded forward inspection of outbox state; no sends/redrive |
| `POST /v1/operations/observations` | Source operations | Bounded configured-check report; separate credential |
| `GET /v1/operations/status` | Source read | Source-only current observations |
| `POST /v1/history/alerts/ack` | Source acknowledgement | Idempotent, revision-checked acknowledgement of an owned active episode |

Query/export body:

```json
{"queue_ref":"64 hex characters from a reference response","after_id":0,"limit":100}
```

All fields are optional: `queue_ref`, `recipient_ref`, `after_id`, `from`, `until`,
`limit`. Time filters are Unix **seconds**; `until` is exclusive. Returned
`happened_at_unix_nanos` preserves event time, while `observed_at_unix` records DB
receipt time. Pages use increasing ingestion IDs so late arrivals remain visible;
sort a collected queue's events by event time for a chronology. Resume with the
returned cursor and identical filters. Pagination is not a frozen snapshot and
retention can remove records between requests. Recipient matching trims and
ASCII-lowercases an exact string; it does not resolve aliases, plus addressing,
Unicode variants, or prove identity. Recipient arrays are not retained.

## Operator dashboard and local alerts

Open the service's `/` page and enter the source's read token, and optionally its
separate acknowledgement token. Both stay in page memory: no local/session
storage, cookies, URL credentials or third-party assets. Both inputs clear
immediately after opening. Clear access, reload or page exit removes both
credentials and rendered private data. Acknowledgement controls stay disabled
without the separate credential; the browser sends it only to the acknowledgement
endpoint and sends read credentials only to read endpoints. Requests omit ambient credentials and
reject redirects. Late responses cannot restore cleared content or replace a new
source session. An invalid acknowledgement credential disables further writes
while keeping read access available. Values are rendered as text under a restrictive same-origin CSP.
Use TLS at the reverse proxy when the operator browser is on another machine.

The dashboard offers 15-minute, 1-hour and 24-hour observation windows. API body
`{"window_minutes":60}` accepts 1–1440 minutes. Aggregation reads at most **5001
indexed rows**, returns counts for the latest **5000** retained observations and
marks truncated windows. These windows use collector receipt time; delayed batches
can raise an alert after the original events happened. Counts are observations, not unique messages or success
rates: one queue can emit multiple failure/rejection/DSN events, and missing
telemetry cannot be reconstructed. Failure observations include `delivery.failed`,
`delivery.dsn-perm-fail`, `delivery.rcpt-to-rejected` and
`delivery.message-rejected`, including temporary rejections where applicable.
Server-acceptance observations count `delivery.delivered`; these are not inbox
delivery guarantees. Received/unattributed ingestion counts use minute-rounded
window buckets. Every aggregate and alert list is scoped to the authenticated
source; there are no public/global cross-source statistics.

Local alert evaluation is **disabled by default**. In `alerts`, set `enabled` to
`true` to let the once-per-minute maintenance worker evaluate:

| Condition | Default and meaning |
| --- | --- |
| `unattributed_records` | At least 1 recognized queue/delivery record without queue context in the 15-minute window |
| `failure_observations` | At least 10 failure/rejection observations in the 15-minute window; not a failed-message rate |
| `capacity_pressure` | At least 90% of this source's row budget; critical at 100% |
| `ingestion_gap` | Disabled unless `ingest_gap_seconds` is configured; armed only after the first successful batch |

An idle mail source naturally has no telemetry, so configure ingestion gaps only
when a known heartbeat or continuous activity makes that signal useful. Empty or
unrelated successful batches refresh the last-batch clock. A batch clock does not
prove delivery or completeness. Outbound webhooks require separate opt-in private configuration; see
[durability and limits](NOTIFICATIONS.md). No automatic mail retries, recipient
actions or destructive recovery steps are performed.

Set `window_minutes` (1–1440), `unattributed_threshold` (1–1000000),
`failure_threshold` (1–5000), `capacity_percent` (1–100), optional
`ingest_gap_seconds` (60–604800), `resolved_retention_days` (1–365), and
`max_history_per_source` (4–10000). The example includes all defaults. Configuration
is read at startup; evaluation uses the current configured policy. Disabling
evaluation preserves existing alert state without claiming recovery.

Each condition has at most one active alert per source. Repeated evaluation
updates its observation without creating another episode. A condition clears
only when available evidence shows its threshold is no longer met under current
policy. A truncated sample below a failure threshold is insufficient evidence to
resolve an existing failure alert. Recovery then recurrence creates a fresh
episode with a new ID and no acknowledgement. Capacity severity is monotonic
within an episode: escalation to critical clears an earlier acknowledgement and
requires fresh operator attention, then remains critical until recovery.

Acknowledgement body:

```json
{"alert_id":1,"expected_revision":1,"request_id":"32_random_hex_characters"}
```

Use 16 random bytes encoded as 32 hex characters for `request_id`, and retain the
same body for uncertain network retries. Exact retries return their original
receipt and the **current** alert; a later escalation may still need a fresh
acknowledgement. Stale/new conflicting operations return 409; another source's
ID returns 404. Acknowledgement records use of the source acknowledgement credential, not the
identity of an individual staff member. It does not resolve an alert or assert
that a legal notice was delivered. Lifecycle history records opening,
acknowledgement, escalation and resolution. Configure the optional per-source
`acknowledgement_token` as 64 independently random hex characters, distinct from
every ingest/read/operations token, outbound destination credential and the HMAC key. The generator creates a separate value.
Omitting it or setting it to `null` keeps acknowledgements unavailable, so old
configurations remain compatible and existing read tokens gain no write access.
Read and ingest tokens are always rejected for acknowledgements. An
acknowledgement token cannot use read or ingest endpoints; it can acknowledge
only alerts belonging to its configured source. Restrict it to trusted operators.

Alert queries accept `{"before_id":123,"limit":50}` with limits 1–100; open alerts
remain visible independently of resolved-history pagination. Detail history has
at most five lifecycle events. Resolved alerts and their receipts/events expire
after the configured retention period, or earlier when the per-source history
cap needs space; active alerts are preserved. Episode counters survive history
expiry. A retry whose entire alert expired returns 404. The worker removes at
most 1000 expired resolved alerts globally per pass, including retired sources; config reductions can
also evict old resolved entries to enforce the history cap. One-minute ingestion
buckets retain at most the 24-hour query window, with bounded cleanup.

Schema version **3** upgrades version-1/2 databases transactionally while retaining
existing history, counters and references. Ingestion windows are collected from
the upgrade onward; prior cumulative attribution counts cannot be backfilled
into past windows. Alert persistence can fail if the disk is already full or the
worker is down: monitor host disk, process health and exporter failures through a
separate operations channel too. This is not a complete monitoring platform.

## Limits, maintenance and trust boundaries

Defaults: 30 days, 1 million rows, a 512 MiB DB page ceiling. Configure 1–365
retention days, 100–100 million total rows, 16–65536 MiB DB ceiling and 1–64
sources. Each source receives `max_rows / source_count` rows. Changing the source
count changes that budget. The SQLite file/WAL and backups remain sensitive
operational data; filesystem owners can bypass application authorization.

Requests are limited to 4 MiB, 4096 log records, 256 fields per record, 8 active
requests and 10 seconds. Protobuf nesting is fixed; bodies/resource values and
complex sensitive attributes stay opaque. Compression is rejected rather than
decompressed. Malformed or future-dated recognized events reject the entire
batch; unrelated event types are ignored. Old recognized events outside the
retention window are skipped and counted. Keep exporter batches under both
limits: 400/413/415 errors are permanent exporter rejections. There is no
unbounded ingestion queue or request-body/error logging.

Query pages hold 1–500 events and span at most the retention interval plus ten
minutes; exports are capped at 512 KiB. Expired observations are immediately
hidden from queries. A worker deletes at most 4096 expired rows per minute;
overlarge backlogs may require multiple passes and can delay capacity recovery.
Disk pages are reused, not automatically shrunk or securely erased. WAL, filesystem
snapshots and backups need their own retention/access policy. Disk ceilings apply
to the main SQLite file; allow extra space for a bounded active WAL and backups.

Keys/tokens load on startup; restart for rotation. Keep the dedicated HMAC key
stable for the retention interval. Rotating it changes newly derived references
and retry identities; plan a clean store/source cutover rather than silently
mixing key generations. The service has no Stalwart administrator credential,
mail-send permission, mailbox write permission or Enterprise license access.

## Validation

Synthetic tests cover wire parsing, sensitive-field omission, source/auth
boundaries, idempotent and concurrent retries, exact-capacity rollback, unrelated
record schemas, gap counters, bounded pagination/export, expiry and private
on-disk restart, dashboard/auth boundaries, alert lifecycle/deduplication,
critical escalation, bounded aggregation and history expiry. Chromium fixtures
exercise safe rendering, memory-only credentials, retries and late-response
guards. An exporter-shaped wire fixture includes native resource/scope metadata,
recipient arrays, inherited queue IDs, span context, severity and observation
timestamps, checked against Community telemetry source. See
[VALIDATION.md](VALIDATION.md). A live Stalwart send/receive
integration, throughput soak, backup/restore drill and production rollout remain
operator work. These tests send no email and contact no external services.

## Backup, certificate, service and disk observations

Operational collection is independently opt-in per source. Pair a distinct
64-hex `operations_token` with a startup policy, for example:

```json
{"operations_token":"64_independently_random_hex_characters",
 "operations":{"expected_checks":[{"id":"backup","kind":"backup"}],
               "stale_after_seconds":300}}
```

The default is `operations_token: null` and no expected checks. Configure both
or neither. The token only submits observations; it cannot read history, ingest
mail telemetry, acknowledge alerts or select notification endpoints. One
trusted reporter must aggregate each source's configured checks. A compromised
reporter can falsify that source's observations, so protect its token and use
independent external monitoring for the collector itself.

POST `/v1/operations/observations` with the operations Bearer credential and
`Content-Type: application/json`:

```json
{"version":1,"observed_at":1798000000,"sequence":1,
 "checks":[{"id":"backup","kind":"backup","status":"ok",
            "code":"backup_complete","value":42,"threshold":100}]}
```

Reports are at most 32 KiB and contain at most 64 configured checks. ID/kind/code
values are lowercase ASCII identifiers using alphanumeric characters and `._-`,
starting with a letter or digit; limits are 64/32/64 characters. Status is `ok`,
`warning`, `critical` or `unknown`; numeric fields are optional signed 64-bit
integers. Unknown fields, source selectors, free-form details, duplicate or
unconfigured IDs and kind mismatches are rejected. Observed time must be within
300 seconds past/60 seconds future. Sequence is 1–i64::MAX and must strictly
increase durably; replay returns 409 and does not refresh freshness.

Freshness uses collector receipt time, not a reporter-selected timestamp.
`stale_after_seconds` is 60–86400; first-report grace and receipt times survive
restart. Omitted expected checks become explicit unknown/missing observations.
Missing, stale or clock-uncertain evidence opens a warning; an existing critical
episode remains critical until healthy `ok` resolves it. These are operational
observations, not proof that a backup can restore, a certificate is accepted by
all clients, or mail has been delivered. Healthy recovery and recurrence create
separate episodes. The shared alert/outbox transaction makes repeated unchanged
reports quiet; outbound delivery still requires its own private opt-in config.

`GET /v1/operations/status` uses only the source read credential. No endpoint
returns another source's checks. Check IDs/kinds remain durably bound after
removal/re-add; retiring a check/source resolves its active operational alerts
explicitly. At most **64 retained source namespaces ×64 lifetime check IDs per
source** are supported in one database, with at most 4096 current check rows.
Retired bindings/replay tombstones remain. A 65th retained namespace/check ID
requires reviewed state migration; removing config does not reset this bound or
permit semantic ID reuse. The configured policy stays at most 64 current checks
per source and the whole private startup config remains at most 64 KiB.

Private local file requirements and restart behavior are documented in [PRIVATE_FILES.md](PRIVATE_FILES.md).
