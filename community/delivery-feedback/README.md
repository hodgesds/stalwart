# Community delivery feedback

This opt-in AGPL companion correlates native authenticated SMTP queue events with
explicit per-recipient SMTP responses and publishes bounded, replay-safe observations
to a configured feedback receiver. It never sends email, resets send markers, issues complaints, or
infers a bounce from an infrastructure failure. The independently authored native
attribution hook accepts the same private startup policy in either build edition;
no upstream Enterprise gate is enabled or changed.

## Event path and authority

1. The server optionally loads `STALWART_COMMUNITY_DELIVERY_FEEDBACK_FILE` at startup.
   Its private JSON binds an exact native numeric submission account, lowercase
   envelope sender, and immutable sender identity agreed with the receiver. The default is disabled;
   an explicit missing, malformed or unsupported policy fails startup closed.
2. After durable queue acceptance, a matching authenticated submission with exactly
   one canonical generated Message-ID adds `id`, `accountId` and `details` to the
   existing `queue.authenticated-message-queued` event. `details` contains only the
   64-hex sender identity. No attribution is added for unbound submissions, duplicate
   or malformed Message-ID headers, unauthenticated mail, or a different sender.
   Attribution failure never prevents ordinary mail delivery.
3. An existing native OTLP/HTTP tracer exports the selected events to this companion's
   authenticated loopback `POST /v1/logs`. Select only authenticated queued events and
   `delivery.delivered`, `delivery.rcpt-to-rejected`, `delivery.rcpt-to-failed`, and
   `delivery.message-rejected`. Include the necessary event level; configure the
   native exporter with `Authorization: Bearer ...` from its dedicated ingest token.
   Keep credentials out of command arguments, terminal output and ordinary logs.
4. The bridge requires an exact configured account/from/identity binding, a generated
   `<account-UUID@domain>` or `<outbox-UUID@domain>` ID, a queue ID, and exactly one
   envelope recipient. Delivery events must carry that recipient and an explicit
   response: 2xx delivered means `accepted_by_remote`; selected 5xx responses mean
   `hard_bounce`; selected 4xx responses mean `temporary_failure`. Recipientless,
   unrelated and infrastructure-only failures are ignored. Remote acceptance does
   not prove inbox placement or that a human read the message.
5. The bridge posts immutable events to a fixed
   `/webhooks/email-feedback/{source_id}` endpoint. The receiving application must authenticate that
   independently scoped source, match an already-started SMTP outbox row and its
   sender identity, and apply its own documented suppression rules. This bridge
   produces no complaint evidence. See [the receiver contract](RECEIVER_PROTOCOL.md).

Native OTLP export is not a transactionally durable mail-outcome event log. Bridge
durability begins only after an authenticated ingestion transaction commits. Exporter
or telemetry drops can therefore leave missing observations; orphan buffering cannot
recover a native event that was never exported. Missing feedback never causes a
bounce guess, complaint, or email resend. Monitor exporter/ingestion gaps separately.

A compromised native exporter/bridge credential can misreport outcomes only within
its receiving source's explicitly permitted sender identities. Correlation is not
an independent proof of delivery. Isolate these service credentials from retailer
accounts and never grant a shared source across untrusted native instances.

## Build and bootstrap

Build from this directory with Rust 1.98.0:

```sh
cargo +1.98.0 build --offline --locked --release
```

The helper links system SQLite using `sqlite-unbundled` and requires SQLite >=3.54.0
before opening its persistent database or sidecars. Upgrade the system SQLite
package/library on deployment hosts; a clean lockfile audit is not claimed.

Create a dedicated Unix user, an existing private state directory and private
configuration/credential directories owned by that user. Directories must not be
writable by group/others; configuration and secrets must be regular, single-link,
service-UID-owned files with no group/other permissions. Symlinks and untrusted
ancestry are rejected. Use 0700 directories, 0600 files and a 0077 umask. The state
root is never silently recreated, including after a missing mount.

Use independent random 32-byte secrets, for example generated locally with
`openssl rand -hex 32`: an ingest bearer token for the native tracer, a different
API bearer token shared only with the corresponding feedback receiver source,
and a third 64-hex recipient-HMAC key. Secrets are referenced by absolute file path;
there are no inline or environment-token settings. Do not reuse SMTP/API login keys.

Copy and edit [config.example.json](deploy/config.example.json) and
[native-binding.example.json](deploy/native-binding.example.json). Replace every
synthetic ID and path. Obtain the immutable identity from the receiving application's trusted sender
registry, and the numeric account ID from the native operator's account registry. Do not substitute the encoded JMAP account ID.

For the first boot only, set `initialize: true` against an empty private state root.
It may contain only the helper lock file. Run `status` to create the schema and
identity manifest, then change `initialize` to `false` durably before normal startup.
An existing store is fenced to the exact source ID, API origin, ordered binding list
and recipient key. Changing any of those requires an explicit cutover/new state
root; it cannot silently dispatch old observations to a different source.

```sh
stalwart-community-delivery-feedback status /etc/stalwart-feedback/config.json
stalwart-community-delivery-feedback serve /etc/stalwart-feedback/config.json
```

The listener accepts loopback addresses only. Use a separately secured TLS gateway
for a remote native exporter, forwarding only this endpoint and preserving the
bearer header; direct remote plaintext ingestion is not supported. The API origin
must use a configured literal IP and validated TLS. An explicitly enabled HTTP
exception is restricted to loopback test/same-host deployments. DNS-name origins,
proxy settings, redirects and automatic HTTP transport retries are rejected/disabled.

The [systemd example](deploy/stalwart-community-delivery-feedback.service) is a
starting point, not an installed unit. Set local users/paths and firewall policy.
SIGTERM/Ctrl-C stop admission gracefully and wait for the bounded current publisher
request. Do not run more than one bridge process against a state root.

## Storage, limits and failure handling

The local SQLite ledger stores queue/message IDs, sender identities, recipient
HMACs and fixed outcome metadata; it stores no recipient plaintext, message body,
subject, MIME headers or native OTLP body. Native telemetry and the in-memory
request necessarily contain envelope addresses. Sender addresses remain in private
configuration. Pseudonymous IDs/HMACs are sensitive linkage data, not anonymization.
Protect the key and use encrypted host/storage backups with access controls.

The SQLite WAL uses `synchronous=FULL`, a single connection, fixed statement
parameters and an OS lock. Batches commit mapping/outcome state atomically before
acknowledgement. State creation fsyncs the file and directory. Restarts keep pending
payloads and stable IDs. The receiver bounds authorization headers, body (4 MiB),
record count (4096), concurrency (8), body read (3 s), and database work (10 s).
SQLite busy wait is 2 s; API connect/whole-request limits are 2/6 s and response
receipts are capped at 2048 bytes. Tokens are checked before reading request bodies.

Configure `max_mappings`, `max_observations`, `max_orphans`, `max_database_mib`,
`retention_hours`, `orphan_seconds` and `max_attempts` for the installation. The
maximum database page count bounds the main file, not temporary WAL peak or total
filesystem consumption. Use a dedicated filesystem quota, monitor space/inodes and
bound upstream exporter queues. There is no HA/shared-filesystem support.

Unmapped responses are buffered for `orphan_seconds` (default 300) with only a
recipient HMAC. A later exact authenticated mapping can resolve them; expired,
mismatched, multi-recipient or missing mappings never guess. Correlations expire
after `retention_hours` (default 48, maximum 168). Set retention at least as long as
the native queue's configured maximum delivery lifetime if complete late feedback
is needed. Beyond that window, observations are deliberately dropped. Cleanup runs
before ingestion/status and in the idle publication worker. Completed/attention
receipts are retained up to another retention interval before removal.

Publication increments a durable attempt counter before HTTP. Only the identical
stored event ID and payload may retry, using bounded backoff; the receiving application must retain
its `(source,event_id,payload_hash)` replay ledger. This is feedback replay, never a
retry of SMTP DATA or an ambiguous original email send. API permission/input errors,
expired observations and exhausted attempts enter `attention`. `status` reports
numeric counts; review with private operator tooling. There is no automatic reset
or force-send command. A restart after a lost API acknowledgement replays the same
immutable event and receives a duplicate receipt.

Take consistent SQLite backups with the process stopped or an established SQLite
backup operation; copying only the main file while WAL is active is insufficient.
Restore state together with its dedicated key and exact binding policy. Token
rotation preserves state identity. Recipient-key/source/binding rotation requires
a planned new-root cutover; late events from an old instance may intentionally be
ignored. Keep old instances independently fenced while draining, then retire them.
A configured source cannot silently adopt another bridge's database.

Actual native SMTP functional evidence is recorded in
[NATIVE_ACCEPTANCE.json](NATIVE_ACCEPTANCE.json) using a corrected debug server and
a genuine release fixture. Application-specific end-to-end acceptance belongs in
the receiving application repository. Bridge tests cover immutable replay after a
lost acknowledgement. These functional checks are separate from optimized
throughput validation.

See [SECURITY_REVIEW.md](SECURITY_REVIEW.md) and [VALIDATION.md](VALIDATION.md) for
local test evidence and deployment limitations.
