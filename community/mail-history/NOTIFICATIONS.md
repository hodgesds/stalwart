# Durable operational webhooks

Outbound delivery is **disabled by default**. It requires private startup
configuration; API credentials cannot select destinations, request a test send,
redrive a dead letter or change retry policies. Mail observations and configured
backup/certificate/service/disk observations share the existing alert lifecycle.
Opening, escalation, acknowledgement and resolution enqueue notifications;
repeated observations within an unchanged episode do not.

Example configuration fragment (documentation addresses are placeholders):

```json
{
  "notifications": {
    "enabled": true,
    "destinations": [{
      "id": "operations-webhook-v1",
      "source": "mail-node-1",
      "url": "https://192.0.2.10:443/stalwart-alerts",
      "allowed_ips": ["192.0.2.10"],
      "token_file": "/private/path/operations-webhook.token",
      "timeout_seconds": 10,
      "max_attempts": 8,
      "initial_backoff_seconds": 5,
      "max_backoff_seconds": 3600,
      "max_age_seconds": 86400,
      "max_pending": 1000,
      "max_terminal": 1000,
      "terminal_retention_days": 30,
      "allow_loopback_http_for_tests": false
    }]
  }
}
```

Create the separate destination credential with
`python3 deploy/create-notification-token.py /private/path/operations-webhook.token`.
The file contains 64 random hexadecimal characters, optionally followed by one
newline. It must be an absolute, private regular file (0600 or stricter). The
loader bounds reads and rechecks the opened inode and permissions. All destination
credentials must differ from each other, the HMAC key, and every source ingest,
read, acknowledgement and operations credential. This credential authenticates
only the outbound request; it grants no companion API access. Configure the same
value privately at the receiver. Never place it in a URL, command argument, log,
browser or repository.

URLs require HTTPS with normal certificate-chain and IP-SAN verification, a
literal IP that appears in `allowed_ips`, and no username, password, query or
fragment. DNS destinations, redirects, environment proxies, multicast,
unspecified and link-local addresses are rejected. There is no invalid-certificate
option. Plain HTTP requires both a loopback IP and the explicit test-only flag.
TLS private CAs/custom trust roots are not configured by this service; deploy a
receiver with a certificate trusted by the client's maintained default roots.
The configured receiver is a trusted disclosure destination for the limited
operational payload. One destination has exactly one source binding.

The optional systemd unit permits only localhost traffic by default. Before
enabling a remote destination, an operator must add its literal IP using a
systemd `IPAddressAllow=` drop-in and provide the token through `LoadCredential`
or an equivalent private file readable by the service. For example, an additional
`LoadCredential=operations-webhook.token:/etc/stalwart-mail-history/webhook.token`
can be referenced in JSON as
`/run/credentials/stalwart-community-mail-history.service/operations-webhook.token`.
Configuration is startup-only; no service activation or firewall changes are
performed automatically.

## Receiver contract and durability

Events can arrive out of order when an older event is waiting for a retry.
Receivers should compare source/alert/episode/revision before changing current
state, in addition to deduplicating IDs. A late opening must not replace a newer
acknowledgement or resolution.

Requests use POST with `Content-Type: application/json`, a separate Bearer
credential, and `Idempotency-Key` equal to `event_id`. Example body:

```json
{
  "version": 1,
  "event_id": "instance:opaque-event-suffix:durable-event-number",
  "source": "mail-node-1",
  "event": "opened",
  "occurred_at": 1798000000,
  "alert": {
    "id": 1,
    "condition": "ops.backup",
    "episode": 1,
    "status": "open",
    "severity": "critical",
    "revision": 1,
    "opened_at": 1798000000,
    "acknowledged_at": null,
    "resolved_at": null
  }
}
```

No message bodies, recipients, addresses, queue references, raw error text,
free-form alert details or credential values enter this payload. Source/check
identifiers are operational metadata; choose identifiers without personal data.
The private database also pins the configured destination URL as operational
routing metadata; it is not returned by read APIs.
The payload is at most 4096 bytes and is saved with the lifecycle event in the
same SQLite transaction. An outbox insertion failure rolls back that lifecycle
change. History pruning cannot delete queued notifications.

The persistent instance identity, an independently generated opaque event suffix,
and event number identify a lifecycle event. Its saved payload and ID remain
unchanged across destinations, attempts and restart. The suffix avoids deliberate
ID reuse for newly created events after an older backup is restored; replayed
in-backup outbox events retain their old IDs. **Receivers must durably deduplicate
`event_id` before performing an action**, including across restore/restart, and
return 2xx after recording acceptance. If receiver retention expires before an
old backup is restored, duplicates can still be acted on.

**A unique event ID does not preserve alert ordering after a point-in-time
restore.** Restoring the database also rolls back alert IDs, episode counters and
revisions. A receiver that has already accepted a later revision could ignore a
new alert from the restored database even though its event ID is different.
Keep notification workers stopped during restore and until an operator explicitly
reconciles the restored alert/outbox state with receiver state, including resetting
or reseeding receiver ordering state as needed. Reconcile event-ID deduplication
records too; clearing them blindly can repeat previously accepted actions.

An alternative is a coordinated fresh source namespace under separate
configuration/deployment, with an explicitly new receiver ordering namespace and
appropriate new destination bindings. Existing pending rows retain their original
source, payload and immutable destination binding. Merely renaming a source does
not migrate or make those rows safe; keep the old worker/outbox isolated until
its handling has been reconciled. This increment does not automate restore
reconciliation or provide a restore generation/epoch protocol.

This is an **at-least-once retry protocol with configured limits**, not exactly-once
delivery or a delivery guarantee. A worker durably claims each attempt and its
expiry before making a network request outside the transaction. A process crash,
timeout or lost response can occur after the receiver accepted a request. On
restart an unfinished claim becomes eligible only after its lease expires and
consumes another attempt. Attempts, including interrupted attempts, count toward
the limit. A retry can duplicate an already accepted event. A 2xx response confirms
receiver acceptance, not completion of downstream action, inbox delivery or a
legally required notice.

5xx, 408, 429 and transport/timeout failures retry with bounded exponential
backoff. Other responses, including redirects, are terminal. Response bodies,
URLs, headers, tokens and transport error strings are never logged or retained.
Unknown transport outcomes have the fixed outcome code `transport_unknown`; an
interrupted final claim that exhausts its budget becomes `interrupted_unknown`.
No automatic redrive API, reminder schedule or mail delivery is implemented.

## Limits and overload

At most 16 destinations are configured at once and at most 64 immutable
destination identities are registered in one database. An existing destination ID
cannot change its source or canonical endpoint; choose a new ID when either
changes. A token can rotate without changing identity. Removed destinations stop
sending; their pending records remain bounded and eventually age into dead letters.
Disabling notifications stops delivery and new enqueueing, while housekeeping
continues. Existing events are not retroactively enqueued when enabled again.

Each destination has its own task, timeout, queue and retry budget. An unavailable
receiver cannot stall a healthy receiver's worker. Defaults are 10-second timeout,
8 attempts, 5-second initial/3600-second maximum backoff and 24-hour maximum age.
Accepted ranges are timeout 1–30 seconds, attempts 1–20, initial backoff 1–3600
seconds, maximum backoff initial–86400 seconds, age 60–604800 seconds, pending and
terminal limits 1–10000 each, and terminal retention 1–365 days.

Pending includes claimed/inflight records. When that destination's pending limit
is full, the **new event is recorded as a capacity dead letter** in the same
lifecycle transaction. Existing queued work is preserved; acknowledgements and
other destinations continue. A capacity dead letter was not attempted. Terminal
records are pruned by age and count, while cumulative sent/dead/capacity counters
survive pruning. Age-expired work becomes a dead letter rather than silently
disappearing. A full disk/database can still prevent all writes: monitor it
through an independent channel. SQLite page limits and physical disk availability
remain shared-host constraints, not physical tenant isolation.

## Read-only inspection

`GET /v1/history/notifications/status` uses the source **read** credential and
returns only that source's destination IDs and bounded pending/inflight/terminal
counts, cumulative counters and last retained success time. It exposes neither
URLs nor credential paths/values.

`POST /v1/history/notifications/query` accepts
`{"after_id":0,"limit":50}` (1–100). It returns source-bound outbox state,
event/destination IDs, attempts, times and fixed outcome codes, plus a forward
cursor. It does not return payloads or permit mutation. Retention can remove rows
between pages. Ingest, acknowledgement, operations and destination credentials
cannot use these reads; read credentials cannot acknowledge, ingest observations
or trigger delivery.

The feature is tested only with synthetic local receivers. No production
notification, remote endpoint, native live exporter integration, HA worker,
benchmark or exactly-once behavior is claimed. Run a staging receiver dedup and
backup/restore drill before relying on notifications.
