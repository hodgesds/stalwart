<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# Feedback receiver contract

The companion publishes JSON to the configured origin at
`POST /webhooks/email-feedback/{source_id}` with `Content-Type: application/json`
and its dedicated `Authorization: Bearer` token. The receiver must authenticate
the source before processing the body and restrict it to its configured sender
identities. Source IDs and tokens are operator configuration.

Each immutable event has these fields:

| Field | Meaning |
| --- | --- |
| `version` | Integer `1` |
| `event_id` | Stable event identifier used for exact replay |
| `message_id` | Canonical generated SMTP Message-ID correlated with queue acceptance |
| `sender_identity` | Configured immutable 64-character lowercase hexadecimal sender identity |
| `outcome` | `accepted_by_remote`, `hard_bounce` or `temporary_failure` |
| `observed_at` | Timestamp of the native observation |

Before changing application state, match the message and sender identity to an
already-started submission authorized for that source. Keep a durable replay
record keyed by `(source_id, event_id)` and the immutable payload digest. Repeated
identical events must acknowledge the existing result without applying effects
again; a changed payload for an existing event ID must be rejected. Commit effects
and replay state before acknowledging. Retain that state through the configured
bridge retry and expiry window, including restart and delayed replay.

A successful HTTP response must contain exactly the two boolean fields
`{"accepted":true,"duplicate":false}` for first acceptance, or
`{"accepted":true,"duplicate":true}` for an exact duplicate. The bridge requires
`accepted: true` and a bounded valid response. Authentication/input failures use
appropriate nonretryable 4xx responses. HTTP 408/429, transport failures, server
errors and invalid acknowledgements remain pending within the configured retry
budget. Other 4xx responses, expiry and exhausted attempts enter `attention`.

The receiver controls suppression and other application policy. Remote SMTP
acceptance does not establish inbox delivery, reading or consent. This protocol
does not report complaints, resubmit email or authorize changes to unrelated
accounts. Receiver-specific migrations, credentials and end-to-end acceptance
belong in the receiving application repository.
