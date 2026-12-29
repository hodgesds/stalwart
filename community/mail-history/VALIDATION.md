# Validation — 2026-12-22

Validated initially in `/tmp/stalwart-mail-operations-20261222`, then rerun after
startup hardening in `/home/daniel/git/stalwart-mail-operations-20261222`, branch
`community/mail-operations-20261222`, base Stalwart 1.3.2 commit `afc56f6ed`.
This validation covers only `community/mail-history/`; other branch increments
are validated separately. Validation ran before the local commit; nothing here has been pushed or
deployed.

Passed locally:

```sh
cargo test --offline --locked --manifest-path community/mail-history/Cargo.toml
cargo clippy --offline --locked --manifest-path community/mail-history/Cargo.toml --all-targets -- -D warnings
cargo fmt --manifest-path community/mail-history/Cargo.toml -- --check
cargo build --offline --locked --manifest-path community/mail-history/Cargo.toml
PYTHONDONTWRITEBYTECODE=1 python3 community/mail-history/tests/smoke.py
PYTHONDONTWRITEBYTECODE=1 python3 community/mail-history/tests/dashboard_browser.py
node --check community/mail-history/web/dashboard.js
```

**19 functional Rust tests** passed. They exercise the real Axum routes and SQLite
transactions with synthetic OTLP wire input: privacy projection, exact retry
deduplication, separate source/read/ingest authorization, lookup references,
out-of-order timestamps and cursor pagination, paged NDJSON export, malformed and
oversized input, rejected compression, atomic capacity rollback, fair per-source
capacity, expiry, ignored/unattributed counters, concurrent retries, private
filesystem permissions and an on-disk reopen. The operations increment adds
source-isolated aggregate/query/detail/ack APIs, revision-checked idempotent
acknowledgements, episode deduplication/reopening, critical escalation, gap arming,
bounded history/receipt retention, indexed 5000-observation samples, conservative
handling of truncated evidence, and a version-1 to version-2 schema upgrade that
preserves history.
Read, ingest and optional acknowledgement credentials have separate permissions;
tests reject read/ingest tokens for writes, acknowledgement tokens for reads or
ingest, cross-source alert writes, and duplicate secrets. Legacy source configs
without the optional acknowledgement token retain reads with writes unavailable.

A realistic synthetic exporter fixture was checked against the local Community
files `crates/telemetry/src/otlp/{request,resource,logs,value}.rs`. It includes the
native resource/scope envelopes, queue-ID decimal-string fallback for large u64s,
recipient arrays, inherited queue context, trace/span IDs, severity, observed
timestamps and long-lived queue duration. It does not prove a running Stalwart
exporter has been integrated; no native server/send/receive test was performed.

The Chromium fixture exercises the real dashboard JavaScript with mocked data
at 1280px and 390px, including maximum-length source identifiers. A final visual
review found and fixed wrapping of long source headings; no horizontal overflow
remains. It checks:
source/event/detail values render as text, credentials are memory-only and absent
from browser storage/URLs, acknowledgement network retries reuse their operation
ID, pagination is bounded, and late data/401 responses cannot restore cleared
content or clear a replacement source session. It also checks out-of-order
window refreshes and page-exit clearing. Read-only access disables acknowledgement
controls; acknowledgement credentials are sent only to writes and both secrets
are cleared with access. An expired acknowledgement credential preserves read
access, and a late denial cannot clear replacement source credentials.

The binary/HTTP smoke used a temporary private config/database and loopback
socket, checked the key generator, real request handling, authentication,
deduplication, export, counters, dashboard HTML/CSP, startup alert evaluation,
acknowledgement, SIGTERM and restart persistence, then removed its
temporary data. No messages were sent and no existing Stalwart service was used.

`systemd-analyze verify` passed for a temporary copy of the optional unit with
`ExecStart` pointed to the locally built binary; no unit was installed or started.
Its initial restricted-sandbox attempt could not access systemd's local IPC; the
same read-only verification passed with approved local execution. Python sources
parsed with `ast.parse`; documentation's local links and whitespace were checked.

Startup first probes the linked SQLite version using a fresh in-memory database
and closes that probe before opening or creating the configured database file or
its WAL. The normal initialization version check remains in place as well. All
19 Rust tests, strict Clippy/format/build checks, both Chromium viewport fixtures
and the real binary/HTTP smoke were rerun after this defensive ordering change.
The permanent-worktree rerun reused the detached temporary worktree's cached
Cargo target directory; the smoke selected that built binary ephemerally without
adding target symlinks to the source tree.

The build links the installed system SQLite **3.54.0**. No full Stalwart server
build, live native exporter/send integration, benchmark/soak, HA test,
backup/restore drill, external security audit or production rollout is claimed.
Check source attribution and exporter loss behavior in staging before operation.


## Operational observations and webhook increment — 2026-12-23

Validated in the permanent worktree with Rust 1.98.0, the independent companion
lockfile and installed system SQLite 3.54.0. The target directory is
`community/mail-history/target`; the detached `/tmp` cache no longer exists.
This increment uses schema version 3, transactionally upgrading version 1/2 stores.
Existing history/references survive the upgrade; operations/outbox state starts
at upgrade. New opt-ins default off and old JSON configurations remain accepted.

Passed:

```sh
CARGO_BUILD_JOBS=2 cargo +1.98.0 test --offline --locked --manifest-path community/mail-history/Cargo.toml
CARGO_BUILD_JOBS=2 cargo +1.98.0 clippy --offline --locked --manifest-path community/mail-history/Cargo.toml --all-targets -- -D warnings
cargo +1.98.0 fmt --manifest-path community/mail-history/Cargo.toml -- --check
CARGO_BUILD_JOBS=2 cargo +1.98.0 build --offline --locked --manifest-path community/mail-history/Cargo.toml
PYTHONDONTWRITEBYTECODE=1 python3 community/mail-history/tests/smoke.py
PYTHONDONTWRITEBYTECODE=1 python3 community/mail-history/tests/notifications_smoke.py
PYTHONDONTWRITEBYTECODE=1 python3 community/mail-history/tests/dashboard_browser.py
node --check community/mail-history/web/dashboard.js
```

**41 Rust tests passed**: existing 19 route/storage tests, 14 new notification tests
and 8 new operational collector tests. Notification coverage includes disabled
legacy config, transactional rollback, stable payload/event IDs, unchanged-episode
suppression, read-only credential scope, source-only bounded cursor inspection,
actual local HTTP retry/timeout, on-disk restart, interrupted claim recovery,
exhausted unknown final attempts, age/count/capacity dead letters, immutable
destination binding, private distinct token files, DNS/URL/redirect/address
rejection (including mapped link-local), and independent healthy/slow workers.
Collector tests cover separate observation roles (including operations-to-ack
rejection), cross-source checks, strict typed bodies/counts, clock skew/replay,
durable receipt-time/first-report freshness, missing/unknown handling, critical
monotonicity, disk restart, source/check retirement, immutable lifetime check
bindings and the 64×64 retained namespace bound.

The new **real binary** fixture uses disposable loopback HTTP receivers and an
untrusted self-signed IP-SAN TLS receiver, with environment proxies pointed at a
local trap. It verifies default-off behavior, no retrospective/noisy enqueue,
report-to-alert-to-outbox integration, retry persistence across SIGTERM/restart,
receiver-stable IDs/payloads, recurrence episodes, read/operations/ack separation,
duplicate Authorization rejection, bounded source-only inspection, no proxy use
and TLS verification failure before an HTTP notification reaches the untrusted
receiver. No external endpoint or email was contacted.

Both original 1280/390px Chromium dashboard fixtures and the original real-binary
history/auth/dedup/export/ack/restart smoke still pass. Python sources parse and
config examples are valid JSON. Whitespace checks are clean. The existing
systemd unit was unchanged; remote egress and token credentials require explicit
operator drop-ins as described in NOTIFICATIONS.md.

Fresh RustSec output is dependency-audit.json, with one pre-existing
libsqlite3-sys bundled-SQLite advisory (raw audit exit 1), qualified by the verified
unbundled system 3.54.0 linkage and pre-file minimum-version probe. No ignores were
added; no new HTTP/TLS findings or informational warnings appeared. See
[the defensive review](SECURITY_REVIEW.md) and [notification delivery limits](NOTIFICATIONS.md).
No live native-exporter integration, external security audit, HA worker claim,
remote production receiver success, benchmark, backup/restore drill or deployment
is claimed by this increment.


A subsequent read-only source review identified that point-in-time rollback can
reuse alert IDs/episodes/revisions even when new event IDs remain distinct.
NOTIFICATIONS.md and SECURITY_REVIEW.md now require receiver-state reconciliation
before workers resume, or a coordinated fresh source namespace under separate
configuration/deployment while old bound pending rows remain isolated. This was
a documentation correction only; no runtime change or restore-ordering test was
added, and the functional test counts above do not establish rollback ordering.

## Private filesystem correction — 2026-12-28

See [PRIVATE_FILES.md](PRIVATE_FILES.md) and the [internal review evidence](../security-review/2026-12-28/README.md). All-target tests: **48 passed** (29 unit and 19 integration). Each workspace includes seven new descriptor/locking/WAL/restart tests. Strict all-target Clippy, formatting and build passed. Both real-binary loopback smoke tests passed, and five generator tests exercise both standalone adapters. No production data, external mail, cloud access or advisory suppression was used.
