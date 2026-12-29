# Validation — 2026-12-23

Rust 1.98.0: all 5 unit tests, strict all-target Clippy (`-D warnings`), formatting
and CLI build passed. The tests cover pinned versions, deleted/destroyed metadata,
private tmpfs generations, no overwrite, separate writer credentials, CAS,
untrusted input names/files and suppressed automatic retries.

The real CLI passed 6 groups in [CLI_ACCEPTANCE.json](CLI_ACCEPTANCE.json), using
synthetic credentials, private tmpfs output and a local HTTP fixture. Independent
review added 5 real-CLI network groups in [NETWORK_ACCEPTANCE.json](NETWORK_ACCEPTANCE.json):
fixed hostname/IP resolution, proxy refusal, default plaintext refusal, actual
self-signed TLS rejection before any HTTP credential transmission, declared/streamed
response caps, and a slow-body timeout at 10.02 seconds with one request and no retry.
The six and five counts refer to grouped checks, not production scenarios.

Both receipts bind debug binary SHA256
`c76ee106e7074a2befffd0bcc8a0b720c992e39d5356cc37cb7393d5064f686b`.
`SYSTEMD_VALIDATION.json` records successful syntax validation with the local
executable substituted. The unit was not installed or activated. Systemd encrypted
credential enrollment/delivery and real manager/IAM interoperability remain target
deployment checks.

The raw [dependency scan](dependency-audit.json), against RustSec database commit
`6c06395c4661f1b5e775137d274fe4a5b7bab578` (2026-12-23), exits 1 and flags
`libsqlite3-sys 0.30.1` (`RUSTSEC-2026-0459`) through the operations library dependency.
It was not ignored or represented as a clean lockfile scan. Operations uses
`sqlite-unbundled`; this secret CLI does not open a SQLite database, and `ldd` on
the tested executable lists no SQLite dependency. The operations/database tools
retain their separate system-SQLite version checks and deployment requirements.

No live secret-manager account, real OAuth/SMTP credential, systemd service, production
filesystem or customer data was accessed by these tests. This is functional local
acceptance and an internal engineering review, not a third-party audit or live
cloud authorization proof.
