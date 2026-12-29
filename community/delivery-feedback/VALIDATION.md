# Local validation — 2026-12-23

Rust 1.98.0, offline/locked, isolated companion target:

- Nine functional test groups pass: native-shaped protobuf ingestion, exact
  account/from/identity and recipient correlation, explicit 2xx/4xx/5xx selection,
  authentication before body, mismatched replay/whole-batch rollback, all three
  row-capacity limits, orphan/restart expiry, immutable retry after a lost API
  acknowledgement, permanent API refusal/retry exhaustion and idle retention.
- Strict all-target Clippy (`-D warnings`), formatting and CLI build pass.
- Existing mail-history 22 unit and 19 integration tests pass with the borrowed
  attribution decoder fields; strict all-target Clippy passes. History persistence
  still omits message IDs, sender identities and envelope sender/recipient plaintext.
- Four native SMTP attribution unit tests pass with the Community
  sqlite/postgres/mysql/redis feature set and `--no-default-features`. They cover
  authenticated account/from binding, canonical generated IDs, malformed/duplicate
  headers, bounded header parsing, policy validation and authenticated SMTP Client
  access-token identity without Submission metadata.

Actual native testing identified that SMTP `MessageOrigin::Client` intentionally
carries no `Metadata::Submission`. The corrected path passes the trusted Session
access-token account separately in telemetry-only queue parameters; it preserves
Client processing and stored metadata. Existing local Submission identity remains
supported, and conflicting identity sources omit attribution. The regression unit
test and strict SMTP library/test Clippy (`--no-deps`, `-D warnings`, no lint
allowances) pass; corrected real SMTP acceptance also passes the five groups
recorded in [NATIVE_ACCEPTANCE.json](NATIVE_ACCEPTANCE.json).

The companion commands were run with explicit manifests, for example:

```sh
cargo +1.98.0 test --offline --locked --manifest-path community/delivery-feedback/Cargo.toml
cargo +1.98.0 clippy --offline --locked --manifest-path community/delivery-feedback/Cargo.toml --all-targets -- -D warnings
cargo +1.98.0 build --offline --locked --manifest-path community/delivery-feedback/Cargo.toml --bin stalwart-community-delivery-feedback
cargo +1.98.0 test --offline --locked --manifest-path community/mail-history/Cargo.toml
```

[HELPER_VALIDATION.json](HELPER_VALIDATION.json) records the binary digest, actual
SQLite 3.54.0 runtime and passing syntax validation of the uninstalled systemd unit
with the local executable substituted. No unit was installed or activated.

The unsuppressed [raw dependency scan](dependency-audit.json) exits **1** solely for
`libsqlite3-sys 0.30.1`, `RUSTSEC-2026-0459`; it reports no informational warnings.
RustSec database commit `6c06395c4661f1b5e775137d274fe4a5b7bab578` was verified
separately (1689 advisories). The audit tool's database commit fields are null in
this report, so the independently checked commit is retained in the helper receipt.
The helper uses system `sqlite-unbundled`, links `/usr/lib/libsqlite3.so.0`, and
rejects runtime versions below 3.54.0 before opening persistent DB/WAL files.
The lockfile finding remains visible and was not ignored.

[NATIVE_ACCEPTANCE.json](NATIVE_ACCEPTANCE.json) records five actual native SMTP
acceptance groups: disabled-policy control, native account identity, both generated
ID forms, seven negative cases, and fake-loopback-MTA 250/450/550 delivery/export.
It binds corrected **debug** server SHA256 `bc2037caed99244adac6cbd976d56f70be059585a9ed7a652fc1d146c1025eb6`
and genuine optimized-release fixture SHA256
`125bf95eb72de2146052cc6b30c2b5484b976b1eaa079a3058a0f1e7b05e392a`.
The server was a Community four-store debug build; this is functional native
interoperability evidence, not an optimized-server throughput claim. Test connections
were paced below the existing native sender-IP throttle; no native limit was disabled.

Application-specific native-capture → bridge → receiving API acceptance and its
unchanged historical receipt are maintained in the receiving application
repository. The shared bridge retains its native acceptance and unit tests;
application suppression, account-state and API deduplication checks must be run
against the chosen receiver. The receiver wire contract is documented in
[RECEIVER_PROTOCOL.md](RECEIVER_PROTOCOL.md).
No production SMTP, cloud endpoint, real customer data, live credentials or external
delivery was used. Native OTLP may drop telemetry; bridge durability starts at
authenticated ingestion commit. Production TLS gateways, credential enrollment,
exporter gap monitoring, hardware crash durability and sustained capacity remain
deployment checks.
