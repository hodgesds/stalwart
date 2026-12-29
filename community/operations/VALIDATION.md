# Operations validation — 2026-12-23

Linux local fixtures only. Source paths, credentials, repositories, native account
data and peers are synthetic/disposable; no production units were installed or
controlled. No real mail, live ACME or external alert receiver was used.

## Rust checks

```sh
cargo +1.98.0 test --locked --all-targets
cargo +1.98.0 clippy --locked --all-targets -- -D warnings
cargo +1.98.0 fmt --check
cargo +1.98.0 build --locked
```

45 Rust functional tests pass: certificate/health policy and inventory, private
file ownership/path/lock/atomic behavior, process-group cancellation/timeout,
bounded authenticated native HTTP, capture role/path/byte/node/link guards,
failure/staleness policy, best-effort restart despite persistence/unit failures,
dangling SQLite sidecars, durable report sequence and acknowledgement matching,
restricted Drive credentials/remote paths/version floor, pinned helper inheritance,
separate secondary credentials, snapshot identity and durable relay/health policy.
The actual-native test is intentionally ignored in ordinary Rust runs; the
owned native fixture runner executes it explicitly below. There is no blanket
whole-native-workspace Clippy claim; existing scheduling/services diagnostics
remain recorded in the combined [validation](../VALIDATION.md).

## Actual encrypted repository and restore

```sh
python3 tests/backup_smoke.py --binary target/debug/stalwart-community-operations --restic /absolute/verified/restic --evidence /tmp/operations-backup.json
```

[Evidence](BACKUP_ACCEPTANCE.json) records seven passing groups with official
restic 0.20.0: encrypted repository backup and service stop/restart order, full
repository check/wrong-password refusal, committed WAL-only data plus files and
empty directories restored, existing destinations/non-explicit selectors refused,
durable restart failure with explicit resume/discard/new backup, a valid
independently uploaded encrypted control, and a changed-file/original-manifest
snapshot refused before final destination promotion. Only a fixture-owned fake
systemctl ran. Stats JSON was checked against JSON listing counts; this restic
version's restore-size node count includes directories.

The fixture proves local data capture/restoration and wrapper guards. A running
mail system's full business-state promotion, mailbox access, source-key recovery,
remote backend backup, cross-host capacity and cutover remain staging work.

## Actual independent secondary and rclone protocol

```sh
python3 tests/secondary_smoke.py --binary target/debug/stalwart-community-operations --restic /absolute/verified/restic --rclone /absolute/verified/rclone
```

[Destination evidence](DESTINATIONS_ACCEPTANCE.json) records six passing groups:
separate encrypted repositories/provenance/idempotent copies; verified secondary
restore with the primary repository/password absent; automatic-copy failure
preserving primary completion, active services and encrypted durable retry;
explicit local relay discard without destination pruning; foreign-instance
snapshot refusal; and actual restic -> pinned helper -> rclone stdio transfers.
Eight rclone protocol invocations validated the exact restricted Drive arguments
and isolated environment, then used a private local backend. Official restic
0.20.0 and rclone 1.76.1 release archives matched published SHA256SUMS. Synthetic
OAuth values were never sent to Google. No live storage-provider API, provider IAM,
production credentials or cloud storage behavior was exercised. The original
seven backup groups also passed against the same destination-enabled binary.

## Actual publisher, collector and delivery

```sh
python3 tests/monitor_smoke.py --binary target/debug/stalwart-community-operations --history-binary ../mail-history/target/debug/stalwart-community-mail-history --evidence /tmp/operations-monitor.json
```

[Evidence](MONITOR_ACCEPTANCE.json) records five passing groups: the actual Rust
CLI reports an unreachable synthetic listener to the actual collector, receives
a durable acknowledgement and triggers a real local webhook; restart retains
sequence/alert state without another lifecycle event; a reachable listener
resolves it; environment proxies receive nothing; read-role publishing fails and
burns its sequence; reviewed sequence-floor recovery only increases the counter.
Source-scoped reads remain isolated. The history companion's own 41 tests,
strict checks and HTTP/TLS/browser fixtures are recorded in its
[validation](../mail-history/VALIDATION.md).

## Actual native certificate API

Use the owned runner [tests/native_certificates.py](tests/native_certificates.py)
with `--server`, `--fixture`, `--test-binary` and `--report` pointing to local
Community build artifacts. It seeds only a new private disposable directory,
synthetic native accounts/roles/certificates and an inert loopback ACME provider;
native background workers stay disabled.

[Native evidence](NATIVE_CERTIFICATES_ACCEPTANCE.json) records five passing
groups including real permission denials, bounded actual native inventory,
companion domain-policy refusal and one native renewal task left Pending.
No provider API creation or certificate issuance occurred. The optional native
fixture flag is explicit and default fixture behavior is preserved.

## Dependencies and unit templates

The raw [dependency audit](dependency-audit.json) exits 1 for the existing
SQLite binding package advisory. System SQLite 3.54.0 and unbundled linkage were
verified; no suppressions were used. See the [review](SECURITY_REVIEW.md).
Systemd templates receive syntax validation using temporary copies with the
local executable substituted. This does not prove service-control authorization,
sandbox enforcement or source permissions in production; nothing is installed.
