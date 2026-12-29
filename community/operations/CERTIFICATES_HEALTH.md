# Certificate and local health operations

These Community companion modules use existing native Community APIs. They do not change native license gates, TLS validation, certificate parsing, ACME challenge handling, or key storage. This is a single invocation of bounded checks, suitable for a systemd timer or the operations coordinator.

## Certificate inventory

`certificates::inventory` queries the native registry in pages of 50, with a configured maximum of 1–500 certificates (default 250). It requests only `id`, `subjectAlternativeNames`, `notValidBefore`, `notValidAfter`, and `issuer`. It never requests certificate PEM, private keys, ACME account keys, or ACME provider objects. The native monitor credential needs `sysCertificateQuery` and `sysCertificateGet` permissions, scoped to the intended instance/account. Keep it separate from renewal credentials and from collector/OTLP credentials. Native `sysCertificateGet` is object-level permission, not a metadata-only property grant: the holder can call the native API directly with other properties. Keep native System `includeSecrets` disabled; this companion does not strengthen that native authorization boundary.

Policy JSON uses snake_case and rejects unknown fields:

```json
{
  "warning_days": 30,
  "critical_days": 7,
  "max_certificates": 250,
  "expected_certificate_ids": ["synthetic"],
  "renewal_domain_ids": []
}
```

Use inventory output to discover actual native IDs, then configure `expected_certificate_ids` and the collector's expected observation IDs together. Inventory returns public metadata for all discovered certificates; expiry alerts are produced only for explicitly expected IDs. New certificates require an explicit monitoring configuration update. A stable `certificates` observation always reports inventory status/count. No expected IDs produces a warning; an empty registry produces unknown. Each configured expected certificate produces `cert.<id>`, including a critical `certificate_missing` result if absent. Expiry thresholds are inclusive, measured in days of 86,400 seconds; future validity and expiration are critical. Alert observations contain only IDs, fixed codes, statuses, and numbers, never SANs, issuer strings, or paths.

Inventory is a bounded best-effort registry snapshot. It rejects detected changing totals, duplicates, missing get results, malformed metadata, and truncated/oversized results instead of reporting a successful partial inventory. Registry query state is not assumed to provide snapshot isolation. A concurrent update can still produce a non-atomic snapshot; check again on the next scheduled observation. Monitor failure must be published as unknown or detected by collector freshness rules, rather than reusing a previous successful result indefinitely.

Registry metadata does not prove which certificate a TLS listener currently serves, hostname matching, trust-chain validity, revocation status, or key/certificate matching. Native TLS validation remains authoritative. Native fallback/self-signed certificates might not appear in the registry. External file-backed certificate replacement requires the existing native TLS reload flow before inventory metadata necessarily changes. Native expiration cleanup can remove an expired inline certificate; expected-ID monitoring then detects it as missing.

## Explicit renewal request

`certificates::request_renewal` is an explicit operator action, never part of inventory or periodic health collection. `renewal_domain_ids` defaults empty and must explicitly allow the native domain ID. A separate renewal credential needs native `sysDomainGet`, `sysTaskCreate`, and `taskAcmeRenewal` permissions (plus any native deployment access restrictions); the native server remains responsible for enforcing authorization. The companion domain allowlist constrains this helper; it does not create native per-domain credential permissions. Native task-type permission can affect other managed domains if the key is used directly, so restrict native key source IPs and protect the dedicated credential accordingly. Neither monitor nor renewal credentials should receive broad administrator/secret-read privileges. The companion's native client restricts method use separately for monitor and renewal modes.

The helper reads that exact domain's `id` and `certificateManagement`, requires existing Automatic management and an ACME provider reference, then submits one native `AcmeRenewal` task with a Pending status. It cannot configure providers, change Manual to Automatic, alter challenge methods, or bypass native validation/backoff. The receipt means **scheduled**, not renewed. Native workers may decide the certificate is not due, retry under native policy, or reject the task. Confirm the eventual certificate change through inventory and native task administration. A subsequent configuration change may also make the task obsolete.

An unavailable/malformed response after submission may be ambiguous. The module never retries that mutation; the CLI/coordinator must require review of native task/domain state before another explicit request. No live ACME issuance is needed for module tests. A native fixture may test task creation only while Recovery mode disables workers; never use a real ACME provider or active production worker for such a test.

## Listener and filesystem checks

`health::HealthPolicy` accepts at most 16 listeners and 16 disks, rejects unknown fields, and uses stable configured IDs of at most 48 lowercase slug characters:

```json
{
  "listeners": [
    {"id": "jmap", "address": "127.0.0.1:8080", "timeout_ms": 500}
  ],
  "disks": [
    {"id": "mail", "path": "/var/lib/stalwart", "warning_percent": 80, "critical_percent": 90}
  ]
}
```

Listener targets must be explicit literal IP/port pairs; DNS names, unspecified, multicast, link-local, broadcast, IPv4-mapped IPv6 addresses, and port zero are rejected. Only configure endpoints the operator owns and is authorized to monitor. Probes run concurrently, at most 16 connections, each with a 50–2,000 ms timeout. They connect and close without sending application bytes or credentials. `listener.<id>` measures TCP acceptance only, not TLS verification, authenticated service readiness, or protocol correctness. Native inventory success additionally exercises the authenticated native API; failures must not be hidden by successful TCP acceptance.

Unix filesystem checks use read-only `statvfs` and publish `disk.<id>` and `inode.<id>`. Values and thresholds are percentages used, rounded upward; available capacity excludes blocks/inodes reserved from the calling user. Invalid/unavailable filesystem measurements and filesystems without inode counts produce unknown rather than healthy. Paths and OS errors are never emitted. Paths must be absolute and should identify local prepared filesystems. This version does not verify an expected mount identity, detect missing mounts replaced by an underlying directory, read SMART health, or guarantee a deadline for a blocked kernel/network-filesystem `statvfs` call. Use local filesystems and an outer process deadline; TCP probes do not compensate for these limits.

Tests use mocked native responses, synthetic metadata, loopback-only TCP servers, and local temporary paths. They cover expected/missing/expired/future certificate states, bounded pagination and detected concurrent changes, secret/property projection, explicit renewal authorization and no retry after ambiguity, configuration rejection, TCP acceptance/no payload, disk/inode thresholds, and redaction. They do not validate live ACME issuance or a production TLS listener.

## Repeating native acceptance

Build the native Community `store` example `community_fixture` with SQLite enabled, and the companion integration test with `cargo +1.98.0 test --offline --locked --test certificates_native --no-run --message-format=json`. Extract the test executable path from its compiler-artifact record, then run:

```sh
python tests/native_certificates.py \
  --server /absolute/path/to/community/stalwart \
  --fixture /absolute/path/to/examples/community_fixture \
  --test-binary /absolute/path/to/certificates_native-test-executable \
  --report /tmp/stalwart-native-certificate-acceptance.json
```

The runner creates a fresh private `stalwart-native-acceptance-*` directory and invokes only the fixture's explicit `--certificate-operations-fixture` option. Default fixture behavior remains unchanged. The synthetic provider has inert loopback-only URLs and no real ACME key/account material; no provider API account creation occurs. It starts the Community server in Recovery mode with workers disabled, generates a synthetic local certificate with OpenSSL, and creates restricted native API keys under one bound service account. It proves native monitor/task-permission denials, exercises actual inventory and explicit task scheduling, verifies a singleton Pending native renewal task, and cleans up the server/private directory. It prints fixed check names and sanitized failure categories, not keys or certificate material. `NATIVE_CERTIFICATES_ACCEPTANCE.json` records the five passing native groups. The isolated module harness additionally passed 13 functional tests and strict all-target Clippy; full companion validation is recorded separately after coordinator integration.
