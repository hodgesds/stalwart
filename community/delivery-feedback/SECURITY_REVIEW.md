# Defensive review — 2026-12-23

Scope: independent Community SMTP attribution and delivery-feedback companion,
source authentication, routing consistency, bounded parsing/storage and replay.
This is an internal engineering review with synthetic local functional tests.
No third-party system, live SMTP endpoint or production credential was contacted.

| Boundary | Implemented control | Remaining trust/limit |
| --- | --- | --- |
| Native attribution | Startup-only private binding policy; trusted authenticated submission metadata; exact account/envelope sender and bounded generated Message-ID; event added only after durable queue acceptance | A permitted service account controls mail it submits; the exporter is an authorized reporter, not a delivery attestation authority |
| Ingest | Loopback listener; independent bearer token verified before body; strict content type/no compression; bounded body/time/concurrency/records | Remote use needs a separately secured TLS gateway; exporters must bound their own retries/queues |
| Source isolation | Exact account/from/identity binding; single-recipient queue correlation; fixed receiver source and endpoint | Compromised source can lie about its own permitted outbox rows; isolate source identities and service Unix users |
| Recipient privacy | HMAC before durable correlation; no raw OTLP, envelope recipient, subject or body persisted | RAM/exporter telemetry and private sender configuration contain envelope information; keyed IDs are pseudonymous |
| Database | Bound SQL parameters, bounded rows/pages, private files/sidecars, OS single-process lock, FULL WAL, transactional batch acknowledgement | Same Unix UID/root remain trusted; WAL peak needs filesystem quota; no distributed lock/HA or adversarial local-UID protection |
| Publication | Fixed literal-IP origin, verified TLS except explicit loopback HTTP, no proxy/redirect/transport retry, bounded receipt/timeout, source-scoped token | API availability and retained idempotency ledger are required; direct hostname origins are unsupported |
| Telemetry gap | Durable bridge ingestion acknowledges only after commit; no outcome guessed from absence | Native OTLP is not a transactional outcome log; exporter drops can lose observations; bounded orphans do not recover missing telemetry |
| Retry ambiguity | Durable immutable event body/ID, attempts recorded before HTTP, exact replay only, bounded attempts/age, terminal attention state | No SMTP retry is performed; operator must investigate attention without automatically resetting it |
| Lifecycle | Existing private state root; explicit bootstrap; source/key/bindings/origin fingerprint; idle expiry cleanup | Consistent WAL-aware backups and separate key retention required; policy/key migration is an explicit cutover |
| Outcomes | Explicit correlated 2xx/4xx/5xx recipient responses only; infrastructure/recipientless failures ignored; no complaints | Remote acceptance does not mean inbox delivery/read; expired/missing mappings lose feedback safely |

Native attribution changes retain existing Community behavior by default, do not
read/copy protected implementations, do not enable Enterprise gates, and do not
change durable queue acceptance or SMTP retry semantics. No new cryptography is
implemented: established SHA-256/HMAC and rustls-backed TLS libraries are used.

Functional tests cover source/recipient mismatch, explicit outcome classification,
transactional capacity rollback, orphan expiry, policy identity fences, authentication
before body, immutable replay after lost acknowledgement/restart, retry exhaustion,
permanent API rejection and idle retention. Actual native/API acceptance and dependency
scan details are recorded in VALIDATION.md as completed, rather than inferred from
mock-only tests. Deployment TLS/credential enrollment, process manager isolation,
crash/power-loss hardware durability and sustained load still require environment
validation. This implementation does not promise large-scale telemetry processing.
