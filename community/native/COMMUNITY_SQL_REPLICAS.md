# Native Community SQL blob replicas

The active branch targets v1.4.0 with Rust 1.100.0. Earlier validation
receipts remain historical; see [the integration record](../REBASE_V1_4_0.md)
for current results and deployment limits.

This independently implemented AGPL Community feature routes explicitly approved immutable blob payload reads through PostgreSQL or MySQL replicas. It runs inside the existing SQL store constructors and native `get_blob` operations. It does not use the Enterprise SQL replica wrapper, change licensing gates, or route arbitrary SQL/state reads.

Every blob read first obtains the current payload's SHA-256 digest and byte length from the **primary**. Replica bytes are accepted only when both match. If the primary has deleted the key, the read returns missing without querying a replica. A lagging replica, old encoded/encrypted representation, wrong database, unavailable endpoint, timeout or oversized payload causes a primary read instead. A primary metadata failure also falls back to a normal primary read. A replica never substitutes for an unavailable primary.

This offloads payload transfer and connection bandwidth. The primary still reads and hashes the blob; this is **not** a reduction in primary disk reads or hashing CPU, and no performance benefit has been benchmarked. Version verification uses the existing SHA-256 implementation and SQL engines' built-in SHA-256 functions. It is a functional data-version check, not a new cryptographic protocol. A concurrent replacement may linearize at the primary metadata read; a request started after an acknowledged write cannot return an older replica representation.

All permissions, authentication, account state, key/value reads, indexes, search, registry operations, transactions, counters, writes, deletions and maintenance remain on the primary. No application request can choose a replica or change the policy. Blob authorization remains the application's existing responsibility and continues using primary state. The feature is compiled only in Community builds (`enterprise` disabled), preserving existing Enterprise behavior and source snippets unchanged. An explicitly configured Community replica environment variable is rejected in an Enterprise SQL constructor rather than silently ignored.

## Configuration

Set `STALWART_COMMUNITY_SQL_REPLICAS_FILE` in the server's protected environment to the absolute path of a private JSON file. It is read when a SQL store is constructed, including configuration reload. No generated registry files or schemas are modified. The feature is disabled when the variable is absent.

```json
{
  "version": 1,
  "profiles": [
    {
      "primary": {
        "kind": "postgres",
        "host": "primary.example.net",
        "port": 5432,
        "database": "stalwart",
        "username": "stalwart"
      },
      "approvedReads": ["immutableBlobs"],
      "requestTimeoutMs": 250,
      "failureBackoffMs": 1000,
      "maxBlobBytes": 16777216,
      "replicas": [
        {
          "host": "replica.example.net",
          "port": 5432,
          "database": "stalwart",
          "username": "stalwart_blob_reader",
          "passwordFile": "/etc/stalwart/private/replica-password"
        }
      ]
    }
  ]
}
```

For MySQL use `kind: "mysql"` and the corresponding exact primary identity/port. The entire primary selector must match the existing store configuration, including host spelling, port, database and explicitly configured username. Profiles never attach merely because a hostname or backend matches. Unmatched SQL stores remain primary-only and emit a fixed build warning when a profile file is configured. Duplicate selectors, duplicate endpoints, a direct primary endpoint alias, unknown fields and unsupported read categories fail validation. A selector typo therefore cannot attach the policy to another store. There is no administrative API for updating this file or automatic reconciliation of unused profiles.

The configuration file must be regular and at most 64 KiB; there may be 1–32 profiles and 1–8 replicas per profile. Request timeout is 10–2000 ms, failure backoff is 100–60000 ms and eligible payload size is 1–67108864 bytes. Defaults are 250 ms, 1000 ms and 16 MiB. The replica timeout covers pool checkout, connection, authentication and payload query together. One eligible endpoint is attempted per read; an error/missing/mismatched result opens its cooldown and falls back directly to the primary. Healthy endpoints are selected round robin, skipping those in cooldown. After cooldown an endpoint may be retried by normal traffic. Requests do not run probes or retry all replicas indefinitely.

Credential files must be absolute, regular, private and at most 4096 bytes, containing a nonempty UTF-8 password. One final LF or CRLF is removed; other control characters are rejected. On Unix the configuration and credential files must deny all group/other access (for example mode 0600 in a protected directory). Keep them outside database backups, logs and source control. Configuration errors use fixed messages and do not echo JSON, passwords or connection selectors. Each configuration/credential load is bounded through one open file descriptor. Stop/restart or deliberately rebuild stores to rotate credentials; existing pools retain their credentials in memory.

Replica connections inherit the primary's TLS trust/identity configuration. Remote replica endpoints require TLS and certificate/hostname verification; an `allowInvalidCerts` primary policy cannot enable this feature. Plaintext is permitted only for explicit loopback endpoints, supporting same-host deployments and isolated tests. Configure certificates valid for each replica hostname and dedicated replica credentials. PostgreSQL connections default to read-only transactions and a bounded statement timeout. MySQL connections default to read-only transactions. Independently restrict the database role to `SELECT` on the required blob table and schema; application settings do not replace database permissions.

The adapter does not provision replication, promote a replica, repair data, migrate databases, create replica tables, or require privileges to inspect replication machinery. Provision compatible schemas/data yourself. PostgreSQL needs built-in `pg_catalog.sha256(bytea)` support; MySQL uses `SHA2(...,256)`. An unavailable digest function prevents replica use and leaves normal primary reads available. Verify role restrictions, pool limits, TLS expiry, replica routing and primary fallback under your deployment's load before enabling traffic.

## Validation

Build with the pinned lockfile, Rust 1.100 and Enterprise disabled:

```sh
CARGO_TARGET_DIR="$PWD/target/native-v1.4.0" CARGO_BUILD_JOBS=2 \
  cargo +1.100.0 check --offline --locked -p store --no-default-features --features postgres,mysql
```

`community/native/validate-community-replicas.py` starts disposable loopback PostgreSQL databases plus a timeout endpoint, creates private synthetic configuration, exercises actual native constructors/read/write paths and removes the databases afterward. It checks real replica hits, bounded fallback and cooldown, stale-copy rejection, range reads, deletion, oversize fallback, primary-only state reads and reads racing acknowledged primary writes. The independent copy intentionally models replication delay; this is not a live streaming-replication provisioning test. The harness needs PostgreSQL binaries/libraries under `STALWART_TEST_POSTGRES_ROOT` and never uses an existing database. Pure unit tests also check policy bounds, TLS requirements, exact selector configuration, file permissions, secret redaction, digest checks and selection/cooldown.

MySQL code must compile under the same Community feature check; real MySQL/MariaDB integration and TLS/load testing remain separate validation until an isolated server is available. Do not treat shared policy tests or compilation as evidence of live MySQL replication behavior. No production server or customer data is involved in these checks.
