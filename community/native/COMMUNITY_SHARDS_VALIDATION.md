# Native Community shard validation

Validated locally on 2026-12-22 with Rust 1.98.0, pinned offline dependencies,
Linux filesystem fixtures, and Valkey 8.1.1. Only generated synthetic values and
new disposable directories/loopback processes were used. No production store,
mailbox, mail send, deployment, upstream contact or license-gate change was used.

Native changes are in `crates/store/src/community_shards/`, with small native
enum/build/dispatch hooks in `lib.rs`, `build/{blob,memory}.rs`, and
`dispatch/{blob,lookup}.rs`. Operational configuration, durability assumptions,
leaf-specific value encodings and offline migration boundaries are documented
in [COMMUNITY_SHARDS.md](COMMUNITY_SHARDS.md).

All Cargo commands below used:

```sh
export CARGO_TARGET_DIR="$PWD/target/native-community-20261222"
export CARGO_BUILD_JOBS=2
```

| Command | Result |
| --- | --- |
| `cargo +1.98.0 check --offline --locked -p store --no-default-features` | Passed; explicit minimal Community build, without Enterprise or Redis. |
| `cargo +1.98.0 check --offline --locked -p store --no-default-features --features redis` | Passed against pinned redis 1.8.5 public APIs. |
| `cargo +1.98.0 build --offline --locked -p store --no-default-features --features redis --lib` | Passed; normal native Community library code generation, Enterprise disabled. |
| `cargo +1.98.0 clippy --offline --locked -p store --no-default-features --features redis --lib --tests -- -D warnings` | Passed. |
| `cargo +1.98.0 clippy --offline --locked -p store --no-default-features --lib --tests -- -D warnings` | Passed. |
| `cargo +1.98.0 test --offline --locked -p store --no-default-features --lib community_shards -- --test-threads=2` | 17 passed, 0 failed, 0 ignored. |
| `STALWART_TEST_REDIS_BINARY=/tmp/stalwart-native-valkey/valkey-8.1.1/src/valkey-server cargo +1.98.0 test --offline --locked -p store --no-default-features --features redis --lib community_shards -- --include-ignored --test-threads=2` | 22 passed, 0 failed, 0 ignored; includes all four opt-in disposable Valkey tests. |
| `rustfmt +1.98.0 --edition 2024 --config skip_children=true --check crates/store/src/community_shards/{mod,layout,blob,memory,local,tests}.rs` | Passed; focused on owned modules. |
| `git diff --check -- crates/store/src/community_shards crates/store/src/build/blob.rs crates/store/src/build/memory.rs crates/store/src/dispatch/blob.rs crates/store/src/dispatch/lookup.rs crates/store/src/lib.rs community/native/COMMUNITY_SHARDS.md community/native/COMMUNITY_SHARDS_VALIDATION.md` | Passed. |

Coverage includes native blob/lookup dispatch, full and partial byte ranges,
replacement/reopen/delete, absent keys versus unavailable storage, immutable-map
drift/reordering, legacy nonempty-root rejection before anchor creation, missing
or corrupt anchors/markers/payloads, failed/oversized writes, complete concurrent
replacements, bounded batch/prefix deletion and partial fanout errors. The
opened-file checks validate regular-file identity/permissions before reads;
only known pre-read inode races from atomic replacement have a bounded retry.

Local tests verify that entry and retained-byte limits preserve live values,
counters, leases and TTLs. Byte accounting includes allocated key/value capacity,
expiry-index copies, conservative 512-byte entry overhead and 4096-byte leaf
overhead. They exercise growth refusal, value replacement, deletion/expiry charge
release, configured defaults, checked signed-counter overflow, binary native
value encoding, rate windows, prefix namespaces and exact token ownership.

Valkey tests verify exact counters above 2^53, signed overflow refusal, concurrent
increments, opaque native integer reads, native ASCII counter/lease/lock values,
full u64 lease tokens, literal Redis glob-character prefixes, fail-closed
database-marker loss, nonempty first initialization, bounded server-loss errors,
explicit partial prefix failures and rejection of an evicting maxmemory policy
through read-only `INFO MEMORY`. URL policy tests reject remote plaintext and
insecure TLS options without making external network connections.

This record covers storage modules and native dispatch, not a production or
multi-node mail-server deployment. The separate server acceptance fixture is
owned and validated by the integrating agent. Real remote TLS handshakes,
Redis persistence/replication/failover, power-loss or kernel fault injection,
distributed/network filesystems, hostile filesystem operators, load tests and
live mailbox migration have not been proven here. The Redis noeviction policy
is startup-validated; trusted operators must keep it unchanged afterward.
An unknown remote write result is never automatically retried. Local leaves
remain explicitly ephemeral and reject cluster coordination. Online resharding,
cross-shard transactions, migration tooling, non-filesystem blob leaves and
Redis Cluster/Sentinel are not implemented.
