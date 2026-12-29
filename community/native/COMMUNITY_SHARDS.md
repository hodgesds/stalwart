# Native Community storage shards

The active branch targets v1.4.0 with Rust 1.100.0. Earlier validation
receipts remain historical; see [the integration record](../REBASE_V1_4_0.md)
for current results and deployment limits.

This branch adds independent AGPL-3.0-only storage implementations to Stalwart's
native `BlobStore` and `InMemoryStore` dispatch. They are disabled unless
`STALWART_COMMUNITY_SHARDS_FILE` names a private startup JSON file. They do not
enable, change, or reuse the Enterprise composite implementations or license
checks. The generated registry is unchanged. These are new storage formats;
they are not drop-in access to an existing Enterprise or native filesystem store.

Implemented leaves are local filesystem blob shards and process-local or single
Redis/Valkey lookup shards. S3/Azure/SQL blob leaves, Redis Cluster/Sentinel,
replication, automatic repair, online resharding and cross-shard transactions
are not implemented. Local synthetic functional validation is described below;
this is not a production deployment or a live mailbox migration.

## Startup configuration

The file is at most 64 KiB, regular, private (0600 on Unix), and read with a
64 KiB + 1 byte bound. Its opened descriptor must still identify the same private
regular inode inspected before opening. Unknown fields in the new layout objects and unsupported format
versions are rejected; native `selected` objects follow the existing registry
deserialization rules. Invalid configuration is a fatal native startup error,
with no fallback to an unsharded backend. The setting is loaded once per process;
changing it requires a restart.

`blob` and `memory` are optional. Each selects the *exact existing native registry
configuration* it replaces. Blob `selected` is the complete `FileSystemStore`
object (path and depth); its path must be one of the new shard roots. Memory
`selected` uses native registry JSON, for example `{"@type":"Default"}`. It must
match the configured native in-memory setting. Normal bootstrap invokes these
overrides before opening the old leaf.

Generate an example with two shards (prints JSON only; it does not install files,
create storage, modify a service, or initialize a deployment):

```sh
python3 - <<'PY'
import json
base = "/var/lib/stalwart/community-shards"
shared = dict(namespace="mail-v1", initialize=False,
              slot_owners=["a" if n % 2 == 0 else "b" for n in range(256)])
print(json.dumps(dict(format_version=1,
    blob=dict(shared, selected=dict(path=base+"/blob-a", depth=0),
              anchor=base+"/blob-layout.json", max_blob_bytes=67108864,
              shards=[dict(id="a", path=base+"/blob-a"),
                      dict(id="b", path=base+"/blob-b")]),
    memory=dict(shared, selected={"@type":"Default"},
                anchor=base+"/memory-layout.json",
                shards=[dict(id="a", backend=dict(type="local", max_entries=65536, max_bytes=67108864)),
                        dict(id="b", backend=dict(type="local", max_entries=65536, max_bytes=67108864))])
), indent=2))
PY
```

All configured paths are absolute without `.`/`..` components. Prepare the anchor
parent and every blob root as existing private directories (0700 on Unix). Blob
roots must be distinct and must not contain one another. Use a fresh, dedicated
anchor per layout. Do not reuse an anchor across blob and memory storage.

For a *new empty deployment*, explicitly change `initialize` to `true` for its
first startup. Every blob root must be completely empty; every new Redis logical
database must be empty. Existing legacy files or keys cause rejection without
rewriting them. Initialization writes a durable immutable anchor before leaf
markers; a failure may leave a partial initialization which requires an operator
to inspect and reconcile offline. There is no automatic destructive rollback.
After successful initialization, use `initialize:false`. Even `true` never
recreates a missing leaf marker when an anchor already exists.

To use Redis leaves (requires the Community `redis` build feature), substitute:

```json
{"id":"a","backend":{"type":"redis","url":"rediss://user:password@redis-a.example:6379/0"}}
```

Use separate dedicated logical databases for every Redis leaf, with
`maxmemory-policy=noeviction`. Startup verifies that policy using read-only
`INFO MEMORY` and fails closed if verification is unavailable or
an evicting policy is selected. Logical databases do not provide physical or
resource isolation between tenants; use separately controlled Redis deployments
when that isolation is required. The service ACL therefore needs `INFO MEMORY`
permission; it does not need `CONFIG` access. Keep configuration writes restricted
to trusted operators and do not change the policy on a running shard. An
out-of-memory refusal then propagates as an error instead of evicting live rate
counters. Set a suitable Redis `maxmemory` budget and leave headroom for the
server, operating system and other processes. Remote endpoints
require `rediss://` with certificate and hostname verification; `#insecure` is
rejected and the native connection explicitly disables invalid certificates.
Plaintext is permitted only for numeric loopback addresses (`127.0.0.1`, `::1`),
useful for an isolated local service or the disposable tests. Hostname aliases
such as `localhost` do not qualify. Endpoint identities exclude credentials, so
password rotation does not change routing. Host, port, transport and database
are pinned; changing them requires an explicit offline migration. Redis Cluster,
Sentinel and Unix-socket URLs are not supported by this implementation.

## Routing, consistency and failure behavior

Every layout has format version 1, a namespace, 1–32 named shards and exactly
256 explicitly assigned slots. All configured shards must own at least one
slot. The first byte of BLAKE3 over a fixed format-domain separator, namespace,
separator and the complete logical key selects the slot. This stable algorithm
and the complete map are recorded in an immutable private anchor. Reordering
the configuration's shard list changes nothing; changing slot assignments,
namespace, leaf path or Redis endpoint fails closed against the anchor. There
is no modulo-membership mapping and no silent remapping when adding a shard.

Each blob leaf and Redis database has an identity marker bound to the complete
map and its shard ID. Missing, unreadable or mismatched anchors and selected-leaf
markers are errors, including on runtime reads, writes and deletes. Startup
checks every leaf. Runtime operations do not fall back to other leaves. Lookup
physical keys include a private namespace and distinguish identity markers from
data, so caller keys cannot address markers. The entire native key, including
rate-window and lock/lease prefixes, determines ownership.

Blob files have an independent `CSBLOB01` envelope with key digest, exact length,
payload checksum and native encoded payload. Reads validate the whole bounded
envelope before exposing data. Native decoding and plaintext byte ranges still
apply; range ends beyond EOF are clamped. Writes use a private exclusive
temporary file in the target bucket, write and fsync it, atomically rename it,
then fsync the directory before returning success. Deletes fsync the directory
before success. Concurrent reads see complete old or new files. This assumes a
local Unix filesystem which honors rename and fsync durability, private storage
owned by the service, and trustworthy parent directories/mounts. Filesystem
snapshots, power-loss fault testing, distributed filesystems, hostile local
filesystem operators and disk controller behavior were not validated.

Blob payloads are bounded by `max_blob_bytes` (default 64 MiB; configurable
1 byte–1 GiB), keys by 64 KiB, and concurrency by two operations per instance.
The payload bound applies to native *encoded* bytes, including the native codec
marker. Blob batch deletion rejects more than 4096 keys before deleting any.
Filesystem I/O uses the OS storage stack; an unresponsive mount can occupy the
two operation slots. There is no replication or guarantee against subsequent
loss of a disk after a successful durable write.

Lookup values are at most 1 MiB, keys at most 64 KiB, with 64 concurrent
operations per instance. Remote operations and metadata checks have a five
second bound and are never automatically retried. A timeout or connection loss
can mean an operation was applied but its result is unknown; the service returns
an error, not success. In particular, never blindly retry an increment after an
unknown result. Redis marker validation and each data operation execute in the
same independent atomic Lua script. This prevents a successful increment after
the selected database loses its marker; it does not provide durable Redis
replication. Configure Redis persistence and backups according to the intended
loss tolerance; disposable tests intentionally disable persistence.

Local lookup leaves are **ephemeral and process-local**. They are rejected when
a native cluster coordinator is enabled. A process restart loses their values,
counters and leases despite retaining routing metadata; use Redis when that is
unacceptable. They never evict live values, counters, locks or leases. An insert
at `max_entries` fails while existing keys can still be updated if their byte
budget permits. Each leaf also has `max_bytes` (default 64 MiB for old configs;
allowed 4096 bytes–1 GiB). Its conservative retained-allocation accounting
includes 4096 bytes of fixed leaf overhead, 512 bytes per entry for tree/entry
structures, allocated key/value capacities, and a second key allocation when an
expiry index is needed. Growth is checked before changing the live value,
counter or TTL. Deletion and expiry release the accounted charge. This bounds
retained data; allocator overhead, fragmentation and in-flight caller buffers
are not a hard RSS limit. Choose conservative entry and byte capacities for
small machines. Expired entries are reclaimed with bounded work (up to 128 per
mutation). Prefix deletion retains only one temporary key at a time.

Both leaf types use signed 64-bit counters and return errors on overflow without
changing the counter or its TTL. TTLs and lock/lease durations must be
1–2,147,483,647 seconds; zero and larger values are rejected before mutation.
No TTL means persistent until explicit deletion (or process loss for local
leaves). Increment without a new TTL preserves an existing TTL. Local counters
are typed and reject increments of byte values; use separate namespaces for
typed values and counters. Redis follows INCRBY's integer-string interpretation.
Lease tokens compare exactly across the full unsigned 64-bit range. An expired
lease cannot be renewed or released. Lock renewal intentionally follows the
native API's unconditional replacement behavior; use token leases for ownership.
Generic `key_get` retains each native leaf's existing representation: local
counters return `None`, local locks deserialize empty bytes and local leases
use big-endian u64 bytes; Redis counters and leases are decimal ASCII and Redis
locks contain a decimal expiry timestamp. Opaque byte values deserialize
unchanged on both leaves. Read counters through `key_incr` with delta zero and
use the dedicated lease methods for ownership checks. Do not interpret backend
internal lock/lease payloads as an interchangeable application value format.

Prefix deletion treats prefixes literally, including Redis glob characters;
an empty prefix is a no-op. It fans out sequentially to all leaves, with an
overall five second bound. Each local leaf rejects more than 4096 matches before
deleting within that leaf. Each Redis leaf scans at most 1024 pages with a COUNT
hint of 128. Redis SCAN is not a snapshot; concurrent inserts can survive and
COUNT is a server hint, not a strict reply count. Redis is an authenticated,
trusted backend, not an arbitrary untrusted RESP server. A later leaf failure
can leave partial prefix or batch deletion; callers receive an error and can
explicitly retry this idempotent operation after resolving the failure. There
is no all-or-nothing multi-shard transaction.

## Migration and cutover

Do not turn this on over a nonempty native filesystem blob directory, an existing
Redis database, or an Enterprise layout. No implicit format migration is
implemented. Before cutover, stop all writers and workers; back up the source
data, native registry, encryption keys and configuration; inventory all referenced
blobs and lookup state. Prepare separate empty new storage with a new immutable
anchor. Copy through the public native blob decode/encode APIs using a separately
reviewed offline migration tool, preserving logical keys, and verify complete
counts, digests and native readability. Such an inventory/copy tool is not part
of this increment. Retain the original store unchanged until restore testing and
validation are complete. Do not dual-write between layouts or resume writers
against a partially copied destination.

For volatile counters/leases, either migrate from a consistent stopped snapshot
with explicit remaining TTLs and token checks, or wait out all rate windows and
leases before a coordinated restart. Never claim uninterrupted distributed
rate-limit/lease safety across an empty-state cutover. Enable the environment
file and matching registry selection only at the verified cutover boundary.
Reverting requires stopping all writers again and reconciling writes made since
cutover; merely deleting the environment variable is not a safe rollback.

Adding, removing or relocating a shard uses this same offline migration process
with a *new* anchor and validated explicit map. Do not edit the anchor or marker
files to force a changed layout to start. Backup and restore anchors, leaf
markers and payloads together. A missing shard must be restored, not replaced
with an empty directory/database. There is no supported online resharder.

## Synthetic validation

From the repository root, with the pinned dependencies cached and Rust 1.100:

```sh
cargo +1.100.0 check --offline --locked -p store --no-default-features
cargo +1.100.0 test --offline --locked -p store --no-default-features --features redis --lib community_shards
STALWART_TEST_REDIS_BINARY=/path/to/valkey-server \
  cargo +1.100.0 test --offline --locked -p store --no-default-features --features redis --lib community_shards::tests::remote -- --ignored --test-threads=1
```

The opt-in Redis tests start only new disposable loopback servers on an ephemeral
port, use only synthetic data, disable persistence, and destroy their own test
processes/directories. They never connect to production. Tests cover native
dispatch, ranges, reopen/delete/replace, legacy rejection, map drift, missing
leaves, corruption/write failures, concurrency, capacity preservation, overflow,
lease ownership, TTL bounds, literal prefixes and authenticated database identity
loss/unavailability. See the branch's validation record for actual command
results; these instructions alone are not a claim that a command passed.
