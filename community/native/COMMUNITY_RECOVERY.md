# Native Community mail recovery

The active branch targets v1.4.0 with Rust 1.100.0. Earlier validation
receipts remain historical; see [the integration record](../REBASE_V1_4_0.md)
for current results and deployment limits.

This local AGPL Community implementation retains encrypted mail before the
native `emails_delete` mutation and before account-destruction tasks unlink
mail blobs. It is opt-in and independent of Enterprise archival code. Existing
Enterprise implementations and licensing gates are unchanged. This independent
policy and its capture/restore hooks now work in either build edition. Keep the
build edition matched to the native store and do not transplant recovery state
between editions without a tested migration.

It recovers retained RFC5322 content, received time and allowed keywords into
the target account's Inbox using native `EmailIngest` and its quota checks.
It does not recreate an account, credentials, original mailbox paths/UIDs,
threads, calendar, contacts, files, identity settings or a complete backup.
Registry and other transactional reads stay on the primary store.

## Startup policy

Set `STALWART_COMMUNITY_RECOVERY_FILE` to an absolute private JSON file, for
example `/etc/stalwart/community-recovery.json`. No WebUI/schema settings are
generated or modified. Restart to apply policy changes.

```json
{
  "instanceId": "5bcbf7de79e34a29968778b1ab720ec7",
  "initialize": false,
  "directory": "/var/lib/stalwart/community-recovery",
  "keyFile": "/etc/stalwart/community-recovery.key",
  "retentionSeconds": 604800,
  "maxBytes": 1073741824,
  "maxRecords": 1000,
  "maxMessageBytes": 16777216,
  "operatorIds": [42],
  "captureAccountIds": [100, 101],
  "captureAllAccounts": false,
  "allowCrossAccountRestore": false
}
```

For the **first bootstrap only**, set `initialize: true` and provide an absent or
empty private capsule root. Newly created directories and parents are fsynced.
After the first successful startup, atomically replace the private policy with
`initialize: false` **before restarting**. An existing manifest plus
`initialize: true` rejects startup. Normal startup requires the existing root,
manifest and every leaf directory; missing storage is an operator incident,
never an authorization to silently create an empty store. Failed/interrupted
bootstrap leaves are not automatically adopted; inspect them before any explicit
reinitialization. Preserve files rather than deleting them to clear an error.

The instance ID is a stable, unique 32-character lower-case hex identifier.
The key file contains one base64-encoded **dedicated randomly generated
32-byte server-held key**. Use a separate key per isolated instance and from
all other server/session/blob keys; generate and provision it through your
normal secret-management process. Do not commit, print, send in API requests
or share it between instances.

Policy/key files must be regular non-symlink private files with no group/other permission
bits. The capsule root and its `records`, `states`, `identities` subdirectories
must be private real directories (0700); new files are created as 0600. New directory entries are fsynced with their
parents before startup/capture can succeed; file updates fsync their data and
containing directory too. Put
policy/key parents under administrator control. The root's parent must already
exist; the server creates only the root and immediate subdirectories. No
request accepts arbitrary file paths or keys.

The policy rejects unknown fields, invalid IDs and unbounded limits. Retention
is 60 seconds through 30 days; encrypted payload/state/identity capacity is
1 MiB through 1 TiB, 1–1,000 capsules and up to 64 MiB per message. The root
manifest/lock and filesystem allocation overhead require additional disk space.
Each envelope is bounded to 32 KiB; target identity serialization is also bounded
to 32 KiB. Every capture reserves a separate 128 KiB encrypted-state allowance
plus codec overhead for claim/receipt growth before the native deletion can proceed. There
are up to 64 allowlisted operators and up to 10,000 selected account IDs; the
private JSON file itself is bounded to 32 KiB. Select either explicit account
IDs or `captureAllAccounts: true`, never both. Check capacity and message-size
limits before opting in: capture failure fails the selected deletion/purge
closed rather than silently losing recoverability.

Capsules, state/receipts and identity bindings use existing native `BlobOpts`
AES-256-GCM with a purpose/instance/capsule-bound storage key. Plaintext capsules
are rejected explicitly. The encrypted manifest pins the instance ID and key
fingerprint; the service refuses to adopt existing capsule files under a new
manifest, instance or key. Encryption protects retained files, not a compromised
running process with access to its dedicated key.

## Operator API

Every endpoint requires native authenticated headers, the exact numeric operator
ID in `operatorIds`, and **all** native `SysAccountGet`, `SysAccountUpdate` and
`JmapEmailImport` permissions. This dedicated list is an additional restriction,
not an alternative to native authorization. Native authentication rate and
concurrency limits still apply. Query-string tokens and cross-origin requests
are not accepted. Explicit Origin scheme/host/port must match the actual native
listener, independently of Sec-Fetch-Site. A TLS-terminating proxy must preserve
the public authority and use TLS to the native listener for browser origins;
server clients can authenticate without an Origin header. Keep these endpoints behind the normal authenticated admin
transport/access controls; production administration should use HTTPS.

* `GET /api/community/recovery?accountId=100&limit=50&after=<capsule-id>` lists
  numeric account/document IDs, captured/expiry timestamps, status and receipt
  IDs. `accountId` and `after` are optional; `limit` is 1–100. The returned `after`
  cursor is the last capsule ID. Random IDs provide a stable lexicographic scan,
  not a chronological snapshot; repeat scans when concurrent capture is active.
  No RFC822, address, subject, keyword or account name is returned.
* `POST /api/community/recovery/<capsule-id>/restore` requires JSON
  `{ "requestId": "<new-32-lower-case-hex-id>" }`. The bounded body is at most
  1024 bytes, with unknown fields rejected. By default only the **same original
  account ID, registry name and createdAt timestamp** may receive the mail.
* Recovery of a deleted account's mail requires an operator to create/select an
  active replacement account separately, enable `allowCrossAccountRestore`,
  and explicitly send both `targetAccountId` (numeric ID) and
  `targetCreatedAt` (Unix timestamp). The exact fresh target registry identity
  must match. Names/IDs are never used to infer a replacement automatically.
  The target must pass normal native account/token permissions, header limits
  and ingest/quota checks. Mail is ingested into Inbox.
* `DELETE /api/community/recovery/<capsule-id>` permanently erases that retained
  copy and receipt. It **does not** erase active/restored mail, account data,
  other capsules, external copies or backups, and it does not recall an
  in-flight restore. A pending restore cannot be erased while ingest may run.

Before a new ingest, the API checks that the original document no longer exists
in the primary store. An authenticated completed-receipt replay runs first so a
new mail reusing the old native document ID does not invalidate that receipt. A capsule captured before a later deletion-batch rollback remains
unrestorable while that original exists. A successful restore has new native
mail IDs; its stored receipt is returned on an exact request/target replay.
Other request IDs cannot ingest that capsule again. A needs-attention response
uses HTTP 409 and a fixed machine-readable error. Input errors are 400,
unknown/expired capsules 404, capacity 507 and local storage unavailability 503.

## Interrupted operations and retention

The service writes/fsyncs a Pending claim **before** starting native ingest.
After that point any error or interruption may have occurred after a native
store commit, so it must not be retried automatically. A failed native restore
is stored as `needs_attention`; startup changes interrupted Pending claims to
`needs_attention`. Concurrent callers can claim a capsule only once. There is
no API or automatic worker that resets uncertain claims to Ready.

An operator must inspect the target's native mail and normal audit logs before
deciding what happened. Keep the capsule request ID and candidate document IDs
with that review. Do not edit state files or resend the capsule as a workaround:
that can create duplicate mail. A confirmed successful receipt allows an exact
same-request replay; a lost/uncertain receipt deliberately requires review.

Retention is finite for **every** state, including pending, needs-attention and
restored records, and for deleted-account identity bindings. A 30-second local
worker purges expired copies; capture/list/claim also purge before proceeding.
Crash-orphan/temp files expire using the same bounded period. The service must
be running to execute cleanup; purge occurs on the next startup after downtime.
Retries deduplicate a captured mail version without extending its expiry, and
acknowledge it only after decrypting and validating the existing payload and
envelope. A leftover state from an interrupted erase never counts as a copy.
Deletion capture and native deletion are separate durability domains: a failed
native deletion may leave a harmless retained copy until normal expiry.

The original account identity is saved before its native destroy task is
scheduled and rechecked immediately before purge. Native recovery mode
intentionally skips the normal task manager/scheduler. A deleted-account capsule
therefore remains blocked while the source archive exists; complete native
account purge in normal mode with the account-maintenance role enabled before
restoring that mail to a replacement account. A destruction task predating
recovery opt-in, an expired/missing identity binding or a conflicting reused ID
fails the selected purge closed. To complete a deliberate hard deletion without
retention, an administrator must explicitly remove that account from this
startup selection (or temporarily disable this recovery startup policy entirely), restart, then permit normal native
purge to run. This is an explicit policy change, not an indefinite retention
exception. Erasing an individual capsule alone does not disable a future
selected deletion capture. Apply your own legal/retention policy before opt-in.

## Local operational boundary and backups

The capsule store is **single-process on a local filesystem**. A lifetime
`instance.lock` OS lock rejects a second process. It is not a shared NFS/cluster
repository, distributed queue, multi-node restore coordinator or disaster
recovery system. Native store/blob awaits never run while the capsule filesystem
mutex is held; bounded synchronous filesystem operations run on blocking tasks.
Scanning encrypted metadata has a cost. This version supports at most 1,000
retained records; per-message account capture scans can be quadratic. It is
intended for small deployments and does **not** claim large-mailbox readiness.
An indexed/batch retention implementation and load validation are required
before raising that ceiling. Benchmark your own disks. No production load or distributed-failure guarantee is
claimed by the synthetic tests.

For a consistent backup, stop the service and snapshot the native data/blob
stores together with the **entire** recovery directory, stable instance ID and
matching dedicated key, preserving permissions. Treat all copies as sensitive
retained mail. A restored old state snapshot can lose receipts for ingests
committed after that snapshot, so restoring the capsule directory alone must not
be followed by automatic replay. Audit/reconcile native target mail first. Do
not run cloned backups with the same live instance identity/key concurrently.

Key rotation is deliberately not an in-place overwrite: a different key fails
the manifest check. Stop the service and use an independently reviewed offline
migration/restore procedure that decrypts, verifies and re-encodes every capsule,
identity, state and manifest under the new dedicated key while preserving AAD,
instance identity, request IDs and statuses. Keep a verified rollback snapshot
and separate key backups. No automatic key-migration command is supplied here.
Deleting files is normal filesystem unlink, not secure media erasure; enforce
backup retention and storage encryption/erasure separately.

Bounded native operational events use `store.data-write`,
`Details=community_mail_recovery`, fixed outcome strings, operator ID (0 denotes automatic system capture), numeric
source/target IDs, and validated capsule/request IDs. They do not include mail
content, names, addresses, subjects, paths or key contents. Configure native
trace retention/export independently; existing normal mail-ingest logging keeps
its established behavior and is not redacted by this feature.

## Validation

Use Rust 1.100.0 with the pinned offline graph:

```sh
export CARGO_TARGET_DIR="$PWD/target/native-v1.4.0"
export CARGO_BUILD_JOBS=2
cargo +1.100.0 test --offline --locked -p email --no-default-features --features store/sqlite,store/postgres,store/mysql,store/redis community_recovery
cargo +1.100.0 test --offline --locked -p http@1.4.0 --no-default-features --features store/sqlite,store/postgres,store/mysql,store/redis community_recovery
cargo +1.100.0 clippy --offline --locked --no-deps -p email -p http@1.4.0 -p jmap --no-default-features --features store/sqlite,store/postgres,store/mysql,store/redis --lib --tests -- -D warnings
cargo +1.100.0 check --offline --locked -p stalwart --no-default-features --features sqlite,postgres,mysql,redis
```

The dedicated tests use synthetic messages, private temporary directories and
local threads only. The separate native-server acceptance fixture passed five groups covering
native authentication/operator allowlisting and Origin denial, actual native
mail deletion/capture/Inbox restore/exact receipt replay, restart and retained
copy erasure, normal-mode HTTP/maintenance-only role, and account destruction
capture with explicit identity-bound replacement restore. Its mode change was
necessary because native recovery mode intentionally disables background tasks.
Strict email/HTTP/JMAP component lint checks pass; wider scheduling/services
Clippy is tracked separately against an unchanged upstream baseline, without
source changes or lint suppressions. Consult the validation artifacts for exact
commands and scope. No production mail,
credentials, servers, deployment or upstream contact is involved.
