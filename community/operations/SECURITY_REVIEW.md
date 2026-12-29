# Local defensive operations review — 2026-12-23

Scope: the independent `community/operations` coordinator and the accompanying
mail-history observations/notification increment. Review included source,
dependency analysis, focused regressions, actual local subprocess/repository
tests and synthetic loopback integration. Production policy, remote endpoints,
capacity and live cutover require deployment-specific assessment. No production
services, real recipients, live ACME, upstream reports or external notification
receivers were used.

## Findings addressed

- Private state/config/key files now require effective-UID ownership, private
  modes, regular inode identity and descriptor-relative no-symlink ancestry.
  Locks validate and lock one opened descriptor and detect replaced entries.
  Atomic journal writes use unique exclusive temporary files, durable rename and
  directory sync; interrupted temporary files do not block the next invocation.
  Concurrent target replacement fails closed. The CLI additionally serializes
  commands with its lifetime OS lock.
- Executables require trusted owners/modes/ancestors and are descriptor-pinned
  on Linux. Child calls use fixed argument arrays and a cleared environment,
  bounded output and deadlines. Process-group cleanup covers normal completion,
  timeout and future cancellation while preserving the leader PID until cleanup.
- Quiesced source ancestry is pinned. Source entries must be regular files or
  directories, owned by root/helper/explicit trusted source UID, without
  group/other write. Main-file/SQLite sidecar links, including dangling links,
  are refused. Source ownership and every writer remain explicit trust inputs.
- The service journal is durable before stopping writers. Recovery attempts all
  originally active units even when journal persistence or another restart fails;
  pending state stays conservative. Recovery does not need repository or
  monitoring credentials. Interrupted/failed runs never inherit a green result
  from an older backup. Capture policy changes invalidate previous backup health.
- Source paths, roles, key pairing, overlapping roots/credentials, bytes, node
  counts and traversal depth are checked. SQLite snapshot SQL uses a bound
  parameter. A system SQLite 3.54.0+ in-memory probe precedes source/WAL access.
- Restore requires an explicit immutable snapshot ID and matching instance/
  component contract. Pre-extraction stats bound data and node counts. A private
  staging copy is checked for exact contents, links, size and checksums. Verified
  file/manifest data and directories are synced before atomic no-replace
  promotion; an existing destination is never overwritten.
- Native monitor/renewal and collector publisher credentials are separate.
  Invalid optional renewal keys fail closed. Native/publisher requests use fixed
  private-config endpoints, literal IP allowlists, verified TLS, no environment
  proxy or redirect, bounded bodies/timeouts and sanitized errors. Monitoring
  only emits configured typed checks. A sequence is persisted before sending and
  acknowledgements must match; failed/ambiguous sends consume their sequence.
- Point-in-time restoration instructions now require receiver alert-ordering/
  outbox reconciliation before delivery resumes. Unique event IDs alone do not
  repair rolled-back alert IDs, episodes or revisions. Source sequence repair
  only raises the local floor and never silently resets collector replay state.

The mail-history [review](../mail-history/SECURITY_REVIEW.md) records transactional
outbox/authentication/source-isolation, bounded durable identity and delivery
checks separately. The [certificate guide](CERTIFICATES_HEALTH.md) describes the
native credential and certificate-validation boundary.

## Independent destination increment

The typed Drive adapter accepts only fixed Google client/token fields, a bounded
folder ID and a restricted repository prefix. Unknown fields and arbitrary
rclone remotes/configuration/programs/auth endpoints are rejected. Both executable
descriptors stay pinned through restic's fixed stdio helper; credentials are
passed only through a cleared environment and child output remains bounded and
redacted. OAuth refresh persistence is deliberately not delegated to a mutable
rclone config file.

A separate secondary repository requires a different encryption password and
protected credential paths. Same S3 access keys, same Drive refresh tokens and
overlapping same-provider repository locations are rejected. An encrypted local
relay divides copying into two subprocess phases, so cloud credential sets never
coexist in one child environment. A durable policy/snapshot-bound journal records
pending work; full destination read-data verification precedes health success.
Failures retain encrypted retry state and cannot erase the primary receipt or
leave source services stopped. Discard removes only the owned local relay, never
remote snapshots. Secondary restore/check can operate without primary keys.

Tests include exact mock argv/environment checks and actual encrypted secondary
copy, retry, wrong-password refusal, missing-primary recovery and real rclone
stdio protocol with a private local backend. No live cloud account was used.
[Destination acceptance](DESTINATIONS_ACCEPTANCE.json) binds the executable and
verified release archives used; [operator guidance](DESTINATIONS.md) states the
remaining provider authorization/rotation/capacity requirements. A folder/prefix
is not OAuth downscoping, and different credential strings do not prove separate
provider principals. A broader already-issued token remains broader. Dedicated
identities, minimal grants, separately held recovery keys and private filesystem
quotas remain required deployment controls. No new Rust dependency was added.

## Dependency audit

The unsuppressed [raw audit](dependency-audit.json) refreshed RustSec on
2026-12-23, database commit `6c06395c4661f1b5e775137d274fe4a5b7bab578`.
Audit exit status is **1** for the existing `libsqlite3-sys 0.30.1`
**RUSTSEC-2026-0459** bundled-SQLite advisory; no new HTTP/TLS findings or
informational warnings were reported. SQLx uses `sqlite-unbundled`; the built
helper links `/usr/lib/libsqlite3.so.0`, verified version **3.54.0**. Runtime
version fencing precedes source opening. Runtime linkage qualifies the finding;
the package report remains non-clean and no advisory ignores were added.

Restic is an independently installed executable. Acceptance used official 0.20.0
release bytes verified against its published SHA256SUMS; see
[backup evidence](BACKUP_ACCEPTANCE.json). This is an integrity/provenance check,
not a package vulnerability assessment or a signature-verification claim. The rclone 1.76.1 archive used in the destination fixture was likewise checked
against published SHA256SUMS; this is not a signature or vulnerability-assessment
claim. Keep the OS, restic, rclone, root CA store and system SQLite maintained
independently.

## Residual operational boundaries

Private host administrators, config owners, declared source owners and source
writers are trusted. Root compromise or compromise of a shared helper identity
crosses that identity's boundary. Use separate identities/instances/keys and
repositories per business, with VM isolation where required. Repository tags do
not separate tenants. Configured S3 endpoints are trusted administrative egress;
their credentials are passed only to the cleared child environment.

Known writers must all be quiesced. SQLite statements and synchronous filesystem
I/O have byte/node bounds but no internal wall-clock deadline; outer systemd
supervision and durable `ExecStopPost` recovery are required. A stuck kernel,
lost host or full state filesystem needs independent supervision. Reserve disk
headroom and enforce quotas on private encrypted staging/storage. Failed restore
staging is retained for review, never promoted automatically.

An operations credential can falsify its own health. Native permissions are
object/task-type wide: companion certificate/domain allowlists do not narrow the
native key itself. Keep native `includeSecrets=false`, restrict API source IPs,
use limited permissions and a distinct renewal credential. Registry inventory
does not prove served TLS/chain/revocation state; a pending task does not prove
certificate issuance. TCP acceptance does not establish application readiness.

Notification delivery is at least once with bounded retries/dead letters and
requires receiver deduplication plus ordering reconciliation after rollback.
Shared host/disk exhaustion, independent alert-channel availability, remote S3
delivery, remote database snapshots, production restore/cutover, HA and load
behavior remain deployment work. No security-certification claim is made.
