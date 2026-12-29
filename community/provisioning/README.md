# Isolated-instance provisioning companion

This independent Rust sidecar provides a deliberately small SCIM v2 Users API
over the **Community** account registry in this checkout's Stalwart 1.3.2.
Each provisioning credential is bound to one fixed administration endpoint,
service account, existing domain ID and email domain. Run a genuinely separate
Community instance per tenant, with separate stores, credentials and network
policy. Distinct URLs alone do not prove that the servers behind them are
isolated. This is **not shared-instance tenant authorization** or a full SCIM
implementation. It does not add license gates or copy Enterprise SCIM code.
For stronger compromise containment, run one companion process, private journal
and OS identity per isolated instance. The optional multi-binding mode isolates
API credentials logically; a compromise of that shared companion process would
expose all credentials and journal data loaded into that process.

All validation so far used synthetic loopback JMAP servers. A real Community
instance and an identity provider still need an isolated staging acceptance
test before use with mailboxes. No mail was sent, deployment changed or upstream
maintainer contacted. Local work follows the repository's [AGENTS.md](../../AGENTS.md):
do not open/draft AI-generated upstream issues, PRs, security reports or advisories.

## Supported API

All endpoints require `Authorization: Bearer <tenant scim_token>` over a TLS
reverse proxy. The companion listens only on loopback. No tenant, endpoint,
domain, account role or upstream credential is accepted from request bodies.
Responses are `application/scim+json`, `Cache-Control: no-store`. IDs are stable
random UUIDs local to the journal; `externalId` is required, immutable and unique
within an isolated-instance binding.

| Operation | Implemented behavior |
| --- | --- |
| `POST /scim/v2/Users` | Create a regular User account without credentials. Required `schemas`, `externalId`, `userName`; optional `displayName`, `active` (default true). Identical external-ID retry returns the existing identity; different content conflicts. |
| `GET /scim/v2/Users/{id}` | Last successfully reconciled managed resource, with weak ETag and `meta.version`. Pending reconciliation returns 503, deleted mappings 404. This is a journal view, not continuous upstream drift detection. |
| `GET /scim/v2/Users` | Managed, ready resources only; `startIndex` 1..100001, `count` 0..100. Deterministic UUID order; count and resources read in one SQLite snapshot. |
| Filter | Only exact `externalId eq "JSON string"` or `userName eq "JSON string"`. Values are SQL parameters. No other filter operators, sorting, attribute selection or exclusions. |
| `PUT /scim/v2/Users/{id}` | Full supported representation, same externalId; requires current `If-Match: W/"n"`. Changes userName, displayName and active only. |
| `PATCH /scim/v2/Users/{id}` | 1..3 `replace` operations on explicit `active`, `userName`, `displayName` paths; same If-Match requirement. No add/remove, pathless objects, filters or extensions. |
| `DELETE /scim/v2/Users/{id}` | Deny Authenticate upstream, then tombstone the local mapping and return 204. Requires If-Match. Repeated delete returns 204. **Does not purge the upstream account, credentials, mail or backups.** Tombstoned names/external IDs remain reserved; recreation is unsupported. |
| `/scim/v2/ServiceProviderConfig` | Authenticated capability disclosure. Patch/filter support means only the subset above. |
| `POST /scim/v2/_reconcile` | Custom, authenticated operation: retry or apply changed configured quota policy to at most 5 identities belonging to this credential. Returns attempted/completed/policyStaged counts. It is not a SCIM standard endpoint. |

User payload example (no shopper or production data):

```json
{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"externalId":"idp-opaque-42","userName":"ada@example.test","displayName":"Ada","active":true}
```

User names must be lowercase ASCII addresses in the configured domain, with a
1..64 byte local part using letters, digits, `.`, `_`, `+`, `-`; leading/trailing
or repeated dots are rejected. External IDs are at most 256 bytes; display names
at most 256 bytes, no control characters. Unknown fields, schemas and extensions
fail closed. Passwords, aliases, `emails`, groups, custom roles, request-selected quotas, domain
creation, ResourceTypes/Schemas discovery, bulk, pagination tokens, SSO, account
purging and automated recovery are unsupported. Unsupported routes return 404;
unsupported payloads/query parameters return a SCIM error. Test identity-provider
compatibility with this subset instead of assuming general RFC compliance.

## Community source correspondence

The protocol adapter was designed from these public Community interfaces in the
checkout; the separately gated SCIM implementation was not a design source:

- [`crates/http/src/request.rs`](../../crates/http/src/request.rs): authenticated
  JSON `POST /jmap` request path.
- [`crates/jmap-proto/src/request/method.rs`](../../crates/jmap-proto/src/request/method.rs):
  registry method names use `x:Account/get`, `x:Account/query`, `x:Account/set` and `x:Domain/get`.
  [`capability.rs`](../../crates/jmap-proto/src/request/capability.rs) defines
  `urn:stalwart:jmap` alongside the JMAP core capability.
- [`crates/jmap/src/registry/get.rs`](../../crates/jmap/src/registry/get.rs),
  [`query.rs`](../../crates/jmap/src/registry/query.rs),
  [`set.rs`](../../crates/jmap/src/registry/set.rs): account read/query/create/update;
  logical AND combines the exact local-part name with the configured domain ID.
- Community portions of [`UserAccount`](../../crates/registry/src/schema/structs.rs)
  and [`structs_impl.rs`](../../crates/registry/src/schema/structs_impl.rs):
  regular User roles, local-part `name`, separate `domainId`, `description`,
  `permissions` and Community `StorageQuota` keyed `quotas`; sets/maps serialize as JSON objects. The companion keeps its
  external-ID mapping locally and never uses the gated account externalId field.
- [`crates/common/src/auth/credential.rs`](../../crates/common/src/auth/credential.rs)
  defines the real `API_` key format: unpadded URL-safe base64 encoding of 28
  bytes. [`authentication.rs`](../../crates/common/src/auth/authentication.rs)
  routes bearer API keys to credential validation and enforces Authenticate.
- [`crates/jmap/src/api/auth.rs`](../../crates/jmap/src/api/auth.rs) and Community
  [`permissions.rs`](../../crates/common/src/auth/permissions.rs): registry
  operation permissions and `can_grant_permissions` checks. The service identity
  needs `sysDomainGet`, `sysAccountGet`, `sysAccountQuery`, `sysAccountCreate`, `sysAccountUpdate`,
  Authenticate and sufficient effective normal User permissions to grant the
  configured default User role. Merely giving it registry operation permissions may
  fail the server's grant checks. It needs no account-destroy permission.

`active:false` sets a Merge permissions object disabling `authenticate`.
`active:true` restores Inherit permissions for the ordinary User role. This
companion owns those managed account permissions. It never requests credentials
in a get, sets a password, modifies existing credentials or creates admins.
Creation with no credentials creates an identity, **not a ready login**; configure
a supported directory or a separate secure credential-enrollment flow. Verify
default User roles do not grant administrative permissions. Authentication denial
does not assert immediate revocation of already connected sessions, removal of
incoming delivery or a data-erasure result; check session/cache behavior in staging.
The Community account set path calls `process_update` and `invalidate_caches`;
[`cache/invalidate.rs`](../../crates/common/src/cache/invalidate.rs) schedules
AccessToken invalidation on a permissions change and removes the local access-token
and corresponding HTTP-auth cache entries. That source correspondence is narrower
than proving cluster-wide propagation or disconnecting every already authenticated
protocol session; the synthetic tests do not exercise those server behaviors.

## Setup and credentials

The independent Cargo workspace uses system SQLite **3.54.0+**, checked through
an in-memory probe before creating or opening the configured journal or its WAL,
and checked again during journal initialization, without bundled SQLite. Build
with `cargo build --release --locked` in this directory. Cached dependencies also support the offline commands in VALIDATION.

Create a dedicated service account on each isolated Community instance and issue
an actual Stalwart API key for it using supported administration tooling. Restrict
its account, API-key permissions and allowed source IPs. Grant checks may require
normal User permissions as explained above; validate the exact effective policy
on a disposable server. Never use a fallback administrator password or a random
string as `admin_bearer`. The config parser verifies API-key syntax, **not its
authority or server validity**. Startup then verifies the fixed native domain ID
and exact ASCII-normalized domain name using `x:Domain/get`; a renamed/missing
domain or missing `sysDomainGet` permission prevents startup. Verification across
all configured bindings has a total 15-second deadline. OAuth/Basic/password authentication, token refresh
and issuing Stalwart API keys are not implemented here.

`secondaryCredential.expiresAt`, revocation, source-IP rules and the server's
permission checks still apply. Schedule manual upstream API-key rotation before
expiry; replace the private configuration and restart. Revocation/expiry produces
redacted 502 errors and leaves changes pending; it never falls back to another
credential. Rotate the SCIM credential by coordinating the IdP configuration and
sidecar restart; simultaneous old/new SCIM tokens are not currently supported.

Create a private config directory, then run the generator. It prompts for the
real upstream key without echo, creates a new random SCIM credential, writes a
0600 JSON file exclusively and **does not print either token**:

```sh
install -d -m 0700 /etc/stalwart-provisioning
python3 deploy/create-config.py /etc/stalwart-provisioning/config.json \
  --tenant instance-1 --endpoint http://127.0.0.1:8080/jmap --loopback-http \
  --account-id SERVICE_OBJECT_ID --domain-id DOMAIN_OBJECT_ID --email-domain example.test
```

No configuration is installed by this repository. The example is a template
with invalid credentials; do not start it unchanged. For automation,
`--admin-token-file` accepts an owned 0600 regular file (at most 512 bytes), not a
token on the command line. Copy the SCIM credential through a secure secret
channel into the IdP; omit request bodies and Authorization from all proxy logs.
The config is loaded once and may contain at most 32 isolated bindings.

Upstream endpoints must be exact `/jmap` URLs with **literal allowlisted IPs**,
no userinfo/query/fragment. DNS names and endpoint discovery are unsupported,
avoiding DNS rebinding. Link-local/metadata, multicast, unspecified, broadcast and
IPv4-mapped IPv6 destinations are rejected. HTTPS verifies WebPKI public trust
roots and the IP certificate SAN; certificate bypass/custom roots are
not provided. HTTP is allowed only on explicitly opted-in loopback. Proxies and
redirects are disabled. For private endpoints use an appropriate trusted TLS
network/proxy configuration; do not disable certificate verification.

The optional hardened systemd unit uses DynamicUser, private credentials,
0700 StateDirectory, no capabilities, filesystem protections and a default
localhost-only egress allowlist. Install the built binary, config and unit only
after review, then use ordinary systemctl operations. A remote HTTPS endpoint
needs a reviewed `IPAddressAllow` override matching the configured IP; the default
will block it. TLS ingress, IdP network access controls and proxy connection/header
limits are operator responsibilities. Never expose the loopback listener directly.

## Durability, capacity and recovery

The SQLite journal contains **identifiable account data**, external IDs and names;
it is not anonymized. Protect and encrypt volumes/backups according to policy.
The service requires a 0700 database directory, a 0600 regular database file and
holds a lifetime exclusive inode lock. One process owns one journal; this is not
HA or a network-filesystem locking design. WAL plus synchronous FULL stores a
pending desired operation before contacting Stalwart. It marks completion only
after an upstream success; SQLite and HTTP are not one distributed transaction.

Each managed upstream account description starts with
`scim-managed:<binding>:<UUID>\n`. Do not edit that marker. After a lost create reply,
the companion queries name/domain and adopts only an exact marker, regular User
role and matching domain. An existing unowned account conflicts rather than being
modified. It is not a cryptographic proof against the upstream administrator,
which is already trusted for that isolated instance. Known IDs are also checked
for the marker/domain/role before every update. Credentials and mail are left
alone. Server-side mutation by another administrator is not continuously policed.

A worker retries pending mappings or applies changed configured quota policy to
at most five mappings in total every minute. It rotates the starting binding
and orders attempts by last-attempt time;
the custom reconciliation endpoint and identical requests can retry sooner. A
stuck conflict remains unavailable and needs operator investigation; there is no
force-adoption/cancel/edit-pending API. A partial upstream operation can already
have happened when a timeout is returned. Replay the same request instead of
changing external IDs. Successful conditional updates followed by a lost client
reply may yield 412 on replay; read the current resource and compare it.

Defaults: 120 requests per minute per authenticated binding; 1200 requests per
minute globally including unauthorized traffic; 16 in-flight requests; 16 KiB
request bodies; 64 KiB upstream responses; 2-second connect, 5-second per-upstream
request and 20-second incoming handler budgets. Counters reset on process restart;
apply persistent distributed ingress controls outside this single process if
needed. The generated JSON can adjust the per-binding budget (1..1000), global
budget (1..10000), and lifetime identity capacity (1..100000; default 10000).
Tombstones and pending mappings count toward identity capacity. Each identity
permits 1000 ordinary revisions; an active identity can still be deactivated and
a ready identity tombstoned at that cap, while reactivation/ordinary edits remain
blocked. The database main file is capped at 256 MiB,
with bounded WAL checkpoint targets. Reserve filesystem capacity for WAL, backup
and temporary writes; it is not a hard total-directory byte quota.

The local operations journal records action, revision and staged/completed phase,
without copying names into event rows. It is operational evidence, not an
independent tamper-resistant audit service. No identities or tombstones are
automatically pruned: losing ownership mappings can duplicate or adopt accounts
incorrectly. Back up the SQLite file with a consistent SQLite backup procedure,
the configuration and the corresponding isolated Stalwart instance under an
explicit retention policy. Restore them together in an isolated test and verify
markers and bindings before reconnecting an IdP. Rebinding a tenant's endpoint,
service account ID or domain fails startup; such migrations need a separately
reviewed procedure. Never delete the journal as an ad hoc repair.

## Operator-owned account quotas

The optional `account_quotas` map belongs to each private tenant configuration;
omitting it is equivalent to `{}` and leaves native quotas unmanaged. It is not
a SCIM extension and IdP/user payloads cannot choose quotas. For example:

```json
"account_quotas": {"maxDiskQuota": 1073741824, "maxEmails": 100000, "maxMailboxes": 50}
```

Keys are exactly the Community `StorageQuota` JSON names in
[`enums_impl.rs`](../../crates/registry/src/schema/enums_impl.rs): `maxEmails`,
`maxMailboxes`, `maxEmailSubmissions`, `maxEmailIdentities`,
`maxParticipantIdentities`, `maxSieveScripts`, `maxPushSubscriptions`,
`maxCalendars`, `maxCalendarEvents`, `maxCalendarEventNotifications`,
`maxAddressBooks`, `maxContactCards`, `maxFiles`, `maxFolders`,
`maxMaskedAddresses`, `maxAppPasswords`, `maxApiKeys`, `maxPublicKeys`,
`maxDiskQuota`, `maxPasskeys`, `maxBookingPages`, `maxPolls`. Limits must be positive;
disk is bytes up to 1 PiB and object limits are at most 1,000,000,000. These are
per-account native limits, not an aggregate business/instance billing quota.
They rely on native Community enforcement; this companion does not intercept
mail or measure storage itself. Lowering a limit does not delete stored objects.

Create sets configured keys. Updates use individual `quotas/<key>` patches,
preserving keys managed elsewhere. Removing a key from config **preserves the
last upstream value**; it does not silently remove a cap. An explicitly reviewed
native-admin action is needed to remove that native limit. Restart to load a
reviewed quota policy. The schema-2 journal records the last confirmed policy;
maintenance or `_reconcile` applies changes to existing ready accounts in bounded
batches. Each policy application uses an ordinary versioned operation, may change
the user ETag, and is crash-retryable. Policy reconciliation stops at revision
1000; operators must investigate capped records rather than assuming every
account updated. Ordinary user mutations also apply current configured limits.
Deleted/tombstoned accounts are not reactivated or policy-updated.

The adapter verifies fixed `x:Domain/get` ID and normalized name immediately
before **every** account write, including retries, deactivation and quota changes.
Native account ownership marker/regular role/domain checks remain required.
The local binding is immutable; endpoint/domain/service-ID changes still need a
reviewed migration. A trusted native administrator can rename/reassign a domain
between preflight and the following HTTP mutation: the operations are not atomic.
Quiesce provisioning during such migrations. This check is a fail-closed ownership
safeguard, not proof of physical instance isolation or shared-instance tenancy.

Remaining work includes real Stalwart/IdP conformance tests, stronger independent
audit, policy-aware account import, controlled retention/recovery, external drift
detection, shared-instance native authorization and any broader SCIM features.

Private local file requirements and restart behavior are documented in [PRIVATE_FILES.md](PRIVATE_FILES.md).
