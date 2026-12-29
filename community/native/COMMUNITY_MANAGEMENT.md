# Community management screens

This independently authored UI is embedded in this fork at
`/api/community/management` in either build edition. Build/install the updated server from
`community/mail-operations-v1.4.0`; an upstream binary does not contain it.
It does not require an Enterprise key. No Enterprise gate or generated schema is changed.

A plain `cargo build --release` includes these screens, every optional
production backend/protocol integration and the original AGPL3/SEL datastore
edition. `--features enterprise` makes that edition selection explicit when
rebuilding for an existing AGPL3/SEL store. The independent screens, native
sign-in client and served navigation shortcut work in either build edition;
private policies and native permissions still determine access. Upstream license
checks are preserved. Keep the build edition matched to the store as described in
[the build guide](README.md#existing-database-edition). Do not use `--all-features`
for production because it also selects `dev_mode`.

The standard `/admin/` HTML includes a separate **Community management** shortcut
when this feature is configured. The shortcut appears when the admin navigation
is visible and opens a new tab. It does not share the standard UI's tokens.
The new UI has its own sidebar linking the available sections and a link back
to native administration. The downloaded upstream WebUI bundle stays unchanged.

## Sign-in and authorization

**Sign in with Stalwart** opens Stalwart's native sign-in/consent flow using
Authorization Code with S256 PKCE. Passwords and MFA remain on that native page.
The built-in client uses an exact policy-pinned callback and requests native full
scope; account permissions still apply. Normal `/login` and `/auth/token` routes
must be available. Dynamic client registration is not used.
No external identity provider is required. An existing native API key is also
supported for operators; it must have the required effective native permissions.

Every private request requires both native `sysAccountGet` permission and an
explicit numeric account-ID grant in the private management policy. Account,
token scope and IP restrictions remain authoritative. Administrators are not
automatically granted access. Recovery-mode administrators, Basic credentials,
ordinary mailbox accounts and unlisted operators cannot access this API.
Feature read/write grants are separate; a read grant alone cannot mutate data.
The native recovery API additionally enforces its existing capture/operator
policy and `sysAccountGet`, `sysAccountUpdate`, `jmapEmailImport` permissions.
Certificate inventory uses native JMAP and requires `sysCertificateQuery` and
`sysCertificateGet`. These are native object permissions, not metadata-only
property grants: the account can also use native APIs directly. Keep native
secret inclusion disabled and grant only the permissions required for the role.

The management access token is held only in page memory and discarded on logout,
page exit or a maximum 15-minute client session. Refresh tokens are discarded.
The underlying native credential expiry/revocation is separate. API keys remain
valid until native expiry/revocation; signing out only clears this page's copy.
Use native passkeys/MFA and least-privilege operator accounts. Do not embed a
server administrator key in an integration, browser bundle or config example.

## Enable on the host

Choose an existing regular native operator account, grant it `sysAccountGet`,
and record its numeric account ID. The generator accepts `jmap:ENCODED_ID` from
native `x:Account/get` or a decimal numeric ID. It does not create accounts,
passwords, roles or keys. The recovery administrator is deliberately ineligible.

Create protected directories; adjust the service user/group for your installation:

```sh
sudo install -d -m 0700 -o stalwart -g stalwart /etc/stalwart/private
sudo install -d -m 0700 -o stalwart -g stalwart /var/lib/stalwart-management
sudo -u stalwart python3 community/native/create-management-policy.py \
  --origin https://mail.example.com --instance mail-example \
  --operator-id jmap:REPLACE_WITH_ACCOUNT_ID \
  --output /etc/stalwart/private/management.json \
  --journal-directory /var/lib/stalwart-management
```

The default is **read-only**. To permit branding edits, include `--write branding`.
Add existing component policies with repeated arguments such as
`--document history=/etc/stalwart/private/history.json`. Documents are read-only
unless their feature is also in `--write`. The generator never overwrites an
existing policy and does not print credentials. All referenced files must be
private, at most 64 KiB and readable by the Stalwart identity. Writes require
private writable parent directories and a private writable receipt directory.
The daemon repeats descriptor-based mode/ownership/hardlink/symlink checks.
Keep component binding documents separate from grants and server configuration
except the generated branding entry, which deliberately points to the management
policy itself; only its title/accent can be edited through HTTP.

Add this environment setting to the service's existing systemd configuration:

```ini
[Service]
Environment="STALWART_COMMUNITY_MANAGEMENT_FILE=/etc/stalwart/private/management.json"
```

Then reload systemd and restart Stalwart. Invalid/private-file-unsafe policy
fails startup. Configuration is loaded at startup. The browser cannot enable a
disabled native feature, add operator grants, choose file paths or change units.
Native public URL/trusted-host configuration must include this same origin.
The configured `origin` must exactly match the browser origin (no trailing slash,
path, credentials or query). HTTPS is required except literal loopback HTTP for
local tests/SSH forwarding. Preserve the original request path and Host through
your reverse proxy; do not expose a plaintext listener publicly.

## Screens and limits

| Screen | Implemented controls and data |
| --- | --- |
| Delivery & alerts | Existing source-scoped history/metrics/alerts, first 50 history rows; bounded history/alert settings |
| Mail recovery | First 50 redacted retained records, confirmed restore to original account, bounded retention/capacity settings |
| SQL blob replicas | Existing profile timeout/cooldown/size limits; no replica endpoint, TLS or credential edits |
| Storage shards | Configured blob size ceiling; immutable topology, identities and ownership remain host-managed |
| Directory routing | Redacted domain mappings and bounded LDAP transport timeouts; no authority or credential edits |
| Businesses & provisioning | Existing isolated instance/domain bindings and configured per-account quotas; no shared-instance tenant administration |
| Backups & restore | Safe capture ceilings and fixed installed job triggers; browser cannot choose a restore snapshot/target or shell command |
| Certificates | First 50 native metadata records, expiry thresholds and configured fixed jobs; no private key output/upload |
| Delivery feedback | Bounded retention, correlation ceilings and retry count; bindings/tokens remain host-managed |
| Runtime secrets | Pinned secret version and fixed enrollment job; secret values and paths are never returned |
| Console branding | Independent management title/accent, effective after restart; native operations console PNG remains in its separate policy |
| My change journal | Current operator's most recent 50 receipts only |

Only fields actually present in each configured JSON document are editable.
Unconfigured components show a setup message. History requires the existing
operations/history companion policy; mail recovery requires its separate native
policy. A management grant does not bypass either component's authorization.
See [host history setup](HISTORY_SETUP.md) to install/start the collector and
connect existing history readers. Collector settings can remain host-managed
while the live dashboard works; do not bind its root-only credential file as a
management settings document.
This UI is not an upstream Enterprise dashboard/history/tenant implementation.
Topology changes, creating bindings, migrations, key rotation and granting access
remain host/native-administration operations.

Saves use a scalar allowlist, revision compare, bounded JSON, file locking and
atomic private replacement. They preserve credentials and all other JSON fields.
Saves return **restart required**; they do not restart any process or run a full
component configuration validation. Review and restart the affected component.
Changes to a companion's policy do not take effect by restarting only Stalwart.

## Fixed jobs and durable receipts

Host administrators may add policy `actions` entries with keys `id`, `feature`,
`label`, `unit`. Example:

```json
{"id":"backup-now","feature":"backups","label":"Capture coordinated backup","unit":"stalwart-community-backup.service"}
```

Only validated, preconfigured `.service` names are accepted. The browser supplies
an action ID, typed confirmation and random request ID, never a unit/command/path.
The service executes fixed `/usr/bin/systemctl start --no-block -- UNIT` without
a shell or inherited environment. Install/review these root-owned units first.
Use narrowly scoped polkit rules, such as
[`management-polkit.rules.example`](management-polkit.rules.example), for exactly
those units. Do not grant generic sudo/systemctl or let the Stalwart user edit
unit files, scripts or polkit rules. Recheck both systemd and filesystem access
on the target host; local API acceptance does not execute host jobs.

Jobs run in their own systemd unit so a coordinated backup can stop Stalwart
without terminating itself. A response means **accepted**, not completed.
The status control reports current unit state, not proof of that request's
successful completion. Confirm the job's own result/report and restore drill.

Private durable receipts are reserved before a change is attempted. An exact
completed request replays its result. An interrupted/uncertain receipt is never
automatically retried, and a new ID cannot bypass a pending receipt for the same
feature. Review the file/job and receipt on the host before manually resolving
it. Receipts are limited to 512 files; there is no automatic pruning or HTTP
delete/reset endpoint. Preserve/archive reviewed evidence using host procedures.

## Security and verification

Private responses are no-store and use restrictive CSP/no-framing/no-referrer
headers. Mutations require the exact pinned Origin, JSON, a custom confirmation
header and explicit write authorization; same-site sibling origins are denied.
The API bounds requests to 32 KiB, a 3-second body read, four concurrent private
requests and a process-wide 180 requests/minute ingress budget. Add the host's
normal proxy/network limits. The browser uses text-only DOM insertion and clears
private state/late responses on logout. Root or a compromised Stalwart process
can access its configured files; the UI does not create a host privilege boundary.

Run the Rust tests, browser regression and actual native acceptance separately:

```sh
cargo +1.100.0 test --locked -p http@1.4.0 --no-default-features \
  --features store/sqlite community_management
node community/native/validate-community-management-browser.mjs
python3 community/native/validate-community-management.py \
  --server target/debug/stalwart --fixture target/debug/examples/community_fixture
```

The browser regression uses a synthetic loopback API and real Chromium; it checks
all sections, PKCE wiring, confirmation, read-only controls, logout cleanup and
1280/390-pixel layouts. Native acceptance runs the real server on disposable
SQLite with actual account/API-key permissions, redaction, CSRF checks, atomic
edits, replay/stale protection, key revocation and unsafe-startup rejection.
Optional `--webui /absolute/local/webui.zip --browser
community/native/validate-community-management-oauth.mjs` also tests native OAuth
in Chromium and the served navigation hook against an unchanged local official
bundle, treated as a black box. No SMTP, DNS, production data or host jobs are used.

The local [2026-12-29 validation receipt](MANAGEMENT_VALIDATION_20261229.json)
records the tested debug SQLite artifact and scope. It also records a transient
readiness timeout followed by a passing isolated retry; this is not a production
startup reliability or release/RocksDB acceptance. Build the server with the
datastore features and edition required by your host before installing it.

The later 2026-12-29 edition-compatibility change passed full 13-backend compile
checks in both build editions. In the AGPL3/SEL build with SQLite, 32 focused tests
passed: 11 management, six operations, one native client, 10 recovery and four
feedback attribution tests. Formatting and protected-source preservation checks
also passed. These are compile/unit/loopback-proxy checks, not a production
RocksDB startup, release-link validation or a cross-edition migration rehearsal.
The earlier native/browser receipt remains scoped to its recorded AGPL3-only
artifact.
