# Independent native Community operations console

The active branch targets v1.4.0 with Rust 1.100.0. Earlier validation
receipts remain historical; see [the integration record](../REBASE_V1_4_0.md)
for current results and deployment limits.

This is an independently authored native HTTP console for this local Community
branch. It serves its own HTML/CSS/JavaScript and connects the existing independent
[history companion](../mail-history/README.md). It does not load, modify or replace
the separately licensed upstream administration UI. Existing Enterprise/SEL gates,
licensed snippets and generated registry files are unchanged. It adds no native
shared-instance tenant authorization and sends no mail or outbound notifications.
Local development follows [AGENTS.md](../../AGENTS.md); do not create AI-generated
upstream issues, PRs, security reports, advisories or pushes from this work.

The console is **disabled by default**. It serves a public, data-free sign-in
template at `/api/community/operations` only when explicitly configured. All data
reads require a Stalwart-issued native API key or OAuth bearer token and an
explicit native operator account-ID allowlist entry with effective `sysAccountGet`.
Basic and query-string credentials are rejected. The standalone console UI still
accepts API keys; the [management screens](COMMUNITY_MANAGEMENT.md) use native
OAuth sign-in for the same fixed history source. Native
permission/IP/expiry checks still apply; the existing authentication in-flight
guard remains alive throughout a read. An allowed operator can read the entire
fixed companion source, not only that operator's own mailbox. Treat this as an
instance-operations permission and use a dedicated least-privilege API key.

## Private startup configuration

For the standard local systemd layout, use the [history setup installer and
runbook](HISTORY_SETUP.md). It preserves existing management grants and collector
credentials, installs/starts the collector and connects only its read credential.
The manual policy format below also supports custom host layouts.

Set `STALWART_COMMUNITY_OPERATIONS_FILE` to an absolute private regular JSON file
(mode 0600, no group/other permissions). It is loaded once before listeners start;
malformed/unsafe policy fails startup. Restart to apply reviewed changes. A reload
of the ordinary registry does not change this policy. The fixed source/endpoint
and read credential are never selected by a browser request.

```json
{
  "version": 1,
  "instance": "mail-instance-1",
  "source": "mail-node-1",
  "endpoint": "http://127.0.0.1:4319/",
  "allowed_upstream_ips": ["127.0.0.1"],
  "allow_loopback_http": true,
  "read_token_file": "/private/operations/history-read-token",
  "operator_account_ids": [7],
  "title": "Mail operations",
  "accent": "#176b63",
  "logo_png_file": null
}
```

Replace numeric `7` with the native internal account/document ID of an existing
operator, **not** the base32-encoded JMAP ID text. The allowlist accepts 1–64
unique IDs and rejects the recovery administrator sentinel (`u32::MAX`). Use
supported native account administration to establish the operator's effective
`sysAccountGet` and issue an API key. Do not grant a broad administrator role just
to view telemetry. Stalwart API keys use `API_` plus URL-safe unpadded base64 of
28 bytes, as defined in Community
[`credential.rs`](../../crates/common/src/auth/credential.rs). Use native supported
credential tooling; no key issuance or MFA enrollment is implemented here.

The token file must be an absolute, private **read-only regular file (0400)**
containing exactly the companion source's 64-hex-character **read** token, with
an optional final newline. It cannot be an ingest or acknowledgement credential.
The console first calls the companion's read-only status endpoint on every data
request and checks its returned source exactly. A wrong-scope/revoked token or
source mismatch fails closed. Token permissions cannot be proven by file syntax;
the companion performs authorization. No companion credential is returned to the
browser. Rotate the companion token and native API key through their respective
supported tooling, replace private files and restart; rotation is manual.

The example is documentation, not an installed configuration. Protect parent
directories and service identities too. Leaf symlinks, nonregular files, public
permissions and files larger than configured caps are rejected; inode/device and
permissions are checked again on the opened file. Filesystem owners/root remain
trusted and can replace a configuration between restarts. Private files are not
an encrypted secret store. No unit is installed or activated by this code.

The endpoint must be an exact origin URL with a trailing `/`, no path prefix,
userinfo, query or fragment, and an explicitly allowlisted **literal IP**. DNS
names/discovery are unsupported. Unspecified/multicast, link-local/metadata,
broadcast and IPv4-mapped IPv6 endpoints are rejected. Remote endpoints require
verified HTTPS with the literal IP covered by the certificate; certificate bypass
and custom roots are not exposed here. Plain HTTP is restricted to opted-in
loopback. HTTP proxies and redirects are disabled. Apply host network egress
controls in addition to the literal-IP allowlist. The native browser-facing
listener must use trusted TLS and private operator network controls when accessed
across a network; do not expose recovery mode publicly.

## Independently scoped branding

`title` is 1–80 UTF-8 bytes without controls. It is rendered using `textContent`.
`accent` is exactly `#` plus six hex digits and is served as its own tiny CSS file.
Optional `logo_png_file` is an absolute private regular file, loaded at startup.
This implementation supports only nonanimated RGB/RGBA **PNG**, at most 32 KiB
and 256×256 pixels, 8-bit channels, standard compression/filter and no interlacing.
PNG signature, bounded chunk layout and CRCs are checked; only IHDR/IDAT/IEND
chunks are accepted, so metadata/animation is excluded. The server does not decode
compressed pixels; supply a reviewed valid image. WebP, SVG, HTML, remote image
URLs, scripts and tracking assets are unsupported. Branding affects only this
console. It does not alter login/email/webmail/upstream administration branding.
The data-free template, title, accent and optional logo are public when enabled;
never put private information in branding.

## GET-only native read API

Every response uses `Cache-Control: no-store`, `nosniff`, no-referrer, frame denial
and a restrictive same-origin CSP. No CORS permission is supplied. Cross-site or
same-site Fetch Metadata requests and foreign/ambiguous Origin headers are rejected.
Data routes reject unknown and repeated query parameters, arbitrary URLs, source
IDs, tokens, raw addresses and request-selected upstream methods/paths. Writes
return 405. The only upstream POSTs are the companion's explicitly enumerated
read/query endpoints; no incoming POST body is forwarded.

| Native GET route | Fixed companion read | Accepted bounded query |
| --- | --- | --- |
| `/status` | `GET /v1/history/status` | None |
| `/metrics` | `POST /v1/history/dashboard` | `window_minutes` 1–1440, default 60 |
| `/history` | `POST /v1/history/query` | `limit` 1–100 (default 50), nonnegative `after_id`, optional 64-hex `queue_ref`/`recipient_ref`, bounded Unix-second `from`/`until` |
| `/alerts` | `POST /v1/history/alerts/query` | `limit` 1–100 (default 20), positive `before_id` |
| `/alerts/{id}` | `GET /v1/history/alerts/{id}` | Positive numeric alert ID, no query |

All routes are relative to `/api/community/operations`. Success is wrapped as
`{"instance":"configured-instance","source":"configured-source","data":...}`.
Returned source markers are verified in status, dashboard, events and alerts,
including each item of lists. The companion remains the source authorization
boundary; the native wrapper does not merge different source datasets. Unknown
input returns 400; unsupported methods 405; absent/invalid native credentials
401; missing native permission/allowlist entry 403. An unavailable, oversized,
wrong-source or rejected companion response returns a redacted 502. This also
means an unavailable/not-found companion alert is a generic 502 here, rather
than passing through upstream error bodies. Disabled console returns 404.

The browser keeps its native key only in page memory, clears the password field
immediately after opening, and never puts keys in URLs, cookies or browser storage.
Read fetches use GET, `credentials: omit`, `cache: no-store`, and `redirect: error`.
Clear access, page exit and current-session 401/403 remove the key and rendered
private data. Generation guards prevent late responses from restoring cleared
data or clearing a replacement login. Untrusted telemetry is rendered as text;
there are no inline scripts, third-party assets or HTML rendering of telemetry.

Metrics are bounded retained **observations**, not unique messages, chargeback
rates, inbox-delivery proof, open/read receipts or complete delivery records.
The companion's dashboard sample is at most 5000 indexed observations and marks
truncation. Queue/recipient references remain pseudonymous and sensitive. Source
isolation is not customer/retailer authorization or shared-instance tenancy.
There is no acknowledgement, outbound notification, mail retry, recovery action,
configuration edit, account-management control or write-capable token in this UI.

## Limits and audit

The wrapper admits 120 requests per minute globally, including unauthenticated
requests and static assets; its fixed window resets at restart. At most four data
requests can authenticate/read concurrently. It has a one-second upstream connect
timeout, three seconds per upstream request and six seconds total for the status
preflight plus data read. Native authentication retains its existing limits too.
Path length is at most 256 bytes; query length at most 1024; configuration at most
16 KiB, token file 128 bytes. Status/detail replies are limited to 16 KiB and
other upstream replies to 256 KiB before JSON parsing. Bodies are not streamed
unboundedly into the browser. The native server/reverse proxy remains responsible
for connection/header/body limits, TLS and host resource policy. No rate limiter
claims protection against arbitrary network saturation or a compromised host.

The console emits existing native `store.data-iterate` telemetry with fixed
`community_operations_read`, numeric operator ID, enumerated action and boolean
outcome. It never adds a credential, email address, query, response body, endpoint,
source string or file path to this audit event. Native authentication has its own
established audit behavior. Configure an appropriate independent telemetry sink
and retention; this event is not a new tamper-resistant audit database. Omit
Authorization headers and sensitive query values from all proxy/access logs.

## Native integration seams

Root integration adds the independent module and exact path dispatch in either build edition in
[`api/mod.rs`](../../crates/http/src/api/mod.rs):

```rust
pub mod community_operations;
// In the native management path match:
"community" if path.get(1).copied() == Some("operations") => {
    community_operations::handle(self, req, session).await
}
```

Before boot/listeners, either build edition calls
`http::api::community_operations::startup()` and terminates with a fixed redacted
error on failure. The same private-file validation, explicit operator grants and
native permissions apply in both builds; no existing Enterprise gate is enabled
or changed.
`crates/http/Cargo.toml` adds only the already-locked reqwest 0.13 dependency using
its existing rustls/http2/stream features; there are no package upgrades.

## Validation

Run from the worktree, using Rust 1.100 and the shared native target:

```sh
CARGO_TARGET_DIR=target/native-v1.4.0 CARGO_BUILD_JOBS=2 \
  cargo +1.100.0 test --offline --locked -p http@1.4.0 --no-default-features community_operations -- --test-threads=2
CARGO_TARGET_DIR=target/native-v1.4.0 CARGO_BUILD_JOBS=2 \
  cargo +1.100.0 clippy --offline --locked -p http@1.4.0 --no-default-features --all-targets --no-deps -- -D warnings
PYTHONDONTWRITEBYTECODE=1 python3 crates/http/src/api/community_operations/browser.py
PYTHONDONTWRITEBYTECODE=1 python3 crates/http/src/api/community_operations/validate_native.py \
  --server target/native-v1.4.0/debug/stalwart \
  --fixture target/native-v1.4.0/debug/examples/community_fixture \
  --history /path/to/stalwart-community-mail-history
```

The Rust tests use actual synthetic loopback HTTP peers for fixed read protocol,
source validation, redirect/error/oversize rejection and timeouts, alongside
private-file, authorization, input, branding, response-header, concurrency and
global-ingress boundaries. Chromium fixtures at 1280px and 390px exercise actual
console JavaScript with synthetic responses, literal-text rendering, GET-only
memory credentials, pagination and late response/logout/denial behavior. The
separate native runner uses disposable native stores, real native account/API-key
authorization, the real history companion with two synthetic sources, and private
startup files. It seeds only disposable local SQLite telemetry and sends no mail.
No external service, production data, deployment, upstream contact or push occurs.
Native TLS ingress, remote-certificate operation, browser-to-native end-to-end TLS,
load/soak testing and rollout remain operator acceptance work.

Validation result, 2026-12-22: **6/6 native Rust tests passed**, native HTTP check
passed, strict native HTTP Clippy (`--all-targets --no-deps -- -D warnings`) passed
without allowances, rustfmt check and `git diff --check` passed. Chromium fixtures
passed at both 1280px and 390px. The actual native-server/history-companion runner
passed all **six acceptance groups**: static console/private PNG/CSP; actual native
API-key permission and allowlist checks; two-source history/metrics/alerts reads;
GET/input/Origin boundaries; immutable/source-mismatched/unsafe startup policy;
and credential-free process logs. Logs are `/tmp/native-operations-check.log`,
`/tmp/native-operations-tests.log`, `/tmp/native-operations-clippy.log` and
`/tmp/native-operations-acceptance.log`. No ignored tests or warning allowances
were added. The root full Community binary build also passed; the runner used
that integrated binary, not a mock native authentication wrapper.
