# Backup destinations and independent secondary copies

The helper supports local repositories, HTTPS S3-compatible storage with an
operator-configured endpoint, and a restricted Google Drive
backend through **restic >=0.20.0 and rclone >=1.76.1**. Restic encrypts every
repository. No custom encryption or cloud SDK is added. Existing local/S3 configs
continue to work when `backup.secondary` is absent.

Install trusted, checksum-verified binaries separately. Tools, ancestor paths,
private credentials and directories follow the ownership rules in [README.md](README.md).
Only explicit arguments and environment values are passed. Ambient cloud
credentials, proxy variables, rclone configuration, shell commands and password
commands are unavailable. TLS verification remains enabled. rclone uses a pinned
executable descriptor and a fixed `serve restic --stdio` command; no listening
HTTP server or caller-defined command is launched.

## Primary S3-compatible storage and secondary Drive example

Keep the existing source/unit/state/staging policy; replace/add these fields in
its `backup` object. This is a configuration fragment, not a complete deployment.
Use the endpoint/region supplied for your storage account. The reserved example
hostname below is a placeholder and has not been contacted by these tests.

```json
{
  "repository": {
    "type": "s3",
    "endpoint": "https://s3.example.net/",
    "bucket": "your-primary-backups",
    "prefix": "business-a/stalwart",
    "region": "your-region",
    "access_key_file": "/run/stalwart-secrets/primary-access-key",
    "secret_key_file": "/run/stalwart-secrets/primary-secret-key"
  },
  "password_file": "/run/stalwart-secrets/primary-repository-password",
  "secondary": {
    "repository": {
      "type": "drive",
      "rclone_binary": "/usr/local/bin/rclone",
      "credentials_file": "/run/stalwart-secrets/secondary-drive.json",
      "root_folder_id": "REPLACE_WITH_REAL_FOLDER_ID",
      "prefix": "backups/business-a"
    },
    "password_file": "/run/stalwart-secrets/secondary-repository-password",
    "automatic": true
  }
}
```

`automatic` defaults to `true` when a secondary is configured. It can be disabled
for explicit `secondary-copy` jobs. A secondary may instead use the same typed
`local` or `s3` repository object as a primary. A local repository must already
exist as a private empty directory before initialization. An S3 destination uses
its own private access/secret files and optional `session_token_file`. Assign a
different provider account/project and least-privilege bucket/prefix policy for
actual failure independence; different strings alone cannot prove provider IAM
separation. The helper rejects equal encryption passwords, overlapping protected
paths, overlapping same-provider repository prefixes and equal S3 access keys or
Drive refresh tokens. Keep recovery copies of each encryption password outside
this machine. There is no automatic bucket/folder provisioning, retention,
forget/prune, forced unlock, permission grant or deletion of remote snapshots.

A live storage-provider integration must independently establish endpoint compatibility,
provider IAM, quota/cost, availability, recovery credentials and successful full
restore. Those are not proven by local tests.

## Restricted Google Workspace Drive authorization

Prepare a **dedicated OAuth client and identity** through the normal Google/rclone
operator authorization flow, using the `drive.file` scope. Use your own client ID.
The helper accepts only this private JSON credential format (0600, no symlinks):

```json
{
  "client_id": "YOUR_CLIENT_ID.apps.googleusercontent.com",
  "client_secret": "YOUR_CLIENT_SECRET",
  "token": {
    "access_token": "YOUR_ACCESS_TOKEN",
    "token_type": "Bearer",
    "refresh_token": "YOUR_REFRESH_TOKEN",
    "expiry": "2027-01-01T00:00:00Z"
  }
}
```

The expiry above is illustrative: preserve the actual OAuth token's RFC3339
expiry. The helper does not run interactive login. It rejects arbitrary rclone
configuration, alternate auth/token URLs, service-account files, impersonation,
external commands, unknown JSON fields and control characters. It fixes the
remote to `operations_drive`, the requested scope to `drive.file`, disables the
ambient config (`--config /dev/null`), and passes credentials only in the isolated
child environment. Local OS administrators and the dedicated helper UID remain
trusted; environment/file isolation is not protection from that UID or root.

`root_folder_id` is mandatory; `shared_drive_id` is optional. Both must be a
10–128 character alphanumeric/underscore/hyphen ID. The repository `prefix` is
1–256 characters, at most eight segments, with each segment starting with an
alphanumeric and containing only alphanumeric, dot, underscore or hyphen. URLs,
`..`, flags, colons and arbitrary remote names are rejected. Shared Drive policy
and membership must be validated separately. Shortcuts and Google Docs are
excluded; repository files are ordinary encrypted restic objects.

The root folder and prefix restrict the configured repository location, **not**
the OAuth token's authority. `drive.file` exposes files created/opened for that
OAuth application; an already-issued broader token is not downscoped by setting
a config value. Authorize the actual minimal grant, create/select the repository
folder under that same client, and verify access using a disposable repository.
Changing the OAuth client ID may make its existing files unavailable. A dedicated
Workspace identity/shared drive can supply an additional administrative boundary;
Workspace edition, organizational OAuth restrictions and storage availability
remain deployment requirements. See the official [rclone Drive backend](https://rclone.org/drive/).

Rclone can refresh an expired access token during one invocation using the refresh
token. This adapter deliberately does not rewrite the credential JSON; token
rotation/revocation and an updated private file are operator/secret-manager work.
If the authorization server rotates the refresh token, securely replace it before
the next command. No claim of live Google authorization or permanent token
validity is made.

## Commands and failure handling

Every command also takes `--config /absolute/private/config.json`.

| Command | Behavior |
|---|---|
| `secondary-init` | Explicitly initialize the separate encrypted repository. |
| `secondary-copy --snapshot FULL64HEX` | Copy one exact primary snapshot through an encrypted local relay, then run a full destination `check --read-data`. |
| `secondary-check` | Read and verify all destination data; persist its check result. |
| `secondary-restore --snapshot FULL64HEX --target NEW_ABSOLUTE_PATH` | Use the existing manifest-verifying, no-replace restore path against the secondary repository. |
| `secondary-discard` | Remove only the owned local encrypted retry relay; never delete destination snapshots. |

Run `backup-init` and `secondary-init` explicitly once, then `backup`. With
`automatic=true`, copying starts only after the primary snapshot is complete,
the source services have resumed, and plaintext capture cleanup has completed.
The primary receipt/journal remains durable if the secondary fails; the command
returns an error so the scheduler sees that failure. `backup-check` checks the
primary and, on primary success, checks the configured secondary.

Each copy uses two restic transfers: primary -> new encrypted local repository ->
secondary. The relay has an independent OS-random password in the private state
directory. A subprocess never receives both cloud credential sets. Snapshots
must match the configured instance hostname/tags and use a full 64-character ID.
Restic preserves copy provenance; retries locate exactly one matching destination
snapshot instead of creating duplicate copies. Content is verified before the
successful JSON receipt names its immutable destination `snapshot_id`.

The relay and `secondary-state.json` survive interruptions. On a failed or
interrupted copy, fix the cause and repeat `secondary-copy` with the journal's
**same** `pending_source` ID. A different snapshot or changed pending repository
policy fails closed. If review determines a retry should be abandoned, use
`secondary-discard` first, then copy the desired snapshot. This does not erase any
already-created destination snapshot. Do not delete journals to hide failures.
A crash before a complete relay marker may require explicit discard. Do not start
a new automatic backup merely to clear a pending secondary copy: it cannot replace
the pending snapshot. Restore/check/init against the secondary do not require the
primary repository or primary credentials, enabling a primary-loss recovery.

Monitor adds `backup.secondary_age` and `backup.secondary_integrity`; copy failure,
pending work or malformed state is critical. Missing history/clock reversal is
unknown, and stale completion/check is critical. Update the collector's fixed
expected checks from `plan` before enabling these checks.

The complete secondary copy has a `timeout_seconds` wall-clock budget in addition
to each bounded subprocess. Listings are bounded to 1 MiB and at most 4096
matching snapshot rows; large repositories need a reviewed retention/archival
policy outside this helper. Copy preflight bounds snapshot bytes/nodes with a
small metadata allowance. Relay/caches/repository encryption overhead can exceed
`max_bytes`; enforce filesystem quotas and reserve disk space. Full read-data
checks can be expensive on metered/large cloud storage. Configure time and systemd
budgets accordingly. This design copies snapshots after primary success; it is
not synchronous multi-region storage or a guarantee against a compromised
administrator who holds both destination credentials.

## Local acceptance

[tests/secondary_smoke.py](tests/secondary_smoke.py) uses actual verified restic
and rclone binaries, disposable encrypted local repositories, synthetic OAuth
values and a fixture-owned fake systemctl. Its rclone wrapper checks the exact
restricted Drive argv/environment, then replaces that fixed remote with a private
**local** backend before executing real rclone's stdio protocol. This proves
process/protocol wiring, separate encryption, copy/retry/recovery and restored
content without contacting Google or exercising production credentials. It does
not prove Google API/IAM/network behavior. Sanitized evidence is stored in
[DESTINATIONS_ACCEPTANCE.json](DESTINATIONS_ACCEPTANCE.json).

The [restic repository documentation](https://restic.readthedocs.io/en/stable/030_preparing_a_new_repo.html)
and [rclone serve restic command](https://rclone.org/commands/rclone_serve_restic/)
describe the established transports used here.
