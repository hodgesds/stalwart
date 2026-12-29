# Connect delivery history on a systemd host

The management screen and the history collector are separate components. An
`inactive` collector cannot serve observations. A running collector also needs
an explicit operations connection before the management dashboard can read it.

For a host using `stalwart.service`, user `stalwart`, and the existing management
policy `/etc/stalwart/private/management.json`, run this from an updated checkout
of `community/mail-operations-v1.4.0` as root:

```sh
bash community/native/install-history.sh
```

The installer requires Rust, pkg-config, libclang and maintained system SQLite
**3.54.0+ development files**. It checks SQLite before changing any services. It
builds only the independent collector, with one Cargo job, no release LTO, and
16 codegen units. The main Stalwart executable and mail database are unchanged.

The command explicitly installs and starts the collector, connects the read
policy, and restarts `stalwart.service`. Its systemd unit uses a dynamic user,
private state directory, a loaded credential and loopback-only networking. The
installer refuses conflicting unit/drop-in files or existing connection settings.
Review such conflicts on the host; do not delete an existing policy to bypass
that check. A collector with multiple configured sources requires its existing
source ID as the command's single argument.

The installer preserves the existing management policy, all its grants, the
collector's existing configuration and its credentials. It generates a private
collector configuration only if none exists. It creates or reuses:

| File | Purpose |
| --- | --- |
| `/etc/stalwart-mail-history/config.json` | Root-only collector credentials/configuration |
| `/etc/stalwart/private/operations.json` | Fixed loopback source and existing history reader account IDs |
| `/etc/stalwart/private/history-read-token` | Source read credential, mode 0400, owned by Stalwart |
| `/etc/systemd/system/stalwart.service.d/community-history.conf` | Operations-policy startup environment |

Only accounts already granted management `history` read access are included.
Native `sysAccountGet` permission still applies. No account is created, no grant
is added, and no ingest, acknowledgement or HMAC credential is copied into the
Stalwart reader policy. The authenticated readiness probe verifies the collector's
exact source with redirects and HTTP proxies disabled before restarting Stalwart.
The connection remains read-only; it cannot acknowledge alerts or send mail.

Open `/api/community/management`, sign in normally, then select **Delivery &
alerts**. This connection works with the existing fork binary; rebuilding the
main executable is needed only to obtain the revised explanatory UI messages.
The settings notice is separate from live data: collector settings remain
host-managed rather than exposing its root-only credentials to Stalwart.

## Send observations to the collector

Starting the collector does not configure Stalwart's exporter or reconstruct old
events. In the native Stalwart administration UI/API, create a dedicated
`OtelHttp` tracer with these settings:

| Field | Value |
| --- | --- |
| `url` | `http://127.0.0.1:4319` for the default collector listener |
| `httpAuth` | Bearer using the selected source's **ingest** credential through native secret storage |
| `enableLogExporter` | `true` |
| `enableSpanExporter` | `false` |
| `eventsPolicy` | `Include` |
| `events` | The explicit [queue/delivery allowlist](../mail-history/README.md#connect-community-stalwart), including `delivery.attempt-start` |
| `level` | Include the configured levels of the selected events |
| `lossy` | `false` |
| `throttle` | Start at one second |
| `allowInvalidCerts` | `false` |

The exporter appends `/v1/logs`. Keep credentials in protected files/native secret
storage; do not print them or put them in URLs, shell arguments or shell history.
The installer does not have native administrator credentials and therefore does
not create this tracer. Use supported native configuration rather than editing
RocksDB or the storage bootstrap JSON. Default local alert evaluation and outbound
notifications remain disabled until separately configured on the host.

## Diagnose a connection

```sh
systemctl status stalwart-community-mail-history --no-pager
journalctl -u stalwart-community-mail-history -n 80 --no-pager
journalctl -u stalwart -n 80 --no-pager
```

An inactive or failed collector needs its journal checked. A missing connection
returns native operations 404; an unreachable/unverified collector returns 502.
A valid management login lacking an operations reader grant returns 403. An empty
successful dashboard means no retained observations for the selected window;
verify exporter ingestion with staging mail before relying on it. The dashboard
counts observations, not unique messages or proven inbox delivery.

For an existing custom layout, use `connect-history.py --help` instead of this
fixed-path installer. It supports `--dry-run` and `--probe`, refuses to overwrite
conflicting outputs, and never prints credentials. Set the resulting
`STALWART_COMMUNITY_OPERATIONS_FILE` in your service's environment and restart
Stalwart after the collector is healthy.
