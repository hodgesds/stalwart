# Scoped runtime secrets

This independent AGPL Rust binary enrolls secret bundles in a Vault KV2-compatible
manager and delivers a **specific version** into a new private tmpfs directory.
It uses the operations companion's anchored filesystem helpers. HTTP uses verified
TLS, an explicit IP resolver allowlist, no proxy, no redirects and no implicit
retries. Errors and receipts exclude secret values, HTTP bodies and tokens.

Configure the HTTPS origin, allowed endpoint addresses and KV2 API prefix for the
selected manager. The example uses the standard `/v1/secret` prefix; compatible
managers may use a different fixed prefix. Verify the response contract and real
IAM denial behavior in the target deployment. Local fixtures do not establish
interoperability with a hosted provider.

Commands take `COMMAND --config /absolute/private.json`:

- `plan` validates configuration and prints version/scope metadata without contacting the manager.
- `enroll --input /absolute/private-bundle.json --cas N` creates version N+1, matching
  the configured version. Use a separately authorized writer on an operator machine.
- `deliver --target /run/stalwart-secrets/business-a/v42` reads only the pinned
  version, validates every key/value and writes one private file per key. Existing
  targets are refused. `receipt.json` is written last; incomplete directories must
  never be consumed. The target's parent must already be private and on tmpfs.

The secret bundle is a JSON object of 1–32 nonempty string values; names use lower
case ASCII letters, digits, `.`, `_`, `-` (no leading dot), maximum 64 characters. Values maximum 16 KiB,
whole bundle maximum 60,000 bytes. No environment interpolation or executable secret
providers. Binary keys may be base64 strings understood by the consuming service.

## Enrollment and rotation

Use separate manager paths and IAM credentials per business **and per service**.
The runtime read identity needs access only to its exact data path/version; it must
not list, write, delete or read other bundles. Verify this with the selected manager's
IAM policy, rather than treating the local allowlist as an authorization boundary.
The writer credential is optional and should be absent from deployed VM configs.
Terraform creates infrastructure metadata only; credentials are never tfvars,
Terraform data-source results, cloud-init content or image assets.

Bootstrap the reader using [systemd encrypted credentials](https://www.freedesktop.org/software/systemd/man/latest/systemd-creds.html):
`LoadCredentialEncrypted=manager-reader:/etc/credstore.encrypted/business-a-reader`.
Create that encrypted credential on the destination host using `systemd-creds
encrypt --with-key=host --name=manager-reader INPUT OUTPUT` (or TPM-backed policy
where available). The input/output arguments are paths, never literal tokens.
Protect the input and remove it after verified installation. Encryption with the
host key does not protect a running host from root compromise. Keep an independent
manager recovery identity outside the VM and its hosting account, and never store it in the
backup bundle it unlocks. No helper command changes the host's systemd key.

The unit example reads `/run/credentials/stalwart-secrets-business-a.service/manager-reader`.
Its private config chooses that absolute path. `RemainAfterExit=yes` keeps a
successful fetch active for consumers ordered after it; restarting a consumer does
not rerun the immutable generation fetch. An explicit fetch-unit restart against an
existing target is still refused. Configure runtime directory ownership
for the fetch identity; PID1 may then copy the selected generation's individual
files into each service using `LoadCredential=name:/run/.../v42/name`. Use the
consumer's file-based secret configuration for `%d/name`. Credential files must not
be passed through EnvironmentFile or command-line values.

For rotation: create a new provider credential first where supported; enroll using
the current version as CAS; pin the new version in the fetch config; deliver to a
new directory; inspect the completion receipt; update the consumer to that immutable
generation; restart/reload it explicitly; verify service health; finally revoke the
old provider credential. A successful KV write does not rotate an SMTP password,
re-encrypt a database, invalidate sessions or restart a service. Those operations
remain provider-specific. Never regenerate data-encryption/HMAC/recovery keys during
routine transport-password rotation. Coordinate migrations when their format demands it.

A failed/uncertain enrollment is not automatically retried: inspect the manager's
version history using operator access, then choose the correct CAS/version. Deleted,
destroyed, mismatched or unavailable versions fail closed; there is no stale fallback.
Partial delivery directories remain private for inspection/removal. No background
process watches or activates them. Do not start a consumer after a failed delivery.

Runtime memory necessarily contains secrets. Tmpfs avoids normal disk persistence,
but may be swapped unless the host's swap policy prevents it; restrict core dumps,
ptrace, service identities and host privileges. A compromised process can read its
own delivered credentials. Independently scoped services limit that credential's reach.
