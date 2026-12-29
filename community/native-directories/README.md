# Native Community directory authority and LDAP replicas

This code runs inside the Community Stalwart server, in `crates/directory` and
`crates/common`. It adds explicit domain routing to existing directory registry
objects and independently managed LDAP replicas. It is not a sidecar, shared-instance
tenant isolation or an Enterprise feature unlock. Existing SEL-only fields,
snippets, license gates and generated registry/schema files are unchanged.

Set `STALWART_COMMUNITY_DIRECTORIES_FILE` before starting the server to a private
0600 regular JSON file, at most 64 KiB. The policy is captured on first startup
directory initialization; replacing the file or changing the environment requires
a process restart. Ordinary registry reloads rebuild the configured directory
instances, retain the startup policy and clear affected authentication/recipient
caches. Changing the authority policy is an operational migration: stop traffic,
review existing accounts/aliases/groups, restart and test before resuming traffic.

```json
{
  "version": 1,
  "routes": [
    {"domain": "retailer.example", "directory_id": "EXISTING_REGISTRY_DIRECTORY_ID"}
  ],
  "ldap_replicas": [
    {
      "directory_id": "EXISTING_REGISTRY_DIRECTORY_ID",
      "endpoints": ["ldaps://ldap-a.example:636", "ldaps://ldap-b.example:636"],
      "connection_timeout_ms": 1000,
      "total_timeout_ms": 5000,
      "unavailable_cooldown_ms": 30000
    }
  ]
}
```

Replace the placeholders with the canonical directory IDs exposed by the
existing registry administration interface. The policy cannot create registry
objects or specify user credentials, directory mappings or new LDAP filters.
Configure those through the existing Community LDAP directory object first.
All referenced IDs must exist; replica policies must resolve to initialized LDAP
directories. Malformed/unknown fields, duplicate domains/IDs and invalid bounds
produce startup configuration errors. The file need not contain passwords;
service-bind credentials still come from the existing directory configuration.

At most 256 explicit domains, 32 LDAP replica groups and 2..8 unique fixed
endpoints per group are allowed. Directory IDs must fit the registry's document
ID namespace. Domains are ASCII DNS labels, case folded; Unicode names require
their explicit ASCII/punycode form. Wildcards, ports, whitespace, trailing dots,
empty labels and ambiguous addresses are rejected. Routing never follows domain
suffixes or guesses a default directory. No policy file preserves ordinary
Community behavior. A policy with only `ldap_replicas` adds HA to selected LDAP
directories without turning on explicit domain routing.

## Explicit authority behavior

When `routes` is nonempty, each requested domain must be listed. Basic logins need
a complete address; there is no appended default domain, automatic directory
fallback or cross-domain `target%master` impersonation. Same-domain master login
still needs the existing impersonation permissions. The recovery administrator
also needs a qualified allowed authority under this mode; an emergency procedure
must account for that before enabling the policy.

Basic authentication, OIDC directory selection, visitor selection and SMTP
external-recipient lookup use the configured directory IDs. Host-based IdP
selection requires an explicit matching domain. An issuer hint cannot select a
different directory. External bearer routing requires a qualified username or
consistent qualified identity claims (`email`, `preferred_username`, `upn`);
missing, malformed or conflicting authority is rejected. Token decoding here is
only a bounded routing hint (16 KiB maximum), and existing OIDC authentication
still verifies issuer, signature, audience, expiry, access and account permissions.
Native Stalwart-issued API keys, app passwords and first-party OAuth keep their
existing account-bound credential checks; the policy does not invent a new token
or bypass those checks.

The returned identity must remain in the requested domain, and the existing
directory-instance ownership check still runs before account synchronization.
Foreign-domain account aliases, group membership references and group aliases
are rejected before registry writes. This intentionally rejects cross-domain
directory aliases until a separate explicit delegation design exists. A cached
registry domain with configured aliases pointing to different directory IDs is
ambiguous and rejected. An unlisted requested alias cannot borrow the canonical
domain's route. Existing internal passkey accounts do not silently become an
alternative authentication path for an externally routed domain.

An external directory's bad credentials, missing account or authority error does
not fall back to another directory or local password validation. SMTP external
recipient absence is terminal under explicit routing; it does not trigger a
catch-all or another domain's directory. Existing masked-address functionality
retains its own registry checks. This is directory authority isolation, not
complete tenant isolation for storage, administrators or processes. Use the
separate-instance-per-business deployment model for those boundaries.

## LDAP replica behavior

Each replica group creates ordinary Community **single-endpoint** LDAP directory
instances from one existing directory's mapping/bind/TLS template. The independent
endpoint list supplies the complete ordered set; the template URL does not become
an extra fallback. A template with another enabled multi-server mechanism is
rejected rather than nesting or repurposing it. Every peer must represent the
same replicated identity authority; this policy cannot prove directory consistency.

LDAPS or mandatory StartTLS is required. `allowInvalidCerts` and disabled hostname
verification are rejected. Custom trusted CA certificates and optional client
identity use the existing Community TLS configuration; its validation remains
active. Endpoints cannot contain URL credentials, a DN path, query or fragment.
Only the private startup file controls endpoints; incoming users cannot choose
an endpoint, directory or domain mapping.

Attempts follow configuration order. Concrete transport failures (connection
refused/reset/aborted, disconnected channels/EOF and LDAP network timeouts) mark
that endpoint unavailable for the cooldown. Subsequent traffic skips it until
the monotonic cooldown expires, then tries it in normal order again. There are
no background authentication probes and no attempt to authenticate against a
second peer after invalid credentials, absent users, LDAP result/authority errors,
TLS/certificate errors, filter errors or unknown failures. All-cooling endpoints
fail unavailable immediately. Health is shared by requests within that directory
instance and resets when it is rebuilt/restarted; it is not distributed health.

Connection/LDAP-operation timeout is 50..10000 ms; the overall authentication or
recipient operation has one 100..30000 ms budget, including pool waits, retries,
group lookup and local password verification. The total timer never restarts
when a peer changes. Deadline expiry ends the request without another attempt.
Cooldown is 100..300000 ms. Pools are limited to 1..32 connections per endpoint.
Ordinary single-endpoint LDAP may perform its existing same-endpoint transport
retry; the independent group's overall budget also bounds that work.

Native directory errors are classified before conversion into tracing context;
only an explicit internal transport-unavailable marker permits replica fallback.
Protocol result codes, certificate validation and unknown I/O errors do not gain
that marker. Production logs/telemetry retain existing server configuration;
do not enable raw credential-bearing tracing or expose private configuration.

## Source and validation

Implementation: `crates/directory/src/native_policy.rs`,
`backend/ldap/replicas.rs`, `core/config.rs`, `core/dispatch.rs`; native hooks in
`common` authentication, directory synchronization, SMTP routing, storage and
reload. The registry schemas are generated outputs; their source generator and
authoritative input were not present in this checkout's ordinary source tree.
No generated schema files were edited. This independent startup file's schema
is defined by its deny-unknown-fields Rust structures.

Functional tests use Python 3/OpenSSL temporary TLS LDAP peers and the real
Community `Directory::authenticate`/`recipient` paths. No live directory, mail,
tenant, deployment or upstream-maintainer contact is involved. See VALIDATION.md
for exact executed checks and remaining acceptance work. The repository's
AGENTS.md permits local work and prohibits AI-generated upstream issues, PRs,
security reports and advisories; those restrictions were followed.
