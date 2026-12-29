<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# Mail operations increment — 2026-12-23

This increment adds separately scoped delivery feedback and version-pinned runtime
credentials. Independent secondary-backup adapters were committed separately in
`b4eb6daee`. These components target the Community build of this personal fork;
no Enterprise feature gate, protected snippet or generated schema is changed.

## Components

- [Delivery feedback](delivery-feedback/README.md): optional startup bindings add
  bounded generated-message attribution to durable authenticated native queue
  acceptance. The companion correlates a single recipient, persists recipient
  HMACs and immutable observations, and retries the same event against a fixed,
  independently authenticated receiver. The [receiver protocol](delivery-feedback/RECEIVER_PROTOCOL.md)
  defines the application integration. Only explicit correlated SMTP outcomes are
  reported. Native OTLP loss can omit feedback; bridge durability begins after
  authenticated ingestion commits. No complaint is inferred.
- [Runtime secrets](runtime-secrets/README.md): separately authorized KV2 enrollment
  uses CAS; runtime delivery pins an exact version into a new private tmpfs
  generation. Verified TLS, static endpoint addresses, bounded reads, no proxy or
  redirect fallback, and receipt-last generation creation fence the delivery path.
  Manager IAM remains authoritative. No service is automatically restarted.
- [Independent backups](operations/DESTINATIONS.md): typed storage configuration and
  an optional second restic repository, with encrypted transfer staging and
  separately scoped credentials. Recovery from the secondary is independent of
  the primary repository and password. Local checks contacted no cloud account.

Provider-specific infrastructure, cloud account configuration, mailbox migration
plans and application acceptance harnesses are maintained with the deploying
application. Shared configuration examples use reserved example hosts and explicit
operator-supplied endpoints. Protocol adapters may name the service they actually
implement; their configuration does not select a production hosting provider.

## Evidence and deployment boundaries

Use component evidence rather than treating the historical
[2026-12-22 checkpoint](VALIDATION.md) as a current aggregate test count:

| Area | Evidence |
| --- | --- |
| Secrets | [Five Rust checks, six CLI groups, five network groups, unit syntax and raw dependency scan](runtime-secrets/VALIDATION.md) |
| Feedback | [Bridge/native acceptance and dependency qualifications](delivery-feedback/VALIDATION.md) |
| Backup destinations | [Real local adapter and independent restore groups](operations/DESTINATIONS_ACCEPTANCE.json) |
| Protected source boundary | [Byte-preservation verifier](native/verify-native-scope.py) |

Acceptance peers, messages, identities and credentials are synthetic. Exact local
binary/source fingerprints bind the recorded results. Recovery policy caps
retained messages at **1,000** and refuses deletion if capture cannot succeed.
Internal engineering review and raw dependency advisories are documented; a clean
lockfile or independent third-party audit is not claimed. Optimized-server capacity
validation remains incomplete while security remediation is in progress.

Live rollout requires target-host acceptance: network and SMTP-egress policy,
manager response/IAM denial checks, private service credentials, filesystem
encryption and restore, runtime system-SQLite requirements, DNS/PTR and
DKIM/SPF/DMARC, certificates, sender policy, external alerts and controlled mailbox
migration. No live mail or cloud infrastructure was deployed by these changes.
