<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# Community extensions on Stalwart v1.4.0

The local publication branch `community/mail-operations-v1.4.0` is based directly
on upstream `8bfeff87acb50e58a4a101fc65802dee424736d6` (v1.4.0). The rebase and
fresh compatibility checks are complete. The original development history is
preserved on `community/mail-operations-20261222` through
`cd5a58f8142a32d32a948acf53d8d1f1606cf4f2`. The publication branch consolidates
those changes without including the original application infrastructure or
provider deployment examples in its files or custom commit history.

The branch is prepared locally for review and push. This operation does not
publish a remote branch or propose an upstream contribution.

## Compatibility changes

- Port native storage dispatch to the v1.4.0 enum locations and `BlobOpts`
  interface. Encoded blobs are decoded once before applying requested ranges;
  the new regression covers compressed full/partial/out-of-range reads and
  replacement.
- Move deleted-account retention capture to the active public account-destruction
  module after the upstream module reorganization, preserving capture before
  deletion and purge.
- Adapt the three Community authority lookups to the public directory-ID map.
  They use the same configured identities and fail closed on a missing mapping;
  independent review found no default-directory fallback.
- Use the shared bounded private-file reader for SMTP attribution policy,
  retaining Linux descriptor checks and fail-closed behavior elsewhere.
- Align the history companion's exact `libc` version with the existing
  operations/feedback seam and regenerate the two affected companion locks.
- Pin Rust 1.100.0 for the native v1.4.0 graph. Upstream `smallvec` requires this
  compiler; no MSRV bypass or Enterprise feature is used.

## Fresh validation

All results below use fresh evidence for this release. Historical
2026-12-22/23/28 artifacts outside the new v1.4.0 directories remain v1.3.2
receipts; their server hashes and dependency graphs are not v1.4.0 proof.

| Check | Result | Evidence |
| --- | --- | --- |
| Full Community debug server and fixture, Rust 1.100.0, SQLite/PostgreSQL/MySQL/Redis, no default features | Passed; all 2952 tracked crate/package inputs including assets stayed identical during build | [Build record](native/validation-v1.4.0/build/OWNED_INTEGRATION.json) |
| Native recovery, operations/Origin, SMTP attribution, authority and private-file unit checks | 27 passed | [Build checks](native/validation-v1.4.0/build/OWNED_INTEGRATION.json) |
| Explicit directory policy and LDAP transport/TLS/authority tests | 10 passed | [Directory checks](native/validation-v1.4.0/build/OWNED_INTEGRATION.json) |
| Native storage, including disposable PostgreSQL 18.6 and Valkey 9.1.2 | 29 unique tests passed | [Storage record](native/STORE_V1_4_VALIDATION.json) |
| Strict selected storage and email/HTTP/SMTP/JMAP Clippy | Passed with warnings denied and no allowances | [Storage](native/STORE_V1_4_VALIDATION.json), [integration](native/validation-v1.4.0/build/OWNED_INTEGRATION.json) |
| Actual native directory/SCIM/quota, retained-mail recovery and operations console/history | 21 acceptance groups passed | [API report](native/validation-v1.4.0/api/REPORT.json) |
| Actual native certificates and SMTP attribution/capture | 10 acceptance groups passed | [Companion readiness](security-review/v1.4.0-20261228/READINESS.json) |
| Fresh native capture through the real independent bridge and consuming application API | 4 groups passed; application-specific receipt retained by the consumer | [Interoperability status and receipt hash](security-review/v1.4.0-20261228/READINESS.json) |
| Changed history/feedback companion seam | 48 history + 9 feedback tests; strict Clippy/build/format passed | [Companion readiness](security-review/v1.4.0-20261228/READINESS.json) |
| Upstream protected bytes | 202 mixed files / 2511 snippets and 93 whole protected files unchanged | [Final scope check](native/validation-v1.4.0/scope.json) |

The exact tested debug server SHA-256 is
`0c0904544bd2a99850a93861d22951673ea5e8e1af83188cc61ace2df00acb88`;
the fixture is
`b950b011e17ede23e2bdda55c984ad131f329e7263592dff7bbe55aea926f804`.
Build receipts record checkpoint `b64b5c27f` plus the actual uncommitted input
hashes before and after compilation. A later evidence/commit update does not
change which inputs produced those binaries. The final source comparison checks
that the committed native inputs still match those tested inputs.

## Dependency review

The fresh whole-lockfile scans are retained with no ignored advisories. The
exact SQLite-only graph and the tested four-feature server graph both use
`lz4_flex` 1.0.1, `rsa` 0.10.0 and `libsqlite3-sys` 0.41.0; the older LZ4/RSA
versions flagged in the full lockfile are absent from those graphs. The patched
optional `ammonia` 4.2.7 is also absent from these selections. Active maintenance
warnings remain documented.

The independent companions still report the `libsqlite3-sys` 0.30.1 advisory.
Their unbundled SQLite engine and minimum-version fence are qualified against
system SQLite 3.54.0; this is not a patched binding version or a clean-lockfile
claim. See the raw scans, exact feature graphs and qualifications in
[the fresh review](security-review/v1.4.0-20261228/README.md).

## Reproduction and remaining gates

```sh
python3 community/native/verify-native-scope.py --base 8bfeff87a
CARGO_BUILD_JOBS=2 cargo +1.100.0 build --locked -p stalwart \
  --no-default-features --features sqlite,postgres,mysql,redis
```

The command above reproduces the original AGPL3-only four-backend acceptance
artifact. The fork's current default build enables all optional production
backends/protocol integrations and retains the original AGPL3/SEL datastore
edition through the `enterprise` Cargo feature. Independent management screens,
operations and mail recovery also work in that build. `dev_mode` remains an
explicit opt-in; avoid `--all-features` for production. Keep the build edition
matched to an existing store; no cross-edition migration or marker rewrite is
performed. Protected implementations, snippets, license gates and generated
schemas match this upstream release. The preservation check is a byte comparison,
not a legal opinion or provenance proof.

These checks use Linux, fresh disposable stores, private synthetic credentials
and literal-loopback peers. No production state, external mail, DNS/ACME, cloud
resources or upstream contact was used. The security work is an internal
engineering review, not a third-party certification.

Optimized release/performance/capacity testing, production staging and an
in-place upgrade of existing v1.3.2 stores/recovery capsules remain separate
release gates. Real MySQL and remote database TLS integration, production
replication/persistence/failover and non-Linux builds are not established by
these tests. The private-file features fail closed off Linux. Policy/unit tests
and static review do not establish live authentication across two independently
configured OIDC/LDAP directories. The operational isolation assumption remains
one instance, OS identity, data store and key set per business.
