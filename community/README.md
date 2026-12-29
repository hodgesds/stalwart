# Independent Community mail operations

These local extensions target Stalwart **1.4.0** (`8bfeff87a`) on
`community/mail-operations-v1.4.0`. They include native Community server paths
and independent Rust companions. Protected Enterprise implementations, license
gates, generated registry schemas and the downloaded upstream UI bundle are preserved.
The opt-in management integration adds a separate navigation shortcut to served admin HTML.
New independently authored code is AGPL-3.0-only.

| Component | Purpose | Instructions |
| --- | --- | --- |
| Management UI | Native sign-in, feature read/write grants, redacted settings, fixed jobs and independent branding | [management screens](native/COMMUNITY_MANAGEMENT.md) |
| Native extensions | SQL blob replicas, filesystem/lookup shards, directory routing/LDAP failover, retained-mail recovery and a read-only operations console | [native](native/README.md) |
| Mail history | Source-scoped OTLP observations, indexed history, dashboard, operational observations and durable outbound alerts | [mail-history](mail-history/README.md) |
| Operations | Coordinated encrypted local-store backup/verified restore, certificates, host health and durable operational reports | [operations](operations/README.md) |
| Provisioning | A bounded SCIM Users interface and administrator-owned native account quotas mapped to fixed isolated instances/domains | [provisioning](provisioning/README.md) |
| Delivery feedback | Opt-in native sender attribution, private bounded correlations and durable source-scoped HTTP feedback | [delivery-feedback](delivery-feedback/README.md) |
| Runtime secrets | Version-pinned KV2 enrollment and immutable private tmpfs credential generations | [runtime-secrets](runtime-secrets/README.md) |

The fork defaults to all 13 optional production backend/protocol integrations
and retains the original AGPL3/SEL datastore edition through Cargo's `enterprise`
feature. The independently authored management UI, operations console, mail
recovery and delivery-feedback attribution are also available in this build;
upstream license checks are unchanged.
Build with `cargo build --release` using the pinned Rust 1.100 toolchain. The
build uses one Cargo/CMake job, disables release LTO and uses 16 codegen units to
reduce peak memory; see the [build guidance](native/README.md).
Private startup policies and operator grants still control runtime access.
`dev_mode` remains an explicit opt-in; avoid `--all-features` for production.
Explicit feature lists in packaging recipes override these Cargo defaults.
Follow each component's validation instructions; compiling all backends does not
establish live integration coverage for each one.

Stalwart rejects databases created by the other edition. Existing AGPL3/SEL stores
keep their original format with the default build; no edition marker is rewritten.
For stores created by an AGPL3-only build, select that edition explicitly with
`--no-default-features` and the required backends, omitting `enterprise`. The
independent SQL blob-replica extension remains limited to that AGPL3-only build.

The selected business boundary is one actual Stalwart instance per business:
separate OS identities/processes, data stores, blobs, administration credentials
and recovery keys. Use separate VMs where stronger host isolation is required.
The provisioning process can access all configured administrative bindings;
prefer one companion/journal per isolated instance. The history companion holds
no Stalwart administration or mail-submission credential. The native console
proxies only a fixed source using a private read-only history credential.

History observations are not durable recipient-delivery receipts. The optional feedback
bridge journals exact correlated observations after ingestion; native OTLP export
can still lose events. SMTP acceptance does not prove inbox delivery. Local SQLite journals, memory leaves and recovery
capsules are not distributed HA stores. Back up coordinated native data/blobs,
shard anchors, dedicated keys and journals, then rehearse restore in isolation.

Tests use synthetic data and disposable peers. Real native acceptance is recorded
separately from mock/unit tests. Live mail cutover, DNS/TLS/sender configuration,
IdP compatibility, exporter attribution, capacity, HA and production rollout still
require staging. This is incremental local functionality, not full Enterprise
feature parity or a replacement for a complete office collaboration suite.
Provider-specific infrastructure and consuming-application runbooks belong in the
deploying application repository; these shared components accept explicit configuration.

See the [v1.4.0 integration record](REBASE_V1_4_0.md), [current operations increment](OPERATIONS_20261223.md), [feature matrix](mail-history/FEATURE_PLAN.md) and
[combined validation](VALIDATION.md). Repository [AGENTS.md](../AGENTS.md) permits
local reading/building/changes and prohibits AI-generated upstream issues, PRs and
security reports, including drafts. No live mail/cloud deployment or upstream contribution was performed.
