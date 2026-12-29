# Community mail operations: implementation and remaining work

Independent local extensions target Stalwart **1.4.0** (`8bfeff87a`) on branch
`community/mail-operations-v1.4.0`. Native code uses Community extension points;
protected Enterprise implementations, licensing gates, generated registry schemas
and the downloaded upstream management UI bundle remain unchanged. Companions run separately.
See the [native guide](../native/README.md) for explicit startup policies.

| Requested category | Implemented in the local fork | Remaining operational or product scope |
| --- | --- | --- |
| SMTP submission | Native authenticated TLS submission and opt-in bounded sender attribution. Application submission adapters and queue policy live with the consuming application. | Sender authorization, DNS/deliverability, actual mailbox migration and application feedback handling. No real email was sent. |
| Clustering/HA | Existing Community capabilities remain available. | Choose supported stores and validate capacity, failover and recovery. Local companions, recovery capsules and memory leaves do not establish HA. |
| Delivery history | Source-scoped OTLP/HTTP collector, indexed retention/query/export and native read-only operations console. | End-to-end live exporter attribution, durable recipient-delivery receipts and an HA history store. Exporter loss can leave gaps. |
| Telemetry, dashboards and alerts | Companion aggregates and dashboard, durable alert episodes/escalation/acknowledgements; native console reads fixed-source metrics/history/alerts. | Live streaming, production receiver integration and threshold/capacity validation. Outbound notifications now have a bounded durable outbox, retries and dead letters; receivers need deduplication and rollback-ordering reconciliation. Aggregates expose sample truncation; native console cannot acknowledge alerts. |
| Backup, certificates and host operations | Independent [operations helper](../operations/README.md): coordinated encrypted local-store captures, verified no-overwrite staged restores, native certificate inventory/manual renewal scheduling, TCP/disk/inode checks and source-bound operational reports. | Remote database/bucket capture, real service authorization, production restore/cutover, served-TLS checks, live ACME issuance, offsite credentials and retention administration. |
| Business administration and quotas | One actual instance per business; fixed domain/endpoint provisioning bindings, operator-configured native account quotas, domain ID/name preflight and durable quota reconciliation. | Shared-instance delegated tenants, domain ownership workflow and transactional business-wide quota pools. Distinct URLs/domains alone do not establish isolation. |
| Per-domain directories | Native explicit domain authority routing, account/alias validation and cache-aware policy. | Real AD/OIDC deployment interoperability and complete protocol acceptance. No default authority fallback for unmatched input. |
| SQL read replicas | Native PostgreSQL/MySQL immutable blob reads, primary digest/length fence, bounded verified endpoints and primary fallback. | Live MySQL/TLS and streaming-replication acceptance, performance/load tests. Primary still reads/hashes the data; auth/state/transactions/writes stay primary. |
| Blob and lookup sharding | Native filesystem blob leaves, anchored immutable slot maps, bounded non-evicting local leaves and atomic Redis leaves. | Online resharding, migration tooling, replicated leaves and non-filesystem blob backends. Memory leaves are ephemeral; Redis durability is deployment-dependent. |
| SCIM provisioning | Isolated Users subset over actual Community Account JMAP, durable identity mapping, ETags, deactivation, tombstones and administrator-owned quota policy. | Full SCIM conformance, groups, password enrollment, force-import, domain creation and real IdP acceptance. DELETE deactivates/tombstones; it does not purge mail or prove every established session disconnects. |
| LDAP failover | Independent native verified-TLS peer group with transport-only retry, bounded deadlines and cooldowns. | Real directory/staging failure drills. Credential, missing-identity, authority and certificate failures stop authentication rather than switching authority. |
| Deleted email/account mail recovery | Native pre-delete/pre-purge capture, dedicated-key encrypted finite retention, operator API, identity-bound native Inbox ingestion and durable restore receipts. | Recovery of account identity/settings, original folder/UID layout, other groupware data, distributed coordination and offline key/migration tooling. Uncertain restores require review. |
| Community management UI | Independent native sign-in/PKCE, feature read/write grants, redacted scalar editors, fixed systemd job triggers, per-operator receipts and an opt-in navigation shortcut from served admin HTML. | Host policy enrollment, real service authorization, reviewed restarts and staging. Topology, authorities, credentials and grants remain host-managed. See [management](../native/COMMUNITY_MANAGEMENT.md). |
| UI branding | Independent management title/accent and native operations console title/accent/bounded local PNG; companion dashboard assets remain editable. | Upstream branding gates are unchanged. Our UI stores no API credentials in browser storage. |

The selected isolation model is separate actual instances, processes/OS identities,
databases, blob roots, recovery keys and administration credentials per business.
Use separate VMs when the host boundary matters. A process holding multiple
configured business credentials can access all those bindings; separate journals
and companion processes reduce that scope.

The [validation record](../VALIDATION.md) distinguishes real disposable native
flows, component tests and work requiring staging. Whole-store backup/restore
remains distinct from fine-grained retained-mail recovery. Rehearse coordinated
restore across stores, shard anchors, keys and journals before operational use.
Replacing mail transport does not replace documents, meetings or other office
collaboration services.

All changes and commits stay local. No production deployment, live mail migration,
real email delivery, pushes or upstream submissions were performed. Repository
[AGENTS.md](../../AGENTS.md) permits local work and prohibits AI-generated upstream
issues, pull requests and security reports, including drafts.
