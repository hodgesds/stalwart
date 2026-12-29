# Internal engineering review

The reviewed boundary is a trusted per-service deployment configuration, a narrowly
scoped manager reader credential, and a separately authorized enrollment writer.
Only explicit endpoints, IPs, path segments, secret version and output generation
are accepted. The helper does not discover tenants, search secrets, execute hooks,
mutate environment values, change IAM, restart consumers or prune prior versions.

The manager controls the real authorization boundary. Use independent identities
and paths per business/service; test denial of sibling paths and writes. Local
path allowlists cannot narrow a stolen manager token's IAM authority. Verified TLS
and pinned resolver addresses protect the configured endpoint; proxy/redirect
fallbacks and implicit retries are disabled. Response/time/size limits and generic
errors keep untrusted manager responses bounded and exclude values from receipts.

Enrollment requires separate read/write credentials and explicit CAS; an uncertain
write needs operator reconciliation. Delivery requires exact version, nondeleted
metadata and validated file names. It creates a new private tmpfs generation,
fsyncs credential files and writes its completion receipt last. Existing targets
are refused. An interrupted directory remains private and incomplete; no automatic
consumer sees or activates it. Consume only a successful immutable generation.

Filesystem helpers anchor path traversal, enforce ownership/private permissions,
reject links and bound reads. The service UID, root, kernel, manager and target
administrator remain trusted. A process can read its own keys; tmpfs can be swapped
and memory/core dumps can leak values unless the host's policy prevents it. Host-key
systemd encryption does not protect a running compromised root account. Keep
manager recovery credentials and repository keys independent of the VM/account
they recover.

Consumer-specific key separation and credential format checks remain essential.
Each consuming application must validate its own private credential-file inputs
and every configuration path that uses them. Data-key replacement is not ordinary password rotation and
may require re-encryption/session or identity migration. No universal zero-trust,
automatic migration, provider compatibility or production-ready claim is made.

See [validation](VALIDATION.md) for exact synthetic checks, untrusted TLS/timeout
evidence, raw dependency advisory and remaining live-manager/systemd acceptance.
