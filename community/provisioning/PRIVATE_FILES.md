# Private local files — 2026-12-28

The standalone service requires Linux with `/proc/self/fd`, an existing private
state directory owned by the effective service UID (0700), and system SQLite
3.54.0 or newer. Startup probes SQLite in memory before opening the configured
database or sidecars. It does not create missing state roots.

Configuration and credential files must be regular, single-link files owned by
the effective service UID, with no group/other permissions. Read-only 0400 files
are accepted. Every ancestor is opened relative to a held directory descriptor;
symlinks and group/other-writable ancestors are refused, with the explicit root-owned
sticky temporary-directory exception. Config CLI paths can be relative to a
trusted current directory; configured database and token paths remain absolute.
Generators now require an existing private output parent too, use exclusive
creation and sync the generated file and its directory. Install the accompanying
`deploy/private_files.py` alongside each generator script.

The database parent and main inode are held for the pool lifetime, and an
exclusive inode lock permits one cooperating file-backed service instance.
Existing WAL, SHM and rollback journal entries must meet the same ownership,
mode and single-link rules; startup pins their identities through SQLite opening.
Later pool connections/acquisitions recheck the configured parent identity, main
inode and current sidecar safety. The SQLx filename is descriptor-relative and
cannot silently create a missing main database. Do not move, replace or change
ownership of active state directories. Stop the service before such maintenance;
a missing/replaced configured root fails closed. SQLite may legitimately remove
and recreate its own sidecars, so sidecar inode identities are not frozen forever.

For in-process restarts, drain connections and drop every old App/pool handle
before reopening the same database. Closing a pool alone does not revoke another
live App's writer guard. The explicit pool constructor is for caller-managed
fixtures/embedding; its caller owns the file/locking policy. CLI startup always
uses the protected file-backed constructor.

Root, the effective UID, the kernel, mounted filesystems and deployment
configuration remain trusted. These checks do not isolate processes sharing a UID,
replace volume encryption/backup controls, support network-filesystem locking or
prove remote provider authorization. Verify service credential-mount ownership
and permissions on the target systemd manager before activation. No production
service or cloud access was used for this correction.
