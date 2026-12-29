# Native Community directory validation — 2026-12-22

Rust 1.98.0, native workspace in the permanent worktree. Builds used
`CARGO_TARGET_DIR=target/native-community-20261222`, `CARGO_BUILD_JOBS=2` and pinned
cached dependencies with `--offline --locked`. Cargo.lock was not changed.

Passed:

- `cargo +1.98.0 check --offline --locked -p directory --no-default-features`.
- `cargo +1.98.0 check --offline --locked -p common --no-default-features`.
- `cargo +1.98.0 test --offline --locked -p directory --no-default-features native_ -- --test-threads=2`: **10 tests**, zero failures. Final rerun includes the parsed mixed-case LDAP scheme check.
- `cargo +1.98.0 test --offline --locked -p common --no-default-features native_directory_auth_tests -- --test-threads=2`: **1 test**, zero failures.
- Strict `cargo +1.98.0 clippy --offline --locked -p directory --no-default-features --all-targets --no-deps -- -D warnings` and the equivalent `-p common`: passed without warning allowances.
- Rustfmt 1.98.0 `--check` on the native implementation/integration files; `git diff --check`: passed.
- Existing SPDX SEL snippet blocks in modified integration files were compared with HEAD and remain byte-identical. The existing LDAP configuration/gated failover field and generated registry files were not edited.

The native tests run the real Community `Directory::authenticate` and recipient
lookup code against temporary TLS LDAP peers implemented with Python 3/OpenSSL.
They verify positive transport failover; no fallback after bad credentials,
missing accounts, service-bind/LDAP authority denial or certificate-name failure;
required certificate/hostname validation and LDAPS/StartTLS policy; deterministic
cooldown/primary recovery; and one bounded total deadline. Additional tests cover
explicit authority normalization, duplicate/unknown policy rejection, conflicting
cached domain aliases, returned-account alias/group boundaries and consistent
external-token routing hints. Token-hint tests do not assert authentication;
existing OIDC signature/issuer/audience/expiry checks remain responsible for that.

Initial native compilation was blocked on uncached pinned dependencies; normal
pinned dependency retrieval and installing the required stable compiler resolved
that obstacle. The shared native target was moved from /tmp to disk before final
checks. No live LDAP service, production account, mail delivery or deployment was
used, and no maintainer issue/PR/security report/advisory/push was created.

The tests above validate the native LDAP/directory implementation, not every
network authentication protocol or arbitrary external directory deployment. Root
is maintaining a separate disposable native-server acceptance harness. Operator
staging must still validate the selected AD/LDAP/OIDC servers, real CA/client
identity configuration, replica consistency, domain aliases, pool capacity,
recovery procedures and configured protocol clients. The feature is directory
authority routing, not native shared-instance tenant isolation. Startup policy
changes require restart; existing Stalwart issued credential/session semantics
remain as documented by the server.
