// SPDX-License-Identifier: AGPL-3.0-only
//! Independent Community SQL replica routing. Configuration is startup-only.
//! Only explicitly approved immutable blob payloads are eligible. Their current
//! length and SHA-256 are always read from the primary before replica bytes are
//! accepted. Permissions, state, transactions, key/value reads and writes remain
//! primary. This module does not use the Enterprise read-replica implementation.

use serde::Deserialize;
use std::{
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

const CONFIG_LIMIT: u64 = 64 * 1024;
const SECRET_LIMIT: u64 = 4096;
pub(crate) const CONFIG_ENV: &str = "STALWART_COMMUNITY_SQL_REPLICAS_FILE";

#[derive(Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(crate) struct Primary {
    pub kind: Kind,
    pub host: String,
    pub port: u16,
    pub database: String,
    pub username: Option<String>,
}

#[derive(Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub(crate) enum Kind {
    Postgres,
    Mysql,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Configuration {
    version: u32,
    profiles: Vec<Profile>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(crate) struct Profile {
    primary: Primary,
    approved_reads: Vec<ApprovedRead>,
    #[serde(default = "default_timeout")]
    request_timeout_ms: u64,
    #[serde(default = "default_backoff")]
    failure_backoff_ms: u64,
    #[serde(default = "default_max_blob")]
    max_blob_bytes: usize,
    replicas: Vec<Endpoint>,
}

#[derive(Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
enum ApprovedRead {
    ImmutableBlobs,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(crate) struct Endpoint {
    pub host: String,
    pub port: u16,
    pub database: String,
    pub username: String,
    password_file: String,
}

fn default_timeout() -> u64 {
    250
}
fn default_backoff() -> u64 {
    1000
}
fn default_max_blob() -> usize {
    16 * 1024 * 1024
}

fn private_bytes(path: &Path, max: u64) -> Result<Vec<u8>, String> {
    let limit = usize::try_from(max).map_err(|_| "Invalid Community SQL replica file limit")?;
    utils::private_fs::private_file(path, limit).map_err(|_| {
        "Community SQL replica file must be private, owned and within its size limit".into()
    })
}

impl Endpoint {
    pub(crate) fn password(&self) -> Result<String, String> {
        let value = String::from_utf8(private_bytes(Path::new(&self.password_file), SECRET_LIMIT)?)
            .map_err(|_| "Community SQL replica credential must be UTF-8")?;
        let value = value
            .strip_suffix("\r\n")
            .or_else(|| value.strip_suffix('\n'))
            .unwrap_or(&value);
        if value.is_empty() || value.chars().any(char::is_control) {
            return Err(
                "Community SQL replica credential is empty or contains control characters".into(),
            );
        }
        Ok(value.to_owned())
    }
    pub(crate) fn is_loopback(&self) -> bool {
        self.host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
    }
}

fn bounded_text(value: &str, max: usize) -> bool {
    !value.is_empty() && value.len() <= max && !value.chars().any(char::is_control)
}

impl Configuration {
    fn parse(bytes: &[u8]) -> Result<Self, String> {
        let config: Self = serde_json::from_slice(bytes).map_err(
            |_| "Invalid Community SQL replica configuration (unknown fields, types or syntax)",
        )?;
        if config.version != 1 || config.profiles.is_empty() || config.profiles.len() > 32 {
            return Err(
                "Community SQL replica configuration requires version 1 and 1–32 profiles".into(),
            );
        }
        for (index, profile) in config.profiles.iter().enumerate() {
            if !bounded_text(&profile.primary.host, 253)
                || profile.primary.port == 0
                || !bounded_text(&profile.primary.database, 128)
                || !profile
                    .primary
                    .username
                    .as_ref()
                    .is_some_and(|user| bounded_text(user, 128))
                || profile.approved_reads != [ApprovedRead::ImmutableBlobs]
                || !(10..=2000).contains(&profile.request_timeout_ms)
                || !(100..=60000).contains(&profile.failure_backoff_ms)
                || !(1..=64 * 1024 * 1024).contains(&profile.max_blob_bytes)
                || profile.replicas.is_empty()
                || profile.replicas.len() > 8
                || config.profiles[..index]
                    .iter()
                    .any(|other| other.primary == profile.primary)
            {
                return Err(
                    "Invalid or duplicate Community SQL replica profile or policy bounds".into(),
                );
            }
            for (replica_index, endpoint) in profile.replicas.iter().enumerate() {
                if !bounded_text(&endpoint.host, 253)
                    || endpoint.port == 0
                    || !bounded_text(&endpoint.database, 128)
                    || !bounded_text(&endpoint.username, 128)
                    || !Path::new(&endpoint.password_file).is_absolute()
                    || (endpoint.host == profile.primary.host
                        && endpoint.port == profile.primary.port
                        && endpoint.database == profile.primary.database)
                    || profile.replicas[..replica_index].iter().any(|other| {
                        other.host == endpoint.host
                            && other.port == endpoint.port
                            && other.database == endpoint.database
                    })
                {
                    return Err(
                        "Invalid, duplicate or primary-alias Community SQL replica endpoint".into(),
                    );
                }
            }
        }
        Ok(config)
    }
}

impl Profile {
    pub(crate) fn for_primary(primary: Primary) -> Result<Option<Self>, String> {
        let path = match std::env::var(CONFIG_ENV) {
            Ok(path) => path,
            Err(std::env::VarError::NotPresent) => return Ok(None),
            Err(_) => return Err("Community SQL replica configuration path must be UTF-8".into()),
        };
        let config = Configuration::parse(&private_bytes(Path::new(&path), CONFIG_LIMIT)?)?;
        // Exact identity matching: unrelated stores remain primary. A profile
        // can never be selected by merely matching a host or backend family.
        let matched = config
            .profiles
            .into_iter()
            .find(|profile| profile.primary == primary);
        if matched.is_none() {
            trc::event!(
                Registry(trc::RegistryEvent::BuildWarning),
                Reason = "No exact Community SQL replica profile matched; this store remains primary-only"
            );
        }
        Ok(matched)
    }
    pub(crate) fn timeout(&self) -> Duration {
        Duration::from_millis(self.request_timeout_ms)
    }
    pub(crate) fn validate_tls(&self, use_tls: bool, invalid_certs: bool) -> Result<(), String> {
        if invalid_certs || (!use_tls && self.replicas.iter().any(|replica| !replica.is_loopback()))
        {
            return Err("Community SQL replicas require verified TLS for remote endpoints".into());
        }
        Ok(())
    }
    pub(crate) fn build<T>(
        self,
        mut open: impl FnMut(&Endpoint, Duration) -> Result<T, String>,
    ) -> Result<Arc<ReadReplicas<T>>, String> {
        let timeout = self.timeout();
        let targets = self
            .replicas
            .iter()
            .map(|endpoint| {
                open(endpoint, timeout).map(|pool| Target {
                    pool,
                    retry_after: parking_lot::Mutex::new(None),
                })
            })
            .collect::<Result<_, _>>()?;
        Ok(Arc::new(ReadReplicas {
            targets,
            cursor: AtomicUsize::new(0),
            timeout,
            backoff: Duration::from_millis(self.failure_backoff_ms),
            max_blob_bytes: self.max_blob_bytes,
            hits: AtomicU64::new(0),
            fallbacks: AtomicU64::new(0),
        }))
    }
}

struct Target<T> {
    pool: T,
    retry_after: parking_lot::Mutex<Option<Instant>>,
}
pub(crate) struct ReadReplicas<T> {
    targets: Vec<Target<T>>,
    cursor: AtomicUsize,
    pub(crate) timeout: Duration,
    backoff: Duration,
    pub(crate) max_blob_bytes: usize,
    hits: AtomicU64,
    fallbacks: AtomicU64,
}

impl<T> ReadReplicas<T> {
    pub(crate) fn select(&self) -> Option<(usize, &T)> {
        let start = self.cursor.fetch_add(1, Ordering::Relaxed) % self.targets.len();
        let now = Instant::now();
        (0..self.targets.len())
            .map(|offset| (start + offset) % self.targets.len())
            .find(|index| {
                self.targets[*index]
                    .retry_after
                    .lock()
                    .is_none_or(|until| now >= until)
            })
            .map(|index| (index, &self.targets[index].pool))
    }
    pub(crate) fn failed(&self, index: usize) {
        *self.targets[index].retry_after.lock() = Some(Instant::now() + self.backoff);
    }
    pub(crate) fn hit(&self) {
        self.hits.fetch_add(1, Ordering::Relaxed);
    }
    pub(crate) fn fallback(&self) {
        self.fallbacks.fetch_add(1, Ordering::Relaxed);
    }
}

/// Both SQL engines return the primary SHA-256 digest as 32 bytes. This is
/// functional data-version verification, using the established TLS provider's
/// digest implementation; it is not a new cryptographic construction.
pub(crate) fn matches_primary(bytes: &[u8], digest: &[u8], length: usize) -> bool {
    bytes.len() == length
        && aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, bytes).as_ref() == digest
}

#[cfg(test)]
mod tests {
    use super::*;
    fn sample() -> serde_json::Value {
        serde_json::json!({"version":1,"profiles":[{
            "primary":{"kind":"postgres","host":"primary.example","port":5432,"database":"mail","username":"mail"},
            "approvedReads":["immutableBlobs"],"requestTimeoutMs":250,"failureBackoffMs":1000,"maxBlobBytes":1024,
            "replicas":[{"host":"replica.example","port":5432,"database":"mail","username":"reader","passwordFile":"/private/replica-password"}]
        }]})
    }
    #[test]
    fn plaintext_replica_policy_requires_literal_loopback_addresses() {
        let mut profile = Configuration::parse(&serde_json::to_vec(&sample()).unwrap())
            .unwrap()
            .profiles
            .remove(0);
        for host in ["localhost", "LOCALHOST", "replica.example", "192.0.2.1"] {
            profile.replicas[0].host = host.to_owned();
            assert!(profile.validate_tls(false, false).is_err());
        }
        for host in ["127.0.0.1", "::1"] {
            profile.replicas[0].host = host.to_owned();
            assert!(profile.validate_tls(false, false).is_ok());
        }
    }
    #[test]
    fn profile_bounds_unknown_fields_identity_and_tls_fail_closed() {
        for field in ["version", "profiles", "unsupported"] {
            let mut value = sample();
            value[field] = serde_json::json!(null);
            assert!(Configuration::parse(&serde_json::to_vec(&value).unwrap()).is_err());
        }
        for (field, value) in [
            ("requestTimeoutMs", serde_json::json!(0)),
            ("failureBackoffMs", serde_json::json!(60001)),
            ("maxBlobBytes", serde_json::json!(67108865)),
            ("approvedReads", serde_json::json!(["authorization"])),
        ] {
            let mut config = sample();
            config["profiles"][0][field] = value;
            assert!(Configuration::parse(&serde_json::to_vec(&config).unwrap()).is_err());
        }
        let mut value = sample();
        let duplicate = value["profiles"][0].clone();
        value["profiles"].as_array_mut().unwrap().push(duplicate);
        assert!(Configuration::parse(&serde_json::to_vec(&value).unwrap()).is_err());
        let profile = Configuration::parse(&serde_json::to_vec(&sample()).unwrap())
            .unwrap()
            .profiles
            .remove(0);
        assert!(profile.validate_tls(false, false).is_err());
        assert!(profile.validate_tls(true, true).is_err());
        assert!(profile.validate_tls(true, false).is_ok());
    }
    #[test]
    fn round_robin_breaker_and_digest_never_accept_missing_or_stale_data() {
        let mut value = sample();
        let mut second = value["profiles"][0]["replicas"][0].clone();
        second["host"] = serde_json::json!("replica2.example");
        value["profiles"][0]["replicas"]
            .as_array_mut()
            .unwrap()
            .push(second);
        let profile = Configuration::parse(&serde_json::to_vec(&value).unwrap())
            .unwrap()
            .profiles
            .remove(0);
        let replicas = profile.build(|_, _| Ok(())).unwrap();
        assert_eq!(replicas.select().unwrap().0, 0);
        assert_eq!(replicas.select().unwrap().0, 1);
        replicas.failed(0);
        assert_eq!(replicas.select().unwrap().0, 1);
        replicas.failed(1);
        assert!(replicas.select().is_none());
        let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, b"current");
        assert!(matches_primary(b"current", digest.as_ref(), 7));
        assert!(!matches_primary(b"old", digest.as_ref(), 7));
        assert!(!matches_primary(b"current", digest.as_ref(), 6));
    }
    #[test]
    fn private_file_bounds_and_parser_errors_do_not_disclose_credentials() {
        let path = std::env::temp_dir().join(format!(
            "stalwart-replica-private-test-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::create_dir(&path).unwrap();
        let secret = path.join("credential");
        std::fs::write(&secret, b"synthetic-secret\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&secret, std::fs::Permissions::from_mode(0o644)).unwrap();
            assert!(private_bytes(&secret, SECRET_LIMIT).is_err());
            std::fs::set_permissions(&secret, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        assert_eq!(
            private_bytes(&secret, SECRET_LIMIT).unwrap(),
            b"synthetic-secret\n"
        );
        assert!(private_bytes(Path::new("relative"), SECRET_LIMIT).is_err());
        std::fs::write(&secret, vec![b'x'; SECRET_LIMIT as usize + 1]).unwrap();
        assert!(private_bytes(&secret, SECRET_LIMIT).is_err());
        let error = Configuration::parse(br#"{"version":1,"password":"synthetic-secret"}"#)
            .err()
            .unwrap();
        assert!(!error.contains("synthetic-secret"));
        std::fs::remove_dir_all(path).unwrap();
    }
}

#[cfg(all(test, feature = "postgres"))]
#[path = "community_replica_postgres_tests.rs"]
mod postgres_tests;
