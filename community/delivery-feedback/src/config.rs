// SPDX-License-Identifier: AGPL-3.0-only
use crate::{Error, Result};
use serde::{Deserialize, Serialize};
use std::{
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
};
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub version: u8,
    pub listen: SocketAddr,
    pub state_dir: PathBuf,
    #[serde(default)]
    pub initialize: bool,
    pub source_id: String,
    pub ingest_token_file: PathBuf,
    pub recipient_key_file: PathBuf,
    pub api_origin: String,
    pub allowed_ips: Vec<IpAddr>,
    #[serde(default)]
    pub allow_loopback_http: bool,
    pub api_token_file: PathBuf,
    pub bindings: Vec<Binding>,
    #[serde(default = "mappings")]
    pub max_mappings: u32,
    #[serde(default = "pending")]
    pub max_observations: u32,
    #[serde(default = "orphans")]
    pub max_orphans: u32,
    #[serde(default = "mib")]
    pub max_database_mib: u32,
    #[serde(default = "retention")]
    pub retention_hours: u16,
    #[serde(default = "orphan_age")]
    pub orphan_seconds: u16,
    #[serde(default = "attempts")]
    pub max_attempts: u8,
}
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Binding {
    pub account_id: u32,
    pub envelope_from: String,
    pub sender_identity: String,
}
fn mappings() -> u32 {
    10000
}
fn pending() -> u32 {
    10000
}
fn orphans() -> u32 {
    1000
}
fn mib() -> u32 {
    64
}
fn retention() -> u16 {
    48
}
fn orphan_age() -> u16 {
    300
}
fn attempts() -> u8 {
    16
}
pub(crate) fn slug(v: &str) -> bool {
    !v.is_empty()
        && !matches!(v, "." | "..")
        && v.len() <= 64
        && v.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"._-".contains(&b))
}
pub(crate) fn identity(v: &str) -> bool {
    v.len() == 64
        && v.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
pub(crate) fn mailbox(v: &str) -> bool {
    !v.is_empty()
        && v.len() <= 254
        && v.split_once('@')
            .is_some_and(|(a, b)| !a.is_empty() && b.contains('.') && !b.contains('@'))
        && v.bytes()
            .all(|b| b.is_ascii_graphic() && !b"<>(),;:\\\"".contains(&b))
}
pub(crate) fn generated_id(id: &str, from: &str) -> bool {
    if id.len() > 254 || !id.starts_with('<') || !id.ends_with('>') {
        return false;
    }
    let Some((local, domain)) = id[1..id.len() - 1].split_once('@') else {
        return false;
    };
    let Some((_, expected)) = from.split_once('@') else {
        return false;
    };
    let Some(uuid) = local
        .strip_prefix("account-")
        .or_else(|| local.strip_prefix("outbox-"))
    else {
        return false;
    };
    domain == expected
        && uuid.len() == 36
        && uuid.bytes().enumerate().all(|(i, b)| {
            if [8, 13, 18, 23].contains(&i) {
                b == b'-'
            } else {
                b.is_ascii_digit() || (b'a'..=b'f').contains(&b)
            }
        })
}
impl Config {
    pub fn from_file(path: &Path) -> Result<Self> {
        let bytes = stalwart_community_operations::fsutil::private_file(path, 65536)?;
        let c: Self = serde_json::from_slice(&bytes).map_err(|_| Error::Invalid)?;
        c.validate()?;
        Ok(c)
    }
    pub fn validate(&self) -> Result<()> {
        if self.version != 1
            || !self.listen.ip().is_loopback()
            || !slug(&self.source_id)
            || self.bindings.is_empty()
            || self.bindings.len() > 16
            || !(16..=100000).contains(&self.max_mappings)
            || !(16..=100000).contains(&self.max_observations)
            || !(8..=10000).contains(&self.max_orphans)
            || !(16..=1024).contains(&self.max_database_mib)
            || !(1..=168).contains(&self.retention_hours)
            || !(30..=3600).contains(&self.orphan_seconds)
            || !(1..=32).contains(&self.max_attempts)
        {
            return Err(Error::Invalid);
        }
        stalwart_community_operations::client::endpoint(
            &self.api_origin,
            &self.allowed_ips,
            self.allow_loopback_http,
        )?;
        let mut routes = std::collections::HashSet::new();
        let mut identities = std::collections::HashSet::new();
        for b in &self.bindings {
            if b.account_id == u32::MAX
                || !mailbox(&b.envelope_from)
                || b.envelope_from != b.envelope_from.to_ascii_lowercase()
                || !identity(&b.sender_identity)
                || !routes.insert((b.account_id, b.envelope_from.as_str()))
                || !identities.insert(b.sender_identity.as_str())
            {
                return Err(Error::Invalid);
            }
        }
        Ok(())
    }
}
pub(crate) fn credential(path: &Path) -> Result<String> {
    let bytes = stalwart_community_operations::fsutil::private_file(path, 257)?;
    let token = std::str::from_utf8(&bytes)
        .map_err(|_| Error::Invalid)?
        .trim_end_matches('\n');
    if !(32..=256).contains(&token.len())
        || !token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))
    {
        return Err(Error::Invalid);
    }
    Ok(token.into())
}
