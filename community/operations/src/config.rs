// SPDX-License-Identifier: AGPL-3.0-only
use crate::{
    OperationError as E, Result, backup,
    certificates::CertificatePolicy,
    client::{self, NativeClient, NativePolicy},
    fsutil,
    health::HealthPolicy,
};
use serde::Deserialize;
use std::{
    collections::BTreeSet,
    net::IpAddr,
    path::{Path, PathBuf},
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub version: u8,
    pub instance: String,
    pub state_directory: PathBuf,
    #[serde(default)]
    pub backup: Option<backup::Policy>,
    #[serde(default)]
    pub native: Option<NativePolicy>,
    #[serde(default)]
    pub certificates: CertificatePolicy,
    #[serde(default)]
    pub health: HealthPolicy,
    #[serde(default)]
    pub publisher: Option<Publisher>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Publisher {
    pub origin: String,
    pub allowed_ips: Vec<IpAddr>,
    #[serde(default)]
    pub allow_loopback_http: bool,
    pub token_file: PathBuf,
}
impl Publisher {
    pub fn token(&self) -> Result<String> {
        let bytes = fsutil::private_file(&self.token_file, 128)?;
        let s = std::str::from_utf8(&bytes)
            .map_err(|_| E::Invalid)?
            .trim_end_matches(['\n', '\r']);
        if s.len() != 64 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(E::Invalid);
        }
        Ok(s.into())
    }
    pub fn validate(&self) -> Result<()> {
        client::endpoint(&self.origin, &self.allowed_ips, self.allow_loopback_http)?;
        self.token()?;
        Ok(())
    }
}
impl Config {
    pub fn load(path: &Path) -> Result<Self> {
        let value: Self = serde_json::from_slice(&fsutil::private_file(path, 64 * 1024)?)
            .map_err(|_| E::Invalid)?;
        value.validate()?;
        Ok(value)
    }
    pub fn load_recovery(path: &Path) -> Result<Self> {
        let value: Self = serde_json::from_slice(&fsutil::private_file(path, 64 * 1024)?)
            .map_err(|_| E::Invalid)?;
        value.validate_identity()?;
        value
            .backup
            .as_ref()
            .ok_or(E::Invalid)?
            .validate_recovery(&value.state_directory)?;
        Ok(value)
    }
    pub fn load_secondary(path: &Path) -> Result<Self> {
        let value: Self = serde_json::from_slice(&fsutil::private_file(path, 64 * 1024)?)
            .map_err(|_| E::Invalid)?;
        value.validate_identity()?;
        let primary = value.backup.as_ref().ok_or(E::Invalid)?;
        primary
            .secondary
            .as_ref()
            .ok_or(E::Invalid)?
            .as_primary(primary)
            .validate(&value.state_directory)?;
        Ok(value)
    }
    pub fn load_monitor(path: &Path) -> Result<Self> {
        let value: Self = serde_json::from_slice(&fsutil::private_file(path, 64 * 1024)?)
            .map_err(|_| E::Invalid)?;
        value.validate_monitor()?;
        Ok(value)
    }
    fn validate_identity(&self) -> Result<()> {
        if self.version != 1
            || !crate::identifier(&self.instance, 64)
            || self.instance.starts_with('.')
            || !backup::absolute(&self.state_directory)
            || fsutil::canonical(&self.state_directory)? != self.state_directory
        {
            return Err(E::Invalid);
        }
        fsutil::private_dir(&self.state_directory)
    }
    pub fn validate(&self) -> Result<()> {
        self.validate_monitor()?;
        if let Some(b) = &self.backup {
            b.validate(&self.state_directory)?;
        }
        Ok(())
    }
    fn validate_monitor(&self) -> Result<()> {
        self.validate_identity()?;
        self.health.validate()?;
        self.certificates.validate()?;
        if let Some(b) = &self.backup {
            b.validate_recovery(&self.state_directory)?;
            if !(60..=2_592_000).contains(&b.stale_after_seconds) {
                return Err(E::Invalid);
            }
        }
        if let Some(n) = &self.native {
            NativeClient::new(n, false)?;
        } else if !self.certificates.expected_certificate_ids.is_empty()
            || !self.certificates.renewal_domain_ids.is_empty()
        {
            return Err(E::Invalid);
        }
        if let Some(p) = &self.publisher {
            p.validate()?;
        }
        let checks = self.expected_checks();
        let unique: BTreeSet<_> = checks.iter().map(|(id, _)| id).collect();
        if checks.len() > 64
            || unique.len() != checks.len()
            || checks
                .iter()
                .any(|(id, kind)| !crate::identifier(id, 64) || !crate::identifier(kind, 32))
        {
            return Err(E::Capacity);
        }
        Ok(())
    }
    pub fn expected_checks(&self) -> Vec<(String, String)> {
        let mut checks = vec![];
        if self.backup.is_some() {
            checks.extend([
                ("backup.age".into(), "backup".into()),
                ("backup.integrity".into(), "backup".into()),
            ]);
            if self.backup.as_ref().is_some_and(|b| b.secondary.is_some()) {
                checks.extend([
                    ("backup.secondary_age".into(), "backup".into()),
                    ("backup.secondary_integrity".into(), "backup".into()),
                ]);
            }
        }
        if self.native.is_some() {
            checks.push(("certificates".into(), "certificate".into()));
            for id in &self.certificates.expected_certificate_ids {
                checks.push((format!("cert.{id}"), "certificate".into()));
            }
        }
        for p in &self.health.listeners {
            checks.push((format!("listener.{}", p.id), "listener".into()));
        }
        for p in &self.health.disks {
            checks.push((format!("disk.{}", p.id), "disk".into()));
            checks.push((format!("inode.{}", p.id), "inode".into()));
        }
        checks.sort();
        checks
    }
}
