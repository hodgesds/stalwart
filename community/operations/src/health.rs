// SPDX-License-Identifier: AGPL-3.0-only
//! Small, explicit health probes. Probes never discover targets or send application data.
use crate::{Observation, OperationError, Status};
use serde::Deserialize;
use std::{
    collections::BTreeSet,
    net::{IpAddr, SocketAddr},
    path::PathBuf,
    time::Duration,
};

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct HealthPolicy {
    pub listeners: Vec<ListenerPolicy>,
    pub disks: Vec<DiskPolicy>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ListenerPolicy {
    pub id: String,
    /// Literal configured IP only: no DNS resolution or target discovery.
    pub address: SocketAddr,
    #[serde(default = "default_timeout")]
    pub timeout_ms: u16,
}
fn default_timeout() -> u16 {
    500
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DiskPolicy {
    pub id: String,
    pub path: PathBuf,
    #[serde(default = "default_warning")]
    pub warning_percent: u8,
    #[serde(default = "default_critical")]
    pub critical_percent: u8,
}
fn default_warning() -> u8 {
    80
}
fn default_critical() -> u8 {
    90
}

fn safe_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 48
        && id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"._-".contains(&b))
}
fn valid_address(address: SocketAddr) -> bool {
    address.port() != 0
        && match address.ip() {
            IpAddr::V4(ip) => {
                !ip.is_unspecified()
                    && !ip.is_multicast()
                    && !ip.is_broadcast()
                    && !ip.is_link_local()
            }
            IpAddr::V6(ip) => {
                !ip.is_unspecified()
                    && !ip.is_multicast()
                    && !ip.is_unicast_link_local()
                    && ip.to_ipv4_mapped().is_none()
            }
        }
}

impl HealthPolicy {
    pub fn validate(&self) -> Result<(), OperationError> {
        if self.listeners.len() > 16 || self.disks.len() > 16 {
            return Err(OperationError::Capacity);
        }
        let mut ids = BTreeSet::new();
        for listener in &self.listeners {
            if !safe_id(&listener.id)
                || !ids.insert(("listener", &listener.id))
                || !valid_address(listener.address)
                || !(50..=2000).contains(&listener.timeout_ms)
            {
                return Err(OperationError::Invalid);
            }
        }
        for disk in &self.disks {
            if !safe_id(&disk.id)
                || !ids.insert(("disk", &disk.id))
                || !disk.path.is_absolute()
                || disk.path.as_os_str().len() > 4096
                || disk.warning_percent == 0
                || disk.warning_percent >= disk.critical_percent
                || disk.critical_percent > 100
            {
                return Err(OperationError::Invalid);
            }
        }
        Ok(())
    }
}

/// TCP acceptance only, not protocol authentication, TLS validation, or service readiness.
/// At most 16 explicit connections, each bounded to at most two seconds.
pub async fn check_listeners(policy: &HealthPolicy) -> Result<Vec<Observation>, OperationError> {
    policy.validate()?;
    let mut tasks = tokio::task::JoinSet::new();
    for listener in &policy.listeners {
        let listener = listener.clone();
        tasks.spawn(async move {
            let reachable = matches!(
                tokio::time::timeout(
                    Duration::from_millis(u64::from(listener.timeout_ms)),
                    tokio::net::TcpStream::connect(listener.address)
                )
                .await,
                Ok(Ok(_))
            );
            Observation {
                id: format!("listener.{}", listener.id),
                kind: "listener".into(),
                status: if reachable {
                    Status::Ok
                } else {
                    Status::Critical
                },
                code: if reachable {
                    "listener_reachable"
                } else {
                    "listener_unreachable"
                }
                .into(),
                value: Some(i64::from(reachable)),
                threshold: Some(1),
            }
        });
    }
    let mut observations = Vec::with_capacity(policy.listeners.len());
    while let Some(result) = tasks.join_next().await {
        observations.push(result.map_err(|_| OperationError::Unavailable)?);
    }
    observations.sort_by(|a, b| a.id.cmp(&b.id));
    Ok(observations)
}

#[derive(Clone, Copy)]
struct Capacity {
    total: u128,
    available: u128,
}

fn capacity_observation(
    policy: &DiskPolicy,
    kind: &str,
    capacity: Option<Capacity>,
) -> Observation {
    let (status, code, value, threshold) = match capacity {
        Some(c) if c.total > 0 && c.available <= c.total => {
            // Round up to avoid reporting 89.99% as safely below the 90% limit.
            let used = ((c.total - c.available) * 100).div_ceil(c.total) as i64;
            let (status, threshold) = if used >= i64::from(policy.critical_percent) {
                (Status::Critical, policy.critical_percent)
            } else if used >= i64::from(policy.warning_percent) {
                (Status::Warning, policy.warning_percent)
            } else {
                (Status::Ok, policy.warning_percent)
            };
            (
                status,
                format!("{kind}_capacity"),
                Some(used),
                Some(i64::from(threshold)),
            )
        }
        _ => (Status::Unknown, format!("{kind}_unavailable"), None, None),
    };
    Observation {
        id: format!("{kind}.{}", policy.id),
        kind: kind.into(),
        status,
        code,
        value,
        threshold,
    }
}

#[cfg(unix)]
fn disk_capacity(path: &std::path::Path) -> Option<(Capacity, Capacity)> {
    use std::{ffi::CString, os::unix::ffi::OsStrExt};
    let path = CString::new(path.as_os_str().as_bytes()).ok()?;
    let mut result = std::mem::MaybeUninit::<libc::statvfs>::uninit();
    // SAFETY: path is NUL terminated and result points to writable statvfs storage.
    if unsafe { libc::statvfs(path.as_ptr(), result.as_mut_ptr()) } != 0 {
        return None;
    }
    // SAFETY: a successful statvfs call initialized result.
    let result = unsafe { result.assume_init() };
    Some((
        Capacity {
            total: u128::from(result.f_blocks),
            available: u128::from(result.f_bavail),
        },
        Capacity {
            total: u128::from(result.f_files),
            available: u128::from(result.f_favail),
        },
    ))
}
#[cfg(not(unix))]
fn disk_capacity(_path: &std::path::Path) -> Option<(Capacity, Capacity)> {
    None
}

/// Local filesystem block/inode pressure using unprivileged available capacity.
/// Paths and operating-system error text are never included in observations.
pub fn check_disks(policy: &HealthPolicy) -> Result<Vec<Observation>, OperationError> {
    policy.validate()?;
    let mut observations = Vec::with_capacity(policy.disks.len() * 2);
    for disk in &policy.disks {
        let capacity = disk_capacity(&disk.path);
        observations.push(capacity_observation(disk, "disk", capacity.map(|v| v.0)));
        observations.push(capacity_observation(disk, "inode", capacity.map(|v| v.1)));
    }
    observations.sort_by(|a, b| a.id.cmp(&b.id));
    Ok(observations)
}

#[cfg(test)]
#[path = "health_tests.rs"]
mod tests;
