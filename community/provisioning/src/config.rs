// SPDX-License-Identifier: AGPL-3.0-only
use base64::Engine;
use serde::Deserialize;
use std::{
    collections::{BTreeMap, HashSet},
    net::{IpAddr, SocketAddr},
    path::PathBuf,
};

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub listen: SocketAddr,
    pub database: PathBuf,
    pub allowed_upstream_ips: Vec<IpAddr>,
    #[serde(default)]
    pub allow_loopback_http: bool,
    pub tenants: Vec<Tenant>,
    #[serde(default = "capacity")]
    pub max_users_per_tenant: u32,
    #[serde(default = "budget")]
    pub requests_per_minute: u32,
    #[serde(default = "global_budget")]
    pub global_requests_per_minute: u32,
}
fn capacity() -> u32 {
    10000
}
fn budget() -> u32 {
    120
}
fn global_budget() -> u32 {
    1200
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Tenant {
    pub id: String,
    pub scim_token: String,
    pub endpoint: String,
    pub admin_bearer: String,
    pub account_id: String,
    pub domain_id: String,
    pub email_domain: String,
    #[serde(default)]
    pub account_quotas: BTreeMap<String, u64>,
}

impl Config {
    pub fn validate(&self) -> anyhow::Result<()> {
        anyhow::ensure!(
            self.listen.ip().is_loopback(),
            "listen must be loopback; use a TLS reverse proxy"
        );
        anyhow::ensure!(
            !self.database.as_os_str().is_empty(),
            "database is required"
        );
        anyhow::ensure!(
            (1..=32).contains(&self.tenants.len()),
            "configure 1..32 isolated tenants"
        );
        anyhow::ensure!(
            (1..=32).contains(&self.allowed_upstream_ips.len()),
            "configure 1..32 allowed upstream IPs"
        );
        anyhow::ensure!(
            (1..=100000).contains(&self.max_users_per_tenant),
            "invalid user capacity"
        );
        anyhow::ensure!(
            (1..=1000).contains(&self.requests_per_minute),
            "invalid request budget"
        );
        anyhow::ensure!(
            (1..=10000).contains(&self.global_requests_per_minute),
            "invalid global request budget"
        );
        let mut ids = HashSet::new();
        let mut secrets = HashSet::new();
        let mut endpoints = HashSet::new();
        for tenant in &self.tenants {
            anyhow::ensure!(
                identifier(&tenant.id) && ids.insert(&tenant.id),
                "invalid or duplicate tenant ID"
            );
            for credential in [&tenant.scim_token, &tenant.admin_bearer] {
                anyhow::ensure!(
                    (32..=256).contains(&credential.len())
                        && credential
                            .bytes()
                            .all(|c| c.is_ascii_alphanumeric() || b"-._~".contains(&c))
                        && secrets.insert(credential),
                    "invalid or reused credential"
                );
            }
            anyhow::ensure!(
                api_key_format(&tenant.admin_bearer),
                "upstream requires a Stalwart-issued API_ credential; OAuth and passwords are not supported"
            );
            anyhow::ensure!(
                identifier(&tenant.account_id) && identifier(&tenant.domain_id),
                "invalid server object ID"
            );
            anyhow::ensure!(domain(&tenant.email_domain), "invalid email domain");
            anyhow::ensure!(
                tenant.account_quotas.len() <= 22
                    && tenant
                        .account_quotas
                        .iter()
                        .all(|(key, value)| valid_quota(key, *value)),
                "invalid account quota policy"
            );
            let url = reqwest::Url::parse(&tenant.endpoint)
                .map_err(|_| anyhow::anyhow!("invalid endpoint URL"))?;
            anyhow::ensure!(
                url.username().is_empty()
                    && url.password().is_none()
                    && url.query().is_none()
                    && url.fragment().is_none()
                    && url.path() == "/jmap",
                "endpoint must be an exact /jmap URL without credentials/query/fragment"
            );
            let ip: IpAddr = url
                .host_str()
                .and_then(|host| host.trim_matches(['[', ']']).parse().ok())
                .ok_or_else(|| {
                    anyhow::anyhow!(
                        "endpoint must use an allowlisted literal IP; DNS is not supported"
                    )
                })?;
            anyhow::ensure!(
                self.allowed_upstream_ips.contains(&ip)
                    && !ip.is_unspecified()
                    && !ip.is_multicast()
                    && !metadata_address(ip),
                "endpoint IP is not allowed"
            );
            anyhow::ensure!(
                url.scheme() == "https"
                    || (self.allow_loopback_http && ip.is_loopback() && url.scheme() == "http"),
                "upstream requires verified HTTPS; HTTP is allowed only on opted-in loopback"
            );
            anyhow::ensure!(
                endpoints.insert(url),
                "tenants must use distinct isolated instance endpoints"
            );
        }
        Ok(())
    }
}
pub fn valid_quota(key: &str, value: u64) -> bool {
    let maximum = match key {
        "maxDiskQuota" => 1 << 50,
        "maxEmails"
        | "maxMailboxes"
        | "maxEmailSubmissions"
        | "maxEmailIdentities"
        | "maxParticipantIdentities"
        | "maxSieveScripts"
        | "maxPushSubscriptions"
        | "maxCalendars"
        | "maxCalendarEvents"
        | "maxCalendarEventNotifications"
        | "maxAddressBooks"
        | "maxContactCards"
        | "maxFiles"
        | "maxFolders"
        | "maxMaskedAddresses"
        | "maxAppPasswords"
        | "maxApiKeys"
        | "maxPublicKeys"
        | "maxPasskeys"
        | "maxBookingPages"
        | "maxPolls" => 1_000_000_000,
        _ => return false,
    };
    (1..=maximum).contains(&value)
}
pub fn api_key_format(value: &str) -> bool {
    value
        .strip_prefix("API_")
        .and_then(|value| {
            base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(value)
                .ok()
        })
        .is_some_and(|decoded| decoded.len() == 28)
}
pub fn identifier(value: &str) -> bool {
    (1..=64).contains(&value.len())
        && value
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"-_".contains(&c))
}
fn domain(value: &str) -> bool {
    (3..=253).contains(&value.len())
        && value.contains('.')
        && value.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
        })
}
fn metadata_address(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => ip.is_link_local() || ip.is_broadcast(),
        IpAddr::V6(ip) => ip.is_unicast_link_local() || ip.to_ipv4_mapped().is_some(),
    }
}
