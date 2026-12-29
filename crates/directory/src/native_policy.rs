// SPDX-License-Identifier: AGPL-3.0-only
//! Independent Community startup policy. Registry-generated schemas are unchanged.
use crate::{Directory, UnavailableDirectory};
use registry::schema::{enums::DirectoryType, prelude::Id};
use serde::Deserialize;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::File,
    io::Read,
    path::Path,
    str::FromStr,
    sync::{Arc, OnceLock},
};

const MAX_FILE_BYTES: u64 = 65536;
static STARTUP_POLICY: OnceLock<Result<Arc<NativeDirectoryPolicy>, String>> = OnceLock::new();

#[derive(Debug)]
pub struct NativeDirectoryPolicy {
    routes: BTreeMap<String, u32>,
    replicas: BTreeMap<u32, LdapReplicaPolicy>,
    reject_all: bool,
    rejected_directory: Arc<Directory>,
}
impl Default for NativeDirectoryPolicy {
    fn default() -> Self {
        Self {
            routes: BTreeMap::new(),
            replicas: BTreeMap::new(),
            reject_all: false,
            rejected_directory: Arc::new(Directory::Unavailable(UnavailableDirectory::new(
                DirectoryType::Ldap,
                "Explicit directory authority rejected the request",
            ))),
        }
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LdapReplicaPolicy {
    pub directory_id: String,
    pub endpoints: Vec<String>,
    #[serde(default = "connection_timeout")]
    pub connection_timeout_ms: u64,
    #[serde(default = "total_timeout")]
    pub total_timeout_ms: u64,
    #[serde(default = "cooldown")]
    pub unavailable_cooldown_ms: u64,
}
fn connection_timeout() -> u64 {
    1000
}
fn total_timeout() -> u64 {
    5000
}
fn cooldown() -> u64 {
    30000
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FilePolicy {
    version: u32,
    #[serde(default)]
    routes: Vec<Route>,
    #[serde(default)]
    ldap_replicas: Vec<LdapReplicaPolicy>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Route {
    domain: String,
    directory_id: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuthorityError {
    InvalidDomain,
    UnlistedDomain,
    AmbiguousAliases,
    MissingAuthority,
    IdentityMismatch,
}
impl NativeDirectoryPolicy {
    pub fn startup() -> Result<Arc<Self>, String> {
        STARTUP_POLICY
            .get_or_init(
                || match std::env::var_os("STALWART_COMMUNITY_DIRECTORIES_FILE") {
                    Some(path) => Self::load(Path::new(&path)).map(Arc::new),
                    None => Ok(Arc::new(Self::default())),
                },
            )
            .clone()
    }
    pub fn unavailable() -> Arc<Self> {
        Arc::new(Self {
            reject_all: true,
            ..Self::default()
        })
    }
    pub fn load(path: &Path) -> Result<Self, String> {
        let metadata = std::fs::symlink_metadata(path)
            .map_err(|_| "Cannot inspect Community directory policy")?;
        if !metadata.is_file() || metadata.len() > MAX_FILE_BYTES {
            return Err("Community directory policy must be a regular file up to 64 KiB".into());
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if metadata.permissions().mode() & 0o077 != 0 {
                return Err("Community directory policy must be private (0600)".into());
            }
        }
        let file = File::open(path).map_err(|_| "Cannot open Community directory policy")?;
        let opened = file
            .metadata()
            .map_err(|_| "Cannot inspect opened Community directory policy")?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::{MetadataExt, PermissionsExt};
            if metadata.dev() != opened.dev()
                || metadata.ino() != opened.ino()
                || opened.permissions().mode() & 0o077 != 0
            {
                return Err("Community directory policy changed while opening".into());
            }
        }
        if !opened.is_file() || opened.len() > MAX_FILE_BYTES {
            return Err("Invalid opened Community directory policy".into());
        }
        let mut bytes = Vec::new();
        file.take(MAX_FILE_BYTES + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| "Cannot read Community directory policy")?;
        if bytes.len() > MAX_FILE_BYTES as usize {
            return Err("Community directory policy exceeds 64 KiB".into());
        }
        Self::parse(&bytes)
    }
    pub fn parse(bytes: &[u8]) -> Result<Self, String> {
        let config: FilePolicy =
            serde_json::from_slice(bytes).map_err(|_| "Invalid Community directory policy JSON")?;
        if config.version != 1 || config.routes.len() > 256 || config.ldap_replicas.len() > 32 {
            return Err("Unsupported directory policy version or capacity".into());
        }
        let mut policy = Self::default();
        for route in config.routes {
            let domain =
                normalize_domain(&route.domain).ok_or("Invalid explicit directory domain")?;
            let directory = directory_id(&route.directory_id)?;
            if policy.routes.insert(domain, directory).is_some() {
                return Err("Duplicate explicit directory domain".into());
            }
        }
        for group in config.ldap_replicas {
            let id = directory_id(&group.directory_id)?;
            group.validate()?;
            if policy.replicas.insert(id, group).is_some() {
                return Err("Duplicate LDAP replica policy".into());
            }
        }
        Ok(policy)
    }
    pub fn has_explicit_routes(&self) -> bool {
        self.reject_all || !self.routes.is_empty()
    }
    pub fn rejected_directory(&self) -> &Arc<Directory> {
        &self.rejected_directory
    }
    pub fn is_enabled(&self) -> bool {
        self.has_explicit_routes() || !self.replicas.is_empty()
    }
    pub fn replica(&self, id: u32) -> Option<&LdapReplicaPolicy> {
        self.replicas.get(&id)
    }
    pub fn referenced_directories(&self) -> impl Iterator<Item = u32> + '_ {
        self.routes
            .values()
            .copied()
            .chain(self.replicas.keys().copied())
    }
    pub fn route(&self, domain: &str) -> Result<u32, AuthorityError> {
        let domain = normalize_domain(domain).ok_or(AuthorityError::InvalidDomain)?;
        self.routes
            .get(&domain)
            .copied()
            .ok_or(AuthorityError::UnlistedDomain)
    }
    pub fn cached_route<'a>(
        &self,
        names: impl IntoIterator<Item = &'a str>,
    ) -> Result<u32, AuthorityError> {
        let mut selected = None;
        for name in names {
            if let Ok(id) = self.route(name) {
                if selected.is_some_and(|selected| selected != id) {
                    return Err(AuthorityError::AmbiguousAliases);
                }
                selected = Some(id);
            }
        }
        selected.ok_or(AuthorityError::MissingAuthority)
    }
    /// Require one explicit address, or same-domain target%master addresses.
    pub fn login_domain(&self, address: &str) -> Result<String, AuthorityError> {
        let mut parts = address.split('%');
        let first = address_domain(parts.next().unwrap_or_default())
            .ok_or(AuthorityError::MissingAuthority)?;
        self.route(&first)?;
        if let Some(master) = parts.next() {
            let master = address_domain(master).ok_or(AuthorityError::MissingAuthority)?;
            if first != master || parts.next().is_some() {
                return Err(AuthorityError::IdentityMismatch);
            }
        }
        Ok(first)
    }
    pub fn assert_account(&self, account: &crate::Account) -> Result<(), AuthorityError> {
        let domain = address_domain(&account.email).ok_or(AuthorityError::MissingAuthority)?;
        self.route(&domain)?;
        for address in account
            .email_aliases
            .iter()
            .chain(account.groups.iter().flatten())
        {
            self.assert_result(&domain, address)?;
        }
        Ok(())
    }
    pub fn assert_group(&self, group: &crate::Group) -> Result<(), AuthorityError> {
        let domain = address_domain(&group.email).ok_or(AuthorityError::MissingAuthority)?;
        self.route(&domain)?;
        for alias in &group.email_aliases {
            self.assert_result(&domain, alias)?;
        }
        Ok(())
    }
    pub fn assert_result(&self, domain: &str, address: &str) -> Result<(), AuthorityError> {
        let result = address_domain(address).ok_or(AuthorityError::MissingAuthority)?;
        let expected = normalize_domain(domain).ok_or(AuthorityError::InvalidDomain)?;
        if result != expected {
            return Err(AuthorityError::IdentityMismatch);
        }
        self.route(&result).map(|_| ())
    }
    pub fn claim_domain<'a>(
        &self,
        claims: impl IntoIterator<Item = &'a str>,
    ) -> Result<String, AuthorityError> {
        let mut selected = None;
        for claim in claims {
            let domain = address_domain(claim).ok_or(AuthorityError::MissingAuthority)?;
            self.route(&domain)?;
            if selected
                .as_ref()
                .is_some_and(|selected| selected != &domain)
            {
                return Err(AuthorityError::IdentityMismatch);
            }
            selected = Some(domain);
        }
        selected.ok_or(AuthorityError::MissingAuthority)
    }
}
impl LdapReplicaPolicy {
    pub fn validate(&self) -> Result<(), String> {
        if !(2..=8).contains(&self.endpoints.len())
            || !(50..=10000).contains(&self.connection_timeout_ms)
            || !(100..=30000).contains(&self.total_timeout_ms)
            || self.connection_timeout_ms > self.total_timeout_ms
            || !(100..=300000).contains(&self.unavailable_cooldown_ms)
        {
            return Err("Invalid LDAP replica count/time bounds".into());
        }
        let mut endpoints = BTreeSet::new();
        for endpoint in &self.endpoints {
            let url = reqwest::Url::parse(endpoint).map_err(|_| "Invalid LDAP endpoint URL")?;
            if !matches!(url.scheme(), "ldap" | "ldaps")
                || url.host_str().is_none()
                || !url.username().is_empty()
                || url.password().is_some()
                || !matches!(url.path(), "" | "/")
                || url.query().is_some()
                || url.fragment().is_some()
                || !endpoints.insert(url.to_string())
            {
                return Err("LDAP endpoints must be unique fixed ldap(s) URLs without credentials, query or DN".into());
            }
        }
        Ok(())
    }
}
pub fn normalize_domain(value: &str) -> Option<String> {
    if value.is_empty() || value.len() > 253 || !value.is_ascii() {
        return None;
    }
    let value = value.to_ascii_lowercase();
    value
        .split('.')
        .all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || c == b'-')
        })
        .then_some(value)
}
pub fn address_domain(address: &str) -> Option<String> {
    let (local, domain) = address.split_once('@')?;
    if local.is_empty()
        || local
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || c == '%' || c == '@')
    {
        return None;
    }
    normalize_domain(domain)
}
fn directory_id(value: &str) -> Result<u32, String> {
    let id = Id::from_str(value).map_err(|_| "Invalid existing directory ID")?;
    if !id.is_valid() || id.id() > u64::from(u32::MAX) || id.to_string() != value {
        return Err("Directory ID must be a canonical existing registry document ID".into());
    }
    Ok(id.document_id())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    fn policy() -> NativeDirectoryPolicy {
        NativeDirectoryPolicy::parse(json!({"version":1,"routes":[{"domain":"EXAMPLE.test","directory_id":Id::from(7u32).to_string()},{"domain":"second.test","directory_id":Id::from(8u32).to_string()}]}).to_string().as_bytes()).unwrap()
    }
    #[test]
    fn explicit_authorities_are_normalized_and_fail_closed() {
        let p = policy();
        assert_eq!(p.route("Example.Test"), Ok(7));
        for domain in [
            "example.test.",
            "x..test",
            "*.test",
            "example.test:443",
            "a@b",
            "例.test",
            "",
        ] {
            assert!(p.route(domain).is_err());
        }
        assert_eq!(
            p.login_domain("ada@example.test"),
            Ok("example.test".into())
        );
        for user in [
            "ada",
            "a@unknown.test",
            "a@x@example.test",
            "a@example.test%m@second.test",
            "a@example.test%m@example.test%x@example.test",
        ] {
            assert!(p.login_domain(user).is_err(), "{user}");
        }
        assert!(p.assert_result("example.test", "a@second.test").is_err());
        assert!(p.claim_domain(["a@example.test", "a@second.test"]).is_err());
        assert!(p.claim_domain(std::iter::empty()).is_err());
        assert_eq!(
            p.cached_route(["example.test", "second.test"]),
            Err(AuthorityError::AmbiguousAliases)
        );
        let mut account = crate::Account {
            email: "ada@example.test".into(),
            ..Default::default()
        };
        assert!(p.assert_account(&account).is_ok());
        account.email_aliases.push("owner@second.test".into());
        assert!(p.assert_account(&account).is_err());
        account.email_aliases.clear();
        account.groups = Some(vec!["admins@second.test".into()]);
        assert!(p.assert_account(&account).is_err());
        assert!(
            p.assert_group(&crate::Group {
                email: "users@example.test".into(),
                email_aliases: vec!["users@second.test".into()],
                description: None
            })
            .is_err()
        );
    }
    #[test]
    fn policy_bounds_duplicates_and_unknown_fields_are_rejected() {
        for config in [
            json!({"version":2}),
            json!({"version":1,"unexpected":true}),
            json!({"version":1,"routes":[{"domain":"example.test","directory_id":"!"}]}),
            json!({"version":1,"routes":[{"domain":"EXAMPLE.test","directory_id":"7"},{"domain":"example.test","directory_id":"7"}]}),
        ] {
            assert!(NativeDirectoryPolicy::parse(config.to_string().as_bytes()).is_err());
        }
    }
}
