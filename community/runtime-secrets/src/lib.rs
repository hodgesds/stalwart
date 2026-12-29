// SPDX-License-Identifier: AGPL-3.0-only
//! Scoped Vault KV2 enrollment and version-pinned delivery to private tmpfs files.
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use stalwart_community_operations::{OperationError as E, Result, client, fsutil, identifier};
use std::{
    collections::BTreeMap,
    io::Write,
    net::{IpAddr, SocketAddr},
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    time::Duration,
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub version: u8,
    pub instance: String,
    pub origin: String,
    pub allowed_ips: Vec<IpAddr>,
    /// Fixed KV2 mount prefix, such as /v1/secret; configured by the operator.
    pub api_prefix: String,
    pub secret_path: String,
    pub secret_version: u64,
    pub read_token_file: PathBuf,
    pub write_token_file: Option<PathBuf>,
    #[serde(default)]
    pub allow_loopback_http: bool,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Receipt {
    pub instance: String,
    pub version: u64,
    pub names: Vec<String>,
    pub complete: bool,
}
pub struct Secrets {
    config: Config,
    endpoint: reqwest::Url,
    client: reqwest::Client,
}
fn path_valid(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 512
        && value
            .split('/')
            .all(|v| identifier(v, 64) && v != "." && v != "..")
}
fn token(path: &Path) -> Result<String> {
    let bytes = fsutil::private_file(path, 4097)?;
    let value = std::str::from_utf8(&bytes)
        .map_err(|_| E::Invalid)?
        .trim_end_matches(['\r', '\n']);
    if !(32..=4096).contains(&value.len()) || !value.bytes().all(|b| (33..=126).contains(&b)) {
        return Err(E::Invalid);
    }
    Ok(value.into())
}
fn validate_bundle(bundle: &BTreeMap<String, String>) -> Result<()> {
    if bundle.is_empty() || bundle.len() > 32 {
        return Err(E::Invalid);
    }
    for (key, value) in bundle {
        if !identifier(key, 64)
            || key.starts_with('.')
            || key == "receipt.json"
            || value.is_empty()
            || value.len() > 16384
            || value.contains('\0')
        {
            return Err(E::Invalid);
        }
    }
    if serde_json::to_vec(bundle).map_err(|_| E::Invalid)?.len() > 60000 {
        return Err(E::Capacity);
    }
    Ok(())
}
impl Secrets {
    pub fn load(path: &Path) -> Result<Self> {
        Self::new(
            serde_json::from_slice(&fsutil::private_file(path, 65536)?).map_err(|_| E::Invalid)?,
        )
    }
    pub fn new(config: Config) -> Result<Self> {
        let mut origin = reqwest::Url::parse(&config.origin).map_err(|_| E::Invalid)?;
        let host = origin
            .host_str()
            .ok_or(E::Invalid)?
            .trim_matches(['[', ']'])
            .to_string();
        let port = origin.port_or_known_default().ok_or(E::Invalid)?;
        let root = origin.path() == "/"
            && origin.query().is_none()
            && origin.fragment().is_none()
            && origin.username().is_empty()
            && origin.password().is_none();
        let loopback = config.allowed_ips.iter().all(IpAddr::is_loopback);
        let ips_valid = !config.allowed_ips.is_empty()
            && config.allowed_ips.len() <= 16
            && config.allowed_ips.iter().all(|ip| {
                !ip.is_unspecified()
                    && !ip.is_multicast()
                    && match ip {
                        IpAddr::V4(v) => {
                            !v.is_link_local()
                                && !v.is_broadcast()
                                && (!v.is_loopback() || config.allow_loopback_http)
                        }
                        IpAddr::V6(v) => {
                            !v.is_unicast_link_local()
                                && v.to_ipv4_mapped().is_none()
                                && (!v.is_loopback() || config.allow_loopback_http)
                        }
                    }
            });
        if config.version != 1
            || !identifier(&config.instance, 64)
            || config.secret_version == 0
            || config.secret_version > i64::MAX as u64
            || !root
            || port == 0
            || !ips_valid
            || !(origin.scheme() == "https"
                || config.allow_loopback_http && loopback && origin.scheme() == "http")
            || !config.api_prefix.starts_with('/')
            || !path_valid(config.api_prefix.trim_start_matches('/'))
            || config.api_prefix.starts_with("//")
            || !path_valid(&config.secret_path)
        {
            return Err(E::Invalid);
        }
        // Reject an IP URL which disagrees with the explicit resolver allowlist.
        if host
            .parse::<IpAddr>()
            .is_ok_and(|ip| !config.allowed_ips.contains(&ip))
        {
            return Err(E::Invalid);
        }
        origin.set_path(&format!(
            "{}/data/{}",
            config.api_prefix, config.secret_path
        ));
        let addresses: Vec<_> = config
            .allowed_ips
            .iter()
            .map(|ip| SocketAddr::new(*ip, port))
            .collect();
        let http = reqwest::Client::builder()
            .no_proxy()
            .retry(reqwest::retry::never())
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(3))
            .timeout(Duration::from_secs(10))
            .pool_max_idle_per_host(0)
            .resolve_to_addrs(&host, &addresses)
            .build()
            .map_err(|_| E::Unavailable)?;
        Ok(Self {
            config,
            endpoint: origin,
            client: http,
        })
    }
    pub fn plan(&self) -> Value {
        json!({"instance":self.config.instance,"version":self.config.secret_version,"pinned_addresses":self.config.allowed_ips.len(),"writes_enabled":self.config.write_token_file.is_some(),"plaintext_destination":"new private tmpfs directory only","automatic_restart":false})
    }
    async fn fetch_bundle(&self) -> Result<BTreeMap<String, String>> {
        let credential = token(&self.config.read_token_file)?;
        let mut endpoint = self.endpoint.clone();
        endpoint
            .query_pairs_mut()
            .append_pair("version", &self.config.secret_version.to_string());
        let response = self
            .client
            .get(endpoint)
            .header("X-Vault-Token", &credential)
            .send()
            .await
            .map_err(|_| E::Unavailable)?;
        let value = client::response(response, 65536).await?;
        let data = value
            .get("data")
            .and_then(Value::as_object)
            .ok_or(E::Unavailable)?;
        let metadata = data
            .get("metadata")
            .and_then(Value::as_object)
            .ok_or(E::Unavailable)?;
        if metadata.get("version").and_then(Value::as_u64) != Some(self.config.secret_version)
            || metadata.get("destroyed").and_then(Value::as_bool) != Some(false)
            || metadata.get("deletion_time").and_then(Value::as_str) != Some("")
        {
            return Err(E::Conflict);
        }
        let bundle: BTreeMap<String, String> =
            serde_json::from_value(data.get("data").cloned().ok_or(E::Unavailable)?)
                .map_err(|_| E::Invalid)?;
        validate_bundle(&bundle)?;
        if bundle.values().any(|v| v == &credential) {
            return Err(E::Invalid);
        }
        Ok(bundle)
    }
    /// Caller chooses a new immutable generation. No existing directory is replaced.
    pub async fn deliver(&self, target: &Path) -> Result<Receipt> {
        let parent = target.parent().ok_or(E::Invalid)?;
        fsutil::private_dir(parent)?;
        if !identifier(
            target
                .file_name()
                .and_then(|s| s.to_str())
                .ok_or(E::Invalid)?,
            64,
        ) {
            return Err(E::Invalid);
        }
        tmpfs(parent)?;
        if target.symlink_metadata().is_ok() {
            return Err(E::Conflict);
        }
        // Complete network and content validation before creating output.
        let bundle = self.fetch_bundle().await?;
        let receipt = Receipt {
            instance: self.config.instance.clone(),
            version: self.config.secret_version,
            names: bundle.keys().cloned().collect(),
            complete: true,
        };
        fsutil::create_dir(target)?;
        for (name, value) in bundle {
            let mut file = fsutil::create_file(&target.join(name))?;
            file.write_all(value.as_bytes())
                .and_then(|_| file.sync_all())
                .map_err(|_| E::Unavailable)?;
        }
        fsutil::sync_dir(target)?;
        // Written last. An interrupted generation has no completion marker and must not be consumed.
        fsutil::atomic(
            &target.join("receipt.json"),
            &serde_json::to_vec(&receipt).map_err(|_| E::Invalid)?,
        )?;
        fsutil::sync_dir(target)?;
        fsutil::sync_dir(parent)?;
        Ok(receipt)
    }
    /// Explicit CAS enrollment/rotation; an uncertain network response must be reviewed, never blindly retried.
    pub async fn enroll(&self, input: &Path, cas: u64) -> Result<Value> {
        if cas.checked_add(1) != Some(self.config.secret_version) {
            return Err(E::Invalid);
        }
        let write = token(self.config.write_token_file.as_deref().ok_or(E::Invalid)?)?;
        let read = token(&self.config.read_token_file)?;
        if write == read {
            return Err(E::Invalid);
        }
        let bundle: BTreeMap<String, String> =
            serde_json::from_slice(&fsutil::private_file(input, 60000)?).map_err(|_| E::Invalid)?;
        validate_bundle(&bundle)?;
        if bundle.values().any(|v| v == &write || v == &read) {
            return Err(E::Invalid);
        }
        let response = self
            .client
            .post(self.endpoint.clone())
            .header("X-Vault-Token", write)
            .json(&json!({"options":{"cas":cas},"data":bundle}))
            .send()
            .await
            .map_err(|_| E::Unavailable)?;
        let value = client::response(response, 65536).await?;
        if value.pointer("/data/version").and_then(Value::as_u64)
            != Some(self.config.secret_version)
        {
            return Err(E::Conflict);
        }
        Ok(
            json!({"instance":self.config.instance,"enrolled_version":self.config.secret_version,"activation_required":true}),
        )
    }
}
fn tmpfs(path: &Path) -> Result<()> {
    use std::os::fd::AsRawFd;
    // The directory is private and anchored through the same effective-UID trust boundary.
    let directory = std::fs::File::open(path).map_err(|_| E::Unavailable)?;
    let mut stat = std::mem::MaybeUninit::<libc::statfs>::uninit();
    if unsafe { libc::fstatfs(directory.as_raw_fd(), stat.as_mut_ptr()) } != 0 {
        return Err(E::Unavailable);
    }
    if unsafe { stat.assume_init().f_type } != libc::TMPFS_MAGIC {
        return Err(E::Invalid);
    }
    if directory.metadata().map_err(|_| E::Unavailable)?.uid() != unsafe { libc::geteuid() } {
        return Err(E::Invalid);
    }
    Ok(())
}

#[cfg(test)]
mod tests;
