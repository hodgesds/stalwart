// SPDX-License-Identifier: AGPL-3.0-only
use crate::{NativeApi, OperationError as E, Result, fsutil};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{net::IpAddr, path::PathBuf, time::Duration};
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct NativePolicy {
    pub origin: String,
    pub allowed_ips: Vec<IpAddr>,
    #[serde(default)]
    pub allow_loopback_http: bool,
    pub account_id: String,
    pub api_key_file: PathBuf,
    #[serde(default)]
    pub renewal_api_key_file: Option<PathBuf>,
}
pub struct NativeClient {
    client: reqwest::Client,
    url: reqwest::Url,
    account: String,
    key: String,
    renewal: bool,
}
pub fn endpoint(origin: &str, ips: &[IpAddr], loopback: bool) -> Result<reqwest::Url> {
    let u = reqwest::Url::parse(origin).map_err(|_| E::Invalid)?;
    let ip: IpAddr = u
        .host_str()
        .and_then(|h| h.trim_matches(['[', ']']).parse().ok())
        .ok_or(E::Invalid)?;
    let unsafe_ip = match ip {
        IpAddr::V4(v) => v.is_link_local() || v.is_broadcast(),
        IpAddr::V6(v) => v.is_unicast_link_local() || v.to_ipv4_mapped().is_some(),
    };
    if ips.is_empty()
        || ips.len() > 16
        || !ips.contains(&ip)
        || ip.is_unspecified()
        || ip.is_multicast()
        || unsafe_ip
        || u.path() != "/"
        || !u.username().is_empty()
        || u.password().is_some()
        || u.query().is_some()
        || u.fragment().is_some()
        || u.port() == Some(0)
        || !(u.scheme() == "https" || (loopback && ip.is_loopback() && u.scheme() == "http"))
    {
        return Err(E::Invalid);
    }
    Ok(u)
}
pub fn http_client() -> Result<reqwest::Client> {
    reqwest::Client::builder()
        .no_proxy()
        .retry(reqwest::retry::never())
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(2))
        .timeout(Duration::from_secs(6))
        .pool_max_idle_per_host(1)
        .build()
        .map_err(|_| E::Unavailable)
}
pub async fn response(mut r: reqwest::Response, cap: usize) -> Result<Value> {
    if !r.status().is_success() || r.content_length().is_some_and(|n| n > cap as u64) {
        return Err(E::Unavailable);
    }
    let mut bytes = Vec::new();
    while let Some(chunk) = r.chunk().await.map_err(|_| E::Unavailable)? {
        if chunk.len() > cap.saturating_sub(bytes.len()) {
            return Err(E::Capacity);
        }
        bytes.extend_from_slice(&chunk);
    }
    serde_json::from_slice(&bytes).map_err(|_| E::Unavailable)
}
fn key(path: &std::path::Path) -> Result<String> {
    let b = fsutil::private_file(path, 128)?;
    let s = std::str::from_utf8(&b)
        .map_err(|_| E::Invalid)?
        .trim_end_matches(['\n', '\r']);
    if s.len() != 42
        || !s.starts_with("API_")
        || !s[4..]
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))
    {
        return Err(E::Invalid);
    }
    Ok(s.into())
}
impl NativeClient {
    pub fn new(p: &NativePolicy, renewal: bool) -> Result<Self> {
        if p.account_id.is_empty()
            || p.account_id.len() > 13
            || !p
                .account_id
                .bytes()
                .all(|b| b"abcdefghijklmnopqrstuvwxyz792013".contains(&b))
        {
            return Err(E::Invalid);
        }
        let read = key(&p.api_key_file)?;
        let configured_renewal = p.renewal_api_key_file.as_deref().map(key).transpose()?;
        if configured_renewal
            .as_ref()
            .is_some_and(|value| value == &read)
        {
            return Err(E::Invalid);
        }
        let selected = if renewal {
            configured_renewal.ok_or(E::Invalid)?
        } else {
            read
        };
        Ok(Self {
            client: http_client()?,
            url: endpoint(&p.origin, &p.allowed_ips, p.allow_loopback_http)?
                .join("jmap")
                .map_err(|_| E::Invalid)?,
            account: p.account_id.clone(),
            key: selected,
            renewal,
        })
    }
}
impl NativeApi for NativeClient {
    async fn call(&self, method: &str, mut args: Value) -> Result<Value> {
        if !(if self.renewal {
            ["x:Domain/get", "x:Task/set"].contains(&method)
        } else {
            ["x:Certificate/query", "x:Certificate/get", "x:Domain/get"].contains(&method)
        }) {
            return Err(E::Invalid);
        }
        let map = args.as_object_mut().ok_or(E::Invalid)?;
        map.insert("accountId".into(), json!(self.account));
        let body = json!({"using":["urn:ietf:params:jmap:core","urn:stalwart:jmap"],"methodCalls":[[method,args,"operations"]]});
        let value = response(
            self.client
                .post(self.url.clone())
                .bearer_auth(&self.key)
                .header(reqwest::header::CONTENT_TYPE, "application/json")
                .body(body.to_string())
                .send()
                .await
                .map_err(|_| E::Unavailable)?,
            256 * 1024,
        )
        .await?;
        let calls = value["methodResponses"].as_array().ok_or(E::Unavailable)?;
        if calls.len() != 1
            || calls[0][0] != method
            || calls[0][2] != "operations"
            || calls[0][1]["accountId"] != self.account
        {
            return Err(E::Unavailable);
        }
        Ok(calls[0][1].clone())
    }
}

#[cfg(test)]
#[path = "client_tests.rs"]
mod tests;
