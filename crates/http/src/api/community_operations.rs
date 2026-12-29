// SPDX-License-Identifier: AGPL-3.0-only
//! Independently authored, read-only Community operations console.
use crate::auth::authenticate::{Authenticator, HttpAuthenticated, HttpHeaders};
use common::{Server, auth::AccessToken};
use http_proto::{HttpRequest, HttpResponse, HttpSessionData};
use hyper::{Method, StatusCode, header};
use registry::schema::enums::Permission;
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    collections::HashSet,
    net::IpAddr,
    path::{Path, PathBuf},
    sync::{Arc, Mutex, OnceLock},
    time::{Duration, Instant},
};
use tokio::sync::Semaphore;

const PREFIX: &str = "/api/community/operations";
const MAX_RESPONSE: usize = 256 * 1024;
const CSP: &str = "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'; object-src 'none'";
static POLICY: OnceLock<Result<Option<Arc<Policy>>, String>> = OnceLock::new();

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    version: u8,
    instance: String,
    source: String,
    endpoint: String,
    allowed_upstream_ips: Vec<IpAddr>,
    #[serde(default)]
    allow_loopback_http: bool,
    read_token_file: PathBuf,
    operator_account_ids: Vec<u32>,
    #[serde(default = "title")]
    title: String,
    #[serde(default = "accent")]
    accent: String,
    logo_png_file: Option<PathBuf>,
}
fn title() -> String {
    "Community mail operations".into()
}
fn accent() -> String {
    "#176b63".into()
}

struct Policy {
    config: Config,
    token: String,
    client: reqwest::Client,
    endpoint: reqwest::Url,
    logo: Option<Vec<u8>>,
    concurrency: Semaphore,
    ingress: Mutex<(Instant, u32)>,
}

/// Call before accepting connections. The immutable policy remains disabled
/// when unset; malformed or unsafe configuration is a startup error.
pub fn startup() -> Result<(), String> {
    current().map(|_| ())
}
fn current() -> Result<Option<Arc<Policy>>, String> {
    POLICY
        .get_or_init(|| {
            let Some(path) = std::env::var_os("STALWART_COMMUNITY_OPERATIONS_FILE") else {
                return Ok(None);
            };
            let bytes = private_file(Path::new(&path), 16 * 1024)?;
            let config: Config = serde_json::from_slice(&bytes)
                .map_err(|_| "Invalid Community operations configuration".to_string())?;
            Policy::new(config).map(|policy| Some(Arc::new(policy)))
        })
        .clone()
}
fn invalid() -> String {
    "Unsafe Community operations configuration".into()
}
fn identifier(value: &str) -> bool {
    (1..=64).contains(&value.len())
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"-_.".contains(&byte))
}
fn private_file(path: &Path, maximum: usize) -> Result<Vec<u8>, String> {
    private_file_mode(path, maximum, false)
}
fn private_file_mode(path: &Path, maximum: usize, read_only: bool) -> Result<Vec<u8>, String> {
    utils::private_fs::private_file_mode(path, maximum, read_only).map_err(|_| invalid())
}

impl Policy {
    fn new(config: Config) -> Result<Self, String> {
        if config.version != 1
            || !identifier(&config.instance)
            || !identifier(&config.source)
            || !(1..=32).contains(&config.allowed_upstream_ips.len())
            || !(1..=64).contains(&config.operator_account_ids.len())
            || config.operator_account_ids.contains(&u32::MAX)
            || config
                .operator_account_ids
                .iter()
                .collect::<HashSet<_>>()
                .len()
                != config.operator_account_ids.len()
            || !(1..=80).contains(&config.title.len())
            || config.title.chars().any(char::is_control)
            || config.accent.len() != 7
            || !config.accent.starts_with('#')
            || !config.accent[1..]
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit())
        {
            return Err(invalid());
        }
        let endpoint = reqwest::Url::parse(&config.endpoint).map_err(|_| invalid())?;
        let ip: IpAddr = endpoint
            .host_str()
            .and_then(|host| host.trim_matches(['[', ']']).parse().ok())
            .ok_or_else(invalid)?;
        let forbidden = match ip {
            IpAddr::V4(ip) => ip.is_link_local() || ip.is_broadcast(),
            IpAddr::V6(ip) => ip.is_unicast_link_local() || ip.to_ipv4_mapped().is_some(),
        };
        if !config.allowed_upstream_ips.contains(&ip)
            || ip.is_unspecified()
            || ip.is_multicast()
            || forbidden
            || !endpoint.username().is_empty()
            || endpoint.password().is_some()
            || endpoint.query().is_some()
            || endpoint.fragment().is_some()
            || endpoint.path() != "/"
            || !(endpoint.scheme() == "https"
                || (config.allow_loopback_http && ip.is_loopback() && endpoint.scheme() == "http"))
        {
            return Err(invalid());
        }
        let bytes = private_file_mode(&config.read_token_file, 128, true)?;
        let token = std::str::from_utf8(&bytes)
            .map_err(|_| invalid())?
            .trim_end_matches(['\n', '\r'])
            .to_owned();
        if token.len() != 64 || !token.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err(invalid());
        }
        let logo = config
            .logo_png_file
            .as_ref()
            .map(|path| {
                let bytes = private_file(path, 32 * 1024)?;
                if !valid_png(&bytes) {
                    return Err(invalid());
                }
                Ok(bytes)
            })
            .transpose()?;
        let client = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(1))
            .timeout(Duration::from_secs(3))
            .pool_max_idle_per_host(1)
            .pool_idle_timeout(Duration::from_secs(10))
            .user_agent("stalwart-community-operations/1")
            .build()
            .map_err(|_| invalid())?;
        Ok(Self {
            config,
            token,
            client,
            endpoint,
            logo,
            concurrency: Semaphore::new(4),
            ingress: Mutex::new((Instant::now(), 0)),
        })
    }
    fn admitted(&self) -> bool {
        let Ok(mut ingress) = self.ingress.lock() else {
            return false;
        };
        if ingress.0.elapsed() >= Duration::from_secs(60) {
            *ingress = (Instant::now(), 0)
        }
        if ingress.1 >= 120 {
            false
        } else {
            ingress.1 += 1;
            true
        }
    }
    fn authorized(&self, token: &AccessToken) -> bool {
        self.config
            .operator_account_ids
            .contains(&token.account_id())
            && token.has_permission(Permission::SysAccountGet)
    }
    async fn read(&self, route: &ReadRoute) -> Result<Value, ()> {
        // Validate the configured credential's source on every operation. An
        // acknowledgement/ingest credential cannot authenticate this GET.
        let status = self.fetch("/v1/history/status", None, 16 * 1024).await?;
        if status["source"] != self.config.source {
            return Err(());
        }
        let data = match route {
            ReadRoute::Status => status,
            ReadRoute::Metrics(body) => {
                self.fetch("/v1/history/dashboard", Some(body), MAX_RESPONSE)
                    .await?
            }
            ReadRoute::History(body) => {
                self.fetch("/v1/history/query", Some(body), MAX_RESPONSE)
                    .await?
            }
            ReadRoute::Alerts(body) => {
                self.fetch("/v1/history/alerts/query", Some(body), MAX_RESPONSE)
                    .await?
            }
            ReadRoute::Alert(id) => {
                self.fetch(&format!("/v1/history/alerts/{id}"), None, 16 * 1024)
                    .await?
            }
        };
        if !source_matches(route, &data, &self.config.source) {
            return Err(());
        }
        Ok(json!({"instance":self.config.instance,"source":self.config.source,"data":data}))
    }
    async fn fetch(&self, path: &str, body: Option<&Value>, cap: usize) -> Result<Value, ()> {
        let url = self.endpoint.join(path).map_err(|_| ())?;
        let request = if let Some(body) = body {
            self.client
                .post(url)
                .header(header::CONTENT_TYPE, "application/json")
                .body(body.to_string())
        } else {
            self.client.get(url)
        };
        let mut response = request
            .bearer_auth(&self.token)
            .send()
            .await
            .map_err(|_| ())?;
        if !response.status().is_success()
            || response
                .content_length()
                .is_some_and(|size| size > cap as u64)
        {
            return Err(());
        }
        let mut bytes = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(|_| ())? {
            if bytes.len() + chunk.len() > cap {
                return Err(());
            }
            bytes.extend_from_slice(&chunk);
        }
        serde_json::from_slice(&bytes).map_err(|_| ())
    }
}

#[derive(Debug)]
enum ReadRoute {
    Status,
    Metrics(Value),
    History(Value),
    Alerts(Value),
    Alert(u64),
}
impl ReadRoute {
    fn action(&self) -> &'static str {
        match self {
            Self::Status => "status",
            Self::Metrics(_) => "metrics",
            Self::History(_) => "history",
            Self::Alerts(_) => "alerts",
            Self::Alert(_) => "alert_detail",
        }
    }
    fn parse(path: &str, query: Option<&str>) -> Result<Self, ()> {
        let raw = query.unwrap_or_default();
        if raw.len() > 1024 {
            return Err(());
        }
        let parsed = reqwest::Url::parse(&format!("http://127.0.0.1/?{raw}")).map_err(|_| ())?;
        let mut params = serde_json::Map::new();
        let allowed: &[&str] = match path {
            "/status" => &[],
            "/metrics" => &["window_minutes"],
            "/history" => &[
                "queue_ref",
                "recipient_ref",
                "after_id",
                "from",
                "until",
                "limit",
            ],
            "/alerts" => &["before_id", "limit"],
            _ => &[],
        };
        let mut seen = HashSet::new();
        for (key, value) in parsed.query_pairs() {
            if !allowed.contains(&key.as_ref()) || !seen.insert(key.to_string()) || value.is_empty()
            {
                return Err(());
            }
            let value = if key.ends_with("_ref") {
                if value.len() != 64 || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
                    return Err(());
                }
                json!(value)
            } else {
                if !value.bytes().all(|byte| byte.is_ascii_digit()) {
                    return Err(());
                }
                let number = value.parse::<u64>().map_err(|_| ())?;
                let valid = match key.as_ref() {
                    "window_minutes" => (1..=1440).contains(&number),
                    "limit" => (1..=100).contains(&number),
                    "before_id" => (1..=i64::MAX as u64).contains(&number),
                    "from" | "until" => number <= i64::MAX as u64 / 1_000_000_000,
                    _ => number <= i64::MAX as u64,
                };
                if !valid {
                    return Err(());
                }
                json!(number)
            };
            params.insert(key.to_string(), value);
        }
        match path {
            "/status" => Ok(Self::Status),
            "/metrics" => {
                params.entry("window_minutes").or_insert(json!(60));
                Ok(Self::Metrics(Value::Object(params)))
            }
            "/history" => {
                params.entry("limit").or_insert(json!(50));
                Ok(Self::History(Value::Object(params)))
            }
            "/alerts" => {
                params.entry("limit").or_insert(json!(20));
                Ok(Self::Alerts(Value::Object(params)))
            }
            _ => {
                let id = path.strip_prefix("/alerts/").ok_or(())?;
                if id.is_empty() || id.len() > 19 || !id.bytes().all(|byte| byte.is_ascii_digit()) {
                    return Err(());
                }
                let id = id.parse::<u64>().map_err(|_| ())?;
                if !(1..=i64::MAX as u64).contains(&id) {
                    return Err(());
                }
                Ok(Self::Alert(id))
            }
        }
    }
}
fn source_matches(route: &ReadRoute, data: &Value, source: &str) -> bool {
    let alerts = |value: &Value| {
        ["open", "resolved"].iter().all(|key| {
            value[key].as_array().is_some_and(|values| {
                values.len() <= 100 && values.iter().all(|item| item["source"] == source)
            })
        })
    };
    match route {
        ReadRoute::Status => data["source"] == source,
        ReadRoute::Metrics(_) => {
            data["source"] == source
                && data["status"]["source"] == source
                && alerts(&data["alerts"])
        }
        ReadRoute::History(_) => data["events"].as_array().is_some_and(|events| {
            events.len() <= 100 && events.iter().all(|event| event["source"] == source)
        }),
        ReadRoute::Alerts(_) => alerts(data),
        ReadRoute::Alert(_) => {
            data["alert"]["source"] == source
                && data["events"]
                    .as_array()
                    .is_some_and(|events| events.len() <= 6)
        }
    }
}
fn foreign_origin(headers: &hyper::HeaderMap) -> bool {
    if headers.get_all(header::ORIGIN).iter().count() > 1 {
        return true;
    }
    let Some(origin) = headers.get(header::ORIGIN) else {
        return false;
    };
    let Some(origin) = origin
        .to_str()
        .ok()
        .and_then(|value| reqwest::Url::parse(value).ok())
    else {
        return true;
    };
    let Some(host) = headers
        .get(header::HOST)
        .and_then(|value| value.to_str().ok())
    else {
        return true;
    };
    let own = reqwest::Url::parse(&format!("{}://{host}/", origin.scheme()));
    !["http", "https"].contains(&origin.scheme())
        || !origin.username().is_empty()
        || origin.password().is_some()
        || origin.path() != "/"
        || origin.query().is_some()
        || origin.fragment().is_some()
        || own.map_or(true, |own| own.origin() != origin.origin())
}
fn secure(response: HttpResponse) -> HttpResponse {
    response
        .with_no_store()
        .with_header(header::CONTENT_SECURITY_POLICY, CSP)
        .with_header(header::X_CONTENT_TYPE_OPTIONS, "nosniff")
        .with_header(header::REFERRER_POLICY, "no-referrer")
        .with_header(
            "Permissions-Policy",
            "camera=(), microphone=(), geolocation=()",
        )
        .with_header(header::X_FRAME_OPTIONS, "DENY")
}
fn failure(status: StatusCode, error: &'static str) -> HttpResponse {
    secure(
        HttpResponse::new(status)
            .with_content_type("application/json; charset=utf-8")
            .with_text_body(json!({"error":error}).to_string()),
    )
}
fn audit(operator: u32, action: &'static str, success: bool) {
    trc::event!(
        Store(trc::StoreEvent::DataIterate),
        Details = "community_operations_read",
        CausedBy = operator,
        Reason = action,
        Value = u64::from(success)
    );
}

pub async fn handle(
    server: &Server,
    req: &mut HttpRequest,
    session: &HttpSessionData,
) -> trc::Result<HttpResponse> {
    let policy = match current() {
        Ok(Some(policy)) => policy,
        Ok(None) => return Ok(failure(StatusCode::NOT_FOUND, "disabled")),
        Err(_) => return Ok(failure(StatusCode::SERVICE_UNAVAILABLE, "unavailable")),
    };
    if !policy.admitted() {
        return Ok(failure(StatusCode::TOO_MANY_REQUESTS, "rate_limited"));
    }
    if req.method() != Method::GET {
        return Ok(failure(StatusCode::METHOD_NOT_ALLOWED, "read_only"));
    }
    if req.uri().path().len() > 256
        || req.uri().query().is_some_and(|value| value.len() > 1024)
        || req.is_cross_origin()
        || foreign_origin(req.headers())
    {
        return Ok(failure(StatusCode::BAD_REQUEST, "invalid_request"));
    }
    let path = req.uri().path().strip_prefix(PREFIX).unwrap_or("/invalid");
    if req.uri().query().is_none() {
        let asset = match path {
            "" | "/" => Some((
                "text/html; charset=utf-8",
                include_bytes!("community_operations/web/index.html").as_slice(),
            )),
            "/console.js" => Some((
                "text/javascript; charset=utf-8",
                include_bytes!("community_operations/web/console.js").as_slice(),
            )),
            "/console.css" => Some((
                "text/css; charset=utf-8",
                include_bytes!("community_operations/web/console.css").as_slice(),
            )),
            "/logo.png" => policy.logo.as_deref().map(|bytes| ("image/png", bytes)),
            _ => None,
        };
        if let Some((kind, body)) = asset {
            return Ok(secure(
                HttpResponse::new(StatusCode::OK)
                    .with_content_type(kind)
                    .with_binary_body(body.to_vec()),
            ));
        }
        if path == "/branding" {
            return Ok(secure(
                HttpResponse::new(StatusCode::OK)
                    .with_content_type("application/json; charset=utf-8")
                    .with_text_body(
                        json!({"title":policy.config.title,"has_logo":policy.logo.is_some()})
                            .to_string(),
                    ),
            ));
        }
        if path == "/theme.css" {
            return Ok(secure(
                HttpResponse::new(StatusCode::OK)
                    .with_content_type("text/css; charset=utf-8")
                    .with_text_body(format!(":root{{--accent:{}}}", policy.config.accent)),
            ));
        }
    }
    let route = match ReadRoute::parse(path, req.uri().query()) {
        Ok(route) => route,
        Err(_) => return Ok(failure(StatusCode::BAD_REQUEST, "invalid_read")),
    };
    let Ok(_concurrency) = policy.concurrency.try_acquire() else {
        return Ok(failure(StatusCode::TOO_MANY_REQUESTS, "busy"));
    };
    let bearer = req.headers().get_all(header::AUTHORIZATION).iter().count() == 1
        && req
            .headers()
            .get(header::AUTHORIZATION)
            .and_then(|value| value.to_str().ok())
            .is_some_and(|value| {
                value.starts_with("Bearer API_")
                    && value.len() <= 128
                    && value
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || b" _-".contains(&byte))
            });
    if !bearer {
        return Ok(failure(StatusCode::UNAUTHORIZED, "native_api_key_required"));
    }
    let HttpAuthenticated {
        in_flight: _in_flight,
        access_token,
        ..
    } = server.authenticate_headers(req, session).await?;
    if !policy.authorized(&access_token) {
        audit(access_token.account_id(), route.action(), false);
        return Ok(failure(StatusCode::FORBIDDEN, "operator_not_allowed"));
    }
    let result = tokio::time::timeout(Duration::from_secs(6), policy.read(&route)).await;
    let success = matches!(result, Ok(Ok(_)));
    audit(access_token.account_id(), route.action(), success);
    Ok(match result {
        Ok(Ok(value)) => secure(
            HttpResponse::new(StatusCode::OK)
                .with_content_type("application/json; charset=utf-8")
                .with_text_body(value.to_string()),
        ),
        _ => failure(StatusCode::BAD_GATEWAY, "history_unavailable"),
    })
}

// PNG-only branding intentionally excludes SVG, HTML, external URLs, metadata,
// animation and compressed-image decoding in the server. The browser decodes a
// <=256x256 RGB/RGBA PNG; every chunk is bounded and CRC checked before serving.
fn valid_png(bytes: &[u8]) -> bool {
    if !bytes.starts_with(b"\x89PNG\r\n\x1a\n") || bytes.len() > 32 * 1024 {
        return false;
    }
    let (mut position, mut header, mut data, mut ended) = (8, false, false, false);
    while position + 12 <= bytes.len() {
        let length = u32::from_be_bytes(bytes[position..position + 4].try_into().unwrap()) as usize;
        if length > 32 * 1024 || position + 12 + length > bytes.len() {
            return false;
        }
        let kind = &bytes[position + 4..position + 8];
        let body = &bytes[position + 8..position + 8 + length];
        let crc = u32::from_be_bytes(
            bytes[position + 8 + length..position + 12 + length]
                .try_into()
                .unwrap(),
        );
        let mut computed = u32::MAX;
        for byte in &bytes[position + 4..position + 8 + length] {
            computed ^= u32::from(*byte);
            for _ in 0..8 {
                computed = (computed >> 1) ^ if computed & 1 != 0 { 0xedb88320 } else { 0 };
            }
        }
        if !computed != crc {
            return false;
        }
        match kind {
            b"IHDR" if !header && position == 8 && length == 13 => {
                let width = u32::from_be_bytes(body[..4].try_into().unwrap());
                let height = u32::from_be_bytes(body[4..8].try_into().unwrap());
                if !(1..=256).contains(&width)
                    || !(1..=256).contains(&height)
                    || body[8] != 8
                    || ![2, 6].contains(&body[9])
                    || body[10..] != [0, 0, 0]
                {
                    return false;
                }
                header = true;
            }
            b"IDAT" if header && !ended && length > 0 => {
                data = true;
            }
            b"IEND" if header && data && length == 0 => {
                ended = true;
            }
            _ => return false,
        }
        position += length + 12;
        if ended {
            break;
        }
    }
    ended && position == bytes.len()
}

#[cfg(test)]
#[path = "community_operations/tests.rs"]
mod tests;
