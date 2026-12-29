// SPDX-License-Identifier: AGPL-3.0-only
//! Independent Community management UI. Native authentication is authoritative.
mod documents;
mod jobs;
#[cfg(test)]
mod tests;

use crate::auth::authenticate::{Authenticator, HttpAuthenticated, HttpHeaders};
use common::{Server, auth::AccessToken};
use http_proto::{HttpRequest, HttpResponse, HttpSessionData, request::fetch_body};
use hyper::{Method, StatusCode, header};
use registry::schema::enums::Permission;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::BTreeSet,
    path::PathBuf,
    sync::{Arc, Mutex, OnceLock},
    time::{Duration, Instant},
};
use tokio::sync::Semaphore;

const PREFIX: &str = "/api/community/management";
const MAX_BODY: usize = 32 * 1024;
const CSP: &str = "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'; object-src 'none'";
static POLICY: OnceLock<Result<Option<Arc<Policy>>, ()>> = OnceLock::new();
static INGRESS: Mutex<Option<(Instant, u32)>> = Mutex::new(None);
static CONCURRENCY: Semaphore = Semaphore::const_new(4);

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
enum Feature {
    History,
    Recovery,
    Replicas,
    Shards,
    Directories,
    Provisioning,
    Backups,
    Certificates,
    Feedback,
    Secrets,
    Branding,
}
const FEATURES: [Feature; 11] = [
    Feature::History,
    Feature::Recovery,
    Feature::Replicas,
    Feature::Shards,
    Feature::Directories,
    Feature::Provisioning,
    Feature::Backups,
    Feature::Certificates,
    Feature::Feedback,
    Feature::Secrets,
    Feature::Branding,
];
impl Feature {
    fn id(self) -> &'static str {
        match self {
            Self::History => "history",
            Self::Recovery => "recovery",
            Self::Replicas => "replicas",
            Self::Shards => "shards",
            Self::Directories => "directories",
            Self::Provisioning => "provisioning",
            Self::Backups => "backups",
            Self::Certificates => "certificates",
            Self::Feedback => "feedback",
            Self::Secrets => "secrets",
            Self::Branding => "branding",
        }
    }
    fn parse(value: &str) -> Option<Self> {
        FEATURES.into_iter().find(|f| f.id() == value)
    }
}
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct Grant {
    account_id: u32,
    read: Vec<Feature>,
    #[serde(default)]
    write: Vec<Feature>,
}
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct Document {
    feature: Feature,
    path: PathBuf,
    #[serde(default)]
    writable: bool,
}
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct UnitAction {
    id: String,
    feature: Feature,
    label: String,
    unit: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    version: u8,
    instance: String,
    origin: String,
    #[serde(default = "title")]
    title: String,
    #[serde(default = "accent")]
    accent: String,
    grants: Vec<Grant>,
    #[serde(default)]
    documents: Vec<Document>,
    #[serde(default)]
    actions: Vec<UnitAction>,
    journal_directory: Option<PathBuf>,
}
fn title() -> String {
    "Community mail management".into()
}
fn accent() -> String {
    "#176b63".into()
}
fn slug(s: &str) -> bool {
    (1..=64).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && s.as_bytes()[0].is_ascii_alphanumeric()
}
fn unique<T: Ord>(values: &[T]) -> bool {
    values.iter().collect::<BTreeSet<_>>().len() == values.len()
}
struct Policy {
    config: Config,
    changes: Mutex<()>,
}
impl Policy {
    fn new(config: Config) -> Result<Self, ()> {
        let origin = reqwest::Url::parse(&config.origin).map_err(|_| ())?;
        let loopback = origin.host_str().is_some_and(|h| {
            h.trim_matches(['[', ']'])
                .parse::<std::net::IpAddr>()
                .is_ok_and(|ip| ip.is_loopback())
        });
        if config.version != 1
            || !slug(&config.instance)
            || !(1..=64).contains(&config.grants.len())
            || config.documents.len() > FEATURES.len()
            || config.actions.len() > 32
            || config.title.is_empty()
            || config.title.len() > 80
            || config.title.chars().any(char::is_control)
            || !documents::valid_accent(&config.accent)
            || origin.origin().ascii_serialization() != config.origin
            || !(origin.scheme() == "https" || (loopback && origin.scheme() == "http"))
            || !origin.username().is_empty()
            || origin.password().is_some()
            || origin.query().is_some()
            || origin.fragment().is_some()
            || !unique(
                &config
                    .grants
                    .iter()
                    .map(|g| g.account_id)
                    .collect::<Vec<_>>(),
            )
            || !unique(
                &config
                    .documents
                    .iter()
                    .map(|d| d.feature)
                    .collect::<Vec<_>>(),
            )
            || !unique(
                &config
                    .actions
                    .iter()
                    .map(|a| a.id.as_str())
                    .collect::<Vec<_>>(),
            )
            || !unique(
                &config
                    .actions
                    .iter()
                    .map(|a| a.unit.as_str())
                    .collect::<Vec<_>>(),
            )
        {
            return Err(());
        }
        for grant in &config.grants {
            if grant.account_id == u32::MAX
                || grant.read.is_empty()
                || !unique(&grant.read)
                || !unique(&grant.write)
                || grant.write.iter().any(|f| !grant.read.contains(f))
            {
                return Err(());
            }
        }
        for doc in &config.documents {
            if !doc.path.is_absolute()
                || doc
                    .path
                    .components()
                    .any(|c| matches!(c, std::path::Component::ParentDir))
            {
                return Err(());
            }
            // Every configured file must pass descriptor-based ownership, mode,
            // hardlink and symlink checks before the server opens listeners.
            utils::private_fs::private_file(&doc.path, 64 * 1024).map_err(|_| ())?;
        }
        for action in &config.actions {
            if !slug(&action.id)
                || action.label.is_empty()
                || action.label.len() > 80
                || action.label.chars().any(char::is_control)
                || !jobs::unit_valid(&action.unit)
            {
                return Err(());
            }
        }
        if let Some(path) = &config.journal_directory {
            utils::private_fs::private_dir(path).map_err(|_| ())?;
        }
        if (!config.actions.is_empty() || config.documents.iter().any(|d| d.writable))
            && config.journal_directory.is_none()
        {
            return Err(());
        }
        Ok(Self {
            config,
            changes: Mutex::new(()),
        })
    }
    fn grant(&self, token: &AccessToken) -> Option<&Grant> {
        token
            .has_permission(Permission::SysAccountGet)
            .then(|| {
                self.config
                    .grants
                    .iter()
                    .find(|g| g.account_id == token.account_id())
            })
            .flatten()
    }
}
fn current() -> Result<Option<Arc<Policy>>, ()> {
    POLICY
        .get_or_init(|| {
            let Some(path) = std::env::var_os("STALWART_COMMUNITY_MANAGEMENT_FILE") else {
                return Ok(None);
            };
            let bytes =
                utils::private_fs::private_file(&PathBuf::from(path), 64 * 1024).map_err(|_| ())?;
            let config = serde_json::from_slice(&bytes).map_err(|_| ())?;
            Policy::new(config).map(|p| Some(Arc::new(p)))
        })
        .clone()
}
pub fn startup() -> Result<(), String> {
    current()
        .map(|_| ())
        .map_err(|_| "Invalid Community management policy".into())
}

/// Add our independent navigation component to the served admin HTML only.
/// The downloaded bundle, generated schemas and license gates stay untouched.
pub fn with_navigation(contents: &[u8]) -> Option<Vec<u8>> {
    if current().ok().flatten().is_none() || contents.len() > 1024 * 1024 {
        return None;
    }
    let html = std::str::from_utf8(contents).ok()?;
    let offset = html.find("</head>")?;
    if html.contains("/api/community/management/webui-link.js") {
        return None;
    }
    let mut result = Vec::with_capacity(contents.len() + 220);
    result.extend_from_slice(&contents[..offset]);
    result.extend_from_slice(b"<link rel=\"stylesheet\" href=\"/api/community/management/webui-link.css\"><script src=\"/api/community/management/webui-link.js\" defer></script>");
    result.extend_from_slice(&contents[offset..]);
    Some(result)
}
fn admitted() -> bool {
    let Ok(mut slot) = INGRESS.lock() else {
        return false;
    };
    let (start, count) = slot.get_or_insert((Instant::now(), 0));
    if start.elapsed() >= Duration::from_secs(60) {
        *start = Instant::now();
        *count = 0;
    }
    if *count >= 180 {
        false
    } else {
        *count += 1;
        true
    }
}
fn secure(response: HttpResponse) -> HttpResponse {
    response
        .with_no_store()
        .with_header(header::CONTENT_SECURITY_POLICY, CSP)
        .with_header(header::X_CONTENT_TYPE_OPTIONS, "nosniff")
        .with_header(header::REFERRER_POLICY, "no-referrer")
        .with_header(header::X_FRAME_OPTIONS, "DENY")
        .with_header(
            "Permissions-Policy",
            "camera=(), microphone=(), geolocation=()",
        )
}
fn reply(status: StatusCode, data: Value) -> HttpResponse {
    secure(
        HttpResponse::new(status)
            .with_content_type("application/json; charset=utf-8")
            .with_text_body(data.to_string()),
    )
}
fn failure(status: StatusCode, code: &'static str) -> HttpResponse {
    reply(status, json!({"error":code}))
}
fn audit(operator: u32, feature: Feature, write: bool, success: bool) {
    trc::event!(
        Store(trc::StoreEvent::DataWrite),
        Details = "community_management",
        CausedBy = operator,
        Reason = feature.id(),
        Value = u64::from(success),
        Code = u64::from(write)
    );
}
pub(super) fn bearer(headers: &hyper::HeaderMap) -> bool {
    headers.get_all(header::AUTHORIZATION).iter().count() == 1
        && headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|s| {
                s.strip_prefix("Bearer ").is_some_and(|t| {
                    !t.is_empty() && t.len() <= 4096 && t.bytes().all(|b| b.is_ascii_graphic())
                })
            })
}
fn origin_allowed(headers: &hyper::HeaderMap, origin: &str, write: bool) -> bool {
    if headers.get_all(header::ORIGIN).iter().count() > 1
        || headers.get_all(header::HOST).iter().count() != 1
    {
        return false;
    }
    if headers
        .get("sec-fetch-site")
        .is_some_and(|v| v != "same-origin" && v != "none")
    {
        return false;
    }
    let supplied = headers.get(header::ORIGIN).and_then(|v| v.to_str().ok());
    if supplied.is_some_and(|v| v != origin) || (write && supplied != Some(origin)) {
        return false;
    }
    !write
        || (headers.get_all("x-community-action").iter().count() == 1
            && headers
                .get("x-community-action")
                .is_some_and(|v| v == "confirm")
            && headers.get_all(header::CONTENT_TYPE).iter().count() == 1
            && headers
                .get(header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .is_some_and(|v| {
                    v.split(';')
                        .next()
                        .is_some_and(|v| v.trim().eq_ignore_ascii_case("application/json"))
                }))
}
fn capabilities(policy: &Policy, grant: &Grant) -> Value {
    json!({"instance":policy.config.instance,"title":policy.config.title,"accent":policy.config.accent,"account_id":grant.account_id,"jmap_account_id":types::id::Id::from(grant.account_id).to_string(),
        "features":grant.read.iter().map(|feature|json!({"id":feature.id(),"write":grant.write.contains(feature),
            "configured":policy.config.documents.iter().any(|d|d.feature==*feature),
            "actions":policy.config.actions.iter().filter(|a|a.feature==*feature).map(|a|json!({"id":a.id,"label":a.label})).collect::<Vec<_>>() })).collect::<Vec<_>>(),
        "shared_instance_tenants":false,"session_seconds":900})
}

pub async fn handle(
    server: &Server,
    req: &mut HttpRequest,
    session: &HttpSessionData,
) -> trc::Result<HttpResponse> {
    if !admitted() {
        return Ok(failure(StatusCode::TOO_MANY_REQUESTS, "rate_limited"));
    }
    let path = req
        .uri()
        .path()
        .strip_prefix(PREFIX)
        .unwrap_or("/invalid")
        .to_owned();
    if req.uri().path().len() > 256
        || req.uri().query().is_some_and(|q| q.len() > 4096)
        || req.is_cross_origin()
    {
        return Ok(failure(StatusCode::BAD_REQUEST, "invalid_request"));
    }
    if req.method() == Method::GET {
        let asset: Option<(&str, &[u8])> = match path.as_str() {
            "" | "/" if req.uri().query().is_none() => Some((
                "text/html; charset=utf-8",
                include_bytes!("community_management/web/index.html"),
            )),
            "/callback" => Some((
                "text/html; charset=utf-8",
                include_bytes!("community_management/web/callback.html"),
            )),
            "/management.js" if req.uri().query().is_none() => Some((
                "text/javascript; charset=utf-8",
                include_bytes!("community_management/web/management.js"),
            )),
            "/management.css" if req.uri().query().is_none() => Some((
                "text/css; charset=utf-8",
                include_bytes!("community_management/web/management.css"),
            )),
            "/webui-link.js" if req.uri().query().is_none() => Some((
                "text/javascript; charset=utf-8",
                include_bytes!("community_management/web/webui-link.js"),
            )),
            "/webui-link.css" if req.uri().query().is_none() => Some((
                "text/css; charset=utf-8",
                include_bytes!("community_management/web/webui-link.css"),
            )),
            _ => None,
        };
        if let Some((kind, bytes)) = asset {
            return Ok(secure(
                HttpResponse::new(StatusCode::OK)
                    .with_content_type(kind)
                    .with_binary_body(bytes.to_vec()),
            ));
        }
    }
    if req.method() == Method::GET && path == "/oauth-client.json" && req.uri().query().is_none() {
        if let Ok(Some(policy)) = current()
            && origin_allowed(req.headers(), &policy.config.origin, false)
        {
            return Ok(reply(
                StatusCode::OK,
                json!({
                    "client_id":format!("{}{}", policy.config.origin, common::community_management_client::CLIENT_PATH),
                    "client_name":"Community mail management",
                    "redirect_uris":[format!("{}{}", policy.config.origin, common::community_management_client::CALLBACK_PATH)],
                    "token_endpoint_auth_method":"none", "grant_types":["authorization_code","refresh_token"],
                    "response_types":["code"], "scope":"urn:stalwart:oauth:scope:full"
                }),
            ));
        }
        return Ok(failure(StatusCode::NOT_FOUND, "not_found"));
    }
    if !matches!(*req.method(), Method::GET | Method::POST) {
        return Ok(failure(
            StatusCode::METHOD_NOT_ALLOWED,
            "method_not_allowed",
        ));
    }
    if !bearer(req.headers()) {
        return Ok(failure(StatusCode::UNAUTHORIZED, "sign_in_required"));
    }
    let Ok(_permit) = CONCURRENCY.try_acquire() else {
        return Ok(failure(StatusCode::TOO_MANY_REQUESTS, "busy"));
    };
    let HttpAuthenticated {
        in_flight: _in_flight,
        access_token,
        ..
    } = match server.authenticate_headers(req, session).await {
        Ok(value) => value,
        Err(_) => return Ok(failure(StatusCode::UNAUTHORIZED, "sign_in_required")),
    };
    let policy = match current() {
        Ok(Some(p)) => p,
        Ok(None) => return Ok(failure(StatusCode::FORBIDDEN, "management_not_configured")),
        Err(_) => return Ok(failure(StatusCode::SERVICE_UNAVAILABLE, "unavailable")),
    };
    let Some(grant) = policy.grant(&access_token) else {
        return Ok(failure(StatusCode::FORBIDDEN, "operator_not_allowed"));
    };
    let write = req.method() == Method::POST;
    if req.uri().query().is_some() || !origin_allowed(req.headers(), &policy.config.origin, write) {
        return Ok(failure(StatusCode::BAD_REQUEST, "invalid_request"));
    }
    if !write && path == "/session" {
        return Ok(reply(StatusCode::OK, capabilities(&policy, grant)));
    }
    if !write && path == "/jobs" {
        return Ok(jobs::list(&policy, grant));
    }
    let parts = path.trim_start_matches('/').split('/').collect::<Vec<_>>();
    let Some(feature) = parts.get(1).and_then(|s| Feature::parse(s)) else {
        return Ok(failure(StatusCode::NOT_FOUND, "not_found"));
    };
    if !grant.read.contains(&feature) || (write && !grant.write.contains(&feature)) {
        audit(access_token.account_id(), feature, write, false);
        return Ok(failure(StatusCode::FORBIDDEN, "permission_denied"));
    }
    let body = if write {
        match tokio::time::timeout(
            Duration::from_secs(3),
            fetch_body(req, MAX_BODY, session.session_id),
        )
        .await
        {
            Ok(Some(body)) => body.to_vec(),
            _ => return Ok(failure(StatusCode::PAYLOAD_TOO_LARGE, "invalid_body")),
        }
    } else {
        Vec::new()
    };
    let response = match (parts.as_slice(), write) {
        (["documents", _], false) => documents::read(&policy, feature),
        (["documents", _], true) => {
            documents::save(&policy, feature, &body, access_token.account_id())
        }
        (["actions", _, id], true) => jobs::start(&policy, grant, feature, id, &body).await,
        (["actions", _, id], false) => jobs::state(&policy, feature, id).await,
        (["recovery", _], _) => failure(StatusCode::NOT_FOUND, "not_found"),
        (["native", "recovery", "records"], false) => recovery_list(&access_token).await,
        (["native", "recovery", "restore"], true) => {
            recovery_restore(server, session, &access_token, &body).await
        }
        _ => failure(StatusCode::NOT_FOUND, "not_found"),
    };
    audit(
        access_token.account_id(),
        feature,
        write,
        response.status().is_success(),
    );
    Ok(response)
}

async fn recovery_list(token: &AccessToken) -> HttpResponse {
    use email::community_recovery as recovery;
    let Some(retention) = recovery::current() else {
        return failure(StatusCode::CONFLICT, "recovery_not_configured");
    };
    if recovery::authorize(&retention, token).is_err() {
        return failure(StatusCode::FORBIDDEN, "permission_denied");
    }
    match recovery::blocking(move || retention.list(None, None, 50)).await {
        Ok(records) => reply(
            StatusCode::OK,
            json!({"records":records.into_iter().map(super::community_recovery::public_record).collect::<Vec<_>>(),"limit":50}),
        ),
        Err(_) => failure(StatusCode::SERVICE_UNAVAILABLE, "recovery_unavailable"),
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Restore {
    capsule_id: String,
    request_id: String,
    target_account_id: Option<u32>,
    target_created_at: Option<i64>,
    confirmation: String,
}
async fn recovery_restore(
    server: &Server,
    session: &HttpSessionData,
    token: &AccessToken,
    body: &[u8],
) -> HttpResponse {
    use email::community_recovery as recovery;
    let Ok(input) = serde_json::from_slice::<Restore>(body) else {
        return failure(StatusCode::BAD_REQUEST, "invalid_request");
    };
    if !recovery::retention::id_valid(&input.capsule_id)
        || !recovery::retention::id_valid(&input.request_id)
        || input.confirmation != "RESTORE"
    {
        return failure(StatusCode::BAD_REQUEST, "confirmation_required");
    }
    let Some(retention) = recovery::current() else {
        return failure(StatusCode::CONFLICT, "recovery_not_configured");
    };
    if recovery::authorize(&retention, token).is_err() {
        return failure(StatusCode::FORBIDDEN, "permission_denied");
    }
    let request = recovery::RestoreRequest {
        request_id: input.request_id,
        target_account_id: input.target_account_id,
        target_created_at: input.target_created_at,
    };
    match recovery::restore(
        server,
        retention,
        input.capsule_id,
        request,
        token,
        session.remote_ip,
        session.session_id,
    )
    .await
    {
        Ok(receipt) => reply(
            StatusCode::OK,
            json!({"document_id":receipt.document_id,"target_account_id":receipt.target.account_id}),
        ),
        Err(error) => match error {
            recovery::retention::Failure::Conflict
            | recovery::retention::Failure::NeedsAttention => {
                failure(StatusCode::CONFLICT, "restore_requires_review")
            }
            _ => failure(StatusCode::SERVICE_UNAVAILABLE, "restore_failed_or_unknown"),
        },
    }
}
