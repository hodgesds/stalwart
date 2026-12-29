// SPDX-License-Identifier: AGPL-3.0-only
pub mod notifications;
mod operations;
pub mod operations_observations;
pub mod otlp;
pub mod private_fs;
mod store;

use axum::{
    Json, Router,
    body::Bytes,
    extract::{DefaultBodyLimit, State},
    http::{HeaderMap, StatusCode, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::SqlitePool;
use std::{
    collections::HashSet,
    net::SocketAddr,
    path::PathBuf,
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use subtle::ConstantTimeEq;
use tokio::sync::Semaphore;

pub const MAX_BODY: usize = 4 * 1024 * 1024;
pub type Result<T> = std::result::Result<T, Error>;

#[derive(Debug)]
pub enum Error {
    InvalidOtlp,
    TooManyRecords,
    InvalidQuery,
    InvalidTime,
    Capacity,
    Unavailable,
    Unauthorized,
    Unsupported,
    NotFound,
    Conflict,
}
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for Error {}
impl From<sqlx::Error> for Error {
    fn from(_: sqlx::Error) -> Self {
        Self::Unavailable
    }
}
impl IntoResponse for Error {
    fn into_response(self) -> Response {
        let (status, message) = match self {
            Self::InvalidOtlp => (StatusCode::BAD_REQUEST, "invalid OTLP logs"),
            Self::TooManyRecords => (StatusCode::PAYLOAD_TOO_LARGE, "too many log records"),
            Self::InvalidQuery => (StatusCode::BAD_REQUEST, "invalid bounded query"),
            Self::InvalidTime => (StatusCode::BAD_REQUEST, "invalid event timestamp"),
            Self::Capacity => (
                StatusCode::SERVICE_UNAVAILABLE,
                "history capacity exhausted",
            ),
            Self::Unavailable => (StatusCode::SERVICE_UNAVAILABLE, "history unavailable"),
            Self::Unauthorized => (StatusCode::UNAUTHORIZED, "unauthorized"),
            Self::NotFound => (StatusCode::NOT_FOUND, "not found"),
            Self::Conflict => (
                StatusCode::CONFLICT,
                "state conflict; refresh before retrying",
            ),
            Self::Unsupported => (
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                "use uncompressed application/x-protobuf",
            ),
        };
        let mut response = (status, Json(serde_json::json!({"error":message}))).into_response();
        if status == StatusCode::SERVICE_UNAVAILABLE {
            response
                .headers_mut()
                .insert(header::RETRY_AFTER, "60".parse().unwrap());
        }
        if status == StatusCode::UNAUTHORIZED {
            response
                .headers_mut()
                .insert(header::WWW_AUTHENTICATE, "Bearer".parse().unwrap());
        }
        response
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub listen: SocketAddr,
    pub database: PathBuf,
    pub retention_days: u16,
    pub max_rows: u64,
    pub max_database_mib: u32,
    pub hmac_key_hex: String,
    pub sources: Vec<SourceConfig>,
    #[serde(default)]
    pub alerts: operations::AlertPolicy,
    #[serde(default)]
    pub notifications: notifications::NotificationConfig,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourceConfig {
    pub id: String,
    pub ingest_token: String,
    pub read_token: String,
    #[serde(default)]
    pub acknowledgement_token: Option<String>,
    #[serde(default)]
    pub operations_token: Option<String>,
    #[serde(default)]
    pub operations: operations_observations::OperationsPolicy,
}

struct Source {
    id: String,
    ingest: [u8; 32],
    read: [u8; 32],
    acknowledgement: Option<[u8; 32]>,
    operations_token: Option<[u8; 32]>,
    operations: operations_observations::OperationsPolicy,
}
enum Credential {
    Ingest,
    Read,
    Acknowledgement,
    Operations,
}
#[derive(Clone)]
pub struct App(Arc<Inner>);
struct Inner {
    _database_lock: Option<std::fs::File>,
    db: SqlitePool,
    key: [u8; 32],
    sources: Vec<Source>,
    retention_secs: i64,
    max_rows: i64,
    requests: Semaphore,
    alerts: operations::AlertPolicy,
    notifications: notifications::Notifications,
}

impl Config {
    pub fn validate(&self) -> anyhow::Result<()> {
        anyhow::ensure!(
            self.listen.ip().is_loopback(),
            "listen must be loopback; terminate authenticated TLS at a reverse proxy for remote access"
        );
        anyhow::ensure!(
            self.database.is_absolute(),
            "database path must be absolute"
        );
        anyhow::ensure!(
            (1..=365).contains(&self.retention_days),
            "retention_days must be 1..365"
        );
        anyhow::ensure!(
            (100..=100_000_000).contains(&self.max_rows),
            "max_rows must be 100..100000000"
        );
        anyhow::ensure!(
            (16..=65_536).contains(&self.max_database_mib),
            "max_database_mib must be 16..65536"
        );
        secret(&self.hmac_key_hex)?;
        self.alerts.validate()?;
        anyhow::ensure!(
            (1..=64).contains(&self.sources.len()),
            "configure 1..64 sources"
        );
        let mut ids = HashSet::new();
        let mut tokens = HashSet::new();
        tokens.insert(self.hmac_key_hex.to_ascii_lowercase());
        for source in &self.sources {
            anyhow::ensure!(
                !source.id.is_empty()
                    && source.id.len() <= 64
                    && source
                        .id
                        .bytes()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-')),
                "invalid source ID"
            );
            anyhow::ensure!(ids.insert(&source.id), "source IDs must be unique");
            source.operations.validate()?;
            anyhow::ensure!(
                source.operations_token.is_some() != source.operations.expected_checks.is_empty(),
                "operation checks require a separate operations token"
            );
            for token in [&source.ingest_token, &source.read_token]
                .into_iter()
                .chain(source.acknowledgement_token.as_ref())
                .chain(source.operations_token.as_ref())
            {
                secret(token)?;
                anyhow::ensure!(
                    tokens.insert(token.to_ascii_lowercase()),
                    "HMAC and source credentials must be distinct"
                );
            }
        }
        Ok(())
    }
}
fn secret(value: &str) -> anyhow::Result<[u8; 32]> {
    anyhow::ensure!(
        value.len() == 64 && value.bytes().all(|c| c.is_ascii_hexdigit()),
        "keys and tokens must contain exactly 64 hexadecimal characters"
    );
    let bytes = hex::decode(value)?;
    anyhow::ensure!(bytes.iter().any(|v| *v != 0), "zero keys are not accepted");
    Ok(bytes.try_into().unwrap())
}

impl App {
    pub async fn open(config: Config) -> anyhow::Result<Self> {
        config.validate()?;
        let notifications = notifications::Notifications::prepare(&config)?;
        let (db, lock) = store::open(&config.database, config.max_database_mib).await?;
        Self::with_prepared_pool(config, db, notifications, Some(lock)).await
    }
    /// An explicit pool constructor also supports isolated, in-memory fixtures.
    pub async fn with_pool(config: Config, db: SqlitePool) -> anyhow::Result<Self> {
        config.validate()?;
        let notifications = notifications::Notifications::prepare(&config)?;
        Self::with_prepared_pool(config, db, notifications, None).await
    }
    async fn with_prepared_pool(
        config: Config,
        db: SqlitePool,
        notifications: notifications::Notifications,
        lock: Option<std::fs::File>,
    ) -> anyhow::Result<Self> {
        store::initialize(&db).await?;
        notifications.register(&db).await?;
        let sources = config
            .sources
            .iter()
            .map(|source| Source {
                id: source.id.clone(),
                ingest: Sha256::digest(source.ingest_token.as_bytes()).into(),
                read: Sha256::digest(source.read_token.as_bytes()).into(),
                operations_token: source
                    .operations_token
                    .as_ref()
                    .map(|token| Sha256::digest(token.as_bytes()).into()),
                operations: source.operations.clone(),
                acknowledgement: source
                    .acknowledgement_token
                    .as_ref()
                    .map(|token| Sha256::digest(token.as_bytes()).into()),
            })
            .collect();
        let app = Self(Arc::new(Inner {
            _database_lock: lock,
            db,
            key: secret(&config.hmac_key_hex)?,
            sources,
            retention_secs: i64::from(config.retention_days) * 86400,
            max_rows: config.max_rows as i64,
            requests: Semaphore::new(8),
            alerts: config.alerts,
            notifications,
        }));
        operations_observations::initialize(&app, now()?).await?;
        Ok(app)
    }
    /// Drain SQLite before dropping the last App during an in-process restart.
    /// The private writer lock remains held until all App/pool handles are dropped.
    pub async fn close(&self) {
        self.0.db.close().await;
    }
    pub fn router(&self) -> Router {
        Router::new()
            .route(
                "/",
                get(|| async {
                    (
                        [(header::CONTENT_TYPE, "text/html; charset=utf-8")],
                        include_str!("../web/index.html"),
                    )
                }),
            )
            .route(
                "/dashboard.js",
                get(|| async {
                    (
                        [(header::CONTENT_TYPE, "text/javascript; charset=utf-8")],
                        include_str!("../web/dashboard.js"),
                    )
                }),
            )
            .route(
                "/dashboard.css",
                get(|| async {
                    (
                        [(header::CONTENT_TYPE, "text/css; charset=utf-8")],
                        include_str!("../web/dashboard.css"),
                    )
                }),
            )
            .route("/healthz", get(|| async { StatusCode::NO_CONTENT }))
            .route("/v1/logs", post(ingest))
            .route("/v1/history/query", post(query))
            .route("/v1/history/export", post(export))
            .route("/v1/history/references", post(references))
            .route("/v1/history/status", get(status))
            .route(
                "/v1/history/notifications/status",
                get(notifications::status),
            )
            .route(
                "/v1/history/notifications/query",
                post(notifications::query),
            )
            .route(
                "/v1/operations/observations",
                post(operations_observations::ingest).layer(DefaultBodyLimit::max(32768)),
            )
            .route(
                "/v1/operations/status",
                get(operations_observations::status),
            )
            .route("/v1/history/dashboard", post(operations::dashboard))
            .route("/v1/history/alerts/query", post(operations::list))
            .route("/v1/history/alerts/{id}", get(operations::detail))
            .route("/v1/history/alerts/ack", post(operations::acknowledge))
            .layer(DefaultBodyLimit::max(MAX_BODY))
            .layer(middleware::from_fn_with_state(
                self.clone(),
                bounded_request,
            ))
            .with_state(self.clone())
    }
    fn authorize<'a>(&'a self, headers: &HeaderMap, ingest: bool) -> Result<&'a str> {
        self.authorize_credential(
            headers,
            if ingest {
                Credential::Ingest
            } else {
                Credential::Read
            },
        )
    }
    fn authorize_operations<'a>(&'a self, headers: &HeaderMap) -> Result<&'a str> {
        self.authorize_credential(headers, Credential::Operations)
    }
    fn authorize_acknowledgement<'a>(&'a self, headers: &HeaderMap) -> Result<&'a str> {
        self.authorize_credential(headers, Credential::Acknowledgement)
    }
    fn authorize_credential<'a>(
        &'a self,
        headers: &HeaderMap,
        credential: Credential,
    ) -> Result<&'a str> {
        if headers.get_all(header::AUTHORIZATION).iter().count() != 1 {
            return Err(Error::Unauthorized);
        }
        let value = headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer "))
            .ok_or(Error::Unauthorized)?;
        if value.len() != 64 {
            return Err(Error::Unauthorized);
        }
        let candidate: [u8; 32] = Sha256::digest(value.as_bytes()).into();
        let mut matched = None;
        for source in &self.0.sources {
            let expected = match credential {
                Credential::Ingest => Some(&source.ingest),
                Credential::Read => Some(&source.read),
                Credential::Acknowledgement => source.acknowledgement.as_ref(),
                Credential::Operations => source.operations_token.as_ref(),
            };
            if expected.is_some_and(|expected| bool::from(candidate.ct_eq(expected))) {
                matched = Some(source.id.as_str());
            }
        }
        matched.ok_or(Error::Unauthorized)
    }
    pub async fn prune(&self) -> Result<u64> {
        store::prune(&self.0.db, now()? - self.0.retention_secs).await
    }
    pub async fn maintain(&self) -> Result<()> {
        self.prune().await?;
        let time = now()?;
        operations::maintain(self, time).await?;
        notifications::maintain(self, time).await
    }
    /// Runs opt-in fixed-destination delivery until cancelled. No API starts it.
    pub async fn run_notifications(&self) {
        notifications::run(self.clone()).await;
    }
    pub fn reference(&self, source: &str, kind: &str, value: &[u8]) -> String {
        let mut mac = Hmac::<Sha256>::new_from_slice(&self.0.key).unwrap();
        for part in [source.as_bytes(), kind.as_bytes(), value] {
            mac.update(&(part.len() as u64).to_be_bytes());
            mac.update(part);
        }
        hex::encode(mac.finalize().into_bytes())
    }
}
fn now() -> Result<i64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|v| i64::try_from(v.as_secs()).ok())
        .ok_or(Error::Unavailable)
}
async fn bounded_request(
    State(app): State<App>,
    request: axum::extract::Request,
    next: Next,
) -> Response {
    let Ok(_permit) = app.0.requests.try_acquire() else {
        return secure(Error::Unavailable.into_response());
    };
    // Authenticate before buffering a potentially large ingestion body.
    if !matches!(
        request.uri().path(),
        "/healthz" | "/" | "/dashboard.js" | "/dashboard.css"
    ) {
        let auth = if request.uri().path() == "/v1/operations/observations" {
            app.authorize_operations(request.headers())
        } else if request.uri().path() == "/v1/history/alerts/ack" {
            app.authorize_acknowledgement(request.headers())
        } else {
            app.authorize(request.headers(), request.uri().path() == "/v1/logs")
        };
        if let Err(error) = auth {
            return secure(error.into_response());
        }
    }
    match tokio::time::timeout(Duration::from_secs(10), next.run(request)).await {
        Ok(response) => secure(response),
        Err(_) => secure(Error::Unavailable.into_response()),
    }
}
fn secure(mut response: Response) -> Response {
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, "no-store".parse().unwrap());
    response
        .headers_mut()
        .insert(header::X_CONTENT_TYPE_OPTIONS, "nosniff".parse().unwrap());
    response.headers_mut().insert(
        header::CONTENT_SECURITY_POLICY,
            "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; form-action 'none'; base-uri 'none'; frame-ancestors 'none'"
            .parse()
            .unwrap(),
    );
    response
        .headers_mut()
        .insert(header::REFERRER_POLICY, "no-referrer".parse().unwrap());
    response
}

async fn ingest(State(app): State<App>, headers: HeaderMap, bytes: Bytes) -> Result<Response> {
    let source = app.authorize(&headers, true)?;
    if headers.contains_key(header::CONTENT_ENCODING)
        || headers
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            != Some("application/x-protobuf")
    {
        return Err(Error::Unsupported);
    }
    let records = otlp::decode(&bytes)?;
    store::ingest(&app, source, records, now()?).await?;
    // An empty ExportLogsServiceResponse protobuf is an all-success response.
    Ok((
        [(header::CONTENT_TYPE, "application/x-protobuf")],
        Bytes::new(),
    )
        .into_response())
}
#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct Query {
    pub queue_ref: Option<String>,
    pub recipient_ref: Option<String>,
    pub after_id: Option<i64>,
    pub from: Option<i64>,
    pub until: Option<i64>,
    pub limit: Option<u16>,
}
#[derive(Serialize, Debug)]
pub struct HistoryEvent {
    pub id: i64,
    pub source: String,
    pub queue_ref: String,
    pub recipient_ref: Option<String>,
    pub attempt_ref: Option<String>,
    pub event: String,
    pub happened_at_unix_nanos: i64,
    pub observed_at_unix: i64,
    pub smtp_code: Option<i64>,
    pub elapsed_ms: Option<i64>,
}
#[derive(Serialize)]
struct Page {
    events: Vec<HistoryEvent>,
    next_after_id: Option<i64>,
    ordering: &'static str,
    retention_days: i64,
}
async fn query(
    State(app): State<App>,
    headers: HeaderMap,
    Json(input): Json<Query>,
) -> Result<Json<Page>> {
    let source = app.authorize(&headers, false)?;
    let (events, next) = store::query(&app, source, &input, now()?).await?;
    Ok(Json(Page {
        events,
        next_after_id: next,
        ordering: "ingestion ID; event time is separately retained",
        retention_days: app.0.retention_secs / 86400,
    }))
}
async fn export(
    State(app): State<App>,
    headers: HeaderMap,
    Json(input): Json<Query>,
) -> Result<Response> {
    let source = app.authorize(&headers, false)?;
    let (events, next) = store::query(&app, source, &input, now()?).await?;
    let mut bytes = Vec::new();
    for event in events {
        serde_json::to_writer(&mut bytes, &event).map_err(|_| Error::Unavailable)?;
        bytes.push(b'\n');
    }
    if bytes.len() > 512 * 1024 {
        return Err(Error::Unavailable);
    }
    let mut response = (
        [
            (header::CONTENT_TYPE, "application/x-ndjson"),
            (
                header::CONTENT_DISPOSITION,
                "attachment; filename=delivery-history.ndjson",
            ),
        ],
        bytes,
    )
        .into_response();
    if let Some(next) = next {
        response
            .headers_mut()
            .insert("x-next-after-id", next.to_string().parse().unwrap());
    }
    Ok(response)
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReferenceInput {
    queue_id: Option<String>,
    recipient: Option<String>,
}
async fn references(
    State(app): State<App>,
    headers: HeaderMap,
    Json(input): Json<ReferenceInput>,
) -> Result<Json<serde_json::Value>> {
    let source = app.authorize(&headers, false)?;
    if input.queue_id.is_none() && input.recipient.is_none() {
        return Err(Error::InvalidQuery);
    }
    let queue_ref = input
        .queue_id
        .map(|v| {
            v.parse::<u64>()
                .map(|id| app.reference(source, "queue", &id.to_be_bytes()))
                .map_err(|_| Error::InvalidQuery)
        })
        .transpose()?;
    let recipient_ref = input
        .recipient
        .map(|v| {
            if v.is_empty() || v.len() > 320 || v.chars().any(char::is_control) {
                return Err(Error::InvalidQuery);
            }
            Ok(app.reference(
                source,
                "recipient",
                v.trim().to_ascii_lowercase().as_bytes(),
            ))
        })
        .transpose()?;
    Ok(Json(
        serde_json::json!({"queue_ref":queue_ref,"recipient_ref":recipient_ref}),
    ))
}

async fn status(State(app): State<App>, headers: HeaderMap) -> Result<Json<serde_json::Value>> {
    let source = app.authorize(&headers, false)?;
    Ok(Json(store::status(&app, source).await?))
}
