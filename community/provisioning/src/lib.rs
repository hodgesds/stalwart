// SPDX-License-Identifier: AGPL-3.0-only
pub mod config;
pub mod private_fs;
mod store;
mod upstream;
use axum::{
    Extension, Json, Router,
    body::Bytes,
    extract::{DefaultBodyLimit, Path, Query, State},
    http::{HeaderMap, StatusCode, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
};
pub use config::Config;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::{Row, SqlitePool};
use std::{
    collections::HashMap,
    fs::File,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};
use subtle::ConstantTimeEq;
use tokio::sync::{Mutex, Semaphore};
use uuid::Uuid;

const USER_SCHEMA: &str = "urn:ietf:params:scim:schemas:core:2.0:User";
const PATCH_SCHEMA: &str = "urn:ietf:params:scim:api:messages:2.0:PatchOp";
pub type Result<T> = std::result::Result<T, Error>;
#[derive(Debug)]
pub struct Error {
    status: StatusCode,
    kind: Option<&'static str>,
    detail: &'static str,
}
impl Error {
    fn bad() -> Self {
        Self {
            status: StatusCode::BAD_REQUEST,
            kind: Some("invalidValue"),
            detail: "Unsupported or invalid request.",
        }
    }
    fn conflict() -> Self {
        Self {
            status: StatusCode::CONFLICT,
            kind: Some("uniqueness"),
            detail: "Identity conflicts with an existing or unmanaged account.",
        }
    }
    fn not_found() -> Self {
        Self {
            status: StatusCode::NOT_FOUND,
            kind: None,
            detail: "User not found.",
        }
    }
    fn storage() -> Self {
        Self {
            status: StatusCode::SERVICE_UNAVAILABLE,
            kind: None,
            detail: "Provisioning journal is unavailable.",
        }
    }
    fn upstream() -> Self {
        Self {
            status: StatusCode::BAD_GATEWAY,
            kind: None,
            detail: "Upstream reconciliation could not be confirmed; retry the same request.",
        }
    }
    fn pending() -> Self {
        Self {
            status: StatusCode::SERVICE_UNAVAILABLE,
            kind: None,
            detail: "Identity reconciliation is pending; retry later.",
        }
    }
    fn limited() -> Self {
        Self {
            status: StatusCode::TOO_MANY_REQUESTS,
            kind: None,
            detail: "Provisioning capacity or request limit reached.",
        }
    }
    fn version() -> Self {
        Self {
            status: StatusCode::PRECONDITION_FAILED,
            kind: Some("invalidVers"),
            detail: "Supply the current If-Match version from the user resource.",
        }
    }
}
impl From<sqlx::Error> for Error {
    fn from(error: sqlx::Error) -> Self {
        if error
            .as_database_error()
            .is_some_and(|e| e.is_unique_violation())
        {
            Self::conflict()
        } else {
            Self::storage()
        }
    }
}
impl IntoResponse for Error {
    fn into_response(self) -> Response {
        let mut value = json!({"schemas":["urn:ietf:params:scim:api:messages:2.0:Error"],"status":self.status.as_u16().to_string(),"detail":self.detail});
        if let Some(kind) = self.kind {
            value["scimType"] = json!(kind);
        }
        let mut response = (self.status, Json(value)).into_response();
        if matches!(
            self.status,
            StatusCode::SERVICE_UNAVAILABLE | StatusCode::TOO_MANY_REQUESTS
        ) {
            response
                .headers_mut()
                .insert(header::RETRY_AFTER, "60".parse().unwrap());
        }
        response
    }
}

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct UserInput {
    pub schemas: Vec<String>,
    pub external_id: String,
    pub user_name: String,
    #[serde(default)]
    pub display_name: Option<String>,
    #[serde(default = "yes")]
    pub active: bool,
}
fn yes() -> bool {
    true
}
impl UserInput {
    fn validate(&self, tenant: &config::Tenant) -> Result<()> {
        if self.schemas != [USER_SCHEMA]
            || !(1..=256).contains(&self.external_id.len())
            || self.external_id.chars().any(char::is_control)
            || self
                .display_name
                .as_ref()
                .is_some_and(|name| name.len() > 256 || name.chars().any(char::is_control))
        {
            return Err(Error::bad());
        }
        let (local, domain) = self.user_name.split_once('@').ok_or_else(Error::bad)?;
        if domain != tenant.email_domain
            || !(1..=64).contains(&local.len())
            || local.starts_with('.')
            || local.ends_with('.')
            || local.contains("..")
            || !local
                .bytes()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || b"._+-".contains(&c))
        {
            return Err(Error::bad());
        }
        Ok(())
    }
}

#[derive(Clone)]
pub struct App {
    inner: Arc<Inner>,
}
struct Inner {
    config: Config,
    db: SqlitePool,
    upstream: upstream::Upstream,
    writes: Mutex<()>,
    requests: Mutex<HashMap<usize, (Instant, u32)>>,
    ingress: Mutex<(Instant, u32)>,
    concurrency: Semaphore,
    maintenance_cursor: AtomicUsize,
    _database_lock: Option<File>,
}
impl App {
    pub async fn open(config: Config) -> anyhow::Result<Self> {
        config.validate()?;
        let (db, lock) = store::open(&config.database).await?;
        Self::build(config, db, Some(lock)).await
    }
    // Tests use memory SQLite and synthetic loopback HTTP only.
    async fn build(config: Config, db: SqlitePool, lock: Option<File>) -> anyhow::Result<Self> {
        config.validate()?;
        store::initialize(&db).await?;
        let upstream = upstream::Upstream::new()?;
        tokio::time::timeout(Duration::from_secs(15), async {
            for tenant in &config.tenants {
                upstream
                    .verify_domain(tenant)
                    .await
                    .map_err(|_| anyhow::anyhow!("native domain binding could not be verified"))?;
            }
            Ok::<(), anyhow::Error>(())
        })
        .await
        .map_err(|_| anyhow::anyhow!("native domain verification timed out"))??;
        let mut tx = db.begin().await?;
        for tenant in &config.tenants {
            sqlx::query("INSERT INTO bindings VALUES(?,?,?,?,?) ON CONFLICT(tenant) DO NOTHING")
                .bind(&tenant.id)
                .bind(&tenant.endpoint)
                .bind(&tenant.account_id)
                .bind(&tenant.domain_id)
                .bind(&tenant.email_domain)
                .execute(&mut *tx)
                .await?;
            let binding = sqlx::query("SELECT * FROM bindings WHERE tenant=?")
                .bind(&tenant.id)
                .fetch_one(&mut *tx)
                .await?;
            anyhow::ensure!(
                binding.get::<String, _>("endpoint") == tenant.endpoint
                    && binding.get::<String, _>("account_id") == tenant.account_id
                    && binding.get::<String, _>("domain_id") == tenant.domain_id
                    && binding.get::<String, _>("email_domain") == tenant.email_domain,
                "tenant binding changed; use an explicitly reviewed migration"
            );
        }
        tx.commit().await?;
        Ok(Self {
            inner: Arc::new(Inner {
                config,
                db,
                upstream,
                writes: Mutex::new(()),
                requests: Mutex::new(HashMap::new()),
                ingress: Mutex::new((Instant::now(), 0)),
                concurrency: Semaphore::new(16),
                maintenance_cursor: AtomicUsize::new(0),
                _database_lock: lock,
            }),
        })
    }
    /// Drain SQLite before dropping the last App during graceful shutdown.
    /// The private writer lock remains held until all App/pool handles are dropped.
    pub async fn close(&self) {
        self.inner.db.close().await;
    }
    pub fn router(&self) -> Router {
        Router::new()
            .route("/scim/v2/Users", get(list).post(create))
            .route(
                "/scim/v2/Users/{id}",
                get(read).put(replace).patch(patch).delete(delete),
            )
            .route("/scim/v2/ServiceProviderConfig", get(capabilities))
            .route("/scim/v2/_reconcile", post(reconcile))
            .fallback(|| async { Error::not_found() })
            .layer(DefaultBodyLimit::max(16384))
            .layer(middleware::from_fn_with_state(self.clone(), guard))
            .with_state(self.clone())
    }
    async fn settle(&self, tenant: usize, record: &store::Record) -> Result<()> {
        let tenant = &self.inner.config.tenants[tenant];
        sqlx::query("UPDATE users SET last_attempt=unixepoch() WHERE tenant=? AND id=?")
            .bind(&tenant.id)
            .bind(&record.id)
            .execute(&self.inner.db)
            .await?;
        let id = self.inner.upstream.reconcile(tenant, record).await?;
        let policy = serde_json::to_string(&tenant.account_quotas).map_err(|_| Error::storage())?;
        store::complete(&self.inner.db, &tenant.id, record, &id, &policy).await
    }
    async fn reconcile_batch(&self, index: usize, limit: usize) -> Result<(usize, usize, usize)> {
        let tenant = &self.inner.config.tenants[index];
        let policy = serde_json::to_string(&tenant.account_quotas).map_err(|_| Error::storage())?;
        let rows = sqlx::query("SELECT * FROM users WHERE tenant=? AND (phase IN ('pending','deleting') OR (phase='ready' AND quota_policy<>? AND revision<1000)) ORDER BY last_attempt,id LIMIT ?")
            .bind(&tenant.id).bind(&policy).bind(limit as i64).fetch_all(&self.inner.db).await?;
        let attempted = rows.len();
        let (mut completed, mut staged) = (0, 0);
        for row in rows {
            let mut record = store::parse(row)?;
            if record.phase == "ready" && record.quota_policy != policy {
                let desired = record.desired.clone();
                let revision = record.revision;
                record = stage_update(self, index, record, desired, revision, Change::QuotaPolicy)
                    .await?;
                staged += 1;
            }
            if self.settle(index, &record).await.is_ok() {
                completed += 1;
            }
        }
        Ok((attempted, completed, staged))
    }
    pub async fn reconcile_pending(&self) -> Result<usize> {
        let _writer = self.inner.writes.lock().await;
        let count = self.inner.config.tenants.len();
        let start = self
            .inner
            .maintenance_cursor
            .fetch_add(1, Ordering::Relaxed)
            % count;
        let (mut attempted, mut completed) = (0, 0);
        for offset in 0..count {
            let (tried, done, _) = self
                .reconcile_batch((start + offset) % count, 5 - attempted)
                .await?;
            attempted += tried;
            completed += done;
            if attempted == 5 {
                break;
            }
        }
        Ok(completed)
    }
}

async fn guard(
    State(app): State<App>,
    mut request: axum::extract::Request,
    next: Next,
) -> Response {
    let _permit = app.inner.concurrency.try_acquire();
    let admitted = if _permit.is_ok() {
        let mut budget = app.inner.ingress.lock().await;
        if budget.0.elapsed() >= Duration::from_secs(60) {
            *budget = (Instant::now(), 0);
        }
        if budget.1 >= app.inner.config.global_requests_per_minute {
            false
        } else {
            budget.1 += 1;
            true
        }
    } else {
        false
    };
    let headers = request.headers();
    let credential = (admitted && headers.get_all(header::AUTHORIZATION).iter().count() == 1)
        .then(|| {
            headers
                .get(header::AUTHORIZATION)
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.strip_prefix("Bearer "))
        })
        .flatten();
    let tenant = credential.and_then(|credential| {
        app.inner
            .config
            .tenants
            .iter()
            .position(|t| bool::from(t.scim_token.as_bytes().ct_eq(credential.as_bytes())))
    });
    let result = if !admitted {
        Err(Error::limited())
    } else if let Some(index) = tenant {
        let mut budgets = app.inner.requests.lock().await;
        let budget = budgets.entry(index).or_insert((Instant::now(), 0));
        if budget.0.elapsed() >= Duration::from_secs(60) {
            *budget = (Instant::now(), 0);
        }
        if budget.1 >= app.inner.config.requests_per_minute {
            Err(Error::limited())
        } else {
            budget.1 += 1;
            Ok(index)
        }
    } else {
        Err(Error {
            status: StatusCode::UNAUTHORIZED,
            kind: None,
            detail: "Bearer credential required.",
        })
    };
    let mut response = match result {
        Ok(index) => {
            request.extensions_mut().insert(index);
            match tokio::time::timeout(Duration::from_secs(20), next.run(request)).await {
                Ok(response) => response,
                Err(_) => Error {
                    status: StatusCode::GATEWAY_TIMEOUT,
                    kind: None,
                    detail: "Request time budget reached; retry the same request.",
                }
                .into_response(),
            }
        }
        Err(error) => error.into_response(),
    };
    if response.status().is_client_error()
        && !response
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|h| h.to_str().ok())
            .is_some_and(|v| v.contains("json"))
    {
        response = Error {
            status: response.status(),
            kind: None,
            detail: "Unsupported or invalid request.",
        }
        .into_response();
    }
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, "no-store".parse().unwrap());
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        "application/scim+json; charset=utf-8".parse().unwrap(),
    );
    response
        .headers_mut()
        .insert(header::X_CONTENT_TYPE_OPTIONS, "nosniff".parse().unwrap());
    if response.status() == StatusCode::UNAUTHORIZED {
        response.headers_mut().insert(
            header::WWW_AUTHENTICATE,
            "Bearer realm=\"isolated-provisioning\"".parse().unwrap(),
        );
    }
    response
}
fn input<T: serde::de::DeserializeOwned>(headers: &HeaderMap, bytes: &[u8]) -> Result<T> {
    if !headers
        .get(header::CONTENT_TYPE)
        .and_then(|h| h.to_str().ok())
        .is_some_and(|v| {
            matches!(
                v.split(';').next().unwrap_or_default().trim(),
                "application/scim+json" | "application/json"
            )
        })
    {
        return Err(Error::bad());
    }
    serde_json::from_slice(bytes).map_err(|_| Error::bad())
}
fn id(value: &str) -> Result<()> {
    Uuid::parse_str(value)
        .ok()
        .filter(|id| id.to_string() == value)
        .map(|_| ())
        .ok_or_else(Error::not_found)
}
fn resource(record: &store::Record) -> Value {
    json!({"schemas":[USER_SCHEMA],"id":record.id,"externalId":record.desired.external_id,"userName":record.desired.user_name,"displayName":record.desired.display_name,"active":record.desired.active,"meta":{"resourceType":"User","version":format!("W/\"{}\"",record.revision),"location":format!("/scim/v2/Users/{}",record.id)}})
}
fn user_response(status: StatusCode, record: &store::Record) -> Response {
    let mut response = (status, Json(resource(record))).into_response();
    response.headers_mut().insert(
        header::ETAG,
        format!("W/\"{}\"", record.revision).parse().unwrap(),
    );
    response.headers_mut().insert(
        header::LOCATION,
        format!("/scim/v2/Users/{}", record.id).parse().unwrap(),
    );
    response
}
fn expected(headers: &HeaderMap) -> Result<i64> {
    headers
        .get(header::IF_MATCH)
        .and_then(|value| value.to_str().ok())
        .and_then(|v| v.strip_prefix("W/\""))
        .and_then(|v| v.strip_suffix('"'))
        .and_then(|v| v.parse().ok())
        .filter(|v| *v > 0)
        .ok_or_else(Error::version)
}
async fn ready(app: &App, index: usize, id_value: &str) -> Result<store::Record> {
    id(id_value)?;
    let record = store::find(&app.inner.db, &app.inner.config.tenants[index].id, id_value).await?;
    match record.phase.as_str() {
        "ready" => Ok(record),
        "deleted" => Err(Error::not_found()),
        _ => Err(Error::pending()),
    }
}
async fn read(
    State(app): State<App>,
    Extension(index): Extension<usize>,
    Path(id): Path<String>,
) -> Result<Response> {
    Ok(user_response(
        StatusCode::OK,
        &ready(&app, index, &id).await?,
    ))
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct ListQuery {
    start_index: Option<u32>,
    count: Option<u32>,
    filter: Option<String>,
}
async fn list(
    State(app): State<App>,
    Extension(index): Extension<usize>,
    Query(query): Query<ListQuery>,
) -> Result<Json<Value>> {
    let start = query.start_index.unwrap_or(1);
    let count = query.count.unwrap_or(100);
    if start == 0 || start > 100001 || count > 100 {
        return Err(Error::bad());
    }
    let filter = if let Some(value) = query.filter {
        let (field, encoded) = value.split_once(" eq ").ok_or_else(Error::bad)?;
        let decoded: String = serde_json::from_str(encoded).map_err(|_| Error::bad())?;
        if !matches!(field, "externalId" | "userName") || decoded.len() > 256 {
            return Err(Error {
                status: StatusCode::BAD_REQUEST,
                kind: Some("invalidFilter"),
                detail: "Only externalId eq or userName eq with a JSON string is supported.",
            });
        }
        Some((field.to_owned(), decoded))
    } else {
        None
    };
    let tenant = &app.inner.config.tenants[index].id;
    let column = match filter.as_ref().map(|(field, _)| field.as_str()) {
        Some("externalId") => "external_id",
        Some("userName") => "user_name",
        _ => "id",
    };
    let clause = if filter.is_some() {
        format!(" AND {column}=?")
    } else {
        String::new()
    };
    let mut tx = app.inner.db.begin().await?;
    let sql = format!("SELECT count(*) FROM users WHERE tenant=? AND phase='ready'{clause}");
    let mut total = sqlx::query_scalar::<_, i64>(&sql).bind(tenant);
    if let Some((_, value)) = &filter {
        total = total.bind(value);
    }
    let total = total.fetch_one(&mut *tx).await?;
    let sql = format!(
        "SELECT * FROM users WHERE tenant=? AND phase='ready'{clause} ORDER BY id LIMIT ? OFFSET ?"
    );
    let mut select = sqlx::query(&sql).bind(tenant);
    if let Some((_, value)) = &filter {
        select = select.bind(value);
    }
    let rows = select
        .bind(i64::from(count))
        .bind(i64::from(start - 1))
        .fetch_all(&mut *tx)
        .await?;
    tx.commit().await?;
    let resources = rows
        .into_iter()
        .map(store::parse)
        .map(|r| r.map(|r| resource(&r)))
        .collect::<Result<Vec<_>>>()?;
    Ok(Json(
        json!({"schemas":["urn:ietf:params:scim:api:messages:2.0:ListResponse"],"totalResults":total,"startIndex":start,"itemsPerPage":resources.len(),"Resources":resources}),
    ))
}
async fn create(
    State(app): State<App>,
    Extension(index): Extension<usize>,
    headers: HeaderMap,
    bytes: Bytes,
) -> Result<Response> {
    let desired: UserInput = input(&headers, &bytes)?;
    let tenant = &app.inner.config.tenants[index];
    desired.validate(tenant)?;
    let _writer = app.inner.writes.lock().await;
    let (record, created) = if let Some(record) =
        store::external(&app.inner.db, &tenant.id, &desired.external_id).await?
    {
        if record.desired != desired || matches!(record.phase.as_str(), "deleted" | "deleting") {
            return Err(Error::conflict());
        }
        (record, false)
    } else {
        let count: i64 = sqlx::query_scalar("SELECT count(*) FROM users WHERE tenant=?")
            .bind(&tenant.id)
            .fetch_one(&app.inner.db)
            .await?;
        if count >= i64::from(app.inner.config.max_users_per_tenant) {
            return Err(Error::limited());
        }
        let record = store::Record {
            id: Uuid::new_v4().to_string(),
            desired,
            remote_id: None,
            phase: "pending".into(),
            revision: 1,
            quota_policy: "{}".into(),
        };
        let mut tx = app.inner.db.begin().await?;
        sqlx::query("INSERT INTO users(tenant,id,external_id,user_name,desired,remote_id,phase,revision) VALUES(?,?,?,?,?,NULL,'pending',1)").bind(&tenant.id).bind(&record.id).bind(&record.desired.external_id).bind(&record.desired.user_name).bind(serde_json::to_string(&record.desired).map_err(|_|Error::bad())?).execute(&mut *tx).await?;
        sqlx::query("INSERT INTO operations(tenant,user_id,revision,action,phase) VALUES(?,?,1,'create','staged')").bind(&tenant.id).bind(&record.id).execute(&mut *tx).await?;
        tx.commit().await?;
        (record, true)
    };
    if record.phase != "ready" {
        app.settle(index, &record).await?;
    }
    let record = store::find(&app.inner.db, &tenant.id, &record.id).await?;
    Ok(user_response(
        if created {
            StatusCode::CREATED
        } else {
            StatusCode::OK
        },
        &record,
    ))
}
#[derive(Clone, Copy)]
enum Change {
    Profile,
    Delete,
    QuotaPolicy,
}
async fn stage_update(
    app: &App,
    index: usize,
    mut record: store::Record,
    desired: UserInput,
    version: i64,
    change: Change,
) -> Result<store::Record> {
    let deleting = matches!(change, Change::Delete);
    if record.phase == "deleted" {
        return Err(Error::not_found());
    }
    if record.desired.external_id != desired.external_id {
        return Err(Error::bad());
    }
    if record.phase != "ready" {
        if record.desired == desired
            && version == record.revision - 1
            && (record.phase == "deleting") == deleting
        {
            return Ok(record);
        }
        return Err(Error::pending());
    }
    if record.revision != version {
        return Err(Error::version());
    }
    // Operational caps must not prevent disabling or finally tombstoning an
    // otherwise ready identity. Reactivation and ordinary edits remain capped.
    let deactivating = record.desired.active && !desired.active;
    if record.revision >= 1000 && !deleting && !deactivating {
        return Err(Error::limited());
    }
    record.desired = desired;
    record.revision += 1;
    record.phase = if deleting { "deleting" } else { "pending" }.into();
    let tenant = &app.inner.config.tenants[index].id;
    let mut tx = app.inner.db.begin().await?;
    sqlx::query(
        "UPDATE users SET user_name=?,desired=?,phase=?,revision=? WHERE tenant=? AND id=?",
    )
    .bind(&record.desired.user_name)
    .bind(serde_json::to_string(&record.desired).map_err(|_| Error::bad())?)
    .bind(&record.phase)
    .bind(record.revision)
    .bind(tenant)
    .bind(&record.id)
    .execute(&mut *tx)
    .await?;
    sqlx::query(
        "INSERT INTO operations(tenant,user_id,revision,action,phase) VALUES(?,?,?,?,'staged')",
    )
    .bind(tenant)
    .bind(&record.id)
    .bind(record.revision)
    .bind(match change {
        Change::Delete => "delete_deactivate",
        Change::Profile => "replace",
        Change::QuotaPolicy => "quota_policy",
    })
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(record)
}
async fn replace(
    State(app): State<App>,
    Extension(index): Extension<usize>,
    Path(id_value): Path<String>,
    headers: HeaderMap,
    bytes: Bytes,
) -> Result<Response> {
    id(&id_value)?;
    let desired: UserInput = input(&headers, &bytes)?;
    desired.validate(&app.inner.config.tenants[index])?;
    let version = expected(&headers)?;
    let _writer = app.inner.writes.lock().await;
    let record = store::find(
        &app.inner.db,
        &app.inner.config.tenants[index].id,
        &id_value,
    )
    .await?;
    let record = stage_update(&app, index, record, desired, version, Change::Profile).await?;
    app.settle(index, &record).await?;
    Ok(user_response(
        StatusCode::OK,
        &store::find(
            &app.inner.db,
            &app.inner.config.tenants[index].id,
            &id_value,
        )
        .await?,
    ))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Patch {
    schemas: Vec<String>,
    #[serde(rename = "Operations")]
    operations: Vec<PatchOperation>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PatchOperation {
    op: String,
    path: String,
    value: Value,
}
async fn patch(
    State(app): State<App>,
    Extension(index): Extension<usize>,
    Path(id_value): Path<String>,
    headers: HeaderMap,
    bytes: Bytes,
) -> Result<Response> {
    id(&id_value)?;
    let patch: Patch = input(&headers, &bytes)?;
    if patch.schemas != [PATCH_SCHEMA] || !(1..=3).contains(&patch.operations.len()) {
        return Err(Error::bad());
    }
    let version = expected(&headers)?;
    let _writer = app.inner.writes.lock().await;
    let record = store::find(
        &app.inner.db,
        &app.inner.config.tenants[index].id,
        &id_value,
    )
    .await?;
    let mut desired = record.desired.clone();
    for op in patch.operations {
        if !op.op.eq_ignore_ascii_case("replace") {
            return Err(Error::bad());
        }
        match op.path.as_str() {
            "active" => desired.active = op.value.as_bool().ok_or_else(Error::bad)?,
            "displayName" => {
                desired.display_name = if op.value.is_null() {
                    None
                } else {
                    Some(op.value.as_str().ok_or_else(Error::bad)?.to_owned())
                }
            }
            "userName" => desired.user_name = op.value.as_str().ok_or_else(Error::bad)?.to_owned(),
            _ => return Err(Error::bad()),
        }
    }
    desired.validate(&app.inner.config.tenants[index])?;
    let record = stage_update(&app, index, record, desired, version, Change::Profile).await?;
    app.settle(index, &record).await?;
    Ok(user_response(
        StatusCode::OK,
        &store::find(
            &app.inner.db,
            &app.inner.config.tenants[index].id,
            &id_value,
        )
        .await?,
    ))
}
async fn delete(
    State(app): State<App>,
    Extension(index): Extension<usize>,
    Path(id_value): Path<String>,
    headers: HeaderMap,
) -> Result<StatusCode> {
    id(&id_value)?;
    let version = expected(&headers)?;
    let _writer = app.inner.writes.lock().await;
    let record = store::find(
        &app.inner.db,
        &app.inner.config.tenants[index].id,
        &id_value,
    )
    .await?;
    if record.phase == "deleted" {
        return Ok(StatusCode::NO_CONTENT);
    }
    let mut desired = record.desired.clone();
    desired.active = false;
    let record = stage_update(&app, index, record, desired, version, Change::Delete).await?;
    app.settle(index, &record).await?;
    Ok(StatusCode::NO_CONTENT)
}
async fn reconcile(
    State(app): State<App>,
    Extension(index): Extension<usize>,
) -> Result<Json<Value>> {
    let _writer = app.inner.writes.lock().await;
    let (attempted, completed, policy_staged) = app.reconcile_batch(index, 5).await?;
    Ok(Json(
        json!({"attempted":attempted,"completed":completed,"policyStaged":policy_staged,"scope":"authenticated_isolated_instance","maximumBatch":5}),
    ))
}
async fn capabilities() -> Json<Value> {
    Json(
        json!({"schemas":["urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig"],"patch":{"supported":true},"bulk":{"supported":false,"maxOperations":0,"maxPayloadSize":0},"filter":{"supported":true,"maxResults":100},"changePassword":{"supported":false},"sort":{"supported":false},"etag":{"supported":true},"authenticationSchemes":[{"type":"oauthbearertoken","name":"Per-instance bearer credential","description":"Static server-generated provisioning credential over TLS","primary":true}]}),
    )
}

#[cfg(test)]
mod tests;
