// SPDX-License-Identifier: AGPL-3.0-only
//! Source-bound, bounded operational observations. No free-form detail payloads.
use crate::{App, Error, Result, now, operations};
use axum::{
    Json,
    body::Bytes,
    extract::State,
    http::{HeaderMap, header},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::{Row, Sqlite, SqliteConnection, Transaction};
use std::collections::{HashMap, HashSet};

pub const MAX_BODY: usize = 32 * 1024;
const MAX_CHECKS: usize = 64;
pub(crate) const SCHEMA: &str = "
CREATE TABLE operation_sources(
 source TEXT PRIMARY KEY, sequence INTEGER NOT NULL DEFAULT 0 CHECK(sequence>=0),
 observed_at INTEGER, received_at INTEGER, registered_at INTEGER NOT NULL);
CREATE TABLE operation_check_bindings(
 source TEXT NOT NULL REFERENCES operation_sources(source) ON DELETE CASCADE,
 id TEXT NOT NULL, kind TEXT NOT NULL, PRIMARY KEY(source,id));
CREATE TABLE operation_checks(
 source TEXT NOT NULL REFERENCES operation_sources(source) ON DELETE CASCADE,
 id TEXT NOT NULL, kind TEXT NOT NULL,
 status TEXT NOT NULL CHECK(status IN ('ok','warning','critical','unknown')),
 code TEXT NOT NULL, value INTEGER, threshold INTEGER,
 registered_at INTEGER NOT NULL, received_at INTEGER,
 PRIMARY KEY(source,id));
CREATE INDEX operation_checks_source_received ON operation_checks(source,received_at,id);
";

#[derive(Clone, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct OperationsPolicy {
    pub expected_checks: Vec<ExpectedCheck>,
    pub stale_after_seconds: u32,
}
impl Default for OperationsPolicy {
    fn default() -> Self {
        Self {
            expected_checks: Vec::new(),
            stale_after_seconds: 300,
        }
    }
}
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ExpectedCheck {
    pub id: String,
    pub kind: String,
}
impl OperationsPolicy {
    pub fn validate(&self) -> anyhow::Result<()> {
        anyhow::ensure!(
            self.expected_checks.len() <= MAX_CHECKS,
            "too many operational checks"
        );
        anyhow::ensure!(
            (60..=86400).contains(&self.stale_after_seconds),
            "invalid operational freshness threshold"
        );
        let mut ids = HashSet::new();
        for check in &self.expected_checks {
            anyhow::ensure!(
                safe(&check.id, 64) && safe(&check.kind, 32) && ids.insert(&check.id),
                "invalid or duplicate operational check policy"
            );
        }
        Ok(())
    }
}
fn safe(value: &str, maximum: usize) -> bool {
    (1..=maximum).contains(&value.len())
        && value
            .bytes()
            .next()
            .is_some_and(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
        && value.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || b"._-".contains(&byte)
        })
}
fn policy<'a>(app: &'a App, source: &str) -> Result<&'a OperationsPolicy> {
    app.0
        .sources
        .iter()
        .find(|item| item.id == source)
        .map(|item| &item.operations)
        .ok_or(Error::Unauthorized)
}
#[derive(Clone, Copy, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
enum Status {
    Ok,
    Warning,
    Critical,
    Unknown,
}
impl Status {
    fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Warning => "warning",
            Self::Critical => "critical",
            Self::Unknown => "unknown",
        }
    }
    fn parse(value: &str) -> Result<Self> {
        match value {
            "ok" => Ok(Self::Ok),
            "warning" => Ok(Self::Warning),
            "critical" => Ok(Self::Critical),
            "unknown" => Ok(Self::Unknown),
            _ => Err(Error::Unavailable),
        }
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Report {
    version: u8,
    observed_at: i64,
    sequence: u64,
    checks: Vec<Observation>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Observation {
    id: String,
    kind: String,
    status: Status,
    code: String,
    value: Option<i64>,
    threshold: Option<i64>,
}

async fn retire_conditions(
    app: &App,
    tx: &mut Transaction<'_, Sqlite>,
    source: &str,
    expected: &[ExpectedCheck],
    code: &'static str,
    time: i64,
) -> Result<()> {
    let rows = sqlx::query("SELECT condition FROM alerts WHERE source=? AND status='open' AND condition LIKE 'ops.%' LIMIT 65")
        .bind(source).fetch_all(&mut **tx).await?;
    if rows.len() > MAX_CHECKS {
        return Err(Error::Unavailable);
    }
    for row in rows {
        let condition: String = row.try_get("condition")?;
        let id = condition
            .strip_prefix("ops.")
            .filter(|id| safe(id, 64))
            .ok_or(Error::Unavailable)?;
        if !expected.iter().any(|check| check.id == id) {
            operations::observe(
                app,
                tx,
                source,
                &condition,
                Some(false),
                "warning",
                json!({"check_id":id,"code":code}),
                time,
            )
            .await?;
        }
    }
    Ok(())
}

/// Register expected checks durably before the listener accepts reports. Restart
/// does not reset the sequence or freshness grace. Source sequence namespaces
/// and check-ID/kind bindings survive retirement, each bounded to 64 identities.
/// Choose a new check ID when changing the semantic kind.
pub(crate) async fn initialize(app: &App, time: i64) -> Result<()> {
    let mut tx = app.0.db.begin().await?;
    let old_sources = sqlx::query("SELECT source FROM operation_sources LIMIT 65")
        .fetch_all(&mut *tx)
        .await?;
    if old_sources.len() > 64 {
        return Err(Error::Unavailable);
    }
    let mut identities = old_sources
        .iter()
        .map(|row| row.try_get::<String, _>("source"))
        .collect::<std::result::Result<HashSet<_>, _>>()?;
    for source in &app.0.sources {
        if !source.operations.expected_checks.is_empty() {
            identities.insert(source.id.clone());
        }
    }
    if identities.len() > 64 {
        return Err(Error::Capacity);
    }
    for row in old_sources {
        let source: String = row.try_get("source")?;
        if !app
            .0
            .sources
            .iter()
            .any(|configured| configured.id == source)
        {
            retire_conditions(app, &mut tx, &source, &[], "source_removed", time).await?;
            // Retain this bounded sequence tombstone. Re-adding a source must
            // not permit replay of its previously accepted report sequence.
            sqlx::query("DELETE FROM operation_checks WHERE source=?")
                .bind(source)
                .execute(&mut *tx)
                .await?;
        }
    }
    for source in &app.0.sources {
        let expected = &source.operations.expected_checks;
        if !expected.is_empty() {
            sqlx::query("INSERT INTO operation_sources(source,registered_at) VALUES(?,?) ON CONFLICT(source) DO NOTHING").bind(&source.id).bind(time).execute(&mut *tx).await?;
        }
        let bindings =
            sqlx::query("SELECT id,kind FROM operation_check_bindings WHERE source=? LIMIT 65")
                .bind(&source.id)
                .fetch_all(&mut *tx)
                .await?;
        if bindings.len() > MAX_CHECKS {
            return Err(Error::Unavailable);
        }
        let mut bound_ids = HashSet::new();
        for binding in bindings {
            let id: String = binding.try_get("id")?;
            let kind: String = binding.try_get("kind")?;
            if !safe(&id, 64) || !safe(&kind, 32) {
                return Err(Error::Unavailable);
            }
            if expected
                .iter()
                .any(|check| check.id == id && check.kind != kind)
            {
                return Err(Error::Conflict);
            }
            bound_ids.insert(id);
        }
        bound_ids.extend(expected.iter().map(|check| check.id.clone()));
        if bound_ids.len() > MAX_CHECKS {
            return Err(Error::Capacity);
        }
        for check in expected {
            sqlx::query("INSERT INTO operation_check_bindings(source,id,kind) VALUES(?,?,?) ON CONFLICT(source,id) DO NOTHING").bind(&source.id).bind(&check.id).bind(&check.kind).execute(&mut *tx).await?;
        }
        let current = sqlx::query("SELECT id,kind FROM operation_checks WHERE source=? LIMIT 65")
            .bind(&source.id)
            .fetch_all(&mut *tx)
            .await?;
        if current.len() > MAX_CHECKS {
            return Err(Error::Unavailable);
        }
        // Check every existing binding before staging a policy transition.
        for row in &current {
            let id: &str = row.try_get("id")?;
            let kind: &str = row.try_get("kind")?;
            if !safe(id, 64) || !safe(kind, 32) {
                return Err(Error::Unavailable);
            }
            if expected
                .iter()
                .any(|check| check.id == id && check.kind != kind)
            {
                return Err(Error::Conflict);
            }
        }
        retire_conditions(app, &mut tx, &source.id, expected, "policy_removed", time).await?;
        for row in current {
            let id: String = row.try_get("id")?;
            if !expected.iter().any(|check| check.id == id) {
                sqlx::query("DELETE FROM operation_checks WHERE source=? AND id=?")
                    .bind(&source.id)
                    .bind(id)
                    .execute(&mut *tx)
                    .await?;
            }
        }
        if !expected.is_empty() {
            for check in expected {
                sqlx::query("INSERT INTO operation_checks(source,id,kind,status,code,registered_at) VALUES(?,?,?,'unknown','awaiting_report',?) ON CONFLICT(source,id) DO NOTHING").bind(&source.id).bind(&check.id).bind(&check.kind).bind(time).execute(&mut *tx).await?;
            }
        }
    }
    tx.commit().await?;
    Ok(())
}

fn validate_report(
    report: Report,
    policy: &OperationsPolicy,
    time: i64,
) -> Result<(i64, Vec<Observation>, usize)> {
    if report.version != 1
        || report.sequence == 0
        || report.sequence > i64::MAX as u64
        || report.observed_at < 0
        || report.observed_at < time.saturating_sub(300)
        || report.observed_at > time.saturating_add(60)
    {
        return Err(Error::InvalidTime);
    }
    if report.checks.len() > MAX_CHECKS || policy.expected_checks.is_empty() {
        return Err(Error::InvalidQuery);
    }
    let mut supplied = HashMap::new();
    for check in report.checks {
        if !safe(&check.id, 64)
            || !safe(&check.kind, 32)
            || !safe(&check.code, 64)
            || !policy
                .expected_checks
                .iter()
                .any(|expected| expected.id == check.id && expected.kind == check.kind)
            || supplied.insert(check.id.clone(), check).is_some()
        {
            return Err(Error::InvalidQuery);
        }
    }
    let missing = policy.expected_checks.len() - supplied.len();
    let checks = policy
        .expected_checks
        .iter()
        .map(|expected| {
            supplied
                .remove(&expected.id)
                .unwrap_or_else(|| Observation {
                    id: expected.id.clone(),
                    kind: expected.kind.clone(),
                    status: Status::Unknown,
                    code: "missing".into(),
                    value: None,
                    threshold: None,
                })
        })
        .collect();
    Ok((report.sequence as i64, checks, missing))
}

pub(crate) async fn ingest(
    State(app): State<App>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<Value>> {
    let source = app.authorize_operations(&headers)?;
    if body.len() > MAX_BODY {
        return Err(Error::TooManyRecords);
    }
    let is_json = headers.get_all(header::CONTENT_TYPE).iter().count() == 1
        && headers
            .get(header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .is_some_and(|value| {
                value
                    .split(';')
                    .next()
                    .is_some_and(|value| value.trim().eq_ignore_ascii_case("application/json"))
            });
    if !is_json || headers.contains_key(header::CONTENT_ENCODING) {
        return Err(Error::InvalidQuery);
    }
    let report: Report = serde_json::from_slice(&body).map_err(|_| Error::InvalidQuery)?;
    let observed_at = report.observed_at;
    let time = now()?;
    let (sequence, checks, missing) = validate_report(report, policy(&app, source)?, time)?;
    let mut tx = app.0.db.begin().await?;
    // Acquire a write transaction before reading sequence, including concurrent
    // retries or acknowledgement/report maintenance from another connection.
    sqlx::query("UPDATE operation_sources SET sequence=sequence WHERE source=?")
        .bind(source)
        .execute(&mut *tx)
        .await?;
    let previous: Option<i64> =
        sqlx::query_scalar("SELECT sequence FROM operation_sources WHERE source=?")
            .bind(source)
            .fetch_optional(&mut *tx)
            .await?;
    if previous.ok_or(Error::Unavailable)? >= sequence {
        return Err(Error::Conflict);
    }
    let changed=sqlx::query("UPDATE operation_sources SET sequence=?,observed_at=?,received_at=? WHERE source=? AND sequence<?").bind(sequence).bind(observed_at).bind(time).bind(source).bind(sequence).execute(&mut *tx).await?;
    if changed.rows_affected() != 1 {
        return Err(Error::Conflict);
    }
    for check in &checks {
        let changed=sqlx::query("UPDATE operation_checks SET status=?,code=?,value=?,threshold=?,received_at=? WHERE source=? AND id=? AND kind=?")
            .bind(check.status.as_str()).bind(&check.code).bind(check.value).bind(check.threshold).bind(time).bind(source).bind(&check.id).bind(&check.kind).execute(&mut *tx).await?;
        if changed.rows_affected() != 1 {
            return Err(Error::Unavailable);
        }
    }
    evaluate(&app, source, time, &mut tx).await?;
    tx.commit().await?;
    Ok(Json(
        json!({"accepted":true,"sequence":sequence,"received_at":time,"check_count":checks.len(),"missing_checks":missing}),
    ))
}

#[derive(Serialize)]
struct SafeCheck {
    id: String,
    kind: String,
    status: Status,
    code: String,
    value: Option<i64>,
    threshold: Option<i64>,
    registered_at: i64,
    received_at: Option<i64>,
    age_seconds: Option<i64>,
    stale: bool,
    awaiting_first_report: bool,
}
async fn safe_checks(
    policy: &OperationsPolicy,
    source: &str,
    connection: &mut SqliteConnection,
    time: i64,
) -> Result<Vec<SafeCheck>> {
    let rows = sqlx::query("SELECT * FROM operation_checks WHERE source=? ORDER BY id LIMIT 65")
        .bind(source)
        .fetch_all(connection)
        .await?;
    if rows.len() != policy.expected_checks.len() || rows.len() > MAX_CHECKS {
        return Err(Error::Unavailable);
    }
    let mut checks = Vec::with_capacity(rows.len());
    for row in rows {
        let id: String = row.try_get("id")?;
        let kind: String = row.try_get("kind")?;
        let stored_code: String = row.try_get("code")?;
        if !policy
            .expected_checks
            .iter()
            .any(|expected| expected.id == id && expected.kind == kind)
            || !safe(&stored_code, 64)
        {
            return Err(Error::Unavailable);
        }
        let registered_at: i64 = row.try_get("registered_at")?;
        let received_at: Option<i64> = row.try_get("received_at")?;
        let reference = received_at.unwrap_or(registered_at);
        let clock_uncertain = reference > time;
        let stale = clock_uncertain
            || time.saturating_sub(reference) >= i64::from(policy.stale_after_seconds);
        let awaiting_first_report = received_at.is_none() && !stale;
        let (status, code, value, threshold) = if stale {
            (
                Status::Unknown,
                if clock_uncertain {
                    "clock_uncertain"
                } else {
                    "stale"
                }
                .to_owned(),
                None,
                None,
            )
        } else if awaiting_first_report {
            (Status::Unknown, "awaiting_report".to_owned(), None, None)
        } else {
            (
                Status::parse(row.try_get("status")?)?,
                stored_code,
                row.try_get("value")?,
                row.try_get("threshold")?,
            )
        };
        checks.push(SafeCheck {
            id,
            kind,
            status,
            code,
            value,
            threshold,
            registered_at,
            received_at,
            age_seconds: received_at
                .filter(|_| !clock_uncertain)
                .map(|received| time.saturating_sub(received)),
            stale,
            awaiting_first_report,
        });
    }
    Ok(checks)
}

pub(crate) async fn evaluate(
    app: &App,
    source: &str,
    time: i64,
    tx: &mut Transaction<'_, Sqlite>,
) -> Result<()> {
    let policy = policy(app, source)?;
    if policy.expected_checks.is_empty() {
        return Ok(());
    }
    for check in safe_checks(policy, source, &mut *tx, time).await? {
        let active = if check.awaiting_first_report {
            None
        } else {
            Some(check.status != Status::Ok)
        };
        let severity = if check.status == Status::Critical {
            "critical"
        } else {
            "warning"
        };
        operations::observe(app,tx,source,&format!("ops.{}",check.id),active,severity,
            json!({"check_id":check.id,"kind":check.kind,"status":check.status,"code":check.code,"value":check.value,"threshold":check.threshold,"last_received_at":check.received_at,"stale_after_seconds":policy.stale_after_seconds}),time).await?;
    }
    Ok(())
}
pub(crate) async fn snapshot(app: &App, source: &str, time: i64) -> Result<Value> {
    let policy = policy(app, source)?;
    if policy.expected_checks.is_empty() {
        return Ok(json!({"source":source,"enabled":false,"checks":[]}));
    }
    let mut tx = app.0.db.begin().await?;
    let row = sqlx::query(
        "SELECT sequence,observed_at,received_at FROM operation_sources WHERE source=?",
    )
    .bind(source)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or(Error::Unavailable)?;
    let checks = safe_checks(policy, source, &mut tx, time).await?;
    let value = json!({"version":1,"source":source,"enabled":true,"sequence":row.try_get::<i64,_>("sequence")?,"observed_at":row.try_get::<Option<i64>,_>("observed_at")?,"received_at":row.try_get::<Option<i64>,_>("received_at")?,"stale_after_seconds":policy.stale_after_seconds,"checks":checks});
    tx.commit().await?;
    Ok(value)
}
pub(crate) async fn status(State(app): State<App>, headers: HeaderMap) -> Result<Json<Value>> {
    let source = app.authorize(&headers, false)?;
    Ok(Json(snapshot(&app, source, now()?).await?))
}

#[cfg(test)]
#[path = "operations_observations_tests.rs"]
mod tests;
