// SPDX-License-Identifier: AGPL-3.0-only
use crate::{App, Error, Result, now, store};
use axum::{
    Json,
    extract::{Path, State},
    http::HeaderMap,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::{Row, Sqlite, SqliteConnection, Transaction};
use std::collections::BTreeMap;

const SAMPLE_LIMIT: i64 = 5000;
const CONDITIONS: [&str; 4] = [
    "ingestion_gap",
    "unattributed_records",
    "capacity_pressure",
    "failure_observations",
];

#[derive(Clone, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct AlertPolicy {
    pub enabled: bool,
    pub window_minutes: u16,
    pub unattributed_threshold: u32,
    pub failure_threshold: u32,
    pub capacity_percent: u8,
    pub ingest_gap_seconds: Option<u32>,
    pub resolved_retention_days: u16,
    pub max_history_per_source: u16,
}
impl Default for AlertPolicy {
    fn default() -> Self {
        Self {
            enabled: false,
            window_minutes: 15,
            unattributed_threshold: 1,
            failure_threshold: 10,
            capacity_percent: 90,
            ingest_gap_seconds: None,
            resolved_retention_days: 30,
            max_history_per_source: 1000,
        }
    }
}
impl AlertPolicy {
    pub fn validate(&self) -> anyhow::Result<()> {
        anyhow::ensure!(
            (1..=1440).contains(&self.window_minutes),
            "alert window_minutes must be 1..1440"
        );
        anyhow::ensure!(
            (1..=1_000_000).contains(&self.unattributed_threshold)
                && (1..=5000).contains(&self.failure_threshold),
            "invalid alert observation thresholds"
        );
        anyhow::ensure!(
            (1..=100).contains(&self.capacity_percent),
            "capacity_percent must be 1..100"
        );
        anyhow::ensure!(
            self.ingest_gap_seconds
                .is_none_or(|v| (60..=604800).contains(&v)),
            "ingest_gap_seconds must be null or 60..604800"
        );
        anyhow::ensure!(
            (1..=365).contains(&self.resolved_retention_days)
                && (4..=10000).contains(&self.max_history_per_source),
            "invalid alert retention bounds"
        );
        Ok(())
    }
}

#[derive(Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct DashboardInput {
    window_minutes: u16,
}
impl Default for DashboardInput {
    fn default() -> Self {
        Self { window_minutes: 60 }
    }
}

#[derive(Serialize)]
struct Aggregate {
    window_minutes: u16,
    sampled_events: usize,
    sample_limit: i64,
    truncated: bool,
    event_observations: BTreeMap<String, i64>,
    failure_observations: i64,
    server_acceptance_observations: i64,
    unattributed_records: i64,
    received_records: i64,
    complete_delivery_record: bool,
}
async fn aggregate(
    c: &mut SqliteConnection,
    source: &str,
    minutes: u16,
    time: i64,
    retention: i64,
) -> Result<Aggregate> {
    if !(1..=1440).contains(&minutes) {
        return Err(Error::InvalidQuery);
    }
    let cutoff = time - i64::from(minutes) * 60;
    let rows=sqlx::query("SELECT event FROM events WHERE source=? AND observed_at>? ORDER BY observed_at DESC,id DESC LIMIT ?")
        .bind(source).bind(cutoff.max(time-retention)).bind(SAMPLE_LIMIT+1).fetch_all(&mut *c).await?;
    let truncated = rows.len() > SAMPLE_LIMIT as usize;
    let mut counts = BTreeMap::<String, i64>::new();
    let sampled_events = rows.len().min(SAMPLE_LIMIT as usize);
    for row in rows.into_iter().take(SAMPLE_LIMIT as usize) {
        *counts.entry(row.get("event")).or_default() += 1;
    }
    let failure_observations = [
        "delivery.failed",
        "delivery.dsn-perm-fail",
        "delivery.rcpt-to-rejected",
        "delivery.message-rejected",
    ]
    .into_iter()
    .map(|name| counts.get(name).copied().unwrap_or(0))
    .sum();
    let server_acceptance_observations = counts.get("delivery.delivered").copied().unwrap_or(0);
    // Minute buckets are clipped to a documented minute-rounded window.
    let row=sqlx::query("SELECT COALESCE(SUM(received),0) AS received,COALESCE(SUM(unattributed),0) AS unattributed FROM ingest_windows WHERE source=? AND minute>=? AND minute<=?")
        .bind(source).bind(cutoff/60*60).bind(time/60*60).fetch_one(&mut *c).await?;
    Ok(Aggregate {
        window_minutes: minutes,
        sampled_events,
        sample_limit: SAMPLE_LIMIT,
        truncated,
        event_observations: counts,
        failure_observations,
        server_acceptance_observations,
        unattributed_records: row.get("unattributed"),
        received_records: row.get("received"),
        complete_delivery_record: false,
    })
}

#[derive(Serialize)]
struct Alert {
    id: i64,
    source: String,
    condition: String,
    episode: i64,
    status: String,
    severity: String,
    revision: i64,
    opened_at: i64,
    observed_at: i64,
    resolved_at: Option<i64>,
    acknowledged_at: Option<i64>,
    details: Value,
}
fn from_row(row: sqlx::sqlite::SqliteRow) -> Result<Alert> {
    let details: String = row.try_get("details")?;
    Ok(Alert {
        id: row.try_get("id")?,
        source: row.try_get("source")?,
        condition: row.try_get("condition")?,
        episode: row.try_get("episode")?,
        status: row.try_get("status")?,
        severity: row.try_get("severity")?,
        revision: row.try_get("revision")?,
        opened_at: row.try_get("opened_at")?,
        observed_at: row.try_get("observed_at")?,
        resolved_at: row.try_get("resolved_at")?,
        acknowledged_at: row.try_get("acknowledged_at")?,
        details: serde_json::from_str(&details).map_err(|_| Error::Unavailable)?,
    })
}
async fn get(c: &mut SqliteConnection, source: &str, id: i64) -> Result<Alert> {
    let row = sqlx::query("SELECT * FROM alerts WHERE source=? AND id=?")
        .bind(source)
        .bind(id)
        .fetch_optional(c)
        .await?
        .ok_or(Error::NotFound)?;
    from_row(row)
}
pub(crate) async fn dashboard(
    State(app): State<App>,
    headers: HeaderMap,
    Json(input): Json<DashboardInput>,
) -> Result<Json<Value>> {
    let source = app.authorize(&headers, false)?;
    let mut tx = app.0.db.begin().await?;
    let summary = aggregate(
        &mut tx,
        source,
        input.window_minutes,
        now()?,
        app.0.retention_secs,
    )
    .await?;
    let alerts = alert_page(&mut tx, source, None, 20).await?;
    let evaluated: Option<i64> =
        sqlx::query_scalar("SELECT MAX(last_evaluated) FROM alert_state WHERE source=?")
            .bind(source)
            .fetch_one(&mut *tx)
            .await?;
    tx.commit().await?;
    let status = store::status(&app, source).await?;
    Ok(Json(
        json!({"source":source,"summary":summary,"status":status,"alerts":alerts,"alert_policy":app.0.alerts,"last_alert_evaluation":evaluated}),
    ))
}
#[derive(Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct ListInput {
    before_id: Option<i64>,
    limit: u16,
}
impl Default for ListInput {
    fn default() -> Self {
        Self {
            before_id: None,
            limit: 50,
        }
    }
}
async fn alert_page(
    c: &mut SqliteConnection,
    source: &str,
    before: Option<i64>,
    limit: u16,
) -> Result<Value> {
    if !(1..=100).contains(&limit) || before.is_some_and(|v| v <= 0) {
        return Err(Error::InvalidQuery);
    }
    let open = sqlx::query(
        "SELECT * FROM alerts WHERE source=? AND status='open' ORDER BY id DESC LIMIT 68",
    )
    .bind(source)
    .fetch_all(&mut *c)
    .await?
    .into_iter()
    .map(from_row)
    .collect::<Result<Vec<_>>>()?;
    let rows=sqlx::query("SELECT * FROM alerts WHERE source=? AND status='resolved' AND id<? ORDER BY id DESC LIMIT ?").bind(source).bind(before.unwrap_or(i64::MAX)).bind(i64::from(limit)+1).fetch_all(c).await?;
    let more = rows.len() > limit as usize;
    let resolved = rows
        .into_iter()
        .take(limit as usize)
        .map(from_row)
        .collect::<Result<Vec<_>>>()?;
    let next = more.then(|| resolved.last().unwrap().id);
    Ok(json!({"open":open,"resolved":resolved,"next_before_id":next}))
}
pub(crate) async fn list(
    State(app): State<App>,
    headers: HeaderMap,
    Json(input): Json<ListInput>,
) -> Result<Json<Value>> {
    let source = app.authorize(&headers, false)?;
    let mut tx = app.0.db.begin().await?;
    let value = alert_page(&mut tx, source, input.before_id, input.limit).await?;
    tx.commit().await?;
    Ok(Json(value))
}
pub(crate) async fn detail(
    State(app): State<App>,
    headers: HeaderMap,
    Path(id): Path<i64>,
) -> Result<Json<Value>> {
    let source = app.authorize(&headers, false)?;
    let mut tx = app.0.db.begin().await?;
    let alert = get(&mut tx, source, id).await?;
    let events=sqlx::query("SELECT event,revision,created_at FROM alert_events WHERE source=? AND alert_id=? ORDER BY id LIMIT 6").bind(source).bind(id).fetch_all(&mut *tx).await?.into_iter().map(|row|json!({"event":row.get::<String,_>("event"),"revision":row.get::<i64,_>("revision"),"created_at":row.get::<i64,_>("created_at")})).collect::<Vec<_>>();
    tx.commit().await?;
    Ok(Json(json!({"alert":alert,"events":events})))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct AckInput {
    alert_id: i64,
    expected_revision: i64,
    request_id: String,
}
pub(crate) async fn acknowledge(
    State(app): State<App>,
    headers: HeaderMap,
    Json(input): Json<AckInput>,
) -> Result<Json<Value>> {
    let source = app.authorize_acknowledgement(&headers)?;
    if input.alert_id <= 0
        || input.expected_revision <= 0
        || input.request_id.len() != 32
        || !input.request_id.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Err(Error::InvalidQuery);
    }
    let mut tx = app.0.db.begin().await?;
    // Lock the SQLite writer before reading state, including concurrent retries.
    sqlx::query("UPDATE capacity SET used=used WHERE id=1")
        .execute(&mut *tx)
        .await?;
    let alert = get(&mut tx, source, input.alert_id).await?;
    if let Some(row)=sqlx::query("SELECT alert_id,input_revision,acknowledged_revision,acknowledged_at FROM alert_ack_receipts WHERE source=? AND request_id=?").bind(source).bind(&input.request_id).fetch_optional(&mut *tx).await? {
        if row.get::<i64,_>("alert_id")!=input.alert_id||row.get::<i64,_>("input_revision")!=input.expected_revision {return Err(Error::Conflict);}
        let receipt=json!({"request_id":input.request_id,"acknowledged_revision":row.get::<i64,_>("acknowledged_revision"),"acknowledged_at":row.get::<i64,_>("acknowledged_at")});
        tx.commit().await?;
        return Ok(Json(json!({"receipt":receipt,"alert":alert,"replayed":true})));
    }
    if alert.status != "open"
        || alert.acknowledged_at.is_some()
        || alert.revision != input.expected_revision
    {
        return Err(Error::Conflict);
    }
    let time = now()?;
    let revision = alert.revision + 1;
    sqlx::query("UPDATE alerts SET acknowledged_at=?,revision=? WHERE source=? AND id=?")
        .bind(time)
        .bind(revision)
        .bind(source)
        .bind(input.alert_id)
        .execute(&mut *tx)
        .await?;
    event(
        &app,
        &mut tx,
        source,
        input.alert_id,
        "acknowledged",
        revision,
        time,
    )
    .await?;
    sqlx::query("INSERT INTO alert_ack_receipts VALUES(?,?,?,?,?,?)")
        .bind(source)
        .bind(&input.request_id)
        .bind(input.alert_id)
        .bind(input.expected_revision)
        .bind(revision)
        .bind(time)
        .execute(&mut *tx)
        .await?;
    let alert = get(&mut tx, source, input.alert_id).await?;
    tx.commit().await?;
    Ok(Json(
        json!({"receipt":{"request_id":input.request_id,"acknowledged_revision":revision,"acknowledged_at":time},"alert":alert,"replayed":false}),
    ))
}
async fn event(
    app: &App,
    tx: &mut Transaction<'_, Sqlite>,
    source: &str,
    id: i64,
    name: &str,
    revision: i64,
    time: i64,
) -> Result<()> {
    let event_id = sqlx::query(
        "INSERT INTO alert_events(source,alert_id,event,revision,created_at) VALUES(?,?,?,?,?)",
    )
    .bind(source)
    .bind(id)
    .bind(name)
    .bind(revision)
    .bind(time)
    .execute(&mut **tx)
    .await?
    .last_insert_rowid();
    crate::notifications::enqueue(app, tx, source, id, name, event_id, time).await?;
    Ok(())
}

pub(crate) async fn maintain(app: &App, time: i64) -> Result<()> {
    sqlx::query("DELETE FROM ingest_windows WHERE (source,minute) IN(SELECT source,minute FROM ingest_windows WHERE minute<? ORDER BY minute LIMIT 4096)").bind((time-86400)/60*60).execute(&app.0.db).await?;
    // Retired sources must not retain resolved rows indefinitely. This private
    // housekeeping operation remains bounded and exposes no cross-source data.
    sqlx::query("DELETE FROM alerts WHERE id IN(SELECT id FROM alerts WHERE status='resolved' AND resolved_at<=? ORDER BY resolved_at,id LIMIT 1000)").bind(time-i64::from(app.0.alerts.resolved_retention_days)*86400).execute(&app.0.db).await?;
    for source in &app.0.sources {
        let mut tx = app.0.db.begin().await?;
        sqlx::query("UPDATE capacity SET used=used WHERE id=1")
            .execute(&mut *tx)
            .await?;
        if app.0.alerts.enabled {
            evaluate(app, &source.id, time, &mut tx).await?;
        }
        crate::operations_observations::evaluate(app, &source.id, time, &mut tx).await?;
        tx.commit().await?;
    }
    Ok(())
}
async fn evaluate(
    app: &App,
    source: &str,
    time: i64,
    tx: &mut Transaction<'_, Sqlite>,
) -> Result<()> {
    let summary = aggregate(
        tx,
        source,
        app.0.alerts.window_minutes,
        time,
        app.0.retention_secs,
    )
    .await?;
    let last: Option<i64> =
        sqlx::query_scalar("SELECT last_received FROM ingest_stats WHERE source=?")
            .bind(source)
            .fetch_optional(&mut **tx)
            .await?;
    let count: i64 =
        sqlx::query_scalar("SELECT COALESCE((SELECT used FROM source_capacity WHERE source=?),0)")
            .bind(source)
            .fetch_one(&mut **tx)
            .await?;
    let limit = app.0.max_rows / app.0.sources.len() as i64;
    let gap = app.0.alerts.ingest_gap_seconds;
    let gap_active = gap.is_some_and(|gap| last.is_some_and(|last| time - last >= i64::from(gap)));
    let failure_active =
        if summary.failure_observations >= i64::from(app.0.alerts.failure_threshold) {
            Some(true)
        } else if summary.truncated {
            None
        } else {
            Some(false)
        };
    let observations = [
        (
            Some(gap_active),
            "warning",
            json!({"last_successful_batch":last,"threshold_seconds":gap}),
        ),
        (
            Some(summary.unattributed_records >= i64::from(app.0.alerts.unattributed_threshold)),
            "warning",
            json!({"window_minutes":summary.window_minutes,"unattributed_records":summary.unattributed_records,"threshold":app.0.alerts.unattributed_threshold}),
        ),
        (
            Some(count * 100 >= limit * i64::from(app.0.alerts.capacity_percent)),
            if count >= limit {
                "critical"
            } else {
                "warning"
            },
            json!({"stored_rows_including_pending_expiry":count,"source_row_limit":limit,"threshold_percent":app.0.alerts.capacity_percent}),
        ),
        (
            failure_active,
            "warning",
            json!({"window_minutes":summary.window_minutes,"failure_observations":summary.failure_observations,"sampled_events":summary.sampled_events,"sample_truncated":summary.truncated,"threshold":app.0.alerts.failure_threshold}),
        ),
    ];
    for (condition, (active, severity, details)) in CONDITIONS.into_iter().zip(observations) {
        observe(app, tx, source, condition, active, severity, details, time).await?;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn observe(
    app: &App,
    tx: &mut Transaction<'_, Sqlite>,
    source: &str,
    condition: &str,
    active: Option<bool>,
    severity: &str,
    details: Value,
    time: i64,
) -> Result<()> {
    let current =
        sqlx::query("SELECT * FROM alerts WHERE source=? AND condition=? AND status='open'")
            .bind(source)
            .bind(condition)
            .fetch_optional(&mut **tx)
            .await?
            .map(from_row)
            .transpose()?;
    sqlx::query("INSERT INTO alert_state VALUES(?,?,0,?) ON CONFLICT(source,condition) DO UPDATE SET last_evaluated=excluded.last_evaluated").bind(source).bind(condition).bind(time).execute(&mut **tx).await?;
    match (active, current) {
        (Some(true), Some(current)) => {
            let escalation = current.severity == "warning" && severity == "critical";
            sqlx::query("UPDATE alerts SET observed_at=?,details=?,severity=?,revision=?,acknowledged_at=? WHERE source=? AND id=?")
                    .bind(time).bind(details.to_string()).bind(if escalation {"critical"} else {current.severity.as_str()}).bind(current.revision+i64::from(escalation)).bind(if escalation {None} else {current.acknowledged_at}).bind(source).bind(current.id).execute(&mut **tx).await?;
            if escalation {
                event(
                    app,
                    tx,
                    source,
                    current.id,
                    "escalated",
                    current.revision + 1,
                    time,
                )
                .await?;
            }
        }
        (Some(true), None) => {
            // Keep total retained history bounded, preserving every active alert.
            let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM alerts WHERE source=?")
                .bind(source)
                .fetch_one(&mut **tx)
                .await?;
            if count >= i64::from(app.0.alerts.max_history_per_source) {
                sqlx::query("DELETE FROM alerts WHERE id IN(SELECT id FROM alerts WHERE source=? AND status='resolved' ORDER BY id LIMIT ?)").bind(source).bind(count-i64::from(app.0.alerts.max_history_per_source)+1).execute(&mut **tx).await?;
            }
            sqlx::query("UPDATE alert_state SET episode=episode+1 WHERE source=? AND condition=?")
                .bind(source)
                .bind(condition)
                .execute(&mut **tx)
                .await?;
            let episode: i64 = sqlx::query_scalar(
                "SELECT episode FROM alert_state WHERE source=? AND condition=?",
            )
            .bind(source)
            .bind(condition)
            .fetch_one(&mut **tx)
            .await?;
            let id=sqlx::query("INSERT INTO alerts(source,condition,episode,status,severity,revision,opened_at,observed_at,details) VALUES(?,?,?,'open',?,1,?,?,?)").bind(source).bind(condition).bind(episode).bind(severity).bind(time).bind(time).bind(details.to_string()).execute(&mut **tx).await?.last_insert_rowid();
            event(app, tx, source, id, "opened", 1, time).await?;
        }
        (Some(false), Some(current)) => {
            sqlx::query("UPDATE alerts SET status='resolved',resolved_at=?,observed_at=?,revision=revision+1,details=? WHERE source=? AND id=?").bind(time).bind(time).bind(details.to_string()).bind(source).bind(current.id).execute(&mut **tx).await?;
            event(
                app,
                tx,
                source,
                current.id,
                "resolved",
                current.revision + 1,
                time,
            )
            .await?;
        }
        _ => {} // Insufficient sampled evidence never claims recovery.
    }
    Ok(())
}
