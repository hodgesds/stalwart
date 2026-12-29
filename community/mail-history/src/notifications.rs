// SPDX-License-Identifier: AGPL-3.0-only
//! Opt-in, fixed-destination operational webhooks. No caller supplies a URL.
use crate::{App, Config, Error, Result, now, secret};
use axum::{Json, extract::State, http::HeaderMap};
use reqwest::{Client, Url, redirect::Policy};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::{Row, Sqlite, Transaction};
use std::{
    collections::HashSet,
    net::IpAddr,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use tokio::sync::Mutex;

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct NotificationConfig {
    pub enabled: bool,
    pub destinations: Vec<DestinationConfig>,
}

#[derive(Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DestinationConfig {
    pub id: String,
    pub source: String,
    pub url: String,
    pub allowed_ips: Vec<IpAddr>,
    pub token_file: PathBuf,
    pub allow_loopback_http_for_tests: bool,
    pub timeout_seconds: u16,
    pub max_attempts: u8,
    pub initial_backoff_seconds: u32,
    pub max_backoff_seconds: u32,
    pub max_age_seconds: u32,
    pub max_pending: u16,
    pub max_terminal: u16,
    pub terminal_retention_days: u16,
}
impl Default for DestinationConfig {
    fn default() -> Self {
        Self {
            id: String::new(),
            source: String::new(),
            url: String::new(),
            allowed_ips: Vec::new(),
            token_file: PathBuf::new(),
            allow_loopback_http_for_tests: false,
            timeout_seconds: 10,
            max_attempts: 8,
            initial_backoff_seconds: 5,
            max_backoff_seconds: 3600,
            max_age_seconds: 86400,
            max_pending: 1000,
            max_terminal: 1000,
            terminal_retention_days: 30,
        }
    }
}

pub(crate) struct Notifications {
    enabled: bool,
    destinations: Vec<Arc<Destination>>,
}
struct Destination {
    config: DestinationConfig,
    endpoint: Url,
    token: String,
    client: Client,
    sending: Mutex<()>,
}

fn private_token(path: &Path) -> anyhow::Result<String> {
    anyhow::ensure!(
        path.is_absolute(),
        "notification token path must be absolute"
    );
    let mut bytes = crate::private_fs::read_private(path, 65)?;
    if bytes.last() == Some(&b'\n') {
        bytes.pop();
    }
    let token =
        String::from_utf8(bytes).map_err(|_| anyhow::anyhow!("invalid notification token file"))?;
    secret(&token)?;
    Ok(token)
}

fn permitted_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => {
            !ip.is_unspecified()
                && !ip.is_multicast()
                && !ip.is_link_local()
                && ip != std::net::Ipv4Addr::BROADCAST
        }
        IpAddr::V6(ip) => {
            if let Some(mapped) = ip.to_ipv4_mapped() {
                permitted_ip(IpAddr::V4(mapped))
            } else {
                !ip.is_unspecified() && !ip.is_multicast() && !ip.is_unicast_link_local()
            }
        }
    }
}

fn endpoint(config: &DestinationConfig) -> anyhow::Result<Url> {
    anyhow::ensure!(
        !config.url.is_empty() && config.url.len() <= 512,
        "invalid notification URL length"
    );
    let url = Url::parse(&config.url).map_err(|_| anyhow::anyhow!("invalid notification URL"))?;
    anyhow::ensure!(
        url.username().is_empty()
            && url.password().is_none()
            && url.query().is_none()
            && url.fragment().is_none(),
        "notification URL must not contain credentials, query or fragment"
    );
    let ip: IpAddr = url
        .host_str()
        .unwrap_or_default()
        .trim_matches(['[', ']'])
        .parse()
        .map_err(|_| anyhow::anyhow!("notification URL must use a literal IP"))?;
    anyhow::ensure!(
        (1..=16).contains(&config.allowed_ips.len()) && config.allowed_ips.contains(&ip),
        "notification IP must be explicitly allowlisted"
    );
    anyhow::ensure!(
        permitted_ip(ip),
        "notification IP is not a supported destination"
    );
    anyhow::ensure!(
        url.scheme() == "https"
            || (url.scheme() == "http" && ip.is_loopback() && config.allow_loopback_http_for_tests),
        "notifications require verified HTTPS (explicit loopback HTTP is test-only)"
    );
    anyhow::ensure!(
        url.port_or_known_default().is_some_and(|port| port != 0),
        "invalid notification port"
    );
    Ok(url)
}

impl Notifications {
    /// Load all private credentials before opening the configured database.
    pub(crate) fn prepare(config: &Config) -> anyhow::Result<Self> {
        let settings = &config.notifications;
        anyhow::ensure!(
            settings.destinations.len() <= 16
                && (!settings.enabled || !settings.destinations.is_empty()),
            "configure at most 16 notification destinations; enabled delivery requires a destination"
        );
        let mut ids = HashSet::new();
        let mut tokens = HashSet::from([config.hmac_key_hex.to_ascii_lowercase()]);
        for source in &config.sources {
            for token in [&source.ingest_token, &source.read_token]
                .into_iter()
                .chain(source.acknowledgement_token.as_ref())
                .chain(source.operations_token.as_ref())
            {
                tokens.insert(token.to_ascii_lowercase());
            }
        }
        let mut destinations = Vec::new();
        for item in &settings.destinations {
            anyhow::ensure!(
                !item.id.is_empty()
                    && item.id.len() <= 64
                    && item
                        .id
                        .bytes()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-'))
                    && ids.insert(&item.id),
                "notification destination IDs must be unique bounded identifiers"
            );
            anyhow::ensure!(
                config.sources.iter().any(|source| source.id == item.source),
                "notification destination requires a configured source"
            );
            anyhow::ensure!(
                (1..=30).contains(&item.timeout_seconds)
                    && (1..=20).contains(&item.max_attempts)
                    && (1..=3600).contains(&item.initial_backoff_seconds)
                    && (item.initial_backoff_seconds..=86400).contains(&item.max_backoff_seconds)
                    && (60..=604800).contains(&item.max_age_seconds)
                    && (1..=10000).contains(&item.max_pending)
                    && (1..=10000).contains(&item.max_terminal)
                    && (1..=365).contains(&item.terminal_retention_days),
                "notification bounds are invalid"
            );
            let endpoint = endpoint(item)?;
            let token = private_token(&item.token_file)?;
            anyhow::ensure!(
                tokens.insert(token.to_ascii_lowercase()),
                "notification, HMAC and source credentials must be distinct"
            );
            let client = Client::builder()
                .no_proxy()
                .retry(reqwest::retry::never())
                .redirect(Policy::none())
                .https_only(endpoint.scheme() == "https")
                .timeout(Duration::from_secs(u64::from(item.timeout_seconds)))
                .connect_timeout(Duration::from_secs(u64::from(item.timeout_seconds)))
                .pool_max_idle_per_host(0)
                .build()?;
            destinations.push(Arc::new(Destination {
                config: item.clone(),
                endpoint,
                token,
                client,
                sending: Mutex::new(()),
            }));
        }
        Ok(Self {
            enabled: settings.enabled,
            destinations,
        })
    }

    pub(crate) async fn register(&self, db: &sqlx::SqlitePool) -> anyhow::Result<()> {
        let mut tx = db.begin().await?;
        sqlx::query("UPDATE capacity SET used=used WHERE id=1")
            .execute(&mut *tx)
            .await?;
        for destination in &self.destinations {
            let item = &destination.config;
            if let Some(row) =
                sqlx::query("SELECT source,endpoint FROM notification_destinations WHERE id=?")
                    .bind(&item.id)
                    .fetch_optional(&mut *tx)
                    .await?
            {
                anyhow::ensure!(
                    row.get::<String, _>("source") == item.source
                        && row.get::<String, _>("endpoint") == destination.endpoint.as_str(),
                    "notification destination identity changed; use a new destination ID"
                );
            } else {
                let count: i64 =
                    sqlx::query_scalar("SELECT COUNT(*) FROM notification_destinations")
                        .fetch_one(&mut *tx)
                        .await?;
                anyhow::ensure!(
                    count < 64,
                    "notification database destination limit reached"
                );
                sqlx::query("INSERT INTO notification_destinations(id,source,endpoint,max_age_seconds,max_terminal,retention_days) VALUES(?,?,?,?,?,?)").bind(&item.id).bind(&item.source).bind(destination.endpoint.as_str()).bind(i64::from(item.max_age_seconds)).bind(i64::from(item.max_terminal)).bind(i64::from(item.terminal_retention_days)).execute(&mut *tx).await?;
            }
            sqlx::query("UPDATE notification_destinations SET max_age_seconds=?,max_terminal=?,retention_days=? WHERE id=?").bind(i64::from(item.max_age_seconds)).bind(i64::from(item.max_terminal)).bind(i64::from(item.terminal_retention_days)).bind(&item.id).execute(&mut *tx).await?;
        }
        tx.commit().await?;
        Ok(())
    }
}

/// Schema has no alert foreign key: pruning history must not erase queued sends.
pub(crate) const SCHEMA: &str = "
CREATE TABLE notification_identity(id INTEGER PRIMARY KEY CHECK(id=1),instance_id TEXT NOT NULL CHECK(length(instance_id)=32));
INSERT INTO notification_identity VALUES(1,lower(hex(randomblob(16))));
CREATE TABLE notification_destinations(id TEXT PRIMARY KEY,source TEXT NOT NULL,endpoint TEXT NOT NULL,max_age_seconds INTEGER NOT NULL,max_terminal INTEGER NOT NULL,retention_days INTEGER NOT NULL,sent_total INTEGER NOT NULL DEFAULT 0,dead_total INTEGER NOT NULL DEFAULT 0,capacity_total INTEGER NOT NULL DEFAULT 0);
CREATE INDEX notification_destination_source ON notification_destinations(source,id);
CREATE TABLE notification_outbox(id INTEGER PRIMARY KEY AUTOINCREMENT,destination TEXT NOT NULL,source TEXT NOT NULL,event_id TEXT NOT NULL,payload TEXT NOT NULL CHECK(length(payload)<=4096),status TEXT NOT NULL CHECK(status IN('pending','inflight','sent','dead')),attempts INTEGER NOT NULL DEFAULT 0 CHECK(attempts BETWEEN 0 AND 20),created_at INTEGER NOT NULL,next_attempt INTEGER NOT NULL,lease_until INTEGER,finished_at INTEGER,outcome TEXT,UNIQUE(destination,event_id),FOREIGN KEY(destination) REFERENCES notification_destinations(id));
CREATE INDEX notification_due ON notification_outbox(destination,status,next_attempt,id);
CREATE INDEX notification_lease ON notification_outbox(destination,status,lease_until,id);
CREATE INDEX notification_terminal ON notification_outbox(destination,status,finished_at,id);
CREATE INDEX notification_source ON notification_outbox(source,destination,status);
CREATE INDEX notification_source_cursor ON notification_outbox(source,id);
PRAGMA user_version=3;";

pub(crate) async fn enqueue(
    app: &App,
    tx: &mut Transaction<'_, Sqlite>,
    source: &str,
    alert_id: i64,
    event: &str,
    event_row: i64,
    time: i64,
) -> Result<()> {
    if !app.0.notifications.enabled {
        return Ok(());
    }
    let identity: String = sqlx::query_scalar("SELECT instance_id || ':' || lower(hex(randomblob(16))) FROM notification_identity WHERE id=1").fetch_one(&mut **tx).await?;
    let row = sqlx::query("SELECT condition,episode,status,severity,revision,opened_at,acknowledged_at,resolved_at FROM alerts WHERE source=? AND id=?").bind(source).bind(alert_id).fetch_one(&mut **tx).await?;
    let event_id = format!("{identity}:{event_row}");
    let payload = json!({"version":1,"event_id":event_id,"source":source,"event":event,"occurred_at":time,"alert":{"id":alert_id,"condition":row.get::<String,_>("condition"),"episode":row.get::<i64,_>("episode"),"status":row.get::<String,_>("status"),"severity":row.get::<String,_>("severity"),"revision":row.get::<i64,_>("revision"),"opened_at":row.get::<i64,_>("opened_at"),"acknowledged_at":row.get::<Option<i64>,_>("acknowledged_at"),"resolved_at":row.get::<Option<i64>,_>("resolved_at")}}).to_string();
    if payload.len() > 4096 {
        return Err(Error::Unavailable);
    }
    for destination in &app.0.notifications.destinations {
        let item = &destination.config;
        if item.source != source {
            continue;
        }
        let pending: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM notification_outbox WHERE destination=? AND status IN('pending','inflight')").bind(&item.id).fetch_one(&mut **tx).await?;
        let full = pending >= i64::from(item.max_pending);
        sqlx::query("INSERT INTO notification_outbox(destination,source,event_id,payload,status,created_at,next_attempt,finished_at,outcome) VALUES(?,?,?,?,?,?,?,?,?)").bind(&item.id).bind(source).bind(&event_id).bind(&payload).bind(if full {"dead"} else {"pending"}).bind(time).bind(time).bind(full.then_some(time)).bind(full.then_some("capacity")).execute(&mut **tx).await?;
        if full {
            sqlx::query("UPDATE notification_destinations SET dead_total=MIN(dead_total,9223372036854775806)+1,capacity_total=MIN(capacity_total,9223372036854775806)+1 WHERE id=?").bind(&item.id).execute(&mut **tx).await?;
        }
        trim(
            tx,
            &item.id,
            time,
            i64::from(item.max_terminal),
            i64::from(item.terminal_retention_days),
        )
        .await?;
    }
    Ok(())
}

async fn trim(
    tx: &mut Transaction<'_, Sqlite>,
    destination: &str,
    time: i64,
    maximum: i64,
    days: i64,
) -> Result<()> {
    sqlx::query("DELETE FROM notification_outbox WHERE destination=? AND status IN('sent','dead') AND finished_at<=?").bind(destination).bind(time-days*86400).execute(&mut **tx).await?;
    sqlx::query("DELETE FROM notification_outbox WHERE id IN(SELECT id FROM notification_outbox WHERE destination=? AND status IN('sent','dead') ORDER BY finished_at DESC,id DESC LIMIT -1 OFFSET ?)").bind(destination).bind(maximum).execute(&mut **tx).await?;
    Ok(())
}

pub(crate) async fn maintain(app: &App, time: i64) -> Result<()> {
    let rows = sqlx::query("SELECT id,max_age_seconds,max_terminal,retention_days FROM notification_destinations ORDER BY id LIMIT 64").fetch_all(&app.0.db).await?;
    for row in rows {
        let id: String = row.get("id");
        let mut tx = app.0.db.begin().await?;
        let changed = sqlx::query("UPDATE notification_outbox SET status='dead',finished_at=?,lease_until=NULL,outcome='max_age' WHERE destination=? AND status IN('pending','inflight') AND created_at<=?").bind(time).bind(&id).bind(time-row.get::<i64,_>("max_age_seconds")).execute(&mut *tx).await?.rows_affected();
        sqlx::query("UPDATE notification_destinations SET dead_total=MIN(dead_total,9223372036854775807-?)+? WHERE id=?").bind(changed as i64).bind(changed as i64).bind(&id).execute(&mut *tx).await?;
        trim(
            &mut tx,
            &id,
            time,
            row.get("max_terminal"),
            row.get("retention_days"),
        )
        .await?;
        tx.commit().await?;
    }
    Ok(())
}

struct Attempt {
    id: i64,
    event_id: String,
    payload: String,
    number: i64,
}
async fn claim(app: &App, destination: &Destination, time: i64) -> Result<Option<Attempt>> {
    let item = &destination.config;
    let mut tx = app.0.db.begin().await?;
    sqlx::query("UPDATE capacity SET used=used WHERE id=1")
        .execute(&mut *tx)
        .await?;
    // Pool/writer contention must not consume the lease before the request starts.
    let time = time.max(now()?);
    let row = sqlx::query("SELECT id,event_id,payload,attempts,status FROM notification_outbox WHERE destination=? AND created_at>? AND ((status='pending' AND next_attempt<=?) OR (status='inflight' AND lease_until<=?)) ORDER BY id LIMIT 1").bind(&item.id).bind(time-i64::from(item.max_age_seconds)).bind(time).bind(time).fetch_optional(&mut *tx).await?;
    let Some(row) = row else {
        tx.commit().await?;
        return Ok(None);
    };
    let attempt = Attempt {
        id: row.get("id"),
        event_id: row.get("event_id"),
        payload: row.get("payload"),
        number: row.get::<i64, _>("attempts") + 1,
    };
    if attempt.number > i64::from(item.max_attempts) {
        sqlx::query("UPDATE notification_outbox SET status='dead',finished_at=?,lease_until=NULL,outcome=? WHERE id=?").bind(time).bind(if row.get::<String, _>("status") == "inflight" { "interrupted_unknown" } else { "attempt_limit" }).bind(attempt.id).execute(&mut *tx).await?;
        sqlx::query("UPDATE notification_destinations SET dead_total=MIN(dead_total,9223372036854775806)+1 WHERE id=?").bind(&item.id).execute(&mut *tx).await?;
        tx.commit().await?;
        return Ok(None);
    }
    sqlx::query(
        "UPDATE notification_outbox SET status='inflight',attempts=?,lease_until=? WHERE id=?",
    )
    .bind(attempt.number)
    .bind(time + i64::from(item.timeout_seconds) + 5)
    .bind(attempt.id)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(Some(attempt))
}

async fn deliver(app: &App, destination: &Destination, time: i64) -> Result<()> {
    let Ok(_guard) = destination.sending.try_lock() else {
        return Ok(());
    };
    let Some(attempt) = claim(app, destination, time).await? else {
        return Ok(());
    };
    // Do not read/log response bodies, URLs, tokens or error strings.
    let response = destination
        .client
        .post(destination.endpoint.clone())
        .bearer_auth(&destination.token)
        .header("content-type", "application/json")
        .header("idempotency-key", &attempt.event_id)
        .body(attempt.payload)
        .send()
        .await;
    let (success, retry, outcome) = match response {
        Ok(response) if response.status().is_success() => (true, false, "http_2xx"),
        Ok(response)
            if response.status().is_server_error()
                || matches!(response.status().as_u16(), 408 | 429) =>
        {
            (false, true, "http_retryable")
        }
        Ok(_) => (false, false, "http_permanent"),
        Err(_) => (false, true, "transport_unknown"),
    };
    let time = now()?;
    let item = &destination.config;
    let terminal = success || !retry || attempt.number >= i64::from(item.max_attempts);
    let status = if success {
        "sent"
    } else if terminal {
        "dead"
    } else {
        "pending"
    };
    let backoff = u64::from(item.initial_backoff_seconds)
        .saturating_mul(1u64 << (attempt.number as u32 - 1).min(20))
        .min(u64::from(item.max_backoff_seconds));
    let mut tx = app.0.db.begin().await?;
    let changed = sqlx::query("UPDATE notification_outbox SET status=?,next_attempt=?,lease_until=NULL,finished_at=?,outcome=? WHERE id=? AND status='inflight' AND attempts=?").bind(status).bind(time+backoff as i64).bind(terminal.then_some(time)).bind(outcome).bind(attempt.id).bind(attempt.number).execute(&mut *tx).await?.rows_affected();
    if changed == 1 && terminal {
        let sql = if success {
            "UPDATE notification_destinations SET sent_total=MIN(sent_total,9223372036854775806)+1 WHERE id=?"
        } else {
            "UPDATE notification_destinations SET dead_total=MIN(dead_total,9223372036854775806)+1 WHERE id=?"
        };
        sqlx::query(sql).bind(&item.id).execute(&mut *tx).await?;
        trim(
            &mut tx,
            &item.id,
            time,
            i64::from(item.max_terminal),
            i64::from(item.terminal_retention_days),
        )
        .await?;
    }
    tx.commit().await?;
    Ok(())
}

/// Each destination has its own task: an unavailable receiver cannot stall peers.
pub(crate) async fn run(app: App) {
    if !app.0.notifications.enabled {
        return;
    }
    let mut tasks = tokio::task::JoinSet::new();
    for destination in &app.0.notifications.destinations {
        let app = app.clone();
        let destination = destination.clone();
        tasks.spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(1));
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                interval.tick().await;
                if let Ok(time) = now()
                    && deliver(&app, &destination, time).await.is_err()
                {
                    eprintln!("operational notification state update failed");
                }
            }
        });
    }
    while tasks.join_next().await.is_some() {}
}

pub(crate) async fn status(State(app): State<App>, headers: HeaderMap) -> Result<Json<Value>> {
    let source = app.authorize(&headers, false)?;
    let rows = sqlx::query("SELECT d.id,d.sent_total,d.dead_total,d.capacity_total,(SELECT COUNT(*) FROM notification_outbox o WHERE o.destination=d.id AND o.status='pending') AS pending,(SELECT COUNT(*) FROM notification_outbox o WHERE o.destination=d.id AND o.status='inflight') AS inflight,(SELECT COUNT(*) FROM notification_outbox o WHERE o.destination=d.id AND o.status='dead') AS retained_dead,(SELECT MAX(finished_at) FROM notification_outbox o WHERE o.destination=d.id AND o.status='sent') AS last_success FROM notification_destinations d WHERE d.source=? ORDER BY d.id LIMIT 64").bind(source).fetch_all(&app.0.db).await?;
    let destinations: Vec<Value> = rows.into_iter().map(|row| json!({"id":row.get::<String,_>("id"),"pending":row.get::<i64,_>("pending"),"inflight":row.get::<i64,_>("inflight"),"sent_total":row.get::<i64,_>("sent_total"),"dead_total":row.get::<i64,_>("dead_total"),"capacity_total":row.get::<i64,_>("capacity_total"),"retained_dead":row.get::<i64,_>("retained_dead"),"last_success_at":row.get::<Option<i64>,_>("last_success")})).collect();
    Ok(Json(
        json!({"source":source,"delivery_enabled":app.0.notifications.enabled,"destinations":destinations,"semantics":"at-least-once attempts within configured bounds; deduplicate event_id; dead letters are not delivered"}),
    ))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct OutboxQuery {
    after_id: Option<i64>,
    limit: Option<u16>,
}
pub(crate) async fn query(
    State(app): State<App>,
    headers: HeaderMap,
    Json(input): Json<OutboxQuery>,
) -> Result<Json<Value>> {
    let source = app.authorize(&headers, false)?;
    let after = input.after_id.unwrap_or(0);
    let limit = input.limit.unwrap_or(50);
    if after < 0 || !(1..=100).contains(&limit) {
        return Err(Error::InvalidQuery);
    }
    let rows = sqlx::query("SELECT id,destination,event_id,status,attempts,created_at,next_attempt,finished_at,outcome FROM notification_outbox WHERE source=? AND id>? ORDER BY id LIMIT ?").bind(source).bind(after).bind(i64::from(limit)+1).fetch_all(&app.0.db).await?;
    let more = rows.len() > usize::from(limit);
    let rows: Vec<Value> = rows.into_iter().take(usize::from(limit)).map(|row|json!({"id":row.get::<i64,_>("id"),"destination":row.get::<String,_>("destination"),"event_id":row.get::<String,_>("event_id"),"status":row.get::<String,_>("status"),"attempts":row.get::<i64,_>("attempts"),"created_at":row.get::<i64,_>("created_at"),"next_attempt":row.get::<i64,_>("next_attempt"),"finished_at":row.get::<Option<i64>,_>("finished_at"),"outcome":row.get::<Option<String>,_>("outcome")})).collect();
    let next = more.then(|| rows.last().unwrap()["id"].as_i64().unwrap());
    Ok(Json(
        json!({"source":source,"notifications":rows,"next_after_id":next}),
    ))
}

#[cfg(test)]
mod tests;
