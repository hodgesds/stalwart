// SPDX-License-Identifier: AGPL-3.0-only
use crate::{App, Error, HistoryEvent, Query, Result, otlp::Record};
use sha2::{Digest, Sha256};
use sqlx::{
    Row, SqlitePool,
    sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions},
};
use std::{path::Path, time::Duration};

pub async fn open(path: &Path, max_mib: u32) -> anyhow::Result<(SqlitePool, std::fs::File)> {
    // Check the linked library using a fresh in-memory database before touching
    // the configured file, including its WAL or any existing database contents.
    let probe = SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(SqliteConnectOptions::new().in_memory(true))
        .await?;
    let checked = verify_sqlite_version(&probe).await;
    probe.close().await;
    checked?;
    let anchor = std::sync::Arc::new(crate::private_fs::Database::open(path)?);
    let sidecars = anchor.pin_sidecars()?;
    let options = SqliteConnectOptions::new()
        .filename(anchor.path())
        .create_if_missing(false)
        .journal_mode(SqliteJournalMode::Wal)
        .foreign_keys(true)
        .busy_timeout(Duration::from_secs(2))
        .pragma("synchronous", "FULL")
        .pragma("temp_store", "MEMORY")
        .pragma("cache_size", "-2048")
        .pragma("wal_autocheckpoint", "256")
        .pragma("journal_size_limit", "4194304");
    let verify_connect = anchor.clone();
    let verify_acquire = anchor.clone();
    let pool = SqlitePoolOptions::new()
        .max_connections(1)
        .after_connect(move |_, _| {
            let anchor = verify_connect.clone();
            Box::pin(async move {
                anchor
                    .verify()
                    .map_err(|_| sqlx::Error::Protocol("private database identity changed".into()))
            })
        })
        .before_acquire(move |_, _| {
            let anchor = verify_acquire.clone();
            Box::pin(async move {
                anchor.verify().map_err(|_| {
                    sqlx::Error::Protocol("private database identity changed".into())
                })?;
                Ok(true)
            })
        })
        .connect_with(options)
        .await?;
    if let Err(error) = anchor.verify_pins(&sidecars) {
        pool.close().await;
        return Err(error);
    }
    let lock = anchor.lock_clone()?;
    let page_size: i64 = sqlx::query_scalar("PRAGMA page_size")
        .fetch_one(&pool)
        .await?;
    let max_pages = i64::from(max_mib) * 1024 * 1024 / page_size;
    sqlx::query(&format!("PRAGMA max_page_count = {max_pages}"))
        .execute(&pool)
        .await?;
    Ok((pool, lock))
}
async fn verify_sqlite_version(db: &SqlitePool) -> anyhow::Result<()> {
    let version: String = sqlx::query_scalar("SELECT sqlite_version()")
        .fetch_one(db)
        .await?;
    let version: Vec<u32> = version
        .split('.')
        .map(str::parse)
        .collect::<std::result::Result<_, _>>()?;
    anyhow::ensure!(
        version.as_slice() >= [3, 54, 0].as_slice(),
        "system SQLite 3.54.0 or newer is required"
    );
    Ok(())
}
pub async fn initialize(db: &SqlitePool) -> anyhow::Result<()> {
    verify_sqlite_version(db).await?;
    let mut tx = db.begin().await?;
    let version: i64 = sqlx::query_scalar("PRAGMA user_version")
        .fetch_one(&mut *tx)
        .await?;
    anyhow::ensure!(
        version <= 3,
        "history database schema is newer than this binary"
    );
    if version == 0 {
        sqlx::raw_sql("CREATE TABLE events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            source TEXT NOT NULL, event_key BLOB NOT NULL UNIQUE CHECK(length(event_key)=32),
            queue_ref TEXT NOT NULL CHECK(length(queue_ref)=64), recipient_ref TEXT, attempt_ref TEXT,
            event TEXT NOT NULL, happened_at INTEGER NOT NULL, observed_at INTEGER NOT NULL,
            smtp_code INTEGER, elapsed_ms INTEGER
        );
        CREATE INDEX events_source_id ON events(source,id);
        CREATE INDEX events_queue_id ON events(source,queue_ref,id);
        CREATE INDEX events_recipient_id ON events(source,recipient_ref,id);
        CREATE INDEX events_observed_id ON events(observed_at,id);
        CREATE TABLE capacity(id INTEGER PRIMARY KEY CHECK(id=1),used INTEGER NOT NULL CHECK(used>=0));
        INSERT INTO capacity VALUES(1,0);
        CREATE TABLE source_capacity(source TEXT PRIMARY KEY,used INTEGER NOT NULL CHECK(used>=0));
        CREATE TABLE ingest_stats(source TEXT PRIMARY KEY,requests INTEGER NOT NULL,received INTEGER NOT NULL,
            inserted INTEGER NOT NULL,duplicate INTEGER NOT NULL,expired INTEGER NOT NULL,
            unattributed INTEGER NOT NULL,ignored INTEGER NOT NULL,last_received INTEGER NOT NULL);
        CREATE TRIGGER events_inserted AFTER INSERT ON events BEGIN
            UPDATE capacity SET used=used+1 WHERE id=1;
            INSERT INTO source_capacity VALUES(NEW.source,1) ON CONFLICT(source) DO UPDATE SET used=used+1;
        END;
        CREATE TRIGGER events_deleted AFTER DELETE ON events BEGIN
            UPDATE capacity SET used=used-1 WHERE id=1;
            UPDATE source_capacity SET used=used-1 WHERE source=OLD.source;
        END;
        PRAGMA user_version=1;").execute(&mut *tx).await?;
    }
    if version < 2 {
        sqlx::raw_sql("CREATE INDEX events_source_observed ON events(source,observed_at DESC,id DESC);
        CREATE TABLE ingest_windows(source TEXT NOT NULL,minute INTEGER NOT NULL,received INTEGER NOT NULL,unattributed INTEGER NOT NULL,PRIMARY KEY(source,minute));
        CREATE INDEX ingest_windows_expiry ON ingest_windows(minute,source);
        CREATE TABLE alert_state(source TEXT NOT NULL,condition TEXT NOT NULL,episode INTEGER NOT NULL,last_evaluated INTEGER NOT NULL,PRIMARY KEY(source,condition));
        CREATE TABLE alerts(id INTEGER PRIMARY KEY AUTOINCREMENT,source TEXT NOT NULL,condition TEXT NOT NULL,episode INTEGER NOT NULL,
            status TEXT NOT NULL CHECK(status IN('open','resolved')),severity TEXT NOT NULL CHECK(severity IN('warning','critical')),
            revision INTEGER NOT NULL CHECK(revision>0),opened_at INTEGER NOT NULL,observed_at INTEGER NOT NULL,resolved_at INTEGER,
            acknowledged_at INTEGER,details TEXT NOT NULL,UNIQUE(source,id),UNIQUE(source,condition,episode),
            CHECK((status='resolved')=(resolved_at IS NOT NULL)));
        CREATE UNIQUE INDEX alerts_open ON alerts(source,condition) WHERE status='open';
        CREATE INDEX alerts_history ON alerts(source,status,id);
        CREATE INDEX alerts_expiry ON alerts(source,resolved_at,id);
        CREATE TABLE alert_events(id INTEGER PRIMARY KEY AUTOINCREMENT,source TEXT NOT NULL,alert_id INTEGER NOT NULL,
            event TEXT NOT NULL CHECK(event IN('opened','acknowledged','escalated','resolved')),revision INTEGER NOT NULL,created_at INTEGER NOT NULL,
            FOREIGN KEY(source,alert_id) REFERENCES alerts(source,id) ON DELETE CASCADE);
        CREATE INDEX alert_events_history ON alert_events(source,alert_id,id);
        CREATE TABLE alert_ack_receipts(source TEXT NOT NULL,request_id TEXT NOT NULL,alert_id INTEGER NOT NULL,
            input_revision INTEGER NOT NULL,acknowledged_revision INTEGER NOT NULL,acknowledged_at INTEGER NOT NULL,
            PRIMARY KEY(source,request_id),UNIQUE(source,alert_id,input_revision),FOREIGN KEY(source,alert_id) REFERENCES alerts(source,id) ON DELETE CASCADE);
        PRAGMA user_version=2;").execute(&mut *tx).await?;
    }
    if version < 3 {
        sqlx::query(
            "CREATE INDEX alerts_resolved_expiry ON alerts(resolved_at,id) WHERE status='resolved'",
        )
        .execute(&mut *tx)
        .await?;
        sqlx::raw_sql(crate::notifications::SCHEMA)
            .execute(&mut *tx)
            .await?;
        sqlx::raw_sql(crate::operations_observations::SCHEMA)
            .execute(&mut *tx)
            .await?;
    }
    tx.commit().await?;
    Ok(())
}
pub(crate) fn accepted(name: &str) -> bool {
    matches!(
        name,
        "queue.message-queued"
            | "queue.authenticated-message-queued"
            | "queue.report-queued"
            | "queue.dsn-queued"
            | "queue.autogenerated-queued"
            | "queue.rescheduled"
            | "queue.rate-limit-exceeded"
            | "queue.concurrency-limit-exceeded"
            | "queue.quota-exceeded"
            | "delivery.attempt-start"
            | "delivery.attempt-end"
            | "delivery.completed"
            | "delivery.failed"
            | "delivery.delivered"
            | "delivery.rcpt-to-rejected"
            | "delivery.rcpt-to-failed"
            | "delivery.message-rejected"
            | "delivery.connect-error"
            | "delivery.dsn-success"
            | "delivery.dsn-temp-fail"
            | "delivery.dsn-perm-fail"
    )
}
pub async fn ingest(app: &App, source: &str, records: Vec<Record<'_>>, now: i64) -> Result<()> {
    let mut tx = app.0.db.begin().await?;
    let received = records.len() as i64;
    let (mut inserted, mut duplicate, mut expired, mut unattributed, mut ignored) =
        (0i64, 0i64, 0i64, 0i64, 0i64);
    for record in records {
        if !accepted(record.name) {
            ignored += 1;
            continue;
        }
        let Some(queue) = record.queue else {
            unattributed += 1;
            continue;
        }; // Missing context cannot be attributed safely.
        let nanos = i64::try_from(record.nanos).map_err(|_| Error::InvalidTime)?;
        let seconds = nanos / 1_000_000_000;
        if seconds == 0 || seconds > now + 300 {
            return Err(Error::InvalidTime);
        }
        if seconds <= now - app.0.retention_secs {
            expired += 1;
            continue;
        }
        let queue_ref = app.reference(source, "queue", &queue.to_be_bytes());
        let recipient_ref = record
            .recipient
            .filter(|v| !v.is_empty() && !v.chars().any(char::is_control))
            .map(|v| {
                app.reference(
                    source,
                    "recipient",
                    v.trim().to_ascii_lowercase().as_bytes(),
                )
            });
        let attempt_ref = (!record.span.is_empty()).then(|| {
            let mut value = Vec::with_capacity(24);
            value.extend_from_slice(record.trace);
            value.extend_from_slice(record.span);
            app.reference(source, "attempt", &value)
        });
        let identity = serde_json::to_vec(&(
            source,
            &queue_ref,
            &recipient_ref,
            &attempt_ref,
            record.name,
            nanos,
            record.code,
            record.elapsed_ms,
        ))
        .map_err(|_| Error::Unavailable)?;
        let digest = Sha256::digest(identity);
        let result = sqlx::query("INSERT INTO events(source,event_key,queue_ref,recipient_ref,attempt_ref,event,happened_at,observed_at,smtp_code,elapsed_ms) VALUES(?,?,?,?,?,?,?,?,?,?) ON CONFLICT(event_key) DO NOTHING")
            .bind(source).bind(digest.as_slice()).bind(queue_ref).bind(recipient_ref).bind(attempt_ref)
            .bind(record.name).bind(nanos).bind(now).bind(record.code.map(i64::from)).bind(record.elapsed_ms.map(|v| v as i64))
            .execute(&mut *tx).await?;
        if result.rows_affected() == 0 {
            duplicate += 1;
        } else {
            inserted += 1;
        }
    }
    let count: i64 = sqlx::query_scalar("SELECT used FROM capacity WHERE id=1")
        .fetch_one(&mut *tx)
        .await?;
    if count > app.0.max_rows {
        return Err(Error::Capacity);
    }
    let source_count: i64 =
        sqlx::query_scalar("SELECT COALESCE((SELECT used FROM source_capacity WHERE source=?),0)")
            .bind(source)
            .fetch_one(&mut *tx)
            .await?;
    if source_count > app.0.max_rows / app.0.sources.len() as i64 {
        return Err(Error::Capacity);
    }
    sqlx::query(
        "INSERT INTO ingest_stats VALUES(?,1,?,?,?,?,?,?,?) ON CONFLICT(source) DO UPDATE SET
        requests=requests+1,received=received+excluded.received,inserted=inserted+excluded.inserted,
        duplicate=duplicate+excluded.duplicate,expired=expired+excluded.expired,
        unattributed=unattributed+excluded.unattributed,ignored=ignored+excluded.ignored,
        last_received=excluded.last_received",
    )
    .bind(source)
    .bind(received)
    .bind(inserted)
    .bind(duplicate)
    .bind(expired)
    .bind(unattributed)
    .bind(ignored)
    .bind(now)
    .execute(&mut *tx)
    .await?;
    sqlx::query("INSERT INTO ingest_windows VALUES(?,?,?,?) ON CONFLICT(source,minute) DO UPDATE SET received=received+excluded.received,unattributed=unattributed+excluded.unattributed")
        .bind(source).bind(now/60*60).bind(received).bind(unattributed).execute(&mut *tx).await?;
    tx.commit().await?;
    Ok(())
}

pub async fn status(app: &App, source: &str) -> Result<serde_json::Value> {
    let row = sqlx::query("SELECT requests,received,inserted,duplicate,expired,unattributed,ignored,last_received FROM ingest_stats WHERE source=?").bind(source).fetch_optional(&app.0.db).await?;
    let mut counters = serde_json::Map::new();
    for key in [
        "requests",
        "received",
        "inserted",
        "duplicate",
        "expired",
        "unattributed",
        "ignored",
        "last_received",
    ] {
        counters.insert(
            key.into(),
            row.as_ref()
                .map(|row| row.get::<i64, _>(key))
                .unwrap_or(0)
                .into(),
        );
    }
    let count: i64 =
        sqlx::query_scalar("SELECT COALESCE((SELECT used FROM source_capacity WHERE source=?),0)")
            .bind(source)
            .fetch_one(&app.0.db)
            .await?;
    Ok(
        serde_json::json!({"source":source,"retention_days":app.0.retention_secs/86400,"stored_rows_including_pending_expiry":count,"source_row_limit":app.0.max_rows/app.0.sources.len() as i64,"ingestion":counters,"complete_delivery_record":false}),
    )
}
pub async fn prune(db: &SqlitePool, cutoff: i64) -> Result<u64> {
    let result = sqlx::query("DELETE FROM events WHERE id IN(SELECT id FROM events WHERE observed_at<=? ORDER BY observed_at,id LIMIT 4096)").bind(cutoff).execute(db).await?;
    Ok(result.rows_affected())
}
pub async fn query(
    app: &App,
    source: &str,
    input: &Query,
    now: i64,
) -> Result<(Vec<HistoryEvent>, Option<i64>)> {
    let limit = input.limit.unwrap_or(100);
    let after = input.after_id.unwrap_or(0);
    let from = input.from.unwrap_or(now - app.0.retention_secs);
    let until = input.until.unwrap_or(now + 300);
    if !(1..=500).contains(&limit)
        || after < 0
        || from < 0
        || until <= from
        || until - from > app.0.retention_secs + 600
    {
        return Err(Error::InvalidQuery);
    }
    for value in [&input.queue_ref, &input.recipient_ref]
        .into_iter()
        .flatten()
    {
        if value.len() != 64 || !value.bytes().all(|c| c.is_ascii_hexdigit()) {
            return Err(Error::InvalidQuery);
        }
    }
    let mut sql = sqlx::QueryBuilder::<sqlx::Sqlite>::new(
        "SELECT id,source,queue_ref,recipient_ref,attempt_ref,event,happened_at,observed_at,smtp_code,elapsed_ms FROM events WHERE source=",
    );
    sql.push_bind(source)
        .push(" AND id>")
        .push_bind(after)
        .push(" AND observed_at>")
        .push_bind(now - app.0.retention_secs)
        .push(" AND happened_at>=")
        .push_bind(from.saturating_mul(1_000_000_000))
        .push(" AND happened_at<")
        .push_bind(until.saturating_mul(1_000_000_000));
    if let Some(queue) = &input.queue_ref {
        sql.push(" AND queue_ref=").push_bind(queue);
    }
    if let Some(recipient) = &input.recipient_ref {
        sql.push(" AND recipient_ref=").push_bind(recipient);
    }
    sql.push(" ORDER BY id LIMIT ")
        .push_bind(i64::from(limit) + 1);
    let rows = sql.build().fetch_all(&app.0.db).await?;
    let more = rows.len() > limit as usize;
    let mut events = Vec::new();
    for row in rows.into_iter().take(limit as usize) {
        events.push(HistoryEvent {
            id: row.try_get("id")?,
            source: row.try_get("source")?,
            queue_ref: row.try_get("queue_ref")?,
            recipient_ref: row.try_get("recipient_ref")?,
            attempt_ref: row.try_get("attempt_ref")?,
            event: row.try_get("event")?,
            happened_at_unix_nanos: row.try_get("happened_at")?,
            observed_at_unix: row.try_get("observed_at")?,
            smtp_code: row.try_get("smtp_code")?,
            elapsed_ms: row.try_get("elapsed_ms")?,
        });
    }
    let next = more.then(|| events.last().unwrap().id);
    Ok((events, next))
}
