// SPDX-License-Identifier: AGPL-3.0-only
use crate::{Bridge, Config, Error, Result, digest, recipient};
use serde::Serialize;
use sqlx::{
    Row, Sqlite, SqlitePool, Transaction,
    sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions},
};
use stalwart_community_mail_history::otlp::Record;
use stalwart_community_operations::fsutil;
use std::{
    fs::File,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    time::Duration,
};

pub(crate) async fn open(c: &Config, key: &[u8]) -> Result<(SqlitePool, File, File)> {
    fsutil::private_dir(&c.state_dir)?;
    let lock = fsutil::lock(&c.state_dir)?;
    let probe = SqlitePoolOptions::new()
        .max_connections(1)
        .connect("sqlite::memory:")
        .await?;
    let version: String = sqlx::query_scalar("SELECT sqlite_version()")
        .fetch_one(&probe)
        .await?;
    probe.close().await;
    let parts: Vec<u32> = version
        .split('.')
        .map(str::parse)
        .collect::<std::result::Result<_, _>>()
        .map_err(|_| Error::Invalid)?;
    if parts.len() != 3 || parts.as_slice() < [3, 54, 0].as_slice() {
        return Err(Error::Invalid);
    }
    let path = c.state_dir.join("feedback.sqlite");
    let exists = match std::fs::symlink_metadata(&path) {
        Ok(_) => true,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
        Err(_) => return Err(Error::Unavailable),
    };
    if !exists && !c.initialize {
        return Err(Error::Conflict);
    }
    if !exists {
        if std::fs::read_dir(&c.state_dir)
            .map_err(|_| Error::Unavailable)?
            .any(|entry| {
                entry.is_err() || entry.is_ok_and(|entry| entry.file_name() != "operations.lock")
            })
        {
            return Err(Error::Conflict);
        }
        let file = fsutil::create_file(&path)?;
        file.sync_all().map_err(|_| Error::Unavailable)?;
        fsutil::sync_dir(&c.state_dir)?;
    }
    let database = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(&path)
        .map_err(|_| Error::Invalid)?;
    let uid = unsafe { libc::geteuid() };
    let m = database.metadata().map_err(|_| Error::Unavailable)?;
    if !m.is_file()
        || m.uid() != uid
        || m.mode() & 0o077 != 0
        || m.nlink() != 1
        || m.len() > u64::from(c.max_database_mib) * 1048576
    {
        return Err(Error::Invalid);
    }
    for suffix in ["-wal", "-shm"] {
        let side = c.state_dir.join(format!("feedback.sqlite{suffix}"));
        match std::fs::symlink_metadata(side) {
            Ok(m) if m.is_file() && m.uid() == uid && m.mode() & 0o077 == 0 && m.nlink() == 1 => (),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
            _ => return Err(Error::Invalid),
        }
    }
    let pool = SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(
            SqliteConnectOptions::new()
                .filename(&path)
                .journal_mode(SqliteJournalMode::Wal)
                .foreign_keys(true)
                .busy_timeout(Duration::from_secs(2))
                .pragma("synchronous", "FULL")
                .pragma("temp_store", "MEMORY")
                .pragma("cache_size", "-2048")
                .pragma("wal_autocheckpoint", "256")
                .pragma("journal_size_limit", "4194304"),
        )
        .await?;
    let page: i64 = sqlx::query_scalar("PRAGMA page_size")
        .fetch_one(&pool)
        .await?;
    sqlx::query(&format!(
        "PRAGMA max_page_count={}",
        u64::from(c.max_database_mib) * 1048576 / page as u64
    ))
    .execute(&pool)
    .await?;
    let mut tx = pool.begin_with("BEGIN IMMEDIATE").await?;
    let version: i64 = sqlx::query_scalar("PRAGMA user_version")
        .fetch_one(&mut *tx)
        .await?;
    if version > 1 || (version == 0 && !c.initialize) {
        return Err(Error::Conflict);
    }
    sqlx::raw_sql("CREATE TABLE IF NOT EXISTS metadata(fingerprint TEXT NOT NULL CHECK(length(fingerprint)=64));
 CREATE TABLE IF NOT EXISTS mappings(queue TEXT PRIMARY KEY,message_id TEXT NOT NULL,identity TEXT NOT NULL CHECK(length(identity)=64),recipient TEXT NOT NULL CHECK(length(recipient)=64),expires_at INTEGER NOT NULL);
 CREATE INDEX IF NOT EXISTS mapping_expiry ON mappings(expires_at);
 CREATE TABLE IF NOT EXISTS observations(id TEXT PRIMARY KEY,payload TEXT NOT NULL,payload_hash TEXT NOT NULL CHECK(length(payload_hash)=64),status TEXT NOT NULL CHECK(status IN ('pending','done','attention')),attempts INTEGER NOT NULL DEFAULT 0 CHECK(attempts>=0),next_attempt_at INTEGER NOT NULL,created_at INTEGER NOT NULL,expires_at INTEGER NOT NULL);
 CREATE INDEX IF NOT EXISTS observations_work ON observations(status,next_attempt_at,created_at,id);
 CREATE INDEX IF NOT EXISTS observations_expiry ON observations(expires_at);
 CREATE TABLE IF NOT EXISTS orphans(id TEXT PRIMARY KEY,queue TEXT NOT NULL,recipient TEXT NOT NULL CHECK(length(recipient)=64),outcome TEXT NOT NULL,observed_at TEXT NOT NULL,expires_at INTEGER NOT NULL);
 CREATE INDEX IF NOT EXISTS orphans_queue ON orphans(queue);
 CREATE INDEX IF NOT EXISTS orphans_expiry ON orphans(expires_at);
 PRAGMA user_version=1;").execute(&mut *tx).await?;
    let fingerprint = digest(
        serde_json::json!([
            "delivery-feedback-ledger/v1",
            c.source_id,
            c.api_origin,
            c.bindings,
            digest(key)
        ])
        .to_string(),
    );
    let saved: Option<String> = sqlx::query_scalar("SELECT fingerprint FROM metadata")
        .fetch_optional(&mut *tx)
        .await?;
    if let Some(saved) = saved {
        if saved != fingerprint {
            return Err(Error::Conflict);
        }
    } else {
        sqlx::query("INSERT INTO metadata(fingerprint) VALUES(?)")
            .bind(fingerprint)
            .execute(&mut *tx)
            .await?;
    }
    tx.commit().await?;
    if !fsutil::same_regular(
        &database.metadata().map_err(|_| Error::Unavailable)?,
        &std::fs::symlink_metadata(path).map_err(|_| Error::Unavailable)?,
    ) {
        return Err(Error::Conflict);
    }
    // SQLite FULL fsyncs its WAL; preserve the database and state-directory entries too.
    database.sync_all().map_err(|_| Error::Unavailable)?;
    fsutil::sync_dir(&c.state_dir)?;
    Ok((pool, lock, database))
}
#[derive(Default, Serialize)]
pub(crate) struct Ingested {
    pub accepted: bool,
    pub mapped: u32,
    pub observations: u32,
    pub buffered: u32,
    pub ignored: u32,
}
struct Counts {
    mappings: i64,
    observations: i64,
    orphans: i64,
}
async fn counts(tx: &mut Transaction<'_, Sqlite>) -> Result<Counts> {
    Ok(Counts {
        mappings: sqlx::query_scalar("SELECT COUNT(*) FROM mappings")
            .fetch_one(&mut **tx)
            .await?,
        observations: sqlx::query_scalar("SELECT COUNT(*) FROM observations")
            .fetch_one(&mut **tx)
            .await?,
        orphans: sqlx::query_scalar("SELECT COUNT(*) FROM orphans")
            .fetch_one(&mut **tx)
            .await?,
    })
}
#[derive(Serialize)]
struct Observation<'a> {
    version: u8,
    event_id: &'a str,
    message_id: &'a str,
    sender_identity: &'a str,
    outcome: &'a str,
    observed_at: &'a str,
}
struct Candidate<'a> {
    id: &'a str,
    message: &'a str,
    identity: &'a str,
    outcome: &'a str,
    observed: &'a str,
    time: i64,
}
async fn observation(
    tx: &mut Transaction<'_, Sqlite>,
    b: &Bridge,
    c: &mut Counts,
    input: Candidate<'_>,
) -> Result<bool> {
    let Candidate {
        id,
        message,
        identity,
        outcome,
        observed,
        time,
    } = input;
    let body = serde_json::to_string(&Observation {
        version: 1,
        event_id: id,
        message_id: message,
        sender_identity: identity,
        outcome,
        observed_at: observed,
    })
    .map_err(|_| Error::Invalid)?;
    let hash = digest(&body);
    let previous: Option<String> =
        sqlx::query_scalar("SELECT payload_hash FROM observations WHERE id=?")
            .bind(id)
            .fetch_optional(&mut **tx)
            .await?;
    if let Some(previous) = previous {
        return if previous == hash {
            Ok(false)
        } else {
            Err(Error::Conflict)
        };
    }
    if c.observations >= i64::from(b.config.max_observations) {
        return Err(Error::Capacity);
    }
    sqlx::query("INSERT INTO observations(id,payload,payload_hash,status,next_attempt_at,created_at,expires_at) VALUES(?,?,?,'pending',?,?,?)").bind(id).bind(body).bind(hash).bind(time).bind(time).bind(time+i64::from(b.config.retention_hours)*3600).execute(&mut **tx).await?;
    c.observations += 1;
    Ok(true)
}
async fn cleanup(tx: &mut Transaction<'_, Sqlite>, config: &Config, time: i64) -> Result<()> {
    sqlx::query("DELETE FROM mappings WHERE expires_at<=?")
        .bind(time)
        .execute(&mut **tx)
        .await?;
    sqlx::query("DELETE FROM orphans WHERE expires_at<=?")
        .bind(time)
        .execute(&mut **tx)
        .await?;
    sqlx::query(
        "UPDATE observations SET status='attention' WHERE status='pending' AND expires_at<=?",
    )
    .bind(time)
    .execute(&mut **tx)
    .await?;
    sqlx::query("DELETE FROM observations WHERE expires_at<=? AND status IN ('done','attention')")
        .bind(time - i64::from(config.retention_hours) * 3600)
        .execute(&mut **tx)
        .await?;
    Ok(())
}
pub(crate) async fn maintain(db: &SqlitePool, config: &Config, time: i64) -> Result<()> {
    let mut tx = db.begin_with("BEGIN IMMEDIATE").await?;
    cleanup(&mut tx, config, time).await?;
    tx.commit().await?;
    Ok(())
}
pub(crate) async fn ingest(b: &Bridge, records: Vec<Record<'_>>, time: i64) -> Result<Ingested> {
    let mut tx = b.db.begin_with("BEGIN IMMEDIATE").await?;
    cleanup(&mut tx, &b.config, time).await?;
    let mut count = counts(&mut tx).await?;
    let mut result = Ingested {
        accepted: true,
        ..Default::default()
    };
    // Resolve all authenticated mappings before outcomes, regardless of batch order.
    for record in &records {
        if record.name != "queue.authenticated-message-queued" {
            continue;
        }
        let (Some(queue), Some(id), Some(identity), Some(account), Some(from), Some(to)) = (
            record.queue,
            record.message_id,
            record.sender_identity,
            record.submission_account,
            record.envelope_from,
            record.attribution_recipients.as_ref(),
        ) else {
            result.ignored += 1;
            continue;
        };
        let seconds = i64::try_from(record.nanos / 1_000_000_000).map_err(|_| Error::Invalid)?;
        if seconds > time + 60 {
            return Err(Error::Invalid);
        }
        if seconds < time - i64::from(b.config.retention_hours) * 3600
            || to.len() != 1
            || !crate::config::generated_id(id, from)
            || !b.config.bindings.iter().any(|v| {
                v.account_id == account && v.envelope_from == from && v.sender_identity == identity
            })
        {
            result.ignored += 1;
            continue;
        }
        let queue = queue.to_string();
        let recipient = recipient(&b.key, to[0])?;
        let prior: Option<(String, String, String)> =
            sqlx::query_as("SELECT message_id,identity,recipient FROM mappings WHERE queue=?")
                .bind(&queue)
                .fetch_optional(&mut *tx)
                .await?;
        if let Some(prior) = prior {
            if prior != (id.into(), identity.into(), recipient.clone()) {
                return Err(Error::Conflict);
            }
        } else {
            if count.mappings >= i64::from(b.config.max_mappings) {
                return Err(Error::Capacity);
            }
            sqlx::query("INSERT INTO mappings(queue,message_id,identity,recipient,expires_at) VALUES(?,?,?,?,?)").bind(&queue).bind(id).bind(identity).bind(&recipient).bind(time+i64::from(b.config.retention_hours)*3600).execute(&mut *tx).await?;
            count.mappings += 1;
            result.mapped += 1;
        }
        let orphans: Vec<(String, String, String, String)> = sqlx::query_as(
            "SELECT id,recipient,outcome,observed_at FROM orphans WHERE queue=? ORDER BY id",
        )
        .bind(&queue)
        .fetch_all(&mut *tx)
        .await?;
        for (event, target, outcome, observed) in orphans {
            if target == recipient
                && observation(
                    &mut tx,
                    b,
                    &mut count,
                    Candidate {
                        id: &event,
                        message: id,
                        identity,
                        outcome: &outcome,
                        observed: &observed,
                        time,
                    },
                )
                .await?
            {
                result.observations += 1;
            }
            sqlx::query("DELETE FROM orphans WHERE id=?")
                .bind(event)
                .execute(&mut *tx)
                .await?;
            count.orphans -= 1;
        }
    }
    for record in &records {
        let Some(outcome) = classify(record) else {
            continue;
        };
        let (Some(queue), Some(to)) = (record.queue, record.recipient) else {
            result.ignored += 1;
            continue;
        };
        let seconds = i64::try_from(record.nanos / 1_000_000_000).map_err(|_| Error::Invalid)?;
        if seconds > time + 60 {
            return Err(Error::Invalid);
        }
        if seconds < time - i64::from(b.config.retention_hours) * 3600 {
            result.ignored += 1;
            continue;
        }
        let queue = queue.to_string();
        let target = recipient(&b.key, to)?;
        let id = digest(
            serde_json::json!([
                "delivery-feedback-event/v1",
                b.config.source_id,
                queue,
                target,
                record.name,
                record.nanos,
                record.code
            ])
            .to_string(),
        );
        let observed = time::OffsetDateTime::from_unix_timestamp_nanos(i128::from(record.nanos))
            .map_err(|_| Error::Invalid)?
            .format(&time::format_description::well_known::Rfc3339)
            .map_err(|_| Error::Invalid)?;
        let mapped: Option<(String, String, String)> =
            sqlx::query_as("SELECT message_id,identity,recipient FROM mappings WHERE queue=?")
                .bind(&queue)
                .fetch_optional(&mut *tx)
                .await?;
        if let Some((message, identity, recipient)) = mapped {
            if recipient != target {
                result.ignored += 1;
                continue;
            }
            if observation(
                &mut tx,
                b,
                &mut count,
                Candidate {
                    id: &id,
                    message: &message,
                    identity: &identity,
                    outcome,
                    observed: &observed,
                    time,
                },
            )
            .await?
            {
                result.observations += 1;
            }
        } else {
            let previous: Option<(String, String, String, String)> = sqlx::query_as(
                "SELECT queue,recipient,outcome,observed_at FROM orphans WHERE id=?",
            )
            .bind(&id)
            .fetch_optional(&mut *tx)
            .await?;
            if let Some(previous) = previous {
                if previous
                    != (
                        queue.clone(),
                        target.clone(),
                        outcome.into(),
                        observed.clone(),
                    )
                {
                    return Err(Error::Conflict);
                }
            } else {
                if count.orphans >= i64::from(b.config.max_orphans) {
                    return Err(Error::Capacity);
                }
                sqlx::query("INSERT INTO orphans(id,queue,recipient,outcome,observed_at,expires_at) VALUES(?,?,?,?,?,?)").bind(id).bind(queue).bind(target).bind(outcome).bind(observed).bind(time+i64::from(b.config.orphan_seconds)).execute(&mut *tx).await?;
                count.orphans += 1;
                result.buffered += 1;
            }
        }
    }
    tx.commit().await?;
    Ok(result)
}
fn classify(r: &Record<'_>) -> Option<&'static str> {
    match (r.name, r.code) {
        ("delivery.delivered", Some(200..=299)) => Some("accepted_by_remote"),
        (
            "delivery.rcpt-to-rejected" | "delivery.rcpt-to-failed" | "delivery.message-rejected",
            Some(500..=599),
        ) => Some("hard_bounce"),
        (
            "delivery.rcpt-to-rejected" | "delivery.rcpt-to-failed" | "delivery.message-rejected",
            Some(400..=499),
        ) => Some("temporary_failure"),
        _ => None,
    }
}
pub(crate) async fn status(db: &SqlitePool) -> Result<serde_json::Value> {
    let mut counts = serde_json::Map::new();
    for table in ["mappings", "orphans"] {
        let n: i64 = sqlx::query_scalar(&format!("SELECT COUNT(*) FROM {table}"))
            .fetch_one(db)
            .await?;
        counts.insert(table.into(), n.into());
    }
    let rows = sqlx::query("SELECT status,COUNT(*) AS count FROM observations GROUP BY status")
        .fetch_all(db)
        .await?;
    for row in rows {
        counts.insert(
            format!("observations_{}", row.get::<String, _>("status")),
            row.get::<i64, _>("count").into(),
        );
    }
    Ok(counts.into())
}
