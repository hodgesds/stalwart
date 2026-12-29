// SPDX-License-Identifier: AGPL-3.0-only
use crate::{Error, Result};
use sqlx::{
    Row, SqlitePool,
    sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions},
};
use std::{fs::File, path::Path, time::Duration};

pub async fn open(path: &Path) -> anyhow::Result<(SqlitePool, File)> {
    // Inspect only an in-memory database until the linked SQLite runtime is
    // supported. Do not create/open the configured journal or its WAL first.
    let probe = SqlitePoolOptions::new()
        .max_connections(1)
        .connect("sqlite::memory:")
        .await?;
    let supported = require_supported_sqlite(&probe).await;
    probe.close().await;
    supported?;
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
    let db = SqlitePoolOptions::new()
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
        db.close().await;
        return Err(error);
    }
    let lock = anchor.lock_clone()?;
    initialize(&db).await?;
    let page_size: i64 = sqlx::query_scalar("PRAGMA page_size")
        .fetch_one(&db)
        .await?;
    sqlx::query(&format!(
        "PRAGMA max_page_count={}",
        256 * 1024 * 1024 / page_size
    ))
    .execute(&db)
    .await?;
    Ok((db, lock))
}
async fn require_supported_sqlite(db: &SqlitePool) -> anyhow::Result<()> {
    let version: String = sqlx::query_scalar("SELECT sqlite_version()")
        .fetch_one(db)
        .await?;
    let parts: Vec<u32> = version
        .split('.')
        .map(str::parse)
        .collect::<std::result::Result<_, _>>()?;
    anyhow::ensure!(
        parts.as_slice() >= [3, 54, 0].as_slice(),
        "system SQLite 3.54.0 or newer is required"
    );
    Ok(())
}
pub async fn initialize(db: &SqlitePool) -> anyhow::Result<()> {
    // Defense in depth for callers with an already supplied pool.
    require_supported_sqlite(db).await?;
    let schema: i64 = sqlx::query_scalar("PRAGMA user_version")
        .fetch_one(db)
        .await?;
    anyhow::ensure!(schema <= 2, "provisioning database schema is too new");
    let mut tx = db.begin().await?;
    if schema == 0 {
        sqlx::raw_sql("CREATE TABLE bindings(tenant TEXT PRIMARY KEY, endpoint TEXT NOT NULL, account_id TEXT NOT NULL, domain_id TEXT NOT NULL, email_domain TEXT NOT NULL);
        CREATE TABLE users(tenant TEXT NOT NULL REFERENCES bindings(tenant), id TEXT NOT NULL, external_id TEXT NOT NULL, user_name TEXT NOT NULL, desired TEXT NOT NULL, remote_id TEXT, phase TEXT NOT NULL CHECK(phase IN ('pending','ready','deleting','deleted')), revision INTEGER NOT NULL CHECK(revision>=1), last_attempt INTEGER NOT NULL DEFAULT 0, PRIMARY KEY(tenant,id), UNIQUE(tenant,external_id), UNIQUE(tenant,user_name), UNIQUE(tenant,remote_id));
        CREATE INDEX users_tenant_phase_id ON users(tenant,phase,id);
        CREATE TABLE operations(id INTEGER PRIMARY KEY AUTOINCREMENT,tenant TEXT NOT NULL, user_id TEXT NOT NULL, revision INTEGER NOT NULL, action TEXT NOT NULL, phase TEXT NOT NULL CHECK(phase IN ('staged','completed')), FOREIGN KEY(tenant,user_id) REFERENCES users(tenant,id));
        CREATE INDEX operations_user_id ON operations(tenant,user_id,id);
        PRAGMA user_version=1;").execute(&mut *tx).await?;
    }
    if schema <= 1 {
        sqlx::raw_sql(
            "ALTER TABLE users ADD COLUMN quota_policy TEXT NOT NULL DEFAULT '{}';
        CREATE INDEX users_tenant_quota_phase ON users(tenant,phase,quota_policy,last_attempt,id);
        PRAGMA user_version=2;",
        )
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await?;
    Ok(())
}

#[derive(Clone)]
pub struct Record {
    pub id: String,
    pub desired: crate::UserInput,
    pub remote_id: Option<String>,
    pub phase: String,
    pub revision: i64,
    pub quota_policy: String,
}
pub(crate) fn parse(row: sqlx::sqlite::SqliteRow) -> Result<Record> {
    Ok(Record {
        id: row.try_get("id")?,
        desired: serde_json::from_str(row.try_get("desired")?).map_err(|_| Error::storage())?,
        remote_id: row.try_get("remote_id")?,
        phase: row.try_get("phase")?,
        revision: row.try_get("revision")?,
        quota_policy: row.try_get("quota_policy")?,
    })
}
pub async fn find(db: &SqlitePool, tenant: &str, id: &str) -> Result<Record> {
    parse(
        sqlx::query("SELECT * FROM users WHERE tenant=? AND id=?")
            .bind(tenant)
            .bind(id)
            .fetch_optional(db)
            .await?
            .ok_or_else(Error::not_found)?,
    )
}
pub async fn external(db: &SqlitePool, tenant: &str, external: &str) -> Result<Option<Record>> {
    sqlx::query("SELECT * FROM users WHERE tenant=? AND external_id=?")
        .bind(tenant)
        .bind(external)
        .fetch_optional(db)
        .await?
        .map(parse)
        .transpose()
}
pub async fn complete(
    db: &SqlitePool,
    tenant: &str,
    record: &Record,
    remote: &str,
    quota_policy: &str,
) -> Result<()> {
    let phase = if record.phase == "deleting" {
        "deleted"
    } else {
        "ready"
    };
    let mut tx = db.begin().await?;
    sqlx::query("UPDATE users SET remote_id=?,phase=?,quota_policy=? WHERE tenant=? AND id=? AND revision=?")
        .bind(remote)
        .bind(phase)
        .bind(quota_policy)
        .bind(tenant)
        .bind(&record.id)
        .bind(record.revision)
        .execute(&mut *tx)
        .await?;
    sqlx::query(
        "UPDATE operations SET phase='completed' WHERE tenant=? AND user_id=? AND revision=?",
    )
    .bind(tenant)
    .bind(&record.id)
    .bind(record.revision)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(())
}
