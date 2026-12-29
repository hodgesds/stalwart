/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::{PostgresStore, into_error};
use crate::{
    backend::{
        postgres::{
            PsqlSearchField,
            connect::PgConnect,
            into_pool_error,
            pool::{PgManager, PgObject, PgPool},
            search::{PG_FALLBACK_LANG, PG_LANGS, PG_UNSTEMMED_LANG},
            sql::SqlStatements,
            tls::MakeRustlsConnect,
        },
        sql::{pool::default_pool_max_connections, search::SqlSearchField},
    },
    search::{
        CalendarSearchField, ContactSearchField, EmailSearchField, FileSearchField,
        SearchableField, TracingSearchField,
    },
    *,
};
use ::registry::schema::{enums::PostgreSqlRecyclingMethod, structs};
use ahash::AHashSet;
use compact_str::ToCompactString;
use deadpool_postgres::{Config, Manager, ManagerConfig, PoolConfig, RecyclingMethod, Runtime};
use std::{sync::Arc, time::Duration};
use tokio_postgres::NoTls;

impl PostgresStore {
    pub async fn open(config: structs::PostgreSqlStore) -> Result<Store, String> {
        #[cfg(feature = "enterprise")]
        if std::env::var_os("STALWART_COMMUNITY_SQL_REPLICAS_FILE").is_some() {
            return Err(
                "Community SQL replica configuration cannot be used in an Enterprise build".into(),
            );
        }

        #[cfg(not(feature = "enterprise"))]
        let community_profile =
            crate::community_replica::Profile::for_primary(crate::community_replica::Primary {
                kind: crate::community_replica::Kind::Postgres,
                host: config.host.clone(),
                port: config.port as u16,
                database: config.database.clone(),
                username: config.auth_username.clone(),
            })?;
        #[cfg(not(feature = "enterprise"))]
        if let Some(profile) = &community_profile {
            profile.validate_tls(config.use_tls, config.allow_invalid_certs)?;
        }

        let mut cfg = Config::new();
        cfg.dbname = config.database.into();
        cfg.host = config.host.into();
        cfg.user = config.auth_username;
        cfg.password = config.auth_secret.secret().await?.map(|v| v.into_owned());
        cfg.port = (config.port as u16).into();
        cfg.connect_timeout = config.connect_timeout.map(|t| t.into_inner());
        cfg.options = config.options;
        cfg.manager = Some(ManagerConfig {
            recycling_method: match config.pool_recycling_method {
                PostgreSqlRecyclingMethod::Fast => RecyclingMethod::Fast,
                PostgreSqlRecyclingMethod::Verified => RecyclingMethod::Verified,
                PostgreSqlRecyclingMethod::Clean => RecyclingMethod::Clean,
            },
        });
        let response_timeout = config.response_timeout.map(|t| t.into_inner());
        let mut pool = PoolConfig::new(
            config
                .pool_max_connections
                .map_or_else(default_pool_max_connections, |max| max as usize),
        );
        pool.timeouts.wait = response_timeout;
        cfg.pool = pool.into();

        let tls = if config.use_tls {
            Some(
                {
                    let material = config.tls_settings.material().await?;
                    #[cfg(not(feature = "enterprise"))]
                    if community_profile.is_some()
                        && matches!(
                            &material.trust,
                            utils::tls::TlsServerTrust::Custom {
                                verify_hostname: false,
                                ..
                            }
                        )
                    {
                        return Err(
                            "Community SQL replicas require TLS hostname verification".into()
                        );
                    }
                    material.client_config(config.allow_invalid_certs)
                }
                .map(MakeRustlsConnect::new)?,
            )
        } else {
            None
        };
        let primary_pool = create_pool(&cfg, tls.clone(), response_timeout)?;
        let ts_configs = discover_ts_configs(&primary_pool).await;
        let sql = Arc::new(SqlStatements::new());

        // SPDX-SnippetBegin
        // SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
        // SPDX-License-Identifier: LicenseRef-SEL
        #[cfg(feature = "enterprise")]
        let mut replicas = vec![];
        #[cfg(feature = "enterprise")]
        for replica in config.read_replicas {
            let mut cfg = cfg.clone();
            cfg.dbname = replica.database.into();
            cfg.host = replica.host.into();
            cfg.user = replica.auth_username;
            cfg.password = replica.auth_secret.secret().await?.map(|v| v.into_owned());
            cfg.port = (replica.port as u16).into();
            cfg.options = replica.options;
            replicas.push(Store::PostgreSQL(Arc::new(PostgresStore {
                conn_pool: create_pool(&cfg, tls.clone(), response_timeout)?,
                ts_configs: ts_configs.clone(),
                sql: sql.clone(),
            })));
        }
        // SPDX-SnippetEnd

        #[cfg(not(feature = "enterprise"))]
        let community_reads = community_profile
            .map(|profile| {
                profile.build(|endpoint, timeout| {
                    let mut reader = Config::new();
                    reader.host = Some(endpoint.host.clone());
                    reader.port = Some(endpoint.port);
                    reader.dbname = Some(endpoint.database.clone());
                    reader.user = Some(endpoint.username.clone());
                    reader.password = Some(endpoint.password()?);
                    reader.connect_timeout = Some(timeout);
                    reader.options = Some(format!(
                        "{} -c default_transaction_read_only=on -c statement_timeout={}",
                        cfg.options.as_deref().unwrap_or(""),
                        timeout.as_millis()
                    ));
                    reader.manager = cfg.manager.clone();
                    let mut capacity = PoolConfig::new(2);
                    capacity.timeouts.wait = Some(timeout);
                    reader.pool = Some(capacity);
                    create_pool(&reader, tls.clone(), Some(timeout)).map_err(|_| {
                        "Community PostgreSQL replica pool could not be created".to_owned()
                    })
                })
            })
            .transpose()?;

        let primary = Store::PostgreSQL(Arc::new(PostgresStore {
            #[cfg(not(feature = "enterprise"))]
            community_reads,
            conn_pool: primary_pool,
            ts_configs,
            sql,
        }));

        // SPDX-SnippetBegin
        // SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
        // SPDX-License-Identifier: LicenseRef-SEL
        #[cfg(feature = "enterprise")]
        if !replicas.is_empty() {
            return backend::composite::read_replica::SQLReadReplica::open(primary, replicas);
        }
        // SPDX-SnippetEnd

        Ok(primary)
    }

    pub(crate) async fn create_storage_tables(&self) -> trc::Result<()> {
        let conn = self.conn_pool.get().await.map_err(into_pool_error)?;

        for subspace in Subspace::ALL
            .iter()
            .copied()
            .filter(|subspace| !subspace.is_internal_fts())
        {
            let table = subspace.name();
            let (columns, storage) = match subspace.shape() {
                Shape::Value => (
                    "k BYTEA PRIMARY KEY, v BYTEA NOT NULL",
                    " WITH (fillfactor = 85)",
                ),
                Shape::Presence => ("k BYTEA PRIMARY KEY", ""),
                Shape::Counter => (
                    "k BYTEA PRIMARY KEY, v BIGINT NOT NULL DEFAULT 0",
                    " WITH (fillfactor = 60)",
                ),
            };

            conn.execute(
                &format!("CREATE TABLE IF NOT EXISTS {table} ({columns}){storage}"),
                &[],
            )
            .await
            .map_err(into_error)?;
        }

        Ok(())
    }

    pub(crate) async fn create_search_tables(&self) -> trc::Result<()> {
        let conn = self.conn_pool.get().await.map_err(into_pool_error)?;

        create_search_tables::<EmailSearchField>(&conn).await?;
        create_search_tables::<CalendarSearchField>(&conn).await?;
        create_search_tables::<ContactSearchField>(&conn).await?;
        create_search_tables::<FileSearchField>(&conn).await?;
        create_search_tables::<TracingSearchField>(&conn).await?;

        Ok(())
    }
}

async fn create_search_tables<T: SearchableField + PsqlSearchField + 'static>(
    conn: &PgObject,
) -> trc::Result<()> {
    let table_name = T::index().sql_table();
    let mut query = format!("CREATE TABLE IF NOT EXISTS {} (", table_name);

    // Add primary key columns
    let pkeys = T::primary_keys();
    for pkey in pkeys {
        query.push_str(&format!("{} {}, ", pkey.column(), pkey.column_type()));
    }

    // Add other columns
    for field in T::all_fields() {
        query.push_str(&format!("{} {}, ", field.column(), field.column_type()));
    }

    // Add primary key constraint
    query.push_str("PRIMARY KEY (");
    for (i, pkey) in pkeys.iter().enumerate() {
        if i > 0 {
            query.push_str(", ");
        }
        query.push_str(pkey.column());
    }
    query.push_str("))");

    conn.execute(&query, &[]).await.map_err(into_error)?;

    let existing = conn
        .query(
            "SELECT indexname FROM pg_indexes WHERE schemaname = current_schema() AND tablename = $1",
            &[&table_name],
        )
        .await
        .map_err(into_error)?;
    let is_missing = |name: &str| {
        !existing.iter().any(|row| {
            row.try_get::<_, &str>(0)
                .is_ok_and(|indexname| indexname == name)
        })
    };

    for field in T::all_fields() {
        let column_name = field.column();
        if field.is_text() || field.is_json() {
            let index_name = format!("gin_{table_name}_{column_name}");
            if is_missing(&index_name) {
                conn.execute(
                    &format!(
                        "CREATE INDEX IF NOT EXISTS {index_name} ON {table_name} USING GIN({column_name})"
                    ),
                    &[],
                )
                .await
                .map_err(into_error)?;
            }
        }

        if field.is_indexed() {
            let index_name = format!("idx_{table_name}_{column_name}");
            if is_missing(&index_name) {
                conn.execute(
                    &format!(
                        "CREATE INDEX IF NOT EXISTS {index_name} ON {table_name}({column_name})"
                    ),
                    &[],
                )
                .await
                .map_err(into_error)?;
            }
        }
    }

    Ok(())
}

// Configuring TLS must never silently permit a non-TLS database session.
fn connection_config(cfg: &Config, tls_enabled: bool) -> Result<tokio_postgres::Config, String> {
    let mut config = cfg
        .get_pg_config()
        .map_err(|_| "Failed to build PostgreSQL connection policy".to_owned())?;
    if tls_enabled {
        config.ssl_mode(tokio_postgres::config::SslMode::Require);
    }
    Ok(config)
}

fn create_pool(
    cfg: &Config,
    tls: Option<MakeRustlsConnect>,
    response_timeout: Option<Duration>,
) -> Result<PgPool, String> {
    let pg_config = connection_config(cfg, tls.is_some())?;
    let connect = PgConnect {
        config: pg_config.clone(),
        tls,
        connect_timeout: cfg.connect_timeout,
        response_timeout,
        unresponsive: Default::default(),
    };
    let manager = Manager::from_config(pg_config, NoTls, cfg.get_manager_config());
    PgPool::builder(PgManager::new(manager, connect))
        .config(cfg.get_pool_config())
        .runtime(Runtime::Tokio1)
        .build()
        .map_err(|e| format!("Failed to create connection pool: {e}"))
}

async fn discover_ts_configs(pool: &PgPool) -> AHashSet<&'static str> {
    let mut ts_configs = AHashSet::from_iter([PG_FALLBACK_LANG, PG_UNSTEMMED_LANG]);

    match probe_ts_configs(pool).await {
        Ok(available) => {
            for name in available {
                if let Some(config) = PG_LANGS.iter().copied().find(|config| *config == name) {
                    ts_configs.insert(config);
                }
            }
        }
        Err(err) => {
            trc::event!(
                Store(trc::StoreEvent::PostgresqlError),
                Details = "Failed to query pg_ts_config, assuming english only",
                Reason = err.to_compact_string(),
            );
        }
    }

    ts_configs
}

async fn probe_ts_configs(pool: &PgPool) -> trc::Result<Vec<String>> {
    let conn = pool.get().await.map_err(into_pool_error)?;

    conn.query("SELECT cfgname::text FROM pg_ts_config", &[])
        .await
        .map_err(into_error)?
        .into_iter()
        .map(|row| row.try_get::<_, String>(0).map_err(into_error))
        .collect()
}

#[cfg(test)]
mod community_transport_tests {
    use super::*;
    #[test]
    fn configured_tls_requires_encrypted_postgres_sessions() {
        let mut config = Config::new();
        config.host = Some("127.0.0.1".into());
        config.dbname = Some("synthetic".into());
        config.user = Some("synthetic".into());
        assert_eq!(
            connection_config(&config, true).unwrap().get_ssl_mode(),
            tokio_postgres::config::SslMode::Require
        );
        config.ssl_mode = Some(deadpool_postgres::SslMode::Disable);
        assert_eq!(
            connection_config(&config, true).unwrap().get_ssl_mode(),
            tokio_postgres::config::SslMode::Require
        );
        assert_eq!(
            connection_config(&config, false).unwrap().get_ssl_mode(),
            tokio_postgres::config::SslMode::Disable
        );
    }
}
