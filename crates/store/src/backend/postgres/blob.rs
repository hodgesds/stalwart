/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::{PostgresStore, into_error};
use crate::backend::postgres::into_pool_error;
use std::ops::Range;

impl PostgresStore {
    pub(crate) async fn get_blob(
        &self,
        key: &[u8],
        range: Range<usize>,
    ) -> trc::Result<Option<Vec<u8>>> {
        #[cfg(not(feature = "enterprise"))]
        if let Some(replicas) = &self.community_reads {
            let identity: trc::Result<Option<(Vec<u8>, usize)>> = async {
                let conn = self.conn_pool.get().await.map_err(into_pool_error)?;
                let row = conn
                    .query_opt(
                        "SELECT pg_catalog.sha256(v), octet_length(v) FROM t WHERE k=$1",
                        &[&key],
                    )
                    .await
                    .map_err(into_error)?;
                row.map(|row| {
                    Ok((
                        row.try_get::<_, Vec<u8>>(0).map_err(into_error)?,
                        row.try_get::<_, i32>(1).map_err(into_error)? as usize,
                    ))
                })
                .transpose()
            }
            .await;
            match identity {
                Ok(None) => return Ok(None),
                Ok(Some((digest, length))) if length <= replicas.max_blob_bytes => {
                    if let Some((index, pool)) = replicas.select() {
                        let read = async {
                            let conn = pool.get().await.map_err(into_pool_error)?;
                            conn.query_opt(
                                "SELECT v FROM t WHERE k=$1 AND octet_length(v)<=$2",
                                &[&key, &(replicas.max_blob_bytes as i32)],
                            )
                            .await
                            .map_err(into_error)?
                            .map(|row| row.try_get::<_, Vec<u8>>(0).map_err(into_error))
                            .transpose()
                        };
                        if let Ok(Ok(Some(bytes))) =
                            tokio::time::timeout(replicas.timeout, read).await
                            && crate::community_replica::matches_primary(&bytes, &digest, length)
                        {
                            replicas.hit();
                            return Ok(Some(slice_blob(bytes, range)));
                        }
                        replicas.failed(index);
                    }
                }
                _ => (),
            }
            replicas.fallback();
        }
        self.get_blob_primary(key, range).await
    }

    async fn get_blob_primary(
        &self,
        key: &[u8],
        range: Range<usize>,
    ) -> trc::Result<Option<Vec<u8>>> {
        let conn = self.conn_pool.get().await.map_err(into_pool_error)?;
        let s = conn
            .prepare_cached("SELECT v FROM t WHERE k = $1")
            .await
            .map_err(into_error)?;
        #[cfg(stalwart_tests)]
        super::probe::record(super::probe::Statement::Read);
        conn.query_opt(&s, &[&key])
            .await
            .and_then(|row| {
                if let Some(row) = row {
                    Ok(Some(if range.start == 0 && range.end == usize::MAX {
                        row.try_get::<_, Vec<u8>>(0)?
                    } else {
                        let bytes = row.try_get::<_, &[u8]>(0)?;
                        bytes
                            .get(range.start..std::cmp::min(bytes.len(), range.end))
                            .unwrap_or_default()
                            .to_vec()
                    }))
                } else {
                    Ok(None)
                }
            })
            .map_err(into_error)
    }

    pub(crate) async fn put_blob(&self, key: &[u8], data: &[u8]) -> trc::Result<()> {
        let conn = self.conn_pool.get().await.map_err(into_pool_error)?;
        let s = conn
            .prepare_cached(
                "INSERT INTO t (k, v) VALUES ($1, $2) ON CONFLICT (k) DO UPDATE SET v = EXCLUDED.v",
            )
            .await
            .map_err(into_error)?;
        #[cfg(stalwart_tests)]
        super::probe::record(super::probe::Statement::AutocommitWrite);
        conn.execute(&s, &[&key, &data])
            .await
            .map_err(into_error)
            .map(|_| ())
    }

    pub(crate) async fn delete_blob(&self, key: &[u8]) -> trc::Result<bool> {
        let conn = self.conn_pool.get().await.map_err(into_pool_error)?;
        let s = conn
            .prepare_cached("DELETE FROM t WHERE k = $1")
            .await
            .map_err(into_error)?;
        #[cfg(stalwart_tests)]
        super::probe::record(super::probe::Statement::AutocommitWrite);
        conn.execute(&s, &[&key])
            .await
            .map_err(into_error)
            .map(|hits| hits > 0)
    }
}

#[cfg(not(feature = "enterprise"))]
fn slice_blob(bytes: Vec<u8>, range: Range<usize>) -> Vec<u8> {
    if range.start == 0 && range.end == usize::MAX {
        bytes
    } else {
        bytes
            .get(range.start..range.end.min(bytes.len()))
            .unwrap_or_default()
            .to_vec()
    }
}
