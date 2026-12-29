/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use super::{MysqlStore, into_error};
use mysql_async::prelude::Queryable;
use std::ops::Range;

impl MysqlStore {
    pub(crate) async fn get_blob(
        &self,
        key: &[u8],
        range: Range<usize>,
    ) -> trc::Result<Option<Vec<u8>>> {
        #[cfg(not(feature = "enterprise"))]
        if let Some(replicas) = &self.community_reads {
            let identity = async {
                let mut conn = self.conn_pool.get_conn().await.map_err(into_error)?;
                conn.exec_first::<(Vec<u8>, u64), _, _>(
                    "SELECT UNHEX(SHA2(v,256)), OCTET_LENGTH(v) FROM t WHERE k=?",
                    (key,),
                )
                .await
                .map_err(into_error)
            }
            .await;
            match identity {
                Ok(None) => return Ok(None),
                Ok(Some((digest, length))) if length <= replicas.max_blob_bytes as u64 => {
                    if let Some((index, pool)) = replicas.select() {
                        let read = async {
                            let mut conn = pool.get_conn().await.map_err(into_error)?;
                            conn.exec_first::<Vec<u8>, _, _>(
                                "SELECT v FROM t WHERE k=? AND OCTET_LENGTH(v)<=?",
                                (key, replicas.max_blob_bytes as u64),
                            )
                            .await
                            .map_err(into_error)
                        };
                        if let Ok(Ok(Some(bytes))) =
                            tokio::time::timeout(replicas.timeout, read).await
                            && crate::community_replica::matches_primary(
                                &bytes,
                                &digest,
                                length as usize,
                            )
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
        let mut conn = self.conn_pool.get_conn().await.map_err(into_error)?;
        let s = conn
            .prep("SELECT v FROM t WHERE k = ?")
            .await
            .map_err(into_error)?;
        conn.exec_first::<Vec<u8>, _, _>(&s, (key,))
            .await
            .map(|bytes| {
                if range.start == 0 && range.end == usize::MAX {
                    bytes
                } else {
                    bytes.map(|bytes| {
                        bytes
                            .get(range.start..std::cmp::min(bytes.len(), range.end))
                            .unwrap_or_default()
                            .to_vec()
                    })
                }
            })
            .map_err(into_error)
    }

    pub(crate) async fn put_blob(&self, key: &[u8], data: &[u8]) -> trc::Result<()> {
        let mut conn = self.conn_pool.get_conn().await.map_err(into_error)?;
        let s = conn
            .prep("INSERT INTO t (k, v) VALUES (?, ?) ON DUPLICATE KEY UPDATE v = VALUES(v)")
            .await
            .map_err(into_error)?;
        conn.exec_drop(&s, (key, data))
            .await
            .map_err(into_error)
            .map(|_| ())
    }

    pub(crate) async fn delete_blob(&self, key: &[u8]) -> trc::Result<bool> {
        let mut conn = self.conn_pool.get_conn().await.map_err(into_error)?;
        let s = conn
            .prep("DELETE FROM t WHERE k = ?")
            .await
            .map_err(into_error)?;
        conn.exec_iter(&s, (key,))
            .await
            .map_err(into_error)
            .map(|hits| hits.affected_rows() > 0)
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
