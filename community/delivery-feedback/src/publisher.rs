// SPDX-License-Identifier: AGPL-3.0-only
use crate::{Bridge, Result, now};
use serde::Deserialize;
use std::{sync::Arc, time::Duration};
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Receipt {
    accepted: bool,
    duplicate: bool,
}
impl Bridge {
    /// Retries only the exact immutable event body accepted by the idempotent feedback API.
    /// It never submits an email or resets a mail outbox send marker.
    pub async fn process_one(&self) -> Result<bool> {
        let _guard = self.publisher.lock().await;
        let time = now()?;
        crate::ledger::maintain(&self.db, &self.config, time).await?;
        sqlx::query("UPDATE observations SET status='attention' WHERE status='pending' AND (expires_at<=? OR attempts>=?)").bind(time).bind(self.config.max_attempts).execute(&self.db).await?;
        let item:Option<(String,String,i32)>=sqlx::query_as("SELECT id,payload,attempts FROM observations WHERE status='pending' AND next_attempt_at<=? ORDER BY created_at,id LIMIT 1").bind(time).fetch_optional(&self.db).await?;
        let Some((id, payload, attempts)) = item else {
            return Ok(false);
        };
        sqlx::query("UPDATE observations SET attempts=attempts+1 WHERE id=? AND status='pending'")
            .bind(&id)
            .execute(&self.db)
            .await?;
        let sent = self
            .client
            .post(self.api_url.clone())
            .bearer_auth(&self.api_token)
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(payload)
            .send()
            .await;
        let mut status = "pending";
        if let Ok(response) = sent {
            let code = response.status();
            if code.is_success() {
                if let Ok(value) =
                    stalwart_community_operations::client::response(response, 2048).await
                    && let Ok(receipt) = serde_json::from_value::<Receipt>(value)
                    && receipt.accepted
                {
                    // Both first acceptance and exact replay acknowledge the same immutable event.
                    let _ = receipt.duplicate;
                    status = "done";
                }
            } else if code.is_client_error() && code.as_u16() != 408 && code.as_u16() != 429 {
                status = "attention";
            }
        }
        if status == "pending" && attempts + 1 >= i32::from(self.config.max_attempts) {
            status = "attention";
        }
        let delay = (1i64 << ((attempts + 1).clamp(1, 12) as u32)).min(3600);
        sqlx::query(
            "UPDATE observations SET status=?,next_attempt_at=? WHERE id=? AND status='pending'",
        )
        .bind(status)
        .bind(time + delay)
        .bind(id)
        .execute(&self.db)
        .await?;
        Ok(true)
    }
    pub async fn worker(self: Arc<Self>, mut shutdown: tokio::sync::watch::Receiver<bool>) {
        loop {
            if *shutdown.borrow() {
                break;
            }
            if self.process_one().await.is_err() {
                eprintln!("delivery-feedback publication unavailable");
            }
            tokio::select! {_=shutdown.changed()=>break,_=tokio::time::sleep(Duration::from_secs(1))=>{}}
        }
    }
}
