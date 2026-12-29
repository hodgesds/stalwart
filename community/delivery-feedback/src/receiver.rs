// SPDX-License-Identifier: AGPL-3.0-only
use crate::{Bridge, Error, Result, ledger, now, token_mac};
use axum::{
    Json, Router,
    body::to_bytes,
    extract::{Request, State},
    http::{HeaderMap, header},
    routing::post,
};
use hmac::Mac;
use std::{sync::Arc, time::Duration};
const MAX_BODY: usize = 4 * 1024 * 1024;
fn authorize(b: &Bridge, headers: &HeaderMap) -> Result<()> {
    if headers.get_all(header::AUTHORIZATION).iter().count() != 1 {
        return Err(Error::Unauthorized);
    }
    let token = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .filter(|v| (32..=256).contains(&v.len()))
        .ok_or(Error::Unauthorized)?;
    token_mac(token.as_bytes())
        .verify_slice(&b.ingest_mac)
        .map_err(|_| Error::Unauthorized)
}
async fn receive(State(b): State<Arc<Bridge>>, request: Request) -> Result<Json<ledger::Ingested>> {
    authorize(&b, request.headers())?;
    if request
        .headers()
        .get_all(header::CONTENT_TYPE)
        .iter()
        .count()
        != 1
        || request
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            != Some("application/x-protobuf")
        || request.headers().contains_key(header::CONTENT_ENCODING)
    {
        return Err(Error::Invalid);
    }
    let _permit = b.admission.try_acquire().map_err(|_| Error::Capacity)?;
    let body = tokio::time::timeout(
        Duration::from_secs(3),
        to_bytes(request.into_body(), MAX_BODY),
    )
    .await
    .map_err(|_| Error::Unavailable)?
    .map_err(|_| Error::Capacity)?;
    let records =
        stalwart_community_mail_history::otlp::decode(&body).map_err(|_| Error::Invalid)?;
    let received =
        tokio::time::timeout(Duration::from_secs(10), ledger::ingest(&b, records, now()?))
            .await
            .map_err(|_| Error::Unavailable)??;
    Ok(Json(received))
}
pub fn router(b: Arc<Bridge>) -> Router {
    Router::new().route("/v1/logs", post(receive)).with_state(b)
}
