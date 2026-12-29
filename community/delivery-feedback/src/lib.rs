// SPDX-License-Identifier: AGPL-3.0-only
pub mod config;
mod ledger;
mod publisher;
mod receiver;
use axum::{
    Json,
    http::StatusCode,
    response::{IntoResponse, Response},
};
pub use config::Config;
use hmac::{Hmac, Mac};
pub use receiver::router;
use sha2::Sha256;
use std::{fs::File, sync::Arc};
use tokio::sync::{Mutex, Semaphore};
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Invalid,
    Unauthorized,
    Unavailable,
    Capacity,
    Conflict,
}
pub type Result<T> = std::result::Result<T, Error>;
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Invalid => "invalid_input_or_configuration",
            Self::Unauthorized => "unauthorized",
            Self::Unavailable => "service_unavailable",
            Self::Capacity => "capacity_exhausted",
            Self::Conflict => "state_conflict_requires_review",
        })
    }
}
impl std::error::Error for Error {}
impl From<sqlx::Error> for Error {
    fn from(_: sqlx::Error) -> Self {
        Self::Unavailable
    }
}
impl From<stalwart_community_operations::OperationError> for Error {
    fn from(e: stalwart_community_operations::OperationError) -> Self {
        use stalwart_community_operations::OperationError as O;
        match e {
            O::Invalid => Self::Invalid,
            O::Unavailable => Self::Unavailable,
            O::Capacity => Self::Capacity,
            O::Conflict => Self::Conflict,
        }
    }
}
impl IntoResponse for Error {
    fn into_response(self) -> Response {
        let status = match self {
            Self::Invalid => StatusCode::BAD_REQUEST,
            Self::Unauthorized => StatusCode::UNAUTHORIZED,
            Self::Unavailable | Self::Capacity => StatusCode::SERVICE_UNAVAILABLE,
            Self::Conflict => StatusCode::CONFLICT,
        };
        (status, Json(serde_json::json!({"error":self.to_string()}))).into_response()
    }
}
pub struct Bridge {
    config: Config,
    db: sqlx::SqlitePool,
    key: Vec<u8>,
    ingest_mac: Vec<u8>,
    api_token: String,
    api_url: reqwest::Url,
    client: reqwest::Client,
    admission: Semaphore,
    publisher: Mutex<()>,
    _lock: File,
    _database: File,
}
impl Bridge {
    pub async fn open(config: Config) -> Result<Arc<Self>> {
        config.validate()?;
        let token = config::credential(&config.ingest_token_file)?;
        let api_token = config::credential(&config.api_token_file)?;
        let encoded =
            stalwart_community_operations::fsutil::private_file(&config.recipient_key_file, 65)?;
        let encoded = std::str::from_utf8(&encoded)
            .map_err(|_| Error::Invalid)?
            .trim_end_matches('\n');
        let key = hex::decode(encoded).map_err(|_| Error::Invalid)?;
        if key.len() != 32
            || key.iter().all(|b| *b == 0)
            || token == api_token
            || token == encoded
            || api_token == encoded
        {
            return Err(Error::Invalid);
        }
        let ingest_mac = token_mac(token.as_bytes()).finalize().into_bytes().to_vec();
        let mut api_url = stalwart_community_operations::client::endpoint(
            &config.api_origin,
            &config.allowed_ips,
            config.allow_loopback_http,
        )?;
        api_url.set_path(&format!("/webhooks/email-feedback/{}", config.source_id));
        let client = stalwart_community_operations::client::http_client()?;
        let (db, lock, database) = ledger::open(&config, &key).await?;
        Ok(Arc::new(Self {
            config,
            db,
            key,
            ingest_mac,
            api_token,
            api_url,
            client,
            admission: Semaphore::new(8),
            publisher: Mutex::new(()),
            _lock: lock,
            _database: database,
        }))
    }
    pub fn listen(&self) -> std::net::SocketAddr {
        self.config.listen
    }
    pub async fn status(&self) -> Result<serde_json::Value> {
        ledger::maintain(&self.db, &self.config, now()?).await?;
        ledger::status(&self.db).await
    }
    pub async fn close(&self) {
        self.db.close().await;
    }
}
fn token_mac(value: &[u8]) -> Hmac<Sha256> {
    let mut mac = Hmac::<Sha256>::new_from_slice(value).expect("HMAC accepts any key length");
    mac.update(b"stalwart/community/delivery-feedback/ingest/v1");
    mac
}
fn now() -> Result<i64> {
    stalwart_community_operations::now().map_err(Into::into)
}
fn digest(value: impl AsRef<[u8]>) -> String {
    use sha2::Digest;
    hex::encode(Sha256::digest(value))
}
fn recipient(key: &[u8], value: &str) -> Result<String> {
    let value = value.to_ascii_lowercase();
    if !config::mailbox(&value) {
        return Err(Error::Invalid);
    }
    let mut mac = Hmac::<Sha256>::new_from_slice(key).map_err(|_| Error::Invalid)?;
    mac.update(b"stalwart/community/delivery-feedback/recipient/v1\0");
    mac.update(value.as_bytes());
    Ok(hex::encode(mac.finalize().into_bytes()))
}

#[cfg(test)]
mod tests;
