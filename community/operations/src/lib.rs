mod source;
// SPDX-License-Identifier: AGPL-3.0-only
pub mod backup;
pub mod certificates;
pub mod client;
pub mod config;
pub mod drive;
pub mod fsutil;
pub mod health;
pub mod monitor;
pub mod process;
pub mod secondary;

use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OperationError {
    Invalid,
    Unavailable,
    Capacity,
    Conflict,
}
impl std::fmt::Display for OperationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Invalid => "invalid_configuration_or_input",
            Self::Unavailable => "operation_unavailable",
            Self::Capacity => "capacity_reached",
            Self::Conflict => "operation_state_requires_review",
        })
    }
}
impl std::error::Error for OperationError {}
pub type Result<T> = std::result::Result<T, OperationError>;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Status {
    Ok,
    Warning,
    Critical,
    Unknown,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Observation {
    pub id: String,
    pub kind: String,
    pub status: Status,
    pub code: String,
    pub value: Option<i64>,
    pub threshold: Option<i64>,
}
impl Observation {
    pub fn validate(&self) -> Result<()> {
        if identifier(&self.id, 64) && identifier(&self.kind, 32) && identifier(&self.code, 64) {
            Ok(())
        } else {
            Err(OperationError::Invalid)
        }
    }
}
pub fn identifier(value: &str, max: usize) -> bool {
    !value.is_empty()
        && value.len() <= max
        && value
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"._-".contains(&b))
}
pub trait NativeApi: Sync {
    fn call(&self, method: &str, args: Value) -> impl Future<Output = Result<Value>> + Send;
}
pub fn now() -> Result<i64> {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|v| v.as_secs().try_into().ok())
        .ok_or(OperationError::Unavailable)
}
