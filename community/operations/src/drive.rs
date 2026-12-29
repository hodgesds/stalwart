// SPDX-License-Identifier: AGPL-3.0-only
//! Restricted OAuth Drive inputs. No rclone configuration or command is accepted.
use crate::{OperationError as E, Result, fsutil, process};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, path::Path, time::Duration};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};

pub(crate) const REMOTE: &str = "operations_drive";
pub(crate) const ARGS: &str = "serve restic --stdio --config /dev/null --contimeout 10s --timeout 60s --retries 1 --low-level-retries 1 --checkers 2 --transfers 2 --buffer-size 4M --drive-use-trash=true --drive-skip-shortcuts --drive-skip-gdocs";
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Credentials {
    pub client_id: String,
    pub client_secret: String,
    pub token: Token,
}
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Token {
    pub access_token: String,
    pub token_type: String,
    pub refresh_token: String,
    pub expiry: String,
}
fn opaque(value: &str, max: usize) -> bool {
    !value.is_empty() && value.len() <= max && value.bytes().all(|v| (33..=126).contains(&v))
}
pub(crate) fn folder(value: &str) -> bool {
    (10..=128).contains(&value.len())
        && value
            .bytes()
            .all(|v| v.is_ascii_alphanumeric() || b"_-".contains(&v))
}
pub(crate) fn prefix(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 256
        && value.split('/').count() <= 8
        && value.split('/').all(|part| {
            !part.is_empty()
                && part.len() <= 64
                && part
                    .bytes()
                    .next()
                    .is_some_and(|v| v.is_ascii_alphanumeric())
                && part
                    .bytes()
                    .all(|v| v.is_ascii_alphanumeric() || b"._-".contains(&v))
        })
}
pub(crate) fn credentials(path: &Path) -> Result<Credentials> {
    let value: Credentials =
        serde_json::from_slice(&fsutil::private_file(path, 16 * 1024)?).map_err(|_| E::Invalid)?;
    if !opaque(&value.client_id, 256)
        || !value.client_id.ends_with(".apps.googleusercontent.com")
        || !value
            .client_id
            .bytes()
            .all(|v| v.is_ascii_alphanumeric() || b".-_".contains(&v))
        || !opaque(&value.client_secret, 1024)
        || !opaque(&value.token.access_token, 4096)
        || !opaque(&value.token.refresh_token, 4096)
        || value.token.token_type != "Bearer"
        || value.token.expiry.len() > 64
        || OffsetDateTime::parse(&value.token.expiry, &Rfc3339).is_err()
    {
        return Err(E::Invalid);
    }
    Ok(value)
}
pub(crate) fn environment(
    path: &Path,
    root: &str,
    shared: Option<&str>,
    repository_prefix: &str,
) -> Result<BTreeMap<String, String>> {
    if !folder(root) || shared.is_some_and(|v| !folder(v)) || !prefix(repository_prefix) {
        return Err(E::Invalid);
    }
    let value = credentials(path)?;
    let mut env = BTreeMap::from([
        ("RCLONE_CONFIG_OPERATIONS_DRIVE_TYPE".into(), "drive".into()),
        (
            "RCLONE_CONFIG_OPERATIONS_DRIVE_SCOPE".into(),
            "drive.file".into(),
        ),
        (
            "RCLONE_CONFIG_OPERATIONS_DRIVE_CLIENT_ID".into(),
            value.client_id,
        ),
        (
            "RCLONE_CONFIG_OPERATIONS_DRIVE_CLIENT_SECRET".into(),
            value.client_secret,
        ),
        (
            "RCLONE_CONFIG_OPERATIONS_DRIVE_TOKEN".into(),
            serde_json::to_string(&value.token).map_err(|_| E::Invalid)?,
        ),
        (
            "RCLONE_CONFIG_OPERATIONS_DRIVE_ROOT_FOLDER_ID".into(),
            root.into(),
        ),
    ]);
    if let Some(value) = shared {
        env.insert(
            "RCLONE_CONFIG_OPERATIONS_DRIVE_TEAM_DRIVE".into(),
            value.into(),
        );
    }
    Ok(env)
}
pub(crate) async fn version(binary: &Path) -> Result<()> {
    let output = process::run(
        binary,
        &["version".into()],
        &BTreeMap::new(),
        None,
        Duration::from_secs(10),
    )
    .await?;
    let text = std::str::from_utf8(&output.stdout).map_err(|_| E::Unavailable)?;
    let version = text
        .split_whitespace()
        .nth(1)
        .and_then(|v| v.strip_prefix('v'))
        .ok_or(E::Invalid)?;
    let parts: Vec<u32> = version
        .split('.')
        .map(str::parse)
        .collect::<std::result::Result<_, _>>()
        .map_err(|_| E::Invalid)?;
    if !output.success || parts.len() != 3 || parts.as_slice() < [1, 76, 1].as_slice() {
        return Err(E::Invalid);
    }
    Ok(())
}

#[cfg(test)]
#[path = "drive_tests.rs"]
mod tests;
