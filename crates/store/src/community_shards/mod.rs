// SPDX-License-Identifier: AGPL-3.0-only
//! Independent native Community storage layouts; no Enterprise implementation.
pub mod blob;
mod layout;
mod local;
pub mod memory;
#[cfg(test)]
mod tests;

use crate::{BlobStore, InMemoryStore, registry::bootstrap::Bootstrap};
use registry::schema::structs;
use serde::Deserialize;
use std::{
    path::{Path, PathBuf},
    sync::{Arc, OnceLock},
};

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Settings {
    pub format_version: u16,
    #[serde(default)]
    pub blob: Option<blob::BlobConfig>,
    #[serde(default)]
    pub memory: Option<memory::MemoryConfig>,
}
static SETTINGS: OnceLock<Result<Option<Settings>, String>> = OnceLock::new();
pub fn load_file(path: &Path) -> Result<Settings, String> {
    layout::absolute(path)?;
    let metadata = std::fs::symlink_metadata(path)
        .map_err(|_| "Could not inspect private Community shards file".to_string())?;
    if !metadata.is_file() || metadata.len() > layout::MAX_METADATA as u64 {
        return Err("Community shards file must be a regular file of at most 64 KiB".into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if metadata.permissions().mode() & 0o077 != 0 {
            return Err("Community shards file must be private (0600)".into());
        }
    }
    use std::io::Read;
    let file = std::fs::File::open(path)
        .map_err(|_| "Could not open Community shards file".to_string())?;
    layout::validate_opened(
        &metadata,
        &file
            .metadata()
            .map_err(|_| "Could not inspect opened Community shards file".to_string())?,
        layout::MAX_METADATA,
    )
    .map_err(|_| "Opened Community shards file is not the same private regular file".to_string())?;
    let mut data = Vec::with_capacity(metadata.len() as usize);
    file.take(layout::MAX_METADATA as u64 + 1)
        .read_to_end(&mut data)
        .map_err(|_| "Could not read Community shards file".to_string())?;
    if data.len() > layout::MAX_METADATA {
        return Err("Community shards file exceeds size limit".into());
    }
    let settings: Settings =
        serde_json::from_slice(&data).map_err(|_| "Invalid Community shards JSON".to_string())?;
    if settings.format_version != 1 {
        return Err("Unsupported Community shards settings version".into());
    }
    Ok(settings)
}
fn settings() -> Result<Option<&'static Settings>, String> {
    SETTINGS
        .get_or_init(
            || match std::env::var_os("STALWART_COMMUNITY_SHARDS_FILE") {
                None => Ok(None),
                Some(path) => load_file(&PathBuf::from(path)).map(Some),
            },
        )
        .as_ref()
        .map(Option::as_ref)
        .map_err(Clone::clone)
}
pub async fn blob_override(selected: &structs::BlobStore) -> Option<Result<BlobStore, String>> {
    let config = match settings() {
        Ok(Some(settings)) => settings.blob.clone()?,
        Ok(None) => return None,
        Err(error) => return Some(Err(error)),
    };
    if !matches!(selected,structs::BlobStore::FileSystem(current) if current==&config.selected) {
        return Some(Err(
            "Community blob shards do not match the selected native FileSystem backend".into(),
        ));
    }
    Some(
        blob::CommunityBlobShards::open(config)
            .await
            .map(|store| BlobStore::CommunityShards(Arc::new(store))),
    )
}
pub async fn memory_override(
    selected: &structs::InMemoryStore,
    bp: &mut Bootstrap,
) -> Option<Result<InMemoryStore, String>> {
    let config = match settings() {
        Ok(Some(settings)) => settings.memory.clone()?,
        Ok(None) => return None,
        Err(error) => return Some(Err(error)),
    };
    if selected != &config.selected {
        return Some(Err(
            "Community memory shards do not match the selected native backend".into(),
        ));
    }
    let coordinator_enabled = !matches!(
        bp.setting_infallible::<structs::Coordinator>().await,
        structs::Coordinator::Disabled
    );
    Some(
        memory::CommunityMemoryShards::open(config, coordinator_enabled)
            .await
            .map(|store| InMemoryStore::CommunityShards(Arc::new(store))),
    )
}
