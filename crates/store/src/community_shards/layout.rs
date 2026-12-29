// SPDX-License-Identifier: AGPL-3.0-only
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Component, Path, PathBuf},
    sync::Arc,
};
use tokio::{
    fs::{self, File, OpenOptions},
    io::{AsyncReadExt, AsyncWriteExt},
};

pub const MAX_METADATA: usize = 65536;

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Layout {
    pub format_version: u16,
    pub kind: String,
    pub namespace: String,
    pub slot_owners: Vec<String>,
    pub shards: BTreeMap<String, String>,
}
impl Layout {
    pub fn validate(&self) -> Result<(), String> {
        if self.format_version != 1 || !matches!(self.kind.as_str(), "blob" | "memory") {
            return Err("Unsupported Community shard layout version or kind".into());
        }
        identifier(&self.namespace)?;
        if !(1..=32).contains(&self.shards.len()) || self.slot_owners.len() != 256 {
            return Err(
                "Community layouts require 1..32 shards and exactly 256 explicit slots".into(),
            );
        }
        for id in self.shards.keys() {
            identifier(id)?;
        }
        let used = self.slot_owners.iter().collect::<BTreeSet<_>>();
        if used.len() != self.shards.len()
            || used.iter().any(|id| !self.shards.contains_key(id.as_str()))
        {
            return Err(
                "Every slot must name a configured shard and every shard must own a slot".into(),
            );
        }
        if self.bytes()?.len() > MAX_METADATA {
            return Err("Community shard layout exceeds metadata limit".into());
        }
        Ok(())
    }
    pub fn bytes(&self) -> Result<Vec<u8>, String> {
        serde_json::to_vec(self).map_err(|_| "Could not encode Community shard layout".into())
    }
    pub fn owner(&self, key: &[u8]) -> &str {
        let mut hash = blake3::Hasher::new();
        hash.update(b"stalwart-community-slot-v1\0");
        hash.update(self.namespace.as_bytes());
        hash.update(&[0]);
        hash.update(key);
        &self.slot_owners[hash.finalize().as_bytes()[0] as usize]
    }
}
pub fn identifier(value: &str) -> Result<(), String> {
    if value.is_empty()
        || value.len() > 64
        || !value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err("Community shard identifiers require 1..64 ASCII identifier characters".into());
    }
    Ok(())
}
pub fn absolute(path: &Path) -> Result<(), String> {
    if !path.is_absolute()
        || path
            .components()
            .any(|part| matches!(part, Component::ParentDir | Component::CurDir))
    {
        return Err(
            "Community shard paths must be absolute without parent/current directory components"
                .into(),
        );
    }
    Ok(())
}
pub fn error(message: &'static str) -> trc::Error {
    trc::StoreEvent::DataCorruption.into_err().details(message)
}
pub fn io_error(_: std::io::Error) -> trc::Error {
    trc::StoreEvent::FilesystemError
        .into_err()
        .details("Community shard filesystem operation failed")
}

#[derive(Clone)]
pub struct Guard {
    path: PathBuf,
    bytes: Arc<Vec<u8>>,
    pub fingerprint: [u8; 32],
}
impl Guard {
    pub async fn open(
        path: PathBuf,
        layout: &Layout,
        initialize: bool,
    ) -> Result<(Self, bool), String> {
        layout.validate()?;
        absolute(&path)?;
        let parent = path
            .parent()
            .ok_or("Community shard anchor requires a parent directory")?;
        private_directory(parent).await.map_err(|_| {
            "Community shard anchor parent must be an existing private directory".to_string()
        })?;
        let bytes = layout.bytes()?;
        let existed = match fs::symlink_metadata(&path).await {
            Ok(_) => true,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
            Err(_) => return Err("Could not inspect Community shard anchor".into()),
        };
        if !existed {
            if !initialize {
                return Err("Community shard anchor is absent; explicit initialization is required for a new empty deployment".into());
            }
            write_new(&path, &bytes)
                .await
                .map_err(|_| "Could not exclusively create Community shard anchor".to_string())?;
            sync_directory(parent)
                .await
                .map_err(|_| "Could not persist Community shard anchor directory".to_string())?;
        }
        let actual = read_private(&path, MAX_METADATA)
            .await
            .map_err(|_| "Could not read private Community shard anchor".to_string())?;
        if actual != bytes {
            return Err("Community shard layout differs from the immutable anchor; offline migration is required".into());
        }
        Ok((
            Self {
                path,
                fingerprint: *blake3::hash(&bytes).as_bytes(),
                bytes: Arc::new(bytes),
            },
            !existed,
        ))
    }
    pub async fn verify(&self) -> trc::Result<()> {
        if read_private(&self.path, MAX_METADATA)
            .await
            .map_err(io_error)?
            != *self.bytes
        {
            return Err(error("Community shard anchor is missing or changed"));
        }
        Ok(())
    }
}
pub async fn private_directory(path: &Path) -> std::io::Result<()> {
    let metadata = fs::symlink_metadata(path).await?;
    if !metadata.is_dir() {
        return Err(std::io::ErrorKind::InvalidInput.into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if metadata.permissions().mode() & 0o077 != 0 {
            return Err(std::io::ErrorKind::PermissionDenied.into());
        }
    }
    Ok(())
}
pub async fn read_private(path: &Path, limit: usize) -> std::io::Result<Vec<u8>> {
    // Atomic blob replacement may change the inode between inspect and open.
    // Retry only this known pre-read race, with a strict attempt bound.
    for _ in 0..8 {
        match read_private_once(path, limit).await {
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            result => return result,
        }
    }
    Err(std::io::ErrorKind::WouldBlock.into())
}
async fn read_private_once(path: &Path, limit: usize) -> std::io::Result<Vec<u8>> {
    let metadata = fs::symlink_metadata(path).await?;
    if !metadata.is_file() || metadata.len() > limit as u64 {
        return Err(std::io::ErrorKind::InvalidData.into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if metadata.permissions().mode() & 0o077 != 0 {
            return Err(std::io::ErrorKind::PermissionDenied.into());
        }
    }
    let file = File::open(path).await?;
    validate_opened(&metadata, &file.metadata().await?, limit)?;
    let mut bytes = Vec::with_capacity(metadata.len() as usize);
    file.take(limit as u64 + 1).read_to_end(&mut bytes).await?;
    if bytes.len() > limit {
        return Err(std::io::ErrorKind::InvalidData.into());
    }
    Ok(bytes)
}
// Validate the opened descriptor, including inode identity, before reading any bytes.
pub fn validate_opened(
    before: &std::fs::Metadata,
    opened: &std::fs::Metadata,
    limit: usize,
) -> std::io::Result<()> {
    if !opened.is_file() || opened.len() > limit as u64 {
        return Err(std::io::ErrorKind::InvalidData.into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        if opened.permissions().mode() & 0o077 != 0 {
            return Err(std::io::ErrorKind::PermissionDenied.into());
        }
        if before.dev() != opened.dev() || before.ino() != opened.ino() {
            return Err(std::io::ErrorKind::Interrupted.into());
        }
    }
    Ok(())
}
pub async fn write_new(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        options.mode(0o600);
    }
    let mut file = options.open(path).await?;
    file.write_all(bytes).await?;
    file.sync_all().await
}
pub async fn sync_directory(path: &Path) -> std::io::Result<()> {
    File::open(path).await?.sync_all().await
}
