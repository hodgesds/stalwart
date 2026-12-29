// SPDX-License-Identifier: AGPL-3.0-only
//! Native filesystem shards. This is a distinct format, never a legacy FsStore.
use super::layout::{self, Guard, Layout};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
};
use tokio::{fs, io::AsyncWriteExt, sync::Semaphore};

const MAGIC: &[u8; 8] = b"CSBLOB01";
const HEADER: usize = 8 + 32 + 32 + 8;
const MARKER: &str = "community-shard-v1.json";

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BlobShardConfig {
    pub id: String,
    pub path: PathBuf,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BlobConfig {
    pub selected: registry::schema::structs::FileSystemStore,
    pub anchor: PathBuf,
    pub namespace: String,
    #[serde(default)]
    pub initialize: bool,
    pub slot_owners: Vec<String>,
    pub shards: Vec<BlobShardConfig>,
    #[serde(default = "default_max")]
    pub max_blob_bytes: usize,
}
fn default_max() -> usize {
    64 * 1024 * 1024
}

pub struct CommunityBlobShards {
    layout: Layout,
    guard: Guard,
    roots: BTreeMap<String, PathBuf>,
    max_blob_bytes: usize,
    operations: Semaphore,
}
impl CommunityBlobShards {
    pub async fn open(config: BlobConfig) -> Result<Self, String> {
        if !(1..=1024 * 1024 * 1024).contains(&config.max_blob_bytes) {
            return Err("Community max_blob_bytes must be 1..1073741824".into());
        }
        let mut roots = BTreeMap::new();
        for shard in &config.shards {
            layout::absolute(&shard.path)?;
            layout::identifier(&shard.id)?;
            if roots.insert(shard.id.clone(), shard.path.clone()).is_some() {
                return Err("Duplicate Community blob shard ID".into());
            }
        }
        if roots
            .values()
            .collect::<std::collections::BTreeSet<_>>()
            .len()
            != roots.len()
        {
            return Err("Community blob shard paths must be distinct".into());
        }
        if !roots
            .values()
            .any(|path| path == Path::new(&config.selected.path))
        {
            return Err(
                "The selected native filesystem path must be a configured Community shard".into(),
            );
        }
        for a in roots.values() {
            for b in roots.values() {
                if a != b && (a.starts_with(b) || b.starts_with(a)) {
                    return Err("Community blob shard roots cannot contain one another".into());
                }
            }
        }
        let layout = Layout {
            format_version: 1,
            kind: "blob".into(),
            namespace: config.namespace,
            slot_owners: config.slot_owners,
            shards: roots
                .iter()
                .map(|(id, path)| (id.clone(), path.to_string_lossy().into_owned()))
                .collect(),
        };
        layout.validate()?;
        // Initialization is allowed only with empty existing roots. Never adopt
        // a native legacy filesystem store or reinterpret its blobs.
        let anchor_exists = fs::symlink_metadata(&config.anchor).await.is_ok();
        if !anchor_exists && config.initialize {
            for path in roots.values() {
                layout::private_directory(path).await.map_err(|_| {
                    "New Community blob roots must be existing private empty directories"
                        .to_string()
                })?;
                if fs::read_dir(path)
                    .await
                    .map_err(|_| "Could not inspect Community blob root".to_string())?
                    .next_entry()
                    .await
                    .map_err(|_| "Could not inspect Community blob root".to_string())?
                    .is_some()
                {
                    return Err(
                        "Cannot initialize Community shards over a nonempty/legacy blob store"
                            .into(),
                    );
                }
            }
        }
        let (guard, created) = Guard::open(config.anchor, &layout, config.initialize).await?;
        for (id, path) in &roots {
            layout::private_directory(path)
                .await
                .map_err(|_| "Community blob shard is unavailable or not private".to_string())?;
            let expected = marker(&guard, id);
            if created {
                for bucket in 0..256 {
                    let directory = path.join(format!("{bucket:02x}"));
                    fs::create_dir(&directory).await.map_err(|_|"Could not prepare Community blob directories; inspect partial initialization".to_string())?;
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::PermissionsExt;
                        fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700))
                            .await
                            .map_err(|_| "Could not secure Community blob directory".to_string())?;
                    }
                    layout::sync_directory(&directory)
                        .await
                        .map_err(|_| "Could not persist Community blob directory".to_string())?;
                }
                layout::write_new(&path.join(MARKER), &expected)
                    .await
                    .map_err(|_| {
                        "Could not create Community blob identity; inspect partial initialization"
                            .to_string()
                    })?;
                layout::sync_directory(path)
                    .await
                    .map_err(|_| "Could not persist Community blob identity".to_string())?;
            }
            let actual = layout::read_private(&path.join(MARKER), layout::MAX_METADATA)
                .await
                .map_err(|_| {
                    "Community blob shard identity is missing or unreadable; restore the shard"
                        .to_string()
                })?;
            if actual != expected {
                return Err(
                    "Community blob shard identity does not match its immutable map".into(),
                );
            }
        }
        Ok(Self {
            layout,
            guard,
            roots,
            max_blob_bytes: config.max_blob_bytes,
            operations: Semaphore::new(2),
        })
    }
    pub fn shard_id(&self, key: &[u8]) -> &str {
        self.layout.owner(key)
    }
    async fn location(&self, key: &[u8]) -> trc::Result<(PathBuf, [u8; 32])> {
        if key.is_empty() || key.len() > 65536 {
            return Err(layout::error("Invalid Community blob key size"));
        }
        self.guard.verify().await?;
        let id = self.layout.owner(key);
        let root = self
            .roots
            .get(id)
            .ok_or_else(|| layout::error("Community blob owner is missing"))?;
        if layout::read_private(&root.join(MARKER), layout::MAX_METADATA)
            .await
            .map_err(layout::io_error)?
            != marker(&self.guard, id)
        {
            return Err(layout::error("Community blob shard identity changed"));
        }
        let digest = *blake3::hash(key).as_bytes();
        let name = blake3::Hash::from(digest).to_hex().to_string();
        let directory = root.join(&name[..2]);
        layout::private_directory(&directory)
            .await
            .map_err(layout::io_error)?;
        Ok((directory.join(name), digest))
    }
    pub async fn get_blob(&self, key: &[u8]) -> trc::Result<Option<Vec<u8>>> {
        let _permit = self
            .operations
            .try_acquire()
            .map_err(|_| layout::error("Community blob operations are saturated"))?;
        let (path, digest) = self.location(key).await?;
        let mut bytes = match layout::read_private(&path, self.max_blob_bytes + HEADER).await {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                // A missing bucket/root is a failed shard, not an absent key.
                self.location(key).await?;
                return Ok(None);
            }
            Err(error) => return Err(layout::io_error(error)),
        };
        if bytes.len() < HEADER || &bytes[..8] != MAGIC || bytes[8..40] != digest {
            return Err(layout::error(
                "Community blob header is corrupt or belongs to another key",
            ));
        }
        let expected_len = u64::from_be_bytes(bytes[72..80].try_into().unwrap());
        if expected_len != bytes.len().saturating_sub(HEADER) as u64
            || blake3::hash(&bytes[HEADER..]).as_bytes() != &bytes[40..72]
        {
            return Err(layout::error("Community blob length or checksum mismatch"));
        }
        bytes.drain(..HEADER);
        Ok(Some(bytes))
    }
    pub async fn put_blob(&self, key: &[u8], data: &[u8]) -> trc::Result<()> {
        let _permit = self
            .operations
            .try_acquire()
            .map_err(|_| layout::error("Community blob operations are saturated"))?;
        if data.len() > self.max_blob_bytes {
            return Err(layout::error(
                "Community blob exceeds configured size limit",
            ));
        }
        let (path, digest) = self.location(key).await?;
        let parent = path.parent().unwrap();
        let temporary = parent.join(format!(
            ".community-write-{:032x}.tmp",
            rand::random::<u128>()
        ));
        let result = async {
            let mut options = fs::OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            {
                options.mode(0o600);
            }
            let mut file = options.open(&temporary).await?;
            file.write_all(MAGIC).await?;
            file.write_all(&digest).await?;
            file.write_all(blake3::hash(data).as_bytes()).await?;
            file.write_all(&(data.len() as u64).to_be_bytes()).await?;
            file.write_all(data).await?;
            file.sync_all().await?;
            fs::rename(&temporary, &path).await?;
            layout::sync_directory(parent).await
        }
        .await;
        if result.is_err() {
            let _ = fs::remove_file(&temporary).await;
        }
        result.map_err(layout::io_error)
    }
    pub async fn delete_blob(&self, key: &[u8]) -> trc::Result<bool> {
        let _permit = self
            .operations
            .try_acquire()
            .map_err(|_| layout::error("Community blob operations are saturated"))?;
        let (path, _) = self.location(key).await?;
        match fs::remove_file(&path).await {
            Ok(()) => {
                layout::sync_directory(path.parent().unwrap())
                    .await
                    .map_err(layout::io_error)?;
                Ok(true)
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                self.location(key).await?;
                Ok(false)
            }
            Err(error) => Err(layout::io_error(error)),
        }
    }
}
fn marker(guard: &Guard, id: &str) -> Vec<u8> {
    serde_json::to_vec(&(1, "community-blob", guard.fingerprint, id)).unwrap()
}
