// SPDX-License-Identifier: AGPL-3.0-only
use super::{
    blob::{BlobConfig, BlobShardConfig, CommunityBlobShards},
    layout::{self, Layout},
    local::LocalLeaf,
    memory::{CommunityMemoryShards, MemoryBackend, MemoryConfig, MemoryShardConfig},
};
use crate::{
    BlobStore, InMemoryStore,
    dispatch::lookup::KeyValue,
    write::blob_codec::{BlobKeyring, BlobOpts},
};
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

struct Fixture(PathBuf);
impl Fixture {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "stalwart-community-shards-{}-{:032x}",
            std::process::id(),
            rand::random::<u128>()
        ));
        private_dir(&path);
        Self(path)
    }
    fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
    fn blob(&self) -> BlobConfig {
        for id in ["a", "b"] {
            private_dir(&self.path(id));
        }
        BlobConfig {
            selected: registry::schema::structs::FileSystemStore {
                path: self.path("a").to_str().unwrap().into(),
                depth: 0,
            },
            anchor: self.path("blob-layout.json"),
            namespace: "synthetic-blobs".into(),
            initialize: true,
            slot_owners: slots(),
            shards: ["a", "b"]
                .into_iter()
                .map(|id| BlobShardConfig {
                    id: id.into(),
                    path: self.path(id),
                })
                .collect(),
            max_blob_bytes: 1024 * 1024,
        }
    }
    fn memory(&self, capacity: usize) -> MemoryConfig {
        MemoryConfig {
            selected: registry::schema::structs::InMemoryStore::Default,
            anchor: self.path("memory-layout.json"),
            namespace: "synthetic-lookups".into(),
            initialize: true,
            slot_owners: slots(),
            shards: ["a", "b"]
                .into_iter()
                .map(|id| MemoryShardConfig {
                    id: id.into(),
                    backend: MemoryBackend::Local {
                        max_entries: capacity,
                        max_bytes: 64 * 1024 * 1024,
                    },
                })
                .collect(),
        }
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
fn private_dir(path: &Path) {
    let mut builder = std::fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(path).unwrap();
}
fn private_file(path: &Path, data: &[u8]) {
    use std::io::Write;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path).unwrap().write_all(data).unwrap();
}
fn slots() -> Vec<String> {
    (0..256)
        .map(|slot| if slot % 2 == 0 { "a" } else { "b" }.into())
        .collect()
}
fn layout() -> Layout {
    Layout {
        format_version: 1,
        kind: "memory".into(),
        namespace: "synthetic".into(),
        slot_owners: slots(),
        shards: BTreeMap::from([("a".into(), "local".into()), ("b".into(), "local".into())]),
    }
}
fn blob_path(config: &BlobConfig, store: &CommunityBlobShards, key: &[u8]) -> PathBuf {
    let hash = blake3::hash(key).to_hex().to_string();
    config
        .shards
        .iter()
        .find(|shard| shard.id == store.shard_id(key))
        .unwrap()
        .path
        .join(&hash[..2])
        .join(hash)
}

#[test]
fn layout_requires_complete_explicit_versioned_map() {
    let valid = layout();
    valid.validate().unwrap();
    for key in [b"a".as_slice(), b"b", b"prefix\0counter"] {
        assert_eq!(valid.owner(key), valid.clone().owner(key));
    }
    let mut invalid = valid.clone();
    invalid.slot_owners.pop();
    assert!(invalid.validate().is_err());
    let mut invalid = valid.clone();
    invalid.slot_owners[0] = "missing".into();
    assert!(invalid.validate().is_err());
    let mut invalid = valid.clone();
    invalid.format_version = 2;
    assert!(invalid.validate().is_err());
    let mut invalid = valid;
    invalid.shards.insert("unused".into(), "local".into());
    assert!(invalid.validate().is_err());
}
#[tokio::test]
async fn blob_native_dispatch_ranges_reopen_and_delete() {
    let fixture = Fixture::new();
    let config = fixture.blob();
    let backend = Arc::new(CommunityBlobShards::open(config.clone()).await.unwrap());
    let store = BlobStore::CommunityShards(backend);
    store
        .put_blob(b"synthetic-key", b"0123456789", &BlobOpts::PLAIN)
        .await
        .unwrap();
    let keys = BlobKeyring::default();
    for (range, expected) in [
        (0..usize::MAX, b"0123456789".as_slice()),
        (3..usize::MAX, b"3456789"),
        (3..50, b"3456789"),
        (3..5, b"34"),
        (30..50, b""),
        (std::ops::Range { start: 7, end: 2 }, b""),
    ] {
        assert_eq!(
            store
                .get_blob(b"synthetic-key", range, &keys)
                .await
                .unwrap()
                .unwrap(),
            expected
        );
    }
    let mut reopened = config;
    reopened.initialize = false;
    reopened.shards.reverse();
    let store =
        BlobStore::CommunityShards(Arc::new(CommunityBlobShards::open(reopened).await.unwrap()));
    assert_eq!(
        store
            .get_blob(b"synthetic-key", 0..10, &keys)
            .await
            .unwrap()
            .unwrap(),
        b"0123456789"
    );
    store
        .replace_blob(b"synthetic-key", b"replacement", &BlobOpts::PLAIN)
        .await
        .unwrap();
    assert_eq!(
        store
            .get_blob(b"synthetic-key", 0..99, &keys)
            .await
            .unwrap()
            .unwrap(),
        b"replacement"
    );
    assert!(store.delete_blob(b"synthetic-key").await.unwrap());
    assert!(!store.delete_blob(b"synthetic-key").await.unwrap());
    assert!(
        store
            .get_blob(b"synthetic-key", 0..99, &keys)
            .await
            .unwrap()
            .is_none()
    );
}
#[tokio::test]
async fn blob_native_compressed_ranges_and_replacement_preserve_decoded_bytes() {
    let fixture = Fixture::new();
    let store = BlobStore::CommunityShards(Arc::new(
        CommunityBlobShards::open(fixture.blob()).await.unwrap(),
    ));
    let opts = BlobOpts::compressed(registry::schema::enums::CompressionAlgo::Lz4);
    let keys = BlobKeyring::default();
    let payload = b"synthetic-compressed-payload\r\n".repeat(2048);
    store
        .put_blob(b"compressed", &payload, &opts)
        .await
        .unwrap();
    assert!(
        store
            .get_raw_blob(b"compressed")
            .await
            .unwrap()
            .unwrap()
            .len()
            < payload.len()
    );
    for range in [
        0..usize::MAX,
        7..usize::MAX,
        3..72,
        payload.len()..usize::MAX,
    ] {
        let end = range.end.min(payload.len());
        let expected = payload.get(range.start..end).unwrap_or_default();
        assert_eq!(
            store
                .get_blob(b"compressed", range, &keys)
                .await
                .unwrap()
                .unwrap(),
            expected
        );
    }
    let replacement = b"replacement\0synthetic\r\n".repeat(1024);
    store
        .replace_blob(b"compressed", &replacement, &opts)
        .await
        .unwrap();
    assert_eq!(
        store
            .get_blob(b"compressed", 13..usize::MAX, &keys)
            .await
            .unwrap()
            .unwrap(),
        &replacement[13..]
    );
    assert!(store.delete_blob(b"compressed").await.unwrap());
}
#[tokio::test]
async fn blob_rejects_legacy_nonempty_roots_before_anchor_creation() {
    let fixture = Fixture::new();
    let config = fixture.blob();
    private_file(&fixture.path("a/legacy-blob"), b"legacy-preserved");
    assert!(CommunityBlobShards::open(config.clone()).await.is_err());
    assert!(!config.anchor.exists());
    assert_eq!(
        std::fs::read(fixture.path("a/legacy-blob")).unwrap(),
        b"legacy-preserved"
    );
}
#[tokio::test]
async fn blob_rejects_layout_drift_and_missing_shard() {
    let fixture = Fixture::new();
    let config = fixture.blob();
    let store = CommunityBlobShards::open(config.clone()).await.unwrap();
    store.put_blob(b"key", b"persisted").await.unwrap();
    let mut changed = config.clone();
    changed.slot_owners.swap(0, 1);
    assert!(CommunityBlobShards::open(changed).await.is_err());
    let root = config
        .shards
        .iter()
        .find(|shard| shard.id == store.shard_id(b"key"))
        .unwrap()
        .path
        .clone();
    std::fs::rename(&root, fixture.path("offline")).unwrap();
    assert!(store.get_blob(b"key").await.is_err());
    assert!(store.put_blob(b"key", b"must-not-succeed").await.is_err());
    assert!(CommunityBlobShards::open(config.clone()).await.is_err());
    assert!(!root.exists());
    std::fs::rename(fixture.path("offline"), &root).unwrap();
    assert_eq!(store.get_blob(b"key").await.unwrap().unwrap(), b"persisted");
}
#[tokio::test]
async fn blob_corruption_and_failed_writes_never_return_success() {
    let fixture = Fixture::new();
    let mut config = fixture.blob();
    config.max_blob_bytes = 8;
    let store = CommunityBlobShards::open(config.clone()).await.unwrap();
    store.put_blob(b"key", b"old").await.unwrap();
    assert!(store.put_blob(b"key", b"oversized").await.is_err());
    assert_eq!(store.get_blob(b"key").await.unwrap().unwrap(), b"old");
    let path = blob_path(&config, &store, b"key");
    let mut bytes = std::fs::read(&path).unwrap();
    *bytes.last_mut().unwrap() ^= 1;
    std::fs::write(&path, bytes).unwrap();
    assert!(store.get_blob(b"key").await.is_err());
    let target = blob_path(&config, &store, b"failure");
    private_dir(&target);
    assert!(store.put_blob(b"failure", b"value").await.is_err());
    assert!(
        std::fs::read_dir(target.parent().unwrap())
            .unwrap()
            .all(|entry| !entry
                .unwrap()
                .file_name()
                .to_string_lossy()
                .ends_with(".tmp"))
    );
}
#[tokio::test]
async fn blob_batch_bound_rejects_before_any_delete() {
    let fixture = Fixture::new();
    let config = fixture.blob();
    let store =
        BlobStore::CommunityShards(Arc::new(CommunityBlobShards::open(config).await.unwrap()));
    store
        .put_blob(b"key", b"value", &BlobOpts::PLAIN)
        .await
        .unwrap();
    assert!(
        store
            .delete_blobs(&vec![b"key".as_slice(); 4097])
            .await
            .is_err()
    );
    assert!(store.get_raw_blob(b"key").await.unwrap().is_some());
    store.delete_blobs(&[b"key", b"absent"]).await.unwrap();
    assert!(store.get_raw_blob(b"key").await.unwrap().is_none());
}
#[tokio::test]
async fn blob_concurrent_reads_observe_complete_replacements() {
    let fixture = Fixture::new();
    let store = Arc::new(CommunityBlobShards::open(fixture.blob()).await.unwrap());
    let original = vec![1; 8192];
    store.put_blob(b"key", &original).await.unwrap();
    let writer = store.clone();
    let task = tokio::spawn(async move {
        for value in 2..8 {
            writer.put_blob(b"key", &vec![value; 8192]).await.unwrap();
        }
    });
    for _ in 0..10 {
        let value = store.get_blob(b"key").await.unwrap().unwrap();
        assert_eq!(value.len(), 8192);
        assert!(value.iter().all(|byte| *byte == value[0]));
    }
    task.await.unwrap();
}
#[tokio::test]
async fn private_files_are_bounded_regular_and_descriptor_validated() {
    let fixture = Fixture::new();
    let path = fixture.path("settings.json");
    private_file(&path, br#"{"format_version":1}"#);
    super::load_file(&path).unwrap();
    let other = fixture.path("other");
    private_file(&other, b"other");
    assert!(
        layout::validate_opened(
            &std::fs::metadata(&path).unwrap(),
            &std::fs::File::open(&other).unwrap().metadata().unwrap(),
            65536
        )
        .is_err()
    );
    assert!(layout::read_private(&path, 2).await.is_err());
    std::fs::write(&path, vec![b' '; 65537]).unwrap();
    assert!(super::load_file(&path).is_err());
    std::fs::write(&path, br#"{"format_version":1,"unexpected":true}"#).unwrap();
    assert!(super::load_file(&path).is_err());
    #[cfg(unix)]
    {
        use std::os::unix::fs::{PermissionsExt, symlink};
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(super::load_file(&path).is_err());
        let link = fixture.path("link");
        symlink(&other, &link).unwrap();
        assert!(layout::read_private(&link, 65536).await.is_err());
    }
}
#[test]
fn local_capacity_preserves_live_counters_values_and_leases() {
    let leaf = LocalLeaf::new(3, 64 * 1024 * 1024);
    assert_eq!(
        leaf.key_incr(b"counter".to_vec(), 9, Some(20), 100)
            .unwrap(),
        9
    );
    leaf.key_set(b"value".to_vec(), b"preserved".to_vec(), None, 100)
        .unwrap();
    assert!(leaf.try_lease(b"lease".to_vec(), 7, 20, 100).unwrap());
    for index in 0..32 {
        assert!(
            leaf.key_incr(format!("new-{index}").into_bytes(), 1, None, 100)
                .is_err()
        );
    }
    assert_eq!(
        leaf.key_incr(b"counter".to_vec(), 1, None, 100).unwrap(),
        10
    );
    assert_eq!(
        leaf.key_get::<String>(b"value", 100).unwrap().unwrap(),
        "preserved"
    );
    assert!(!leaf.try_lease(b"lease".to_vec(), 8, 20, 100).unwrap());
    assert!(leaf.renew_lease(b"lease", 7, 20, 100).unwrap());
    leaf.key_set(b"value".to_vec(), b"replaced".to_vec(), None, 100)
        .unwrap();
    assert!(leaf.try_lock(b"new".to_vec(), 20, 100).is_err());
    assert!(leaf.try_lock(b"new".to_vec(), 20, 121).unwrap());
    assert!(!leaf.key_exists(b"counter", 121));
}
#[test]
fn local_checked_counter_overflow_preserves_value_and_expiry() {
    let leaf = LocalLeaf::new(3, 64 * 1024 * 1024);
    assert_eq!(
        leaf.key_incr(b"high".to_vec(), i64::MAX, Some(10), 100)
            .unwrap(),
        i64::MAX
    );
    assert!(leaf.key_incr(b"high".to_vec(), 1, Some(1000), 100).is_err());
    assert_eq!(
        leaf.key_incr(b"high".to_vec(), 0, None, 100).unwrap(),
        i64::MAX
    );
    assert!(!leaf.key_exists(b"high", 111));
    leaf.key_incr(b"low".to_vec(), i64::MIN, None, 100).unwrap();
    assert!(leaf.key_incr(b"low".to_vec(), -1, None, 100).is_err());
    assert_eq!(
        leaf.key_incr(b"low".to_vec(), 0, None, 100).unwrap(),
        i64::MIN
    );
    leaf.key_set(b"value".to_vec(), b"opaque".to_vec(), None, 100)
        .unwrap();
    assert!(leaf.key_incr(b"value".to_vec(), 1, None, 100).is_err());
    assert_eq!(
        leaf.key_get::<String>(b"value", 100).unwrap().unwrap(),
        "opaque"
    );
}
#[tokio::test]
async fn memory_native_dispatch_counters_locks_leases_and_prefixes() {
    let fixture = Fixture::new();
    let backend = Arc::new(
        CommunityMemoryShards::open(fixture.memory(1024), false)
            .await
            .unwrap(),
    );
    let store = InMemoryStore::CommunityShards(backend);
    store
        .key_set(KeyValue::new(b"opaque".to_vec(), b"value".to_vec()))
        .await
        .unwrap();
    assert_eq!(
        store
            .key_get::<String>(b"opaque".as_slice())
            .await
            .unwrap()
            .unwrap(),
        "value"
    );
    assert!(store.key_exists(b"opaque".as_slice()).await.unwrap());
    assert!(store.key_delete(b"opaque".as_slice()).await.unwrap());
    let mut tasks = tokio::task::JoinSet::new();
    for _ in 0..8 {
        let store = store.clone();
        tasks.spawn(async move {
            for _ in 0..20 {
                store
                    .key_incr(KeyValue::new(b"counter".to_vec(), 1))
                    .await
                    .unwrap();
            }
        });
    }
    while let Some(result) = tasks.join_next().await {
        result.unwrap();
    }
    assert_eq!(
        store
            .key_incr(KeyValue::new(b"counter".to_vec(), 0))
            .await
            .unwrap(),
        160
    );
    assert!(store.try_lock(1, b"same", 20).await.unwrap());
    assert!(!store.try_lock(1, b"same", 20).await.unwrap());
    assert!(store.try_lock(2, b"same", 20).await.unwrap());
    assert!(store.try_lease(3, b"lease", u64::MAX, 20).await.unwrap());
    assert!(!store.renew_lease(3, b"lease", 1, 20).await.unwrap());
    assert!(!store.release_lease(3, b"lease", 1).await.unwrap());
    assert!(store.renew_lease(3, b"lease", u64::MAX, 20).await.unwrap());
    assert!(store.release_lease(3, b"lease", u64::MAX).await.unwrap());
    for key in [
        b"literal*?[a]/1".as_slice(),
        b"literal*?[a]/2",
        b"literal-other",
    ] {
        store
            .key_set(KeyValue::new(key.to_vec(), b"v".to_vec()))
            .await
            .unwrap();
    }
    store.key_delete_prefix(b"").await.unwrap();
    assert!(store.key_exists(b"literal-other".as_slice()).await.unwrap());
    store.key_delete_prefix(b"literal*?[a]/").await.unwrap();
    assert!(
        !store
            .key_exists(b"literal*?[a]/1".as_slice())
            .await
            .unwrap()
    );
    assert!(
        !store
            .key_exists(b"literal*?[a]/2".as_slice())
            .await
            .unwrap()
    );
    assert!(store.key_exists(b"literal-other".as_slice()).await.unwrap());
    let rate = registry::schema::structs::Rate {
        count: 2,
        period: Duration::from_secs(3600).into(),
    };
    assert!(
        store
            .is_rate_allowed(4, b"rate", &rate)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        store
            .is_rate_allowed(4, b"rate", &rate)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        store
            .is_rate_allowed(4, b"rate", &rate)
            .await
            .unwrap()
            .is_some()
    );
    store.rate_reset(4, b"rate", &rate).await.unwrap();
    assert!(
        store
            .is_rate_allowed(4, b"rate", &rate)
            .await
            .unwrap()
            .is_none()
    );
}
#[tokio::test]
async fn memory_rejects_ttl_bounds_and_missing_anchor() {
    let fixture = Fixture::new();
    let config = fixture.memory(4);
    assert!(
        CommunityMemoryShards::open(config.clone(), true)
            .await
            .is_err()
    );
    let store = CommunityMemoryShards::open(config.clone(), false)
        .await
        .unwrap();
    store
        .key_set(KeyValue::new(b"key".to_vec(), b"original".to_vec()))
        .await
        .unwrap();
    for ttl in [0, i32::MAX as u64 + 1, u64::MAX] {
        assert!(
            store
                .key_set(KeyValue::new(b"key".to_vec(), b"replacement".to_vec()).expires(ttl))
                .await
                .is_err()
        );
        assert!(
            store
                .key_incr(KeyValue::new(b"counter".to_vec(), 1).expires(ttl), 100)
                .await
                .is_err()
        );
        assert!(store.try_lease(b"lease", 1, ttl).await.is_err());
        assert!(store.renew_lease(b"lease", 1, ttl).await.is_err());
    }
    assert_eq!(
        store.key_get::<String>(b"key").await.unwrap().unwrap(),
        "original"
    );
    std::fs::remove_file(&config.anchor).unwrap();
    assert!(store.key_get::<String>(b"key").await.is_err());
    assert!(
        store
            .key_incr(KeyValue::new(b"counter".to_vec(), 1), 100)
            .await
            .is_err()
    );
}
#[tokio::test]
async fn memory_layout_drift_is_not_silently_remapped() {
    let fixture = Fixture::new();
    let config = fixture.memory(4);
    let store = CommunityMemoryShards::open(config.clone(), false)
        .await
        .unwrap();
    let owners = (0..100)
        .map(|index| store.shard_id(format!("key-{index}").as_bytes()).to_owned())
        .collect::<Vec<_>>();
    let mut reordered = config.clone();
    reordered.shards.reverse();
    reordered.initialize = false;
    let reopened = CommunityMemoryShards::open(reordered, false).await.unwrap();
    assert_eq!(
        owners,
        (0..100)
            .map(|index| reopened
                .shard_id(format!("key-{index}").as_bytes())
                .to_owned())
            .collect::<Vec<_>>()
    );
    let mut changed = config;
    changed.slot_owners.swap(0, 1);
    assert!(CommunityMemoryShards::open(changed, false).await.is_err());
}

#[tokio::test]
async fn blob_marker_and_anchor_changes_fail_closed() {
    let fixture = Fixture::new();
    let config = fixture.blob();
    let store = CommunityBlobShards::open(config.clone()).await.unwrap();
    store.put_blob(b"key", b"preserved").await.unwrap();
    let root = config
        .shards
        .iter()
        .find(|shard| shard.id == store.shard_id(b"key"))
        .unwrap()
        .path
        .clone();
    let marker = root.join("community-shard-v1.json");
    let original = std::fs::read(&marker).unwrap();
    std::fs::write(&marker, b"invalid-identity").unwrap();
    assert!(store.get_blob(b"key").await.is_err());
    assert!(store.delete_blob(b"key").await.is_err());
    assert!(CommunityBlobShards::open(config.clone()).await.is_err());
    std::fs::write(&marker, &original).unwrap();
    assert_eq!(store.get_blob(b"key").await.unwrap().unwrap(), b"preserved");
    std::fs::remove_file(&marker).unwrap();
    assert!(store.get_blob(b"key").await.is_err());
    assert!(CommunityBlobShards::open(config.clone()).await.is_err());
    private_file(&marker, &original);
    std::fs::write(&config.anchor, b"invalid-layout").unwrap();
    assert!(store.get_blob(b"key").await.is_err());
}
#[test]
fn local_prefix_deletion_bound_is_checked_before_mutation() {
    let leaf = LocalLeaf::new(4098, 64 * 1024 * 1024);
    for index in 0..4097 {
        leaf.key_set(
            format!("prefix/{index:04}").into_bytes(),
            b"value".to_vec(),
            None,
            100,
        )
        .unwrap();
    }
    leaf.key_set(b"neighbor".to_vec(), b"preserved".to_vec(), None, 100)
        .unwrap();
    assert!(leaf.key_delete_prefix(b"prefix/").is_err());
    assert!(leaf.key_exists(b"prefix/0000", 100));
    assert!(leaf.key_exists(b"prefix/4096", 100));
    assert!(leaf.key_delete(b"prefix/4096", 100));
    leaf.key_delete_prefix(b"prefix/").unwrap();
    assert!(!leaf.key_exists(b"prefix/0000", 100));
    assert_eq!(
        leaf.key_get::<String>(b"neighbor", 100).unwrap().unwrap(),
        "preserved"
    );
}

#[derive(Debug, PartialEq, Eq)]
struct Raw(Vec<u8>);
impl crate::Deserialize for Raw {
    fn deserialize(bytes: &[u8]) -> trc::Result<Self> {
        Ok(Self(bytes.to_vec()))
    }
}
impl From<crate::Value<'static>> for Raw {
    fn from(_: crate::Value<'static>) -> Self {
        panic!("raw synthetic reads must use native backend dispatch")
    }
}
#[test]
fn local_byte_budget_preserves_old_state_and_charges_allocations_and_expiry() {
    let leaf = LocalLeaf::new(8, 6000);
    leaf.key_incr(b"counter".to_vec(), 7, None, 100).unwrap();
    leaf.key_set(b"value".to_vec(), vec![1; 300], Some(20), 100)
        .unwrap();
    assert!(leaf.try_lease(b"lease".to_vec(), 9, 20, 100).unwrap());
    let before = leaf.accounted_bytes();
    assert!(before <= 6000);
    assert!(
        leaf.key_set(b"value".to_vec(), vec![2; 4096], None, 100)
            .is_err()
    );
    assert_eq!(leaf.accounted_bytes(), before);
    assert_eq!(
        leaf.key_get::<Raw>(b"value", 100).unwrap().unwrap(),
        Raw(vec![1; 300])
    );
    let mut reserved = Vec::with_capacity(16384);
    reserved.extend_from_slice(b"tiny");
    assert!(
        leaf.key_set(b"reserved".to_vec(), reserved, None, 100)
            .is_err()
    );
    assert!(
        leaf.key_set(vec![b'k'; 32768], b"tiny".to_vec(), None, 100)
            .is_err()
    );
    assert_eq!(leaf.key_incr(b"counter".to_vec(), 1, None, 100).unwrap(), 8);
    assert!(leaf.renew_lease(b"lease", 9, 20, 100).unwrap());
    assert!(!leaf.renew_lease(b"lease", 9, 20, 121).unwrap());
    assert!(!leaf.release_lease(b"lease", 9, 121));
    assert!(!leaf.key_exists(b"value", 121));
    assert!(leaf.key_delete(b"counter", 121));
    assert_eq!(leaf.accounted_bytes(), 4096);
    let leaf = LocalLeaf::new(8, 4616);
    leaf.key_incr(b"12345678".to_vec(), 7, None, 100).unwrap();
    assert_eq!(leaf.accounted_bytes(), 4616);
    // A TTL creates an extra expiry-index key allocation and must fit before
    // changing either the live counter or its expiration.
    assert!(
        leaf.key_incr(b"12345678".to_vec(), 1, Some(20), 100)
            .is_err()
    );
    assert_eq!(
        leaf.key_incr(b"12345678".to_vec(), 0, None, 1000).unwrap(),
        7
    );
    let old: MemoryBackend = serde_json::from_str(r#"{"type":"local","max_entries":8}"#).unwrap();
    assert!(matches!(
        old,
        MemoryBackend::Local {
            max_bytes: 67108864,
            ..
        }
    ));
}
#[tokio::test]
async fn local_native_dispatch_preserves_generic_read_encodings() {
    let fixture = Fixture::new();
    let store = InMemoryStore::CommunityShards(Arc::new(
        CommunityMemoryShards::open(fixture.memory(16), false)
            .await
            .unwrap(),
    ));
    store
        .key_set(KeyValue::new(
            b"integer".to_vec(),
            42i64.to_be_bytes().to_vec(),
        ))
        .await
        .unwrap();
    assert_eq!(
        store.key_get::<i64>(b"integer".as_slice()).await.unwrap(),
        Some(42)
    );
    store
        .key_incr(KeyValue::new(b"counter".to_vec(), 7))
        .await
        .unwrap();
    assert!(
        store
            .key_get::<Raw>(b"counter".as_slice())
            .await
            .unwrap()
            .is_none()
    );
    assert!(store.try_lock(1, b"lock", 20).await.unwrap());
    assert_eq!(
        store
            .key_get::<Raw>(KeyValue::<()>::build_key(1, b"lock"))
            .await
            .unwrap(),
        Some(Raw(vec![]))
    );
    assert!(store.try_lease(2, b"lease", u64::MAX, 20).await.unwrap());
    assert_eq!(
        store
            .key_get::<Raw>(KeyValue::<()>::build_key(2, b"lease"))
            .await
            .unwrap(),
        Some(Raw(u64::MAX.to_be_bytes().to_vec()))
    );
}

#[cfg(feature = "redis")]
mod remote {
    use super::*;
    struct Server {
        process: std::process::Child,
        port: u16,
        _fixture: Fixture,
    }
    impl Server {
        async fn start() -> Self {
            let binary = std::env::var_os("STALWART_TEST_REDIS_BINARY").expect(
                "set STALWART_TEST_REDIS_BINARY to a local Redis/Valkey binary for synthetic tests",
            );
            let fixture = Fixture::new();
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let port = listener.local_addr().unwrap().port();
            drop(listener);
            let process = std::process::Command::new(binary)
                .args([
                    "--bind",
                    "127.0.0.1",
                    "--port",
                    &port.to_string(),
                    "--save",
                    "",
                    "--appendonly",
                    "no",
                    "--protected-mode",
                    "yes",
                    "--dir",
                    fixture.0.to_str().unwrap(),
                ])
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .spawn()
                .unwrap();
            let server = Self {
                process,
                port,
                _fixture: fixture,
            };
            for _ in 0..100 {
                if tokio::net::TcpStream::connect((std::net::Ipv4Addr::LOCALHOST, port))
                    .await
                    .is_ok()
                {
                    return server;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            panic!("disposable loopback Redis did not become ready");
        }
        fn config(&self, fixture: &Fixture) -> MemoryConfig {
            let mut config = fixture.memory(4);
            for (db, shard) in config.shards.iter_mut().enumerate() {
                shard.backend = MemoryBackend::Redis {
                    url: format!("redis://127.0.0.1:{}/{db}", self.port),
                };
            }
            config
        }
        async fn command<T: redis::FromRedisValue>(&self, db: u8, command: &str) -> T {
            let client =
                redis::Client::open(format!("redis://127.0.0.1:{}/{db}", self.port)).unwrap();
            let mut connection = client.get_multiplexed_async_connection().await.unwrap();
            redis::cmd(command)
                .query_async(&mut connection)
                .await
                .unwrap()
        }
    }
    impl Drop for Server {
        fn drop(&mut self) {
            let _ = self.process.kill();
            let _ = self.process.wait();
        }
    }
    #[test]
    fn remote_endpoint_policy_requires_verified_tls() {
        for url in [
            "redis://example.com:6379/0",
            "rediss://example.com:6379/0#insecure",
            "redis://localhost:6379/0",
        ] {
            assert!(super::super::memory::redis_identity(url).is_err());
        }
        for url in [
            "rediss://example.com:6379/0",
            "redis://127.0.0.1:6379/0",
            "redis://[::1]:6379/0",
        ] {
            assert!(super::super::memory::redis_identity(url).is_ok(), "{url}");
        }
        let first = super::super::memory::redis_identity("rediss://user:secret@example.com:6379/0")
            .unwrap();
        let rotated =
            super::super::memory::redis_identity("rediss://user:rotated@example.com:6379/0")
                .unwrap();
        assert_eq!(first, rotated);
        assert!(!first.contains("secret"));
    }
    #[tokio::test]
    #[ignore = "requires a disposable local Redis/Valkey binary"]
    async fn redis_native_atomic_counters_leases_and_fail_closed_reset() {
        let server = Server::start().await;
        let fixture = Fixture::new();
        let config = server.config(&fixture);
        let backend = Arc::new(
            CommunityMemoryShards::open(config.clone(), true)
                .await
                .unwrap(),
        );
        assert!(backend.is_remote());
        let store = InMemoryStore::CommunityShards(backend.clone());
        let exact = (1i64 << 53) + 9;
        assert_eq!(
            store
                .key_incr(KeyValue::new(b"precise".to_vec(), exact))
                .await
                .unwrap(),
            exact
        );
        assert_eq!(
            store
                .key_incr(KeyValue::new(b"precise".to_vec(), 1))
                .await
                .unwrap(),
            exact + 1
        );
        store
            .key_incr(KeyValue::new(b"overflow".to_vec(), i64::MAX))
            .await
            .unwrap();
        assert!(
            store
                .key_incr(KeyValue::new(b"overflow".to_vec(), 1))
                .await
                .is_err()
        );
        assert_eq!(
            store
                .key_incr(KeyValue::new(b"overflow".to_vec(), 0))
                .await
                .unwrap(),
            i64::MAX
        );
        let mut tasks = tokio::task::JoinSet::new();
        for _ in 0..8 {
            let store = store.clone();
            tasks.spawn(async move {
                for _ in 0..20 {
                    store
                        .key_incr(KeyValue::new(b"concurrent".to_vec(), 1))
                        .await
                        .unwrap();
                }
            });
        }
        while let Some(result) = tasks.join_next().await {
            result.unwrap();
        }
        assert_eq!(
            store
                .key_incr(KeyValue::new(b"concurrent".to_vec(), 0))
                .await
                .unwrap(),
            160
        );
        assert!(store.try_lease(1, b"lease", u64::MAX, 20).await.unwrap());
        assert_eq!(
            store.key_get::<Raw>(b"precise".as_slice()).await.unwrap(),
            Some(Raw((exact + 1).to_string().into_bytes()))
        );
        assert_eq!(
            store
                .key_get::<Raw>(KeyValue::<()>::build_key(1, b"lease"))
                .await
                .unwrap(),
            Some(Raw(u64::MAX.to_string().into_bytes()))
        );
        assert!(store.try_lock(9, b"lock", 20).await.unwrap());
        let expiry = store
            .key_get::<String>(KeyValue::<()>::build_key(9, b"lock"))
            .await
            .unwrap()
            .unwrap()
            .parse::<u64>()
            .unwrap();
        assert!(expiry >= crate::write::now() + 19);
        store
            .key_set(KeyValue::new(
                b"integer".to_vec(),
                42i64.to_be_bytes().to_vec(),
            ))
            .await
            .unwrap();
        assert_eq!(
            store.key_get::<i64>(b"integer".as_slice()).await.unwrap(),
            Some(42)
        );
        assert!(!store.renew_lease(1, b"lease", 2, 20).await.unwrap());
        assert!(!store.release_lease(1, b"lease", 2).await.unwrap());
        assert!(store.renew_lease(1, b"lease", u64::MAX, 20).await.unwrap());
        assert!(store.release_lease(1, b"lease", u64::MAX).await.unwrap());
        for key in [
            b"literal*?[a]/1".as_slice(),
            b"literal*?[a]/2",
            b"literal-other",
        ] {
            store
                .key_set(KeyValue::new(key.to_vec(), b"v".to_vec()))
                .await
                .unwrap();
        }
        store.key_delete_prefix(b"literal*?[a]/").await.unwrap();
        assert!(
            !store
                .key_exists(b"literal*?[a]/1".as_slice())
                .await
                .unwrap()
        );
        assert!(store.key_exists(b"literal-other".as_slice()).await.unwrap());
        let _: String = server.command(0, "FLUSHDB").await;
        let key = (0..100)
            .map(|index| format!("reset-{index}").into_bytes())
            .find(|key| backend.shard_id(key) == "a")
            .unwrap();
        assert!(store.key_incr(KeyValue::new(key, 1)).await.is_err());
        assert!(CommunityMemoryShards::open(config, true).await.is_err());
        let size: u64 = server.command(0, "DBSIZE").await;
        assert_eq!(size, 0);
    }
    #[tokio::test]
    #[ignore = "requires a disposable local Redis/Valkey binary"]
    async fn redis_nonempty_initialization_and_unavailable_shard_are_errors() {
        let mut server = Server::start().await;
        let fixture = Fixture::new();
        let config = server.config(&fixture);
        let client = redis::Client::open(format!("redis://127.0.0.1:{}/0", server.port)).unwrap();
        let mut connection = client.get_multiplexed_async_connection().await.unwrap();
        let _: () = redis::cmd("SET")
            .arg("legacy")
            .arg("preserved")
            .query_async(&mut connection)
            .await
            .unwrap();
        assert!(CommunityMemoryShards::open(config, true).await.is_err());
        let value: String = redis::cmd("GET")
            .arg("legacy")
            .query_async(&mut connection)
            .await
            .unwrap();
        assert_eq!(value, "preserved");
        let _: String = server.command(0, "FLUSHDB").await;
        let fresh = Fixture::new();
        let backend = CommunityMemoryShards::open(server.config(&fresh), true)
            .await
            .unwrap();
        server.process.kill().unwrap();
        server.process.wait().unwrap();
        let start = std::time::Instant::now();
        assert!(
            backend
                .key_incr(KeyValue::new(b"unavailable".to_vec(), 1), 100)
                .await
                .is_err()
        );
        assert!(start.elapsed() < Duration::from_secs(7));
    }
    #[tokio::test]
    #[ignore = "requires a disposable local Redis/Valkey binary"]
    async fn redis_evicting_policy_is_rejected_before_marker_creation() {
        let server = Server::start().await;
        let fixture = Fixture::new();
        let client = redis::Client::open(format!("redis://127.0.0.1:{}/0", server.port)).unwrap();
        let mut connection = client.get_multiplexed_async_connection().await.unwrap();
        let _: () = redis::cmd("CONFIG")
            .arg("SET")
            .arg("maxmemory-policy")
            .arg("allkeys-lru")
            .query_async(&mut connection)
            .await
            .unwrap();
        assert!(
            CommunityMemoryShards::open(server.config(&fixture), true)
                .await
                .is_err()
        );
        let size: u64 = server.command(0, "DBSIZE").await;
        assert_eq!(size, 0);
        let _: () = redis::cmd("CONFIG")
            .arg("SET")
            .arg("maxmemory-policy")
            .arg("noeviction")
            .query_async(&mut connection)
            .await
            .unwrap();
        let fresh = Fixture::new();
        CommunityMemoryShards::open(server.config(&fresh), true)
            .await
            .unwrap();
    }
    #[tokio::test]
    #[ignore = "requires a disposable local Redis/Valkey binary"]
    async fn redis_prefix_partial_failure_returns_error_and_preserves_unaffected_keys() {
        let server = Server::start().await;
        let fixture = Fixture::new();
        let backend = CommunityMemoryShards::open(server.config(&fixture), true)
            .await
            .unwrap();
        let keys = ["a", "b"].map(|owner| {
            (0..100)
                .map(|index| format!("prefix/{index}").into_bytes())
                .find(|key| backend.shard_id(key) == owner)
                .unwrap()
        });
        for key in &keys {
            backend
                .key_set(KeyValue::new(key.clone(), b"value".to_vec()))
                .await
                .unwrap();
        }
        let neighbor = (0..100)
            .map(|index| format!("neighbor/{index}").into_bytes())
            .find(|key| backend.shard_id(key) == "a")
            .unwrap();
        backend
            .key_set(KeyValue::new(neighbor.clone(), b"preserved".to_vec()))
            .await
            .unwrap();
        let _: String = server.command(1, "FLUSHDB").await;
        assert!(backend.key_delete_prefix(b"prefix/").await.is_err());
        assert!(backend.key_exists(&neighbor).await.unwrap());
        assert!(!backend.key_exists(&keys[0]).await.unwrap());
        assert!(backend.key_exists(&keys[1]).await.is_err());
        // The reset leaf is not silently initialized or written by the failed fanout.
        let size: u64 = server.command(1, "DBSIZE").await;
        assert_eq!(size, 0);
    }
}
