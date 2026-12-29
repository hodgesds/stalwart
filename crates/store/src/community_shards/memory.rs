// SPDX-License-Identifier: AGPL-3.0-only
use super::layout::{self, Guard, Layout};
use super::local::LocalLeaf;
use crate::{Deserialize, dispatch::lookup::KeyValue};
use serde::{Deserialize as SerdeDeserialize, Serialize};
use std::{collections::BTreeMap, path::PathBuf, sync::Arc, time::Duration};
use tokio::sync::{Semaphore, SemaphorePermit};

#[derive(Clone, Serialize, SerdeDeserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum MemoryBackend {
    Local {
        max_entries: usize,
        #[serde(default = "default_max_bytes")]
        max_bytes: usize,
    },
    Redis {
        url: String,
    },
}
#[derive(Clone, Serialize, SerdeDeserialize)]
#[serde(deny_unknown_fields)]
pub struct MemoryShardConfig {
    pub id: String,
    pub backend: MemoryBackend,
}
#[derive(Clone, Serialize, SerdeDeserialize)]
#[serde(deny_unknown_fields)]
pub struct MemoryConfig {
    pub selected: registry::schema::structs::InMemoryStore,
    pub anchor: PathBuf,
    pub namespace: String,
    #[serde(default)]
    pub initialize: bool,
    pub slot_owners: Vec<String>,
    pub shards: Vec<MemoryShardConfig>,
}
fn default_max_bytes() -> usize {
    64 * 1024 * 1024
}
enum Leaf {
    Local(Arc<LocalLeaf>),
    #[cfg(feature = "redis")]
    Redis(RemoteLeaf),
}
pub struct CommunityMemoryShards {
    layout: Layout,
    guard: Guard,
    leaves: BTreeMap<String, Leaf>,
    data_prefix: Vec<u8>,
    operations: Semaphore,
    remote: bool,
}
impl std::fmt::Debug for CommunityMemoryShards {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CommunityMemoryShards")
            .field("namespace", &self.layout.namespace)
            .field("shards", &self.leaves.len())
            .field("remote", &self.remote)
            .finish()
    }
}
impl CommunityMemoryShards {
    pub async fn open(config: MemoryConfig, coordinator_enabled: bool) -> Result<Self, String> {
        let mut identities = BTreeMap::new();
        let mut remote = true;
        for shard in &config.shards {
            layout::identifier(&shard.id)?;
            let identity = match &shard.backend {
                MemoryBackend::Local {
                    max_entries,
                    max_bytes,
                } => {
                    remote = false;
                    if !(1..=100_000_000).contains(max_entries) {
                        return Err("Community local shard max_entries must be 1..100000000".into());
                    }
                    if !(4096..=1024 * 1024 * 1024).contains(max_bytes) {
                        return Err(
                            "Community local shard max_bytes must be 4096..1073741824".into()
                        );
                    }
                    "local-non-evicting-v1".to_string()
                }
                MemoryBackend::Redis { url } => redis_identity(url)?,
            };
            if identities.insert(shard.id.clone(), identity).is_some() {
                return Err("Duplicate Community memory shard ID".into());
            }
        }
        if coordinator_enabled && !remote {
            return Err(
                "Community local memory shards cannot be used with a cluster coordinator".into(),
            );
        }
        let remote_identities = identities
            .values()
            .filter(|id| id.as_str() != "local-non-evicting-v1")
            .collect::<std::collections::BTreeSet<_>>();
        if remote_identities.len()
            != identities
                .values()
                .filter(|id| id.as_str() != "local-non-evicting-v1")
                .count()
        {
            return Err("Community Redis shards must address distinct databases".into());
        }
        let layout = Layout {
            format_version: 1,
            kind: "memory".into(),
            namespace: config.namespace,
            slot_owners: config.slot_owners,
            shards: identities,
        };
        layout.validate()?;
        let (guard, created) = Guard::open(config.anchor, &layout, config.initialize).await?;
        let mut data_prefix = b"\xffcommunity-memory-v1\0".to_vec();
        data_prefix.extend_from_slice(layout.namespace.as_bytes());
        data_prefix.push(0);
        let mut marker_prefix = data_prefix.clone();
        data_prefix.push(b'D');
        marker_prefix.push(b'M');
        let mut leaves = BTreeMap::new();
        for shard in config.shards {
            let leaf = match shard.backend {
                MemoryBackend::Local {
                    max_entries,
                    max_bytes,
                } => Leaf::Local(Arc::new(LocalLeaf::new(max_entries, max_bytes))),
                MemoryBackend::Redis { url } => {
                    #[cfg(feature = "redis")]
                    {
                        let mut marker_key = marker_prefix.clone();
                        marker_key.extend_from_slice(shard.id.as_bytes());
                        let marker_value = serde_json::to_vec(&(
                            1,
                            "community-memory",
                            guard.fingerprint,
                            &shard.id,
                        ))
                        .map_err(|_| "Could not encode memory shard identity".to_string())?;
                        Leaf::Redis(RemoteLeaf::open(url, marker_key, marker_value, created).await?)
                    }
                    #[cfg(not(feature = "redis"))]
                    {
                        let _ = (url, created);
                        return Err("Community Redis shards require the redis build feature".into());
                    }
                }
            };
            leaves.insert(shard.id, leaf);
        }
        Ok(Self {
            layout,
            guard,
            leaves,
            data_prefix,
            operations: Semaphore::new(64),
            remote,
        })
    }
    pub fn is_remote(&self) -> bool {
        self.remote
    }
    pub fn shard_id(&self, key: &[u8]) -> &str {
        self.layout.owner(key)
    }
    fn permit(&self) -> trc::Result<SemaphorePermit<'_>> {
        self.operations
            .try_acquire()
            .map_err(|_| layout::error("Community memory operations are saturated"))
    }
    fn physical(&self, key: &[u8]) -> trc::Result<Vec<u8>> {
        if key.len() > 65536 {
            return Err(layout::error("Community memory key exceeds size limit"));
        }
        let mut physical = self.data_prefix.clone();
        physical.extend_from_slice(key);
        Ok(physical)
    }
    async fn selected(&self, key: &[u8]) -> trc::Result<(&Leaf, Vec<u8>)> {
        bounded(self.guard.verify()).await?;
        Ok((
            self.leaves
                .get(self.layout.owner(key))
                .ok_or_else(|| layout::error("Community memory shard is missing"))?,
            self.physical(key)?,
        ))
    }
    pub async fn key_set(&self, kv: KeyValue<Vec<u8>>) -> trc::Result<()> {
        validate_ttl(kv.expires)?;
        let _permit = self.permit()?;
        if kv.value.len() > 1024 * 1024 {
            return Err(layout::error("Community memory value exceeds 1 MiB limit"));
        }
        let (leaf, key) = self.selected(&kv.key).await?;
        match leaf {
            Leaf::Local(store) => store.key_set(key, kv.value, kv.expires, crate::write::now()),
            #[cfg(feature = "redis")]
            Leaf::Redis(store) => {
                store
                    .command::<()>(&key, "set", &[kv.value, ttl(kv.expires)?])
                    .await
            }
        }
    }
    pub async fn key_incr(&self, kv: KeyValue<i64>, time: u64) -> trc::Result<i64> {
        validate_ttl(kv.expires)?;
        let _permit = self.permit()?;
        let (leaf, key) = self.selected(&kv.key).await?;
        match leaf {
            Leaf::Local(store) => store.key_incr(key, kv.value, kv.expires, time),
            #[cfg(feature = "redis")]
            Leaf::Redis(store) => {
                store
                    .command(
                        &key,
                        "incr",
                        &[kv.value.to_string().into_bytes(), ttl(kv.expires)?],
                    )
                    .await
            }
        }
    }
    pub async fn key_get<T: Deserialize>(&self, key: &[u8]) -> trc::Result<Option<T>> {
        let _permit = self.permit()?;
        let (leaf, key) = self.selected(key).await?;
        match leaf {
            Leaf::Local(store) => store.key_get(&key, crate::write::now()),
            #[cfg(feature = "redis")]
            Leaf::Redis(store) => store
                .command::<Option<Vec<u8>>>(&key, "get", &[])
                .await?
                .map(T::deserialize_owned)
                .transpose(),
        }
    }
    pub async fn key_exists(&self, key: &[u8]) -> trc::Result<bool> {
        let _permit = self.permit()?;
        let (leaf, key) = self.selected(key).await?;
        match leaf {
            Leaf::Local(store) => Ok(store.key_exists(&key, crate::write::now())),
            #[cfg(feature = "redis")]
            Leaf::Redis(store) => store.command(&key, "exists", &[]).await,
        }
    }
    pub async fn key_delete(&self, key: &[u8]) -> trc::Result<bool> {
        let _permit = self.permit()?;
        let (leaf, key) = self.selected(key).await?;
        match leaf {
            Leaf::Local(store) => Ok(store.key_delete(&key, crate::write::now())),
            #[cfg(feature = "redis")]
            Leaf::Redis(store) => store.command(&key, "delete", &[]).await,
        }
    }
    pub async fn key_delete_prefix(&self, prefix: &[u8]) -> trc::Result<()> {
        let _permit = self.permit()?;
        if prefix.is_empty() {
            return Ok(());
        }
        bounded(async {
            self.guard.verify().await?;
            let physical = self.physical(prefix)?;
            for leaf in self.leaves.values() {
                match leaf {
                    Leaf::Local(store) => store.key_delete_prefix(&physical)?,
                    #[cfg(feature = "redis")]
                    Leaf::Redis(store) => store.delete_prefix(&physical).await?,
                }
            }
            Ok(())
        })
        .await
    }
    pub async fn try_lock(&self, key: &[u8], duration: u64) -> trc::Result<bool> {
        validate_ttl(Some(duration))?;
        let _permit = self.permit()?;
        let (leaf, key) = self.selected(key).await?;
        match leaf {
            Leaf::Local(store) => store.try_lock(key, duration, crate::write::now()),
            #[cfg(feature = "redis")]
            Leaf::Redis(store) => {
                store
                    .command(
                        &key,
                        "try_lock",
                        &[ttl(Some(duration))?, lock_value(duration)?],
                    )
                    .await
            }
        }
    }
    pub async fn renew_lock(&self, key: &[u8], duration: u64) -> trc::Result<()> {
        validate_ttl(Some(duration))?;
        let _permit = self.permit()?;
        let (leaf, key) = self.selected(key).await?;
        match leaf {
            Leaf::Local(store) => store.renew_lock(key, duration, crate::write::now()),
            #[cfg(feature = "redis")]
            Leaf::Redis(store) => {
                store
                    .command(
                        &key,
                        "renew_lock",
                        &[ttl(Some(duration))?, lock_value(duration)?],
                    )
                    .await
            }
        }
    }
    pub async fn try_lease(&self, key: &[u8], token: u64, duration: u64) -> trc::Result<bool> {
        validate_ttl(Some(duration))?;
        let _permit = self.permit()?;
        let (leaf, key) = self.selected(key).await?;
        match leaf {
            Leaf::Local(store) => store.try_lease(key, token, duration, crate::write::now()),
            #[cfg(feature = "redis")]
            Leaf::Redis(store) => {
                store
                    .command(
                        &key,
                        "try_lease",
                        &[token.to_string().into_bytes(), ttl(Some(duration))?],
                    )
                    .await
            }
        }
    }
    pub async fn renew_lease(&self, key: &[u8], token: u64, duration: u64) -> trc::Result<bool> {
        validate_ttl(Some(duration))?;
        let _permit = self.permit()?;
        let (leaf, key) = self.selected(key).await?;
        match leaf {
            Leaf::Local(store) => store.renew_lease(&key, token, duration, crate::write::now()),
            #[cfg(feature = "redis")]
            Leaf::Redis(store) => {
                store
                    .command(
                        &key,
                        "renew_lease",
                        &[token.to_string().into_bytes(), ttl(Some(duration))?],
                    )
                    .await
            }
        }
    }
    pub async fn release_lease(&self, key: &[u8], token: u64) -> trc::Result<bool> {
        let _permit = self.permit()?;
        let (leaf, key) = self.selected(key).await?;
        match leaf {
            Leaf::Local(store) => Ok(store.release_lease(&key, token, crate::write::now())),
            #[cfg(feature = "redis")]
            Leaf::Redis(store) => {
                store
                    .command(&key, "release_lease", &[token.to_string().into_bytes()])
                    .await
            }
        }
    }
}
async fn bounded<T>(future: impl Future<Output = trc::Result<T>>) -> trc::Result<T> {
    tokio::time::timeout(Duration::from_secs(5), future)
        .await
        .map_err(|_| {
            layout::error(
                "Community shard operation timed out; result may be unknown and was not retried",
            )
        })?
}
fn validate_ttl(value: Option<u64>) -> trc::Result<()> {
    if value.is_some_and(|value| !(1..=i32::MAX as u64).contains(&value)) {
        return Err(layout::error("Community TTL must be 1..2147483647 seconds"));
    }
    Ok(())
}
#[cfg(feature = "redis")]
fn lock_value(duration: u64) -> trc::Result<Vec<u8>> {
    crate::write::now()
        .checked_add(duration)
        .map(|expiry| expiry.to_string().into_bytes())
        .ok_or_else(|| layout::error("Community expiry exceeds supported clock range"))
}
#[cfg(feature = "redis")]
fn ttl(value: Option<u64>) -> trc::Result<Vec<u8>> {
    validate_ttl(value)?;
    Ok(value
        .map(|value| value.to_string().into_bytes())
        .unwrap_or_default())
}
#[cfg(feature = "redis")]
pub(super) fn redis_identity(url: &str) -> Result<String, String> {
    use redis::IntoConnectionInfo;
    let info = url
        .into_connection_info()
        .map_err(|_| "Invalid Community Redis endpoint".to_string())?;
    let (host, port, tls) = match info.addr() {
        redis::ConnectionAddr::Tcp(host, port) if host.trim_matches(['[', ']']).parse::<std::net::IpAddr>()
            .is_ok_and(|address| address.is_loopback()) => (host, port, false),
        redis::ConnectionAddr::TcpTls { host, port, insecure: false, .. } => (host, port, true),
        _ => return Err("Community Redis requires verified rediss; plaintext is allowed only for numeric loopback endpoints".into()),
    };
    Ok(format!(
        "redis-single-v1:{}:{host}:{port}:db={}",
        if tls { "tls" } else { "loopback" },
        info.redis_settings().db()
    ))
}
#[cfg(not(feature = "redis"))]
fn redis_identity(_: &str) -> Result<String, String> {
    Err("Community Redis shards require the redis build feature".into())
}

#[cfg(feature = "redis")]
struct RemoteLeaf {
    store: Arc<crate::backend::redis::RedisStore>,
    marker_key: Vec<u8>,
    marker_value: Vec<u8>,
    script: redis::Script,
}
#[cfg(feature = "redis")]
impl RemoteLeaf {
    async fn open(
        url: String,
        marker_key: Vec<u8>,
        marker_value: Vec<u8>,
        initialize: bool,
    ) -> Result<Self, String> {
        let config = registry::schema::structs::RedisStore {
            url,
            pool_max_connections: 8,
            allow_invalid_certs: false,
            ..Default::default()
        };
        let crate::InMemoryStore::Redis(store) =
            crate::backend::redis::RedisStore::open_single(config)
                .await
                .map_err(|_| "Could not construct Community Redis shard".to_string())?
        else {
            return Err("Unexpected Community Redis backend".into());
        };
        let value = Self {
            store,
            marker_key,
            marker_value,
            script: redis::Script::new(COMMAND_SCRIPT),
        };
        bounded(value.initialize(initialize)).await.map_err(|_| {
            "Community Redis shard identity is invalid, unavailable, nonempty at initialization, or its noeviction policy could not be verified"
                .to_string()
        })?;
        Ok(value)
    }
    async fn initialize(&self, allow_create: bool) -> trc::Result<()> {
        let crate::backend::redis::RedisPool::Single(pool) = &self.store.pool else {
            return Err(layout::error(
                "Community Redis shard must be a single backend",
            ));
        };
        let mut conn = pool
            .get()
            .await
            .map_err(|_| layout::error("Community Redis shard connection failed"))?;
        // An evicting Redis cache can silently reset a live rate counter while
        // retaining its identity marker. Require a dedicated non-evicting leaf.
        let memory: String = redis::cmd("INFO")
            .arg("MEMORY")
            .query_async(&mut *conn)
            .await
            .map_err(|_| {
                layout::error("Community Redis noeviction policy could not be verified")
            })?;
        let mut policies = memory
            .lines()
            .filter_map(|line| line.strip_prefix("maxmemory_policy:"))
            .map(str::trim);
        if policies.next() != Some("noeviction") || policies.next().is_some() {
            return Err(layout::error(
                "Community Redis shards require maxmemory-policy=noeviction",
            ));
        }
        let script = redis::Script::new(
            "local existing=redis.call('GET',KEYS[1]); if existing then return existing end; if ARGV[2]~='1' or redis.call('DBSIZE')~=0 then return redis.error_reply('COMMUNITY_SHARD_NOT_EMPTY_OR_UNINITIALIZED') end; redis.call('SET',KEYS[1],ARGV[1],'NX'); return redis.call('GET',KEYS[1])",
        );
        let actual: Vec<u8> = script
            .key(&self.marker_key)
            .arg(&self.marker_value)
            .arg(if allow_create { "1" } else { "0" })
            .invoke_async(&mut *conn)
            .await
            .map_err(|_| layout::error("Community Redis shard identity initialization failed"))?;
        if actual != self.marker_value {
            return Err(layout::error("Community Redis shard identity mismatch"));
        }
        Ok(())
    }
    async fn command<T: redis::FromRedisValue>(
        &self,
        key: &[u8],
        operation: &str,
        args: &[Vec<u8>],
    ) -> trc::Result<T> {
        bounded(async {
            let crate::backend::redis::RedisPool::Single(pool) = &self.store.pool else {
                return Err(layout::error("Unexpected Community Redis backend"));
            };
            let mut conn = pool
                .get()
                .await
                .map_err(|_| layout::error("Community Redis shard unavailable"))?;
            let mut invocation = self.script.prepare_invoke();
            invocation
                .key(&self.marker_key)
                .key(key)
                .arg(&self.marker_value)
                .arg(operation);
            for arg in args {
                invocation.arg(arg);
            }
            invocation.invoke_async(&mut *conn).await.map_err(|_| {
                layout::error("Community Redis operation failed or shard identity is missing")
            })
        })
        .await
    }
    async fn delete_prefix(&self, prefix: &[u8]) -> trc::Result<()> {
        let mut cursor = 0u64;
        for _ in 0..1024 {
            let (next, _deleted): (u64, u64) = self
                .command(prefix, "delete_prefix", &[cursor.to_string().into_bytes()])
                .await?;
            if next == 0 {
                return Ok(());
            }
            cursor = next;
        }
        Err(layout::error(
            "Community prefix deletion reached its scan bound; partial progress requires an explicit retry",
        ))
    }
}

// Identity validation and the data operation run atomically in one Redis script.
#[cfg(feature = "redis")]
const COMMAND_SCRIPT: &str = r#"
if redis.call('GET',KEYS[1])~=ARGV[1] then return redis.error_reply('COMMUNITY_SHARD_IDENTITY') end
local op=ARGV[2]
if op=='set' then
 if ARGV[4]=='' then return redis.call('SET',KEYS[2],ARGV[3]) end
 return redis.call('SET',KEYS[2],ARGV[3],'EX',ARGV[4])
elseif op=='incr' then
 redis.call('INCRBY',KEYS[2],ARGV[3])
 local value=redis.call('GET',KEYS[2])
 if ARGV[4]~='' then redis.call('EXPIRE',KEYS[2],ARGV[4]) end
 return value
elseif op=='get' then
 if redis.call('STRLEN',KEYS[2])>1048576 then return redis.error_reply('COMMUNITY_VALUE_TOO_LARGE') end
 return redis.call('GET',KEYS[2])
elseif op=='exists' then return redis.call('EXISTS',KEYS[2])
elseif op=='delete' then return redis.call('DEL',KEYS[2])
elseif op=='try_lock' then return redis.call('SET',KEYS[2],ARGV[4],'NX','EX',ARGV[3]) and 1 or 0
elseif op=='renew_lock' then return redis.call('SET',KEYS[2],ARGV[4],'EX',ARGV[3])
elseif op=='try_lease' then return redis.call('SET',KEYS[2],ARGV[3],'NX','EX',ARGV[4]) and 1 or 0
elseif op=='renew_lease' then
 if redis.call('GET',KEYS[2])==ARGV[3] then return redis.call('EXPIRE',KEYS[2],ARGV[4]) end
 return 0
elseif op=='release_lease' then
 if redis.call('GET',KEYS[2])==ARGV[3] then return redis.call('DEL',KEYS[2]) end
 return 0
elseif op=='delete_prefix' then
 local page=redis.call('SCAN',ARGV[3],'COUNT',128)
 local deleted=0
 for _,key in ipairs(page[2]) do
  if string.sub(key,1,string.len(KEYS[2]))==KEYS[2] then deleted=deleted+redis.call('DEL',key) end
 end
 return {page[1],deleted}
end
return redis.error_reply('COMMUNITY_UNKNOWN_OPERATION')
"#;
