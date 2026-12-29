// SPDX-License-Identifier: AGPL-3.0-only
//! Private, bounded, encrypted local retention. Native server integration is in
//! `community_recovery`; no Enterprise archival code is used.
use registry::schema::enums::{CompressionAlgo, SymmetricCipher};
use serde::{Deserialize, Serialize};
use std::{
    fs::File,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};
use store::write::blob_codec::{BlobEncryption, BlobFormat, BlobKey, BlobKeyring, BlobOpts};

const META_LIMIT: usize = 32 * 1024;
const STATE_LIMIT: usize = 4 * META_LIMIT;
const MAX_RECORDS: usize = 1000;
const MAX_ENTRIES: usize = 2 * MAX_RECORDS + 32;
const KEY_ID: u32 = 0x4352_0001;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Failure {
    Invalid,
    Unavailable,
    Capacity,
    NotFound,
    Expired,
    Conflict,
    NeedsAttention,
}
impl Failure {
    pub fn code(self) -> &'static str {
        match self {
            Self::Invalid => "invalid_recovery_configuration_or_input",
            Self::Unavailable => "recovery_storage_unavailable",
            Self::Capacity => "recovery_capacity_reached",
            Self::NotFound => "recovery_record_not_found",
            Self::Expired => "recovery_record_expired",
            Self::Conflict => "recovery_state_conflict",
            Self::NeedsAttention => "recovery_needs_attention",
        }
    }
}
pub type Result<T> = std::result::Result<T, Failure>;

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Config {
    pub instance_id: String,
    #[serde(default)]
    pub initialize: bool,
    pub directory: PathBuf,
    pub key_file: PathBuf,
    pub retention_seconds: u64,
    pub max_bytes: u64,
    pub max_records: usize,
    pub max_message_bytes: usize,
    pub operator_ids: Vec<u32>,
    #[serde(default)]
    pub capture_account_ids: Vec<u32>,
    #[serde(default)]
    pub capture_all_accounts: bool,
    #[serde(default)]
    pub allow_cross_account_restore: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Identity {
    pub account_id: u32,
    pub name: String,
    pub created_at: i64,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Envelope {
    pub instance_id: String,
    pub source: Identity,
    pub document_id: u32,
    pub received_at: u64,
    pub message_bytes: usize,
    pub keywords: Vec<String>,
    pub mailbox_ids: Vec<u32>,
    pub change_id: u64,
    pub created_at: u64,
    pub expires_at: u64,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    Ready,
    Pending,
    NeedsAttention,
    Restored,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Receipt {
    pub document_id: u32,
    pub target: Identity,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Record {
    pub id: String,
    pub envelope: Envelope,
    pub capture_key: String,
    pub status: Status,
    pub request_id: Option<String>,
    pub target: Option<Identity>,
    pub receipt: Option<Receipt>,
}

pub enum Claim {
    New(Box<Record>, Vec<u8>),
    Completed(Receipt),
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Manifest {
    version: u32,
    instance_id: String,
    key_fingerprint: String,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct IdentityBinding {
    identity: Identity,
    expires_at: u64,
}

pub struct Retention {
    pub config: Config,
    opts: BlobOpts,
    keys: BlobKeyring,
    _instance_lock: File,
    operation: Mutex<()>,
}

pub fn id_valid(value: &str) -> bool {
    value.len() == 32
        && value
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}
pub fn now() -> u64 {
    store::write::now()
}

fn filesystem_error(error: utils::private_fs::Error) -> Failure {
    match error {
        utils::private_fs::Error::Invalid => Failure::Invalid,
        utils::private_fs::Error::Unavailable => Failure::Unavailable,
        utils::private_fs::Error::Capacity => Failure::Capacity,
        utils::private_fs::Error::Conflict => Failure::Conflict,
    }
}
fn private_file(path: &Path, limit: usize) -> Result<Vec<u8>> {
    utils::private_fs::private_file(path, limit).map_err(filesystem_error)
}
fn private_dir(path: &Path) -> Result<()> {
    utils::private_fs::ensure_private_dir(path).map_err(filesystem_error)
}

impl Config {
    pub fn read(path: &Path) -> Result<Self> {
        let value: Self = serde_json::from_slice(&private_file(path, META_LIMIT)?)
            .map_err(|_| Failure::Invalid)?;
        if !id_valid(&value.instance_id)
            || !value.directory.is_absolute()
            || !value.key_file.is_absolute()
            || !(60..=30 * 86400).contains(&value.retention_seconds)
            || !(1024 * 1024..=1024 * 1024 * 1024 * 1024).contains(&value.max_bytes)
            || !(1..=MAX_RECORDS).contains(&value.max_records)
            || !(1..=64 * 1024 * 1024).contains(&value.max_message_bytes)
            || value.max_message_bytes as u64 > value.max_bytes
            || value.operator_ids.is_empty()
            || value.operator_ids.len() > 64
            || value.capture_account_ids.len() > 10000
            || (value.capture_all_accounts == !value.capture_account_ids.is_empty())
        {
            return Err(Failure::Invalid);
        }
        Ok(value)
    }
    pub fn captures(&self, account: u32) -> bool {
        self.capture_all_accounts || self.capture_account_ids.contains(&account)
    }
}

impl Retention {
    pub fn open(config: Config) -> Result<Arc<Self>> {
        let existed = config
            .directory
            .try_exists()
            .map_err(|_| Failure::Unavailable)?;
        if !existed && !config.initialize {
            return Err(Failure::Unavailable);
        }
        private_dir(&config.directory)?;
        let established =
            std::fs::symlink_metadata(config.directory.join("manifest.encrypted")).is_ok();
        if established {
            // Bootstrap authorization is one-shot, never a fallback after loss.
            if config.initialize {
                return Err(Failure::Conflict);
            }
            for name in ["records", "states", "identities"] {
                let directory = config.directory.join(name);
                if !directory.try_exists().map_err(|_| Failure::Unavailable)? {
                    return Err(Failure::Unavailable);
                }
                private_dir(&directory)?;
            }
        } else {
            if !config.initialize {
                return Err(Failure::Unavailable);
            }
            if std::fs::read_dir(&config.directory)
                .map_err(|_| Failure::Unavailable)?
                .next()
                .is_some()
            {
                return Err(Failure::Invalid);
            }
            for name in ["records", "states", "identities"] {
                private_dir(&config.directory.join(name))?;
            }
        }
        let lock_path = config.directory.join("instance.lock");
        let lock = utils::private_fs::lock(&lock_path).map_err(|error| {
            // Preserve the existing startup contract for a second process.
            if error == utils::private_fs::Error::Conflict {
                Failure::Unavailable
            } else {
                filesystem_error(error)
            }
        })?;
        let encoded = String::from_utf8(private_file(&config.key_file, 256)?)
            .map_err(|_| Failure::Invalid)?;
        let key = Arc::new(
            BlobKey::from_base64(KEY_ID, SymmetricCipher::Aes256Gcm, encoded.trim())
                .map_err(|_| Failure::Invalid)?,
        );
        let fingerprint = key.fingerprint();
        let value = Arc::new(Self {
            config,
            opts: BlobOpts::new(CompressionAlgo::None, BlobEncryption::Key(key.clone())),
            keys: BlobKeyring::new(vec![key]),
            _instance_lock: lock,
            operation: Mutex::new(()),
        });
        let manifest = value.config.directory.join("manifest.encrypted");
        if established {
            let stored: Manifest = value.read_json(&manifest, "manifest", META_LIMIT)?;
            if stored.version != 1
                || stored.instance_id != value.config.instance_id
                || stored.key_fingerprint != fingerprint
            {
                return Err(Failure::Invalid);
            }
        } else {
            // Never adopt a pre-existing capsule directory using a fresh key.
            for name in ["records", "states", "identities"] {
                if std::fs::read_dir(value.config.directory.join(name))
                    .map_err(|_| Failure::Unavailable)?
                    .next()
                    .is_some()
                {
                    return Err(Failure::Invalid);
                }
            }
            value.write_json(
                &manifest,
                "manifest",
                &Manifest {
                    version: 1,
                    instance_id: value.config.instance_id.clone(),
                    key_fingerprint: fingerprint,
                },
                false,
            )?;
        }
        value.purge_expired()?;
        // Interrupted native restore is deliberately not eligible for retry.
        let _guard = value.operation.lock().map_err(|_| Failure::Unavailable)?;
        for id in value.record_ids()? {
            let mut record = value.read_state(&id)?;
            if record.status == Status::Pending {
                record.status = Status::NeedsAttention;
                value.write_state(&record)?;
            }
        }
        drop(_guard);
        Ok(value)
    }
    fn aad(&self, purpose: &str) -> Vec<u8> {
        format!(
            "community-recovery/v1/{}/{}",
            self.config.instance_id, purpose
        )
        .into_bytes()
    }
    fn decode(&self, purpose: &str, bytes: Vec<u8>) -> Result<Vec<u8>> {
        if !BlobFormat::of(&bytes).is_some_and(|format| format.key_id == Some(KEY_ID)) {
            return Err(Failure::Invalid);
        }
        self.keys
            .decode(&self.aad(purpose), bytes)
            .map_err(|_| Failure::Invalid)
    }
    fn read_json<T: for<'de> Deserialize<'de>>(
        &self,
        path: &Path,
        purpose: &str,
        limit: usize,
    ) -> Result<T> {
        let bytes = self.decode(purpose, private_file(path, limit + 256)?)?;
        if bytes.len() > limit {
            return Err(Failure::Invalid);
        }
        serde_json::from_slice(&bytes).map_err(|_| Failure::Invalid)
    }
    fn verify_lock(&self) -> Result<()> {
        utils::private_fs::verify_lock(
            &self.config.directory.join("instance.lock"),
            &self._instance_lock,
        )
        .map_err(filesystem_error)
    }
    fn atomic(&self, path: &Path, bytes: &[u8], replace: bool) -> Result<()> {
        self.verify_lock()?;
        utils::private_fs::atomic(path, bytes, replace).map_err(filesystem_error)
    }
    fn write_json<T: Serialize>(
        &self,
        path: &Path,
        purpose: &str,
        value: &T,
        replace: bool,
    ) -> Result<()> {
        self.write_json_limit(path, purpose, value, replace, META_LIMIT)
    }
    fn write_json_limit<T: Serialize>(
        &self,
        path: &Path,
        purpose: &str,
        value: &T,
        replace: bool,
        limit: usize,
    ) -> Result<()> {
        let plain = serde_json::to_vec(value).map_err(|_| Failure::Invalid)?;
        if plain.len() > limit {
            return Err(Failure::Invalid);
        }
        let encrypted = self
            .opts
            .encode(&self.aad(purpose), &plain)
            .map_err(|_| Failure::Invalid)?;
        self.atomic(path, &encrypted, replace)
    }
    fn state_path(&self, id: &str) -> Result<PathBuf> {
        if !id_valid(id) {
            return Err(Failure::Invalid);
        }
        Ok(self.config.directory.join("states").join(id))
    }
    fn payload_path(&self, id: &str) -> Result<PathBuf> {
        if !id_valid(id) {
            return Err(Failure::Invalid);
        }
        Ok(self.config.directory.join("records").join(id))
    }
    fn write_state(&self, record: &Record) -> Result<()> {
        self.write_json_limit(
            &self.state_path(&record.id)?,
            &format!("state/{}", record.id),
            record,
            true,
            STATE_LIMIT,
        )
    }
    fn read_state(&self, id: &str) -> Result<Record> {
        self.verify_lock()?;
        let path = self.state_path(id)?;
        if !path.exists() {
            return Err(Failure::NotFound);
        }
        let record: Record = self.read_json(&path, &format!("state/{id}"), STATE_LIMIT)?;
        if record.id != id || record.envelope.instance_id != self.config.instance_id {
            return Err(Failure::Invalid);
        }
        Ok(record)
    }
    fn record_ids(&self) -> Result<Vec<String>> {
        let mut ids = Vec::new();
        for entry in std::fs::read_dir(self.config.directory.join("states"))
            .map_err(|_| Failure::Unavailable)?
        {
            let entry = entry.map_err(|_| Failure::Unavailable)?;
            let name = entry.file_name();
            let name = name.to_str().ok_or(Failure::Invalid)?;
            if name.starts_with('.') {
                continue;
            }
            if ids.len() >= MAX_RECORDS {
                return Err(Failure::Capacity);
            }
            if !id_valid(name) {
                return Err(Failure::Invalid);
            }
            ids.push(name.to_owned());
        }
        Ok(ids)
    }
    fn remove_record(&self, id: &str) -> Result<()> {
        self.verify_lock()?;
        for path in [self.payload_path(id)?, self.state_path(id)?] {
            utils::private_fs::remove_file(&path).map_err(filesystem_error)?;
        }
        Ok(())
    }
    fn purge_locked(&self) -> Result<usize> {
        self.verify_lock()?;
        let mut purged = 0;
        for id in self.record_ids()? {
            let record = self.read_state(&id)?;
            if record.envelope.expires_at <= now() {
                self.remove_record(&record.id)?;
                purged += 1;
            }
        }
        // Crash-before-state or temporary files have no restore path. Bound
        // their lifetime using mtime and the same configured retention period.
        for directory in ["records", "states", "identities"] {
            let mut entries = 0;
            for entry in std::fs::read_dir(self.config.directory.join(directory))
                .map_err(|_| Failure::Unavailable)?
            {
                entries += 1;
                if entries > MAX_ENTRIES {
                    return Err(Failure::Capacity);
                }
                let entry = entry.map_err(|_| Failure::Unavailable)?;
                let name = entry.file_name();
                let name = name.to_str().ok_or(Failure::Invalid)?;
                let orphan = name.starts_with('.')
                    || (directory == "records" && !self.state_path(name)?.exists());
                let identity_expired = if directory == "identities" && !name.starts_with('.') {
                    let account = name.parse::<u32>().map_err(|_| Failure::Invalid)?;
                    let binding: IdentityBinding =
                        self.read_json(&entry.path(), &format!("identity/{account}"), META_LIMIT)?;
                    binding.expires_at <= now()
                } else {
                    false
                };
                let metadata =
                    std::fs::symlink_metadata(entry.path()).map_err(|_| Failure::Unavailable)?;
                if !metadata.is_file() || metadata.file_type().is_symlink() {
                    return Err(Failure::Invalid);
                }
                let expired = metadata
                    .modified()
                    .ok()
                    .and_then(|time| time.elapsed().ok())
                    .is_some_and(|age| age.as_secs() >= self.config.retention_seconds);
                if (orphan && expired) || identity_expired {
                    utils::private_fs::remove_file(&entry.path()).map_err(filesystem_error)?;
                }
            }
        }
        Ok(purged)
    }
    pub fn purge_expired(&self) -> Result<usize> {
        let _guard = self.operation.lock().map_err(|_| Failure::Unavailable)?;
        self.purge_locked()
    }
    pub fn save_identity(&self, identity: &Identity) -> Result<()> {
        let _guard = self.operation.lock().map_err(|_| Failure::Unavailable)?;
        self.purge_locked()?;
        let path = self
            .config
            .directory
            .join("identities")
            .join(identity.account_id.to_string());
        if path.exists() {
            let binding: IdentityBinding = self.read_json(
                &path,
                &format!("identity/{}", identity.account_id),
                META_LIMIT,
            )?;
            if binding.identity != *identity {
                return Err(Failure::Conflict);
            }
            // Retries never extend the original retention window.
            return Ok(());
        }
        let entries = std::fs::read_dir(self.config.directory.join("identities"))
            .map_err(|_| Failure::Unavailable)?
            .count();
        if entries >= self.config.max_records {
            return Err(Failure::Capacity);
        }
        self.ensure_capacity(META_LIMIT as u64 + 256)?;
        self.write_json(
            &path,
            &format!("identity/{}", identity.account_id),
            &IdentityBinding {
                identity: identity.clone(),
                expires_at: now().saturating_add(self.config.retention_seconds),
            },
            false,
        )
    }
    pub fn identity(&self, account: u32) -> Result<Identity> {
        let _guard = self.operation.lock().map_err(|_| Failure::Unavailable)?;
        self.purge_locked()?;
        let binding: IdentityBinding = self.read_json(
            &self
                .config
                .directory
                .join("identities")
                .join(account.to_string()),
            &format!("identity/{account}"),
            META_LIMIT,
        )?;
        Ok(binding.identity)
    }
    fn ensure_capacity(&self, additional: u64) -> Result<()> {
        let mut used = 0u64;
        for directory in ["records", "states", "identities"] {
            let mut entries = 0usize;
            for entry in std::fs::read_dir(self.config.directory.join(directory))
                .map_err(|_| Failure::Unavailable)?
            {
                entries += 1;
                if entries > MAX_ENTRIES {
                    return Err(Failure::Capacity);
                }
                let size = entry
                    .map_err(|_| Failure::Unavailable)?
                    .metadata()
                    .map_err(|_| Failure::Unavailable)?
                    .len();
                used = used.saturating_add(if directory == "states" {
                    size.max(STATE_LIMIT as u64 + 256)
                } else {
                    size
                });
            }
        }
        if used.saturating_add(additional) > self.config.max_bytes {
            Err(Failure::Capacity)
        } else {
            Ok(())
        }
    }
    pub fn capture(&self, mut envelope: Envelope, raw: &[u8]) -> Result<String> {
        if raw.len() > self.config.max_message_bytes
            || envelope.instance_id != self.config.instance_id
        {
            return Err(Failure::Capacity);
        }
        let _guard = self.operation.lock().map_err(|_| Failure::Unavailable)?;
        self.purge_locked()?;
        let capture_key = blake3::hash(
            &serde_json::to_vec(&(
                self.config.instance_id.as_str(),
                &envelope.source,
                envelope.document_id,
                envelope.change_id,
                blake3::hash(raw).as_bytes(),
            ))
            .map_err(|_| Failure::Invalid)?,
        )
        .to_hex()
        .to_string();
        let ids = self.record_ids()?;
        for id in &ids {
            let record = self.read_state(id)?;
            if record.capture_key == capture_key {
                // An interrupted erase can leave state after payload unlink.
                // Never acknowledge a retained copy from its state alone.
                if self.read_capsule(&record)? != raw {
                    return Err(Failure::Conflict);
                }
                return Ok(record.id);
            }
        }
        if ids.len() >= self.config.max_records {
            return Err(Failure::Capacity);
        }
        envelope.message_bytes = raw.len();
        envelope.created_at = now();
        envelope.expires_at = now().saturating_add(self.config.retention_seconds);
        let metadata = serde_json::to_vec(&envelope).map_err(|_| Failure::Invalid)?;
        if metadata.len() > META_LIMIT {
            return Err(Failure::Capacity);
        }
        let mut plain = Vec::with_capacity(4 + metadata.len() + raw.len());
        plain.extend_from_slice(&(metadata.len() as u32).to_be_bytes());
        plain.extend_from_slice(&metadata);
        plain.extend_from_slice(raw);
        let id = format!("{:032x}", rand::random::<u128>());
        let encrypted = self
            .opts
            .encode(&self.aad(&format!("capsule/{id}")), &plain)
            .map_err(|_| Failure::Invalid)?;
        if std::fs::read_dir(self.config.directory.join("records"))
            .map_err(|_| Failure::Unavailable)?
            .count()
            >= self.config.max_records
        {
            return Err(Failure::Capacity);
        }
        self.ensure_capacity(encrypted.len() as u64 + STATE_LIMIT as u64 + 256)?;
        self.atomic(&self.payload_path(&id)?, &encrypted, false)?;
        let record = Record {
            id: id.clone(),
            envelope,
            capture_key,
            status: Status::Ready,
            request_id: None,
            target: None,
            receipt: None,
        };
        self.write_state(&record)?;
        Ok(id)
    }
    pub fn list(
        &self,
        account: Option<u32>,
        after: Option<&str>,
        limit: usize,
    ) -> Result<Vec<Record>> {
        if limit == 0 || limit > 100 || after.is_some_and(|id| !id_valid(id)) {
            return Err(Failure::Invalid);
        }
        let _guard = self.operation.lock().map_err(|_| Failure::Unavailable)?;
        self.purge_locked()?;
        let mut ids = self.record_ids()?;
        ids.sort_unstable();
        let mut records = Vec::with_capacity(limit);
        for id in ids {
            if after.is_some_and(|after| id.as_str() <= after) {
                continue;
            }
            let record = self.read_state(&id)?;
            if account.is_none_or(|account| account == record.envelope.source.account_id) {
                records.push(record);
                if records.len() == limit {
                    break;
                }
            }
        }
        Ok(records)
    }
    pub fn record(&self, id: &str) -> Result<Record> {
        let _guard = self.operation.lock().map_err(|_| Failure::Unavailable)?;
        self.purge_locked()?;
        self.read_state(id)
    }
    /// No-ingest receipt lookup precedes the original-document existence fence.
    /// A restored mail can legitimately reuse the deleted document's native ID.
    pub fn completed(&self, id: &str, request: &str, target: &Identity) -> Result<Option<Receipt>> {
        if !id_valid(request) {
            return Err(Failure::Invalid);
        }
        let _guard = self.operation.lock().map_err(|_| Failure::Unavailable)?;
        self.purge_locked()?;
        let record = self.read_state(id)?;
        match record.status {
            Status::Ready => Ok(None),
            Status::Pending | Status::NeedsAttention => Err(Failure::NeedsAttention),
            Status::Restored => {
                if record.request_id.as_deref() != Some(request)
                    || record.target.as_ref() != Some(target)
                {
                    return Err(Failure::Conflict);
                }
                let receipt = record.receipt.ok_or(Failure::NeedsAttention)?;
                if receipt.target != *target {
                    return Err(Failure::NeedsAttention);
                }
                Ok(Some(receipt))
            }
        }
    }
    fn read_capsule(&self, record: &Record) -> Result<Vec<u8>> {
        let bytes = self.decode(
            &format!("capsule/{}", record.id),
            private_file(
                &self.payload_path(&record.id)?,
                self.config.max_message_bytes + META_LIMIT + 512,
            )?,
        )?;
        let prefix = bytes.get(..4).ok_or(Failure::Invalid)?;
        let length = u32::from_be_bytes(prefix.try_into().unwrap()) as usize;
        if length > META_LIMIT {
            return Err(Failure::Invalid);
        }
        let envelope: Envelope =
            serde_json::from_slice(bytes.get(4..4 + length).ok_or(Failure::Invalid)?)
                .map_err(|_| Failure::Invalid)?;
        if envelope != record.envelope {
            return Err(Failure::Invalid);
        }
        let raw = bytes.get(4 + length..).ok_or(Failure::Invalid)?.to_vec();
        if raw.len() > self.config.max_message_bytes || raw.len() != record.envelope.message_bytes {
            return Err(Failure::Capacity);
        }
        Ok(raw)
    }
    pub fn claim(&self, id: &str, request_id: &str, target: Identity) -> Result<Claim> {
        if !id_valid(request_id) {
            return Err(Failure::Invalid);
        }
        if serde_json::to_vec(&target)
            .map_err(|_| Failure::Invalid)?
            .len()
            > META_LIMIT
        {
            return Err(Failure::Invalid);
        }
        let _guard = self.operation.lock().map_err(|_| Failure::Unavailable)?;
        self.purge_locked()?;
        let mut record = self.read_state(id)?;
        if record.status == Status::Restored
            && record.request_id.as_deref() == Some(request_id)
            && record.target.as_ref() == Some(&target)
        {
            return record
                .receipt
                .map(Claim::Completed)
                .ok_or(Failure::NeedsAttention);
        }
        if record.status != Status::Ready {
            return Err(
                if matches!(record.status, Status::Pending | Status::NeedsAttention) {
                    Failure::NeedsAttention
                } else {
                    Failure::Conflict
                },
            );
        }
        let raw = self.read_capsule(&record)?;
        record.status = Status::Pending;
        record.request_id = Some(request_id.to_owned());
        record.target = Some(target);
        self.write_state(&record)?;
        Ok(Claim::New(Box::new(record), raw))
    }
    pub fn finish(&self, id: &str, request: &str, receipt: Option<Receipt>) -> Result<()> {
        let _guard = self.operation.lock().map_err(|_| Failure::Unavailable)?;
        let mut record = self.read_state(id)?;
        if record.status != Status::Pending || record.request_id.as_deref() != Some(request) {
            return Err(Failure::Conflict);
        }
        if receipt
            .as_ref()
            .is_some_and(|receipt| Some(&receipt.target) != record.target.as_ref())
        {
            return Err(Failure::Conflict);
        }
        record.status = if receipt.is_some() {
            Status::Restored
        } else {
            Status::NeedsAttention
        };
        record.receipt = receipt;
        self.write_state(&record)
    }
    pub fn erase(&self, id: &str) -> Result<()> {
        let _guard = self.operation.lock().map_err(|_| Failure::Unavailable)?;
        let record = self.read_state(id)?;
        if record.status == Status::Pending {
            return Err(Failure::NeedsAttention);
        }
        self.remove_record(id)
    }
}

#[cfg(test)]
#[path = "tests.rs"]
mod tests;
