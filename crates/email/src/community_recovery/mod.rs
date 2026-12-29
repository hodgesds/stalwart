// SPDX-License-Identifier: AGPL-3.0-only
//! Independent Community mail retention. Disabled unless a private startup
//! policy is explicitly configured; this is not account or groupware backup.
pub mod retention;

use crate::{
    mailbox::{INBOX_ID, lookup::MailboxLookup},
    message::{
        ingest::{EmailIngest, IngestEmail, IngestSource},
        messagedata::{EmailMessageData, MessageData},
        metadata::MetadataRow,
    },
};
use common::{Server, auth::AccessToken, network::memory::MemoryClass};
use mail_parser::MessageParser;
use registry::{
    schema::{enums::Permission, prelude::ObjectType, structs::Account},
    types::id::ObjectId,
};
use retention::{Claim, Config, Envelope, Failure, Identity, Receipt, Retention};
use serde::Deserialize;
use std::{
    collections::BTreeMap,
    net::IpAddr,
    path::Path,
    sync::{Arc, OnceLock},
    time::Duration,
};
use store::{ValueKey, dispatch::DocumentSet};
use types::{collection::Collection, field::EmailField, keyword::Keyword};

static RETENTION: OnceLock<Arc<Retention>> = OnceLock::new();

pub fn current() -> Option<Arc<Retention>> {
    RETENTION.get().cloned()
}

pub fn initialize() -> retention::Result<()> {
    let Some(path) = std::env::var_os("STALWART_COMMUNITY_RECOVERY_FILE") else {
        return Ok(());
    };
    let retention = Retention::open(Config::read(Path::new(&path))?)?;
    RETENTION
        .set(retention.clone())
        .map_err(|_| Failure::Conflict)?;
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(30));
        loop {
            interval.tick().await;
            let copy = retention.clone();
            if blocking(move || copy.purge_expired()).await.is_err() {
                audit("purge_failed", 0, 0, 0, "", "");
            }
        }
    });
    Ok(())
}

pub async fn blocking<T: Send + 'static>(
    operation: impl FnOnce() -> retention::Result<T> + Send + 'static,
) -> retention::Result<T> {
    tokio::task::spawn_blocking(operation)
        .await
        .map_err(|_| Failure::Unavailable)?
}

pub fn error(failure: Failure) -> trc::Error {
    trc::StoreEvent::FilesystemError
        .into_err()
        .details(failure.code())
}

/// Fixed bounded fields only. Never include RFC822, identity names, headers,
/// addresses, paths, configuration values or encryption material.
pub fn audit(
    outcome: &'static str,
    operator: u32,
    source: u32,
    target: u32,
    capsule: &str,
    request: &str,
) {
    trc::event!(
        Store(trc::StoreEvent::DataWrite),
        Details = "community_mail_recovery",
        Reason = outcome,
        CausedBy = operator,
        AccountId = source,
        Value = target,
        Id = if retention::id_valid(capsule) {
            capsule.to_owned()
        } else {
            String::new()
        },
        Key = if retention::id_valid(request) {
            request.to_owned()
        } else {
            String::new()
        }
    );
}

pub fn identity(account_id: u32, account: &Account) -> Identity {
    let (name, created_at) = match account {
        Account::User(value) => (&value.name, value.created_at.timestamp()),
        Account::Group(value) => (&value.name, value.created_at.timestamp()),
        Account::Resource(value) => (&value.name, value.created_at.timestamp()),
    };
    Identity {
        account_id,
        name: name.clone(),
        created_at,
    }
}

pub async fn fresh_identity(server: &Server, account_id: u32) -> trc::Result<Option<Identity>> {
    server
        .registry()
        .get_fresh(ObjectId::new(ObjectType::Account, account_id.into()))
        .await
        .map(|value| value.map(|value| identity(account_id, &Account::from(value))))
}

/// Before queueing account destruction, retain the exact original registry
/// identity and its mail while the original account is still available.
pub async fn before_account_destroy(
    server: &Server,
    account_id: u32,
    account: &Account,
) -> trc::Result<()> {
    let Some(retention) = current().filter(|r| r.config.captures(account_id)) else {
        return Ok(());
    };
    let identity = identity(account_id, account);
    let copy = retention.clone();
    let saved = identity.clone();
    blocking(move || copy.save_identity(&saved))
        .await
        .map_err(error)?;
    capture(server, retention, identity, &(), 0).await
}

/// Recheck capture before the asynchronous destruction task unlinks blobs.
/// Tasks predating opt-in require an operator decision; never guess identity.
pub async fn before_account_purge(
    server: &Server,
    account_id: u32,
    account_name: &str,
) -> trc::Result<()> {
    let Some(retention) = current().filter(|r| r.config.captures(account_id)) else {
        return Ok(());
    };
    let copy = retention.clone();
    let source = blocking(move || copy.identity(account_id))
        .await
        .map_err(error)?;
    if source.name != account_name {
        return Err(error(Failure::Conflict));
    }
    capture(server, retention, source, &(), 0).await
}

pub async fn before_email_delete<I: DocumentSet + Send + Sync>(
    server: &Server,
    account_id: u32,
    documents: &I,
    operator: u32,
) -> trc::Result<()> {
    let Some(retention) = current().filter(|r| r.config.captures(account_id)) else {
        return Ok(());
    };
    let source = fresh_identity(server, account_id)
        .await?
        .ok_or_else(|| error(Failure::Conflict))?;
    let result = capture(server, retention, source, documents, operator).await;
    if result.is_err() {
        audit("capture_failed", operator, account_id, 0, "", "");
    }
    result.map_err(|_| error(Failure::Unavailable))
}

async fn capture<I: DocumentSet + Send + Sync>(
    server: &Server,
    retention: Arc<Retention>,
    source: Identity,
    documents: &I,
    operator: u32,
) -> trc::Result<()> {
    let mut messages = BTreeMap::new();
    let mut reservation = server.memory_reservation(MemoryClass::Read);
    let mut reserved = 0u64;
    server
        .message_datas(source.account_id, documents, |document_id, data| {
            if messages.len() >= retention.config.max_records
                || data.size as usize > retention.config.max_message_bytes
            {
                return Err(error(Failure::Capacity));
            }
            reserved = reserved.saturating_add(
                512 + (data.mailboxes.len() * std::mem::size_of::<common::MessageUid>()) as u64
                    + (data.keywords_extra.len()
                        * std::mem::size_of::<compact_str::CompactString>())
                        as u64
                    + data
                        .keywords_extra
                        .iter()
                        .map(|keyword| keyword.capacity() as u64)
                        .sum::<u64>(),
            );
            reservation.try_reserve_to(reserved)?;
            messages.insert(document_id, data);
            Ok(true)
        })
        .await?;
    for (document_id, data) in messages {
        let result =
            capture_one(server, retention.clone(), source.clone(), document_id, data).await;
        match result {
            Ok(id) => audit("capture_succeeded", operator, source.account_id, 0, &id, ""),
            Err(_) => {
                audit("capture_failed", operator, source.account_id, 0, "", "");
                return Err(error(Failure::Unavailable));
            }
        }
    }
    Ok(())
}

async fn capture_one(
    server: &Server,
    retention: Arc<Retention>,
    source: Identity,
    document_id: u32,
    data: MessageData,
) -> trc::Result<String> {
    let row = server
        .store()
        .get_value::<MetadataRow>(ValueKey::immutable(
            source.account_id,
            Collection::Email,
            document_id,
            EmailField::Metadata,
        ))
        .await?
        .ok_or_else(|| error(Failure::Unavailable))?;
    let metadata = row.unarchive()?;
    if metadata.size() > retention.config.max_message_bytes {
        return Err(error(Failure::Capacity));
    }
    let mut blob = server
        .fetch_blob(
            &metadata.blob_hash(),
            0..usize::MAX,
            Some(metadata.blob_size() as u64),
        )
        .await?
        .ok_or_else(|| error(Failure::Unavailable))?;
    if metadata.headers_len() != metadata.blob_body_offset() {
        let headers = row.raw_headers()?;
        blob.replace_prefix(metadata.blob_body_offset(), &headers)?;
    }
    if blob.len() > retention.config.max_message_bytes {
        return Err(error(Failure::Capacity));
    }
    blob.try_reserve_extra(blob.len().saturating_mul(3))?;
    let envelope = Envelope {
        instance_id: retention.config.instance_id.clone(),
        source,
        document_id,
        received_at: data.received_at,
        message_bytes: blob.len(),
        keywords: data.keywords().map(|k| k.to_string()).collect(),
        mailbox_ids: data.mailboxes.iter().map(|m| m.mailbox_id).collect(),
        change_id: data.change_id,
        created_at: 0,
        expires_at: 0,
    };
    blocking(move || retention.capture(envelope, &blob))
        .await
        .map_err(error)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct RestoreRequest {
    pub request_id: String,
    pub target_account_id: Option<u32>,
    pub target_created_at: Option<i64>,
}

pub fn authorize(retention: &Retention, access_token: &AccessToken) -> trc::Result<()> {
    if !retention
        .config
        .operator_ids
        .as_slice()
        .contains(&access_token.account_id())
    {
        return Err(trc::SecurityEvent::Unauthorized.into_err());
    }
    for permission in [
        Permission::SysAccountGet,
        Permission::SysAccountUpdate,
        Permission::JmapEmailImport,
    ] {
        access_token.enforce_permission(permission)?;
    }
    Ok(())
}

pub async fn restore(
    server: &Server,
    retention: Arc<Retention>,
    id: String,
    request: RestoreRequest,
    operator: &AccessToken,
    remote_ip: IpAddr,
    session_id: u64,
) -> retention::Result<Receipt> {
    authorize(&retention, operator).map_err(|_| Failure::Invalid)?;
    if !retention::id_valid(&request.request_id) {
        return Err(Failure::Invalid);
    }
    let copy = retention.clone();
    let record_id = id.clone();
    let record = blocking(move || copy.record(&record_id)).await?;
    let source = fresh_identity(server, record.envelope.source.account_id)
        .await
        .map_err(|_| Failure::Unavailable)?;
    let target = if source.as_ref() == Some(&record.envelope.source) {
        if request
            .target_account_id
            .is_some_and(|id| id != record.envelope.source.account_id)
            || request
                .target_created_at
                .is_some_and(|timestamp| timestamp != record.envelope.source.created_at)
        {
            return Err(Failure::Conflict);
        }
        record.envelope.source.clone()
    } else {
        if !retention.config.allow_cross_account_restore {
            return Err(Failure::Conflict);
        }
        let target_id = request.target_account_id.ok_or(Failure::Invalid)?;
        let target = fresh_identity(server, target_id)
            .await
            .map_err(|_| Failure::Unavailable)?
            .ok_or(Failure::Conflict)?;
        if request.target_created_at != Some(target.created_at) {
            return Err(Failure::Conflict);
        }
        target
    };
    let access_token = AccessToken::new(
        server
            .access_token(target.account_id)
            .await
            .map_err(|_| Failure::Unavailable)?,
        remote_ip,
    )
    .map_err(|_| Failure::Conflict)?;
    access_token
        .enforce_permission(Permission::Authenticate)
        .map_err(|_| Failure::Conflict)?;
    access_token
        .enforce_permission(Permission::JmapEmailImport)
        .map_err(|_| Failure::Conflict)?;
    if !server
        .mailbox_id_exists(target.account_id, INBOX_ID)
        .await
        .map_err(|_| Failure::Unavailable)?
    {
        return Err(Failure::Conflict);
    }
    let copy = retention.clone();
    let record_id = id.clone();
    let request_id = request.request_id.clone();
    let target_copy = target.clone();
    if let Some(receipt) =
        blocking(move || copy.completed(&record_id, &request_id, &target_copy)).await?
    {
        return Ok(receipt);
    }
    // Primary existence fence also covers capsules created before a deletion
    // batch rolled back. It intentionally refuses a reused original doc id.
    if server
        .store()
        .key_exists(ValueKey::archive(
            record.envelope.source.account_id,
            Collection::Email,
            record.envelope.document_id,
        ))
        .await
        .map_err(|_| Failure::Unavailable)?
    {
        return Err(Failure::Conflict);
    }
    let mut reservation = server.memory_reservation(MemoryClass::Read);
    reservation
        .try_reserve_to((record.envelope.message_bytes as u64 + 32768) * 4)
        .map_err(|_| Failure::Capacity)?;
    let copy = retention.clone();
    let record_id = id.clone();
    let request_id = request.request_id.clone();
    let target_copy = target.clone();
    match blocking(move || copy.claim(&record_id, &request_id, target_copy)).await? {
        Claim::Completed(receipt) => Ok(receipt),
        Claim::New(record, raw) => {
            // Claim is synced before parsing/ingest. Every failure from here
            // remains uncertain; cancellation leaves Pending for startup review.
            let restored = async {
                if fresh_identity(server, target.account_id)
                    .await
                    .map_err(|_| Failure::Unavailable)?
                    .as_ref()
                    != Some(&target)
                {
                    return Err(Failure::Conflict);
                }
                if server
                    .store()
                    .key_exists(ValueKey::archive(
                        record.envelope.source.account_id,
                        Collection::Email,
                        record.envelope.document_id,
                    ))
                    .await
                    .map_err(|_| Failure::Unavailable)?
                {
                    return Err(Failure::Conflict);
                }
                let message = MessageParser::default()
                    .parse(&raw)
                    .filter(|m| m.headers().has_known())
                    .ok_or(Failure::Invalid)?;
                server
                    .core
                    .email
                    .limits
                    .validate_header_section(&message)
                    .map_err(|_| Failure::Invalid)?;
                let ingested = server
                    .email_ingest(IngestEmail {
                        raw_message: &raw,
                        blob_hash: None,
                        message: Some(&message),
                        access_token: &access_token,
                        mailbox_ids: vec![INBOX_ID],
                        keywords: record
                            .envelope
                            .keywords
                            .into_iter()
                            .map(Keyword::from)
                            .collect(),
                        received_at: Some(record.envelope.received_at),
                        source: IngestSource::Restore,
                        metadata: None,
                        session_id,
                    })
                    .await
                    .map_err(|_| Failure::NeedsAttention)?;
                Ok(Receipt {
                    document_id: ingested.document_id,
                    target,
                })
            }
            .await;
            let copy = retention.clone();
            let record_id = id.clone();
            let request_id = request.request_id.clone();
            let receipt = restored.as_ref().ok().cloned();
            blocking(move || copy.finish(&record_id, &request_id, receipt))
                .await
                .map_err(|_| Failure::NeedsAttention)?;
            restored.map_err(|_| Failure::NeedsAttention)
        }
    }
}
