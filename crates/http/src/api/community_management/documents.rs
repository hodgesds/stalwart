// SPDX-License-Identifier: AGPL-3.0-only
//! A scalar allowlist: credentials, paths, authorities and authorization cannot
//! be read or rewritten through the management editor.
use super::*;
use serde::de::{MapAccess, Visitor};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

#[derive(Clone, Serialize)]
struct Field {
    id: String,
    label: String,
    kind: &'static str,
    min: u64,
    max: u64,
    value: Value,
}
pub(super) fn valid_accent(value: &str) -> bool {
    value.len() == 7 && value.starts_with('#') && value[1..].bytes().all(|b| b.is_ascii_hexdigit())
}
pub(super) fn revision(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}
fn number(out: &mut Vec<Field>, doc: &Value, path: String, label: &str, min: u64, max: u64) {
    if let Some(value) = doc.pointer(&path).filter(|v| v.is_u64()) {
        out.push(Field {
            id: path,
            label: label.into(),
            kind: "integer",
            min,
            max,
            value: value.clone(),
        });
    }
}
fn scalar(out: &mut Vec<Field>, doc: &Value, path: &str, label: &str, kind: &'static str) {
    if let Some(value) = doc.pointer(path).filter(|v| match kind {
        "boolean" => v.is_boolean(),
        _ => {
            v.is_string()
                && v.as_str()
                    .is_some_and(|s| s.len() <= 80 && !s.chars().any(char::is_control))
        }
    }) {
        out.push(Field {
            id: path.into(),
            label: label.into(),
            kind,
            min: 0,
            max: 80,
            value: value.clone(),
        });
    }
}
fn fields(feature: Feature, doc: &Value) -> Vec<Field> {
    let mut out = Vec::new();
    let mut n =
        |path: &str, label: &str, min, max| number(&mut out, doc, path.into(), label, min, max);
    match feature {
        Feature::History => {
            n("/retention_days", "History retention (days)", 1, 365);
            n("/max_rows", "Maximum retained rows", 100, 10_000_000);
            n("/max_database_mib", "Database ceiling (MiB)", 16, 65536);
            n(
                "/alerts/window_minutes",
                "Alert observation window (minutes)",
                1,
                1440,
            );
            n(
                "/alerts/failure_threshold",
                "Failure observation threshold",
                1,
                5000,
            );
            n(
                "/alerts/capacity_percent",
                "Capacity alert threshold (%)",
                1,
                100,
            );
            n(
                "/alerts/resolved_retention_days",
                "Resolved-alert retention (days)",
                1,
                365,
            );
            scalar(
                &mut out,
                doc,
                "/alerts/enabled",
                "Evaluate local alerts",
                "boolean",
            );
        }
        Feature::Recovery => {
            n("/retentionSeconds", "Retention (seconds)", 60, 30 * 86400);
            n("/maxRecords", "Maximum retained messages", 1, 1000);
            n("/maxBytes", "Retained bytes ceiling", 1024 * 1024, 1 << 40);
            n(
                "/maxMessageBytes",
                "Message size ceiling (bytes)",
                1,
                64 * 1024 * 1024,
            );
        }
        Feature::Replicas => {
            for index in 0..doc
                .get("profiles")
                .and_then(Value::as_array)
                .map_or(0, |v| v.len().min(32))
            {
                for (key, label, min, max) in [
                    ("requestTimeoutMs", "Replica timeout (ms)", 10, 2000),
                    ("failureBackoffMs", "Replica cooldown (ms)", 100, 60000),
                    (
                        "maxBlobBytes",
                        "Eligible blob ceiling (bytes)",
                        1,
                        67_108_864,
                    ),
                ] {
                    n(
                        &format!("/profiles/{index}/{key}"),
                        &format!("Profile {}: {label}", index + 1),
                        min,
                        max,
                    );
                }
            }
        }
        Feature::Shards => {
            // Topology/slot ownership is intentionally immutable here. Existing
            // shard identities require a reviewed data migration.
            n(
                "/blob/max_blob_bytes",
                "Blob size ceiling (bytes)",
                1,
                1 << 30,
            );
        }
        Feature::Directories => {
            for index in 0..doc
                .get("ldap_replicas")
                .and_then(Value::as_array)
                .map_or(0, |v| v.len().min(32))
            {
                for (key, label, min, max) in [
                    (
                        "connection_timeout_ms",
                        "Connection deadline (ms)",
                        100,
                        10000,
                    ),
                    ("total_timeout_ms", "Total deadline (ms)", 100, 30000),
                    (
                        "unavailable_cooldown_ms",
                        "Unavailable cooldown (ms)",
                        100,
                        300000,
                    ),
                ] {
                    n(
                        &format!("/ldap_replicas/{index}/{key}"),
                        &format!("LDAP group {}: {label}", index + 1),
                        min,
                        max,
                    );
                }
            }
        }
        Feature::Provisioning => {
            n(
                "/max_users_per_tenant",
                "Users per isolated instance",
                1,
                100000,
            );
            n(
                "/requests_per_minute",
                "Requests per binding / minute",
                1,
                1000,
            );
            n(
                "/global_requests_per_minute",
                "Global requests / minute",
                1,
                10000,
            );
            let tenants = doc.get("tenants").and_then(Value::as_array);
            for (index, tenant) in tenants.into_iter().flatten().take(64).enumerate() {
                for key in [
                    "maxDiskQuota",
                    "maxEmails",
                    "maxMailboxes",
                    "maxEmailSubmissions",
                    "maxEmailIdentities",
                    "maxCalendars",
                    "maxCalendarEvents",
                    "maxAddressBooks",
                    "maxContactCards",
                    "maxFiles",
                    "maxFolders",
                    "maxApiKeys",
                    "maxAppPasswords",
                    "maxPasskeys",
                ] {
                    let label = tenant
                        .get("id")
                        .and_then(Value::as_str)
                        .filter(|s| super::slug(s))
                        .unwrap_or("instance");
                    n(
                        &format!("/tenants/{index}/account_quotas/{key}"),
                        &format!("{label}: {key}"),
                        1,
                        if key == "maxDiskQuota" {
                            1 << 50
                        } else {
                            1_000_000_000
                        },
                    );
                }
            }
        }
        Feature::Backups => {
            n(
                "/backup/max_bytes",
                "Capture ceiling (bytes)",
                1024,
                1 << 40,
            );
            n("/backup/max_files", "Capture file ceiling", 1, 100_000);
            n(
                "/backup/timeout_seconds",
                "Repository command deadline (seconds)",
                30,
                86400,
            );
            n(
                "/backup/stale_after_seconds",
                "Stale backup threshold (seconds)",
                60,
                2_592_000,
            );
        }
        Feature::Certificates => {
            n(
                "/certificates/warning_days",
                "Expiry warning (days)",
                1,
                365,
            );
            n(
                "/certificates/critical_days",
                "Critical expiry (days)",
                0,
                365,
            );
            n(
                "/certificates/max_certificates",
                "Inventory ceiling",
                1,
                500,
            );
        }
        Feature::Feedback => {
            n("/retention_hours", "Correlation retention (hours)", 1, 168);
            n("/max_attempts", "Publication attempts", 1, 32);
            n(
                "/max_observations",
                "Pending observation ceiling",
                16,
                100000,
            );
            n("/max_mappings", "Correlation ceiling", 16, 100000);
        }
        Feature::Secrets => {
            n(
                "/secret_version",
                "Pinned secret version",
                1,
                i64::MAX as u64,
            );
        }
        Feature::Branding => {
            scalar(&mut out, doc, "/title", "Console title", "text");
            scalar(&mut out, doc, "/accent", "Accent colour", "color");
        }
    }
    out
}
fn inventory(feature: Feature, doc: &Value) -> Vec<Value> {
    let (key, allowed): (&str, &[&str]) = match feature {
        Feature::Provisioning => ("tenants", &["id", "email_domain", "domain_id"]),
        Feature::Directories => ("routes", &["domain", "directory_id"]),
        Feature::Backups => ("sources", &["id", "kind"]),
        _ => return Vec::new(),
    };
    let records = if feature == Feature::Backups {
        doc.pointer("/backup/sources")
    } else {
        doc.get(key)
    };
    records
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .take(256)
        .map(|record| {
            let mut row = serde_json::Map::new();
            for key in allowed {
                if let Some(s) = record
                    .get(*key)
                    .and_then(Value::as_str)
                    .filter(|s| s.len() <= 253 && !s.chars().any(char::is_control))
                {
                    row.insert((*key).into(), json!(s));
                }
            }
            Value::Object(row)
        })
        .collect()
}
fn load(document: &Document) -> Result<(Vec<u8>, Value), ()> {
    let bytes = utils::private_fs::private_file(&document.path, 64 * 1024).map_err(|_| ())?;
    let value: Value = serde_json::from_slice(&bytes).map_err(|_| ())?;
    if !value.is_object() {
        return Err(());
    }
    Ok((bytes, value))
}
pub(super) fn read(policy: &Policy, feature: Feature) -> HttpResponse {
    let Some(document) = policy
        .config
        .documents
        .iter()
        .find(|d| d.feature == feature)
    else {
        return reply(
            StatusCode::OK,
            json!({"configured":false,"feature":feature,"fields":[],"inventory":[]}),
        );
    };
    match load(document) {
        Ok((bytes, value)) => reply(
            StatusCode::OK,
            json!({"configured":true,"feature":feature,"writable":document.writable,"revision":revision(&bytes),"fields":fields(feature,&value),"inventory":inventory(feature,&value),"restart_required":true}),
        ),
        Err(_) => failure(StatusCode::SERVICE_UNAVAILABLE, "configuration_unavailable"),
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Edit {
    revision: String,
    request_id: String,
    confirmation: String,
    #[serde(deserialize_with = "unique_changes")]
    changes: BTreeMap<String, Value>,
}
fn unique_changes<'de, D: serde::Deserializer<'de>>(
    de: D,
) -> Result<BTreeMap<String, Value>, D::Error> {
    struct Entries;
    impl<'de> Visitor<'de> for Entries {
        type Value = BTreeMap<String, Value>;
        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("unique bounded scalar settings")
        }
        fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
            let mut out = BTreeMap::new();
            while let Some((key, value)) = map.next_entry::<String, Value>()? {
                if out.len() >= 64 || key.len() > 160 || out.insert(key, value).is_some() {
                    return Err(serde::de::Error::custom("invalid settings"));
                }
            }
            Ok(out)
        }
    }
    de.deserialize_map(Entries)
}
fn apply(feature: Feature, doc: &mut Value, changes: &BTreeMap<String, Value>) -> Result<(), ()> {
    if changes.is_empty() {
        return Err(());
    }
    let schema = fields(feature, doc);
    for (id, value) in changes {
        let field = schema.iter().find(|f| f.id == *id).ok_or(())?;
        let valid = match field.kind {
            "integer" => value
                .as_u64()
                .is_some_and(|n| n >= field.min && n <= field.max),
            "boolean" => value.is_boolean(),
            "color" => value.as_str().is_some_and(valid_accent),
            "text" => value.as_str().is_some_and(|s| {
                !s.is_empty() && s.len() <= 80 && !s.chars().any(char::is_control)
            }),
            _ => false,
        };
        if !valid {
            return Err(());
        }
        *doc.pointer_mut(id).ok_or(())? = value.clone();
    }
    if feature == Feature::Certificates
        && doc
            .pointer("/certificates/critical_days")
            .and_then(Value::as_u64)
            > doc
                .pointer("/certificates/warning_days")
                .and_then(Value::as_u64)
    {
        return Err(());
    }
    if feature == Feature::Recovery
        && let (Some(message), Some(total)) = (
            doc.get("maxMessageBytes").and_then(Value::as_u64),
            doc.get("maxBytes").and_then(Value::as_u64),
        )
        && message > total
    {
        return Err(());
    }
    if feature == Feature::Directories {
        for group in doc
            .get("ldap_replicas")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            if let (Some(connection), Some(total)) = (
                group.get("connection_timeout_ms").and_then(Value::as_u64),
                group.get("total_timeout_ms").and_then(Value::as_u64),
            ) && connection > total
            {
                return Err(());
            }
        }
    }
    Ok(())
}
pub(super) fn save(policy: &Policy, feature: Feature, body: &[u8], operator: u32) -> HttpResponse {
    let Some(document) = policy
        .config
        .documents
        .iter()
        .find(|d| d.feature == feature && d.writable)
    else {
        return failure(StatusCode::FORBIDDEN, "configuration_read_only");
    };
    let Ok(input) = serde_json::from_slice::<Edit>(body) else {
        return failure(StatusCode::BAD_REQUEST, "invalid_request");
    };
    if input.confirmation != "SAVE" || !jobs::request_id(&input.request_id) {
        return failure(StatusCode::BAD_REQUEST, "confirmation_required");
    }
    let Ok(_guard) = policy.changes.try_lock() else {
        return failure(StatusCode::CONFLICT, "busy");
    };
    let Some(directory) = &policy.config.journal_directory else {
        return failure(StatusCode::CONFLICT, "journal_not_configured");
    };
    let Ok(_lock) = utils::private_fs::lock(&directory.join("changes.lock")) else {
        return failure(StatusCode::CONFLICT, "busy");
    };
    let Ok((bytes, mut value)) = load(document) else {
        return failure(StatusCode::SERVICE_UNAVAILABLE, "configuration_unavailable");
    };
    let operation = format!("save-{}", feature.id());
    let fingerprint = revision(body);
    if let Some(response) = jobs::replay(
        directory,
        &input.request_id,
        operator,
        &operation,
        &fingerprint,
    ) {
        return response;
    }
    if revision(&bytes) != input.revision {
        return failure(StatusCode::CONFLICT, "configuration_changed");
    }
    if apply(feature, &mut value, &input.changes).is_err() {
        return failure(StatusCode::BAD_REQUEST, "invalid_settings");
    }
    let Ok(updated) = serde_json::to_vec_pretty(&value) else {
        return failure(StatusCode::BAD_REQUEST, "invalid_settings");
    };
    if updated.len() > 64 * 1024 {
        return failure(StatusCode::PAYLOAD_TOO_LARGE, "invalid_settings");
    }
    if jobs::reserve(
        directory,
        &input.request_id,
        operator,
        &operation,
        &fingerprint,
        feature,
    )
    .is_err()
    {
        return failure(StatusCode::INSUFFICIENT_STORAGE, "journal_unavailable");
    }
    if utils::private_fs::atomic(&document.path, &updated, true).is_err() {
        return failure(StatusCode::CONFLICT, "save_requires_review");
    }
    let result = json!({"saved":true,"restart_required":true,"revision":revision(&updated),"request_id":input.request_id});
    if jobs::finish(directory, &input.request_id, &result).is_err() {
        return failure(StatusCode::CONFLICT, "save_requires_review");
    }
    reply(StatusCode::OK, result)
}
