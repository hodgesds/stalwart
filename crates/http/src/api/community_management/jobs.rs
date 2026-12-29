// SPDX-License-Identifier: AGPL-3.0-only
//! Fixed systemd actions run in their own units, outside Stalwart's cgroup.
//! No request supplies a command, path, environment, unit name or arguments.
use super::*;
use std::{
    path::Path,
    process::Stdio,
    time::{SystemTime, UNIX_EPOCH},
};

const MAX_JOBS: usize = 512;
pub(super) fn request_id(value: &str) -> bool {
    value.len() == 32
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
pub(super) fn unit_valid(value: &str) -> bool {
    value.len() <= 128
        && value.ends_with(".service")
        && value
            .as_bytes()
            .first()
            .is_some_and(u8::is_ascii_alphanumeric)
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.@".contains(&b))
        && !value.contains("..")
}
fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |t| t.as_secs())
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Record {
    version: u8,
    request_id: String,
    operator: u32,
    operation: String,
    fingerprint: String,
    feature: Feature,
    created_at: u64,
    result: Option<Value>,
}
fn record(directory: &Path, id: &str) -> Result<Record, ()> {
    if !request_id(id) {
        return Err(());
    }
    let bytes = utils::private_fs::private_file(&directory.join(format!("{id}.json")), 16 * 1024)
        .map_err(|_| ())?;
    let record: Record = serde_json::from_slice(&bytes).map_err(|_| ())?;
    if record.version != 1 || record.request_id != id {
        return Err(());
    }
    Ok(record)
}
pub(super) fn replay(
    directory: &Path,
    id: &str,
    operator: u32,
    operation: &str,
    fingerprint: &str,
) -> Option<HttpResponse> {
    // A pre-existing unreadable/symlinked receipt fails closed as well.
    if std::fs::symlink_metadata(directory.join(format!("{id}.json"))).is_err() {
        return None;
    }
    match record(directory, id) {
        Ok(row)
            if row.operator == operator
                && row.operation == operation
                && row.fingerprint == fingerprint =>
        {
            Some(match row.result {
                Some(result) => reply(StatusCode::OK, result),
                None => failure(StatusCode::CONFLICT, "previous_request_requires_review"),
            })
        }
        _ => Some(failure(StatusCode::CONFLICT, "request_id_conflict")),
    }
}
pub(super) fn reserve(
    directory: &Path,
    id: &str,
    operator: u32,
    operation: &str,
    fingerprint: &str,
    feature: Feature,
) -> Result<(), ()> {
    if !request_id(id) {
        return Err(());
    }
    utils::private_fs::private_dir(directory).map_err(|_| ())?;
    let mut count = 0;
    for entry in std::fs::read_dir(directory).map_err(|_| ())? {
        let entry = entry.map_err(|_| ())?;
        if entry.path().extension().is_some_and(|s| s == "json") {
            count += 1;
            if count >= MAX_JOBS {
                return Err(());
            }
            let path = entry.path();
            let existing_id = path.file_stem().and_then(|s| s.to_str()).ok_or(())?;
            if !request_id(existing_id) {
                continue;
            }
            let existing = record(directory, existing_id)?;
            // A fresh request ID cannot bypass an interrupted operation, even
            // when another operator submits it. A host operator must reconcile
            // the file/unit and the durable receipt before this feature resumes.
            if existing.feature == feature && existing.result.is_none() {
                return Err(());
            }
        }
    }
    let row = Record {
        version: 1,
        request_id: id.into(),
        operator,
        operation: operation.into(),
        fingerprint: fingerprint.into(),
        feature,
        created_at: now(),
        result: None,
    };
    let bytes = serde_json::to_vec(&row).map_err(|_| ())?;
    utils::private_fs::atomic(&directory.join(format!("{id}.json")), &bytes, false).map_err(|_| ())
}
pub(super) fn finish(directory: &Path, id: &str, result: &Value) -> Result<(), ()> {
    let mut row = record(directory, id)?;
    if row.result.is_some() {
        return Err(());
    }
    row.result = Some(result.clone());
    let bytes = serde_json::to_vec(&row).map_err(|_| ())?;
    utils::private_fs::atomic(&directory.join(format!("{id}.json")), &bytes, true).map_err(|_| ())
}
pub(super) fn list(policy: &Policy, grant: &Grant) -> HttpResponse {
    let Some(directory) = &policy.config.journal_directory else {
        return reply(StatusCode::OK, json!({"jobs":[]}));
    };
    if utils::private_fs::private_dir(directory).is_err() {
        return failure(StatusCode::SERVICE_UNAVAILABLE, "journal_unavailable");
    }
    let Ok(entries) = std::fs::read_dir(directory) else {
        return failure(StatusCode::SERVICE_UNAVAILABLE, "journal_unavailable");
    };
    let mut rows = Vec::new();
    for entry in entries.take(MAX_JOBS + 2) {
        let Ok(entry) = entry else {
            return failure(StatusCode::SERVICE_UNAVAILABLE, "journal_unavailable");
        };
        let path = entry.path();
        if path.extension().is_none_or(|s| s != "json") {
            continue;
        }
        let Some(id) = path.file_stem().and_then(|v| v.to_str()) else {
            continue;
        };
        let Ok(row) = record(directory, id) else {
            return failure(StatusCode::SERVICE_UNAVAILABLE, "journal_unavailable");
        };
        if row.operator == grant.account_id && grant.read.contains(&row.feature) {
            rows.push(json!({"request_id":row.request_id,"feature":row.feature,"operation":row.operation,"created_at":row.created_at,"status":if row.result.is_some(){"recorded"}else{"needs_review"}}));
        }
    }
    rows.sort_by_key(|v| std::cmp::Reverse(v["created_at"].as_u64().unwrap_or(0)));
    rows.truncate(50);
    reply(StatusCode::OK, json!({"jobs":rows,"limit":50}))
}
async fn systemctl(args: &[&str]) -> Result<String, ()> {
    use tokio::io::AsyncReadExt;
    tokio::time::timeout(Duration::from_secs(5), async {
        let mut child = tokio::process::Command::new("/usr/bin/systemctl")
            .args(["--no-pager", "--no-ask-password"])
            .args(args)
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .current_dir("/")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .map_err(|_| ())?;
        let mut output = Vec::new();
        child
            .stdout
            .take()
            .ok_or(())?
            .take(16 * 1024 + 1)
            .read_to_end(&mut output)
            .await
            .map_err(|_| ())?;
        if output.len() > 16 * 1024 {
            return Err(());
        }
        if !child.wait().await.map_err(|_| ())?.success() {
            return Err(());
        }
        String::from_utf8(output).map_err(|_| ())
    })
    .await
    .map_err(|_| ())?
}
pub(super) async fn state(policy: &Policy, feature: Feature, id: &str) -> HttpResponse {
    let Some(action) = policy
        .config
        .actions
        .iter()
        .find(|a| a.id == id && a.feature == feature)
    else {
        return failure(StatusCode::NOT_FOUND, "not_found");
    };
    match systemctl(&[
        "show",
        "--property=ActiveState,SubState,Result",
        "--",
        &action.unit,
    ])
    .await
    {
        Ok(output) => {
            let mut state = serde_json::Map::new();
            for line in output.lines() {
                if let Some((key, value)) = line.split_once('=')
                    && ["ActiveState", "SubState", "Result"].contains(&key)
                    && value.len() <= 64
                    && value
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-')
                {
                    state.insert(key.into(), json!(value));
                }
            }
            reply(
                StatusCode::OK,
                json!({"action_id":id,"state":state,"current_unit_state_only":true}),
            )
        }
        Err(_) => failure(StatusCode::SERVICE_UNAVAILABLE, "unit_status_unavailable"),
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Run {
    request_id: String,
    confirmation: String,
}
pub(super) async fn start(
    policy: &Policy,
    grant: &Grant,
    feature: Feature,
    id: &str,
    body: &[u8],
) -> HttpResponse {
    if !grant.write.contains(&feature) {
        return failure(StatusCode::FORBIDDEN, "permission_denied");
    }
    let Some(action) = policy
        .config
        .actions
        .iter()
        .find(|a| a.id == id && a.feature == feature)
    else {
        return failure(StatusCode::NOT_FOUND, "not_found");
    };
    let Ok(input) = serde_json::from_slice::<Run>(body) else {
        return failure(StatusCode::BAD_REQUEST, "invalid_request");
    };
    if !request_id(&input.request_id) || input.confirmation != id {
        return failure(StatusCode::BAD_REQUEST, "confirmation_required");
    }
    let Some(directory) = &policy.config.journal_directory else {
        return failure(StatusCode::CONFLICT, "journal_not_configured");
    };
    let fingerprint = documents::revision(body);
    {
        let Ok(_guard) = policy.changes.try_lock() else {
            return failure(StatusCode::CONFLICT, "busy");
        };
        let Ok(_lock) = utils::private_fs::lock(&directory.join("changes.lock")) else {
            return failure(StatusCode::CONFLICT, "busy");
        };
        if let Some(response) = replay(
            directory,
            &input.request_id,
            grant.account_id,
            id,
            &fingerprint,
        ) {
            return response;
        }
        if reserve(
            directory,
            &input.request_id,
            grant.account_id,
            id,
            &fingerprint,
            feature,
        )
        .is_err()
        {
            return failure(StatusCode::INSUFFICIENT_STORAGE, "journal_unavailable");
        }
    }
    // Once reserved, an interrupted invocation is deliberately never retried.
    // systemd starts the fixed unit asynchronously, outside this process's
    // cgroup, so a coordinated backup can stop Stalwart itself safely.
    if systemctl(&["start", "--no-block", "--", &action.unit])
        .await
        .is_err()
    {
        return failure(StatusCode::CONFLICT, "action_failed_or_unknown");
    }
    let result =
        json!({"accepted":true,"completed":false,"request_id":input.request_id,"action_id":id});
    if finish(directory, &input.request_id, &result).is_err() {
        return failure(StatusCode::CONFLICT, "action_requires_review");
    }
    reply(StatusCode::ACCEPTED, result)
}
