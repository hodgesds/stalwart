// SPDX-License-Identifier: AGPL-3.0-only
//! Two-phase encrypted replication; cloud credential environments never mix.
use crate::{
    Observation, OperationError as E, Result, Status,
    backup::{self, Repository},
    fsutil as fs,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    io::{Read, Write},
    path::{Path, PathBuf},
    time::Duration,
};

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    pub repository: Repository,
    pub password_file: PathBuf,
    #[serde(default = "automatic")]
    pub automatic: bool,
}
fn automatic() -> bool {
    true
}
fn overlap(a: &Path, b: &Path) -> bool {
    a.starts_with(b) || b.starts_with(a)
}
fn protected(repo: &Repository) -> Vec<&Path> {
    match repo {
        Repository::Local { path } => vec![path],
        Repository::S3 {
            access_key_file,
            secret_key_file,
            session_token_file,
            ..
        } => {
            let mut v = vec![access_key_file.as_path(), secret_key_file.as_path()];
            if let Some(p) = session_token_file {
                v.push(p)
            }
            v
        }
        Repository::Drive {
            credentials_file, ..
        } => vec![credentials_file],
    }
}
impl Policy {
    pub fn as_primary(&self, primary: &backup::Policy) -> backup::Policy {
        let mut p = primary.clone();
        p.repository = self.repository.clone();
        p.password_file = self.password_file.clone();
        p.secondary = None;
        p
    }
    pub fn validate(&self, primary: &backup::Policy, state: &Path) -> Result<()> {
        self.as_primary(primary).validate(state)?;
        if backup::secret(&self.password_file)? == backup::secret(&primary.password_file)? {
            return Err(E::Invalid);
        }
        let mut originals = protected(&primary.repository);
        originals.push(&primary.password_file);
        let mut copies = protected(&self.repository);
        copies.push(&self.password_file);
        if originals
            .iter()
            .any(|a| copies.iter().any(|b| overlap(a, b)))
        {
            return Err(E::Invalid);
        }
        let shared_credentials_or_location = match (&primary.repository, &self.repository) {
            (
                Repository::S3 {
                    endpoint: a,
                    bucket: b,
                    prefix: c,
                    access_key_file: k,
                    ..
                },
                Repository::S3 {
                    endpoint: x,
                    bucket: y,
                    prefix: z,
                    access_key_file: l,
                    ..
                },
            ) => {
                (a == x
                    && b == y
                    && (c == z
                        || c.starts_with(&format!("{z}/"))
                        || z.starts_with(&format!("{c}/"))))
                    || backup::secret(k)? == backup::secret(l)?
            }
            (
                Repository::Drive {
                    root_folder_id: a,
                    prefix: b,
                    credentials_file: k,
                    ..
                },
                Repository::Drive {
                    root_folder_id: x,
                    prefix: y,
                    credentials_file: l,
                    ..
                },
            ) => {
                (a == x
                    && (b == y
                        || b.starts_with(&format!("{y}/"))
                        || y.starts_with(&format!("{b}/"))))
                    || crate::drive::credentials(k)?.token.refresh_token
                        == crate::drive::credentials(l)?.token.refresh_token
            }
            _ => false,
        };
        if shared_credentials_or_location {
            return Err(E::Invalid);
        }
        Ok(())
    }
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Journal {
    version: u8,
    instance: String,
    policy_digest: String,
    pending_source: Option<String>,
    target_snapshot: Option<String>,
    phase: String,
    completed_at: Option<i64>,
    last_check: Option<i64>,
    last_check_ok: Option<bool>,
}
fn policy(p: &backup::Policy) -> Result<&Policy> {
    p.secondary.as_ref().ok_or(E::Invalid)
}
fn digest(p: &backup::Policy) -> Result<String> {
    let value = serde_json::to_vec(&(&p.repository, &p.password_file, policy(p)?))
        .map_err(|_| E::Invalid)?;
    Ok(Sha256::digest(value)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect())
}
fn relay(state: &Path) -> PathBuf {
    state.join("secondary-relay")
}
fn load(p: &backup::Policy, state: &Path, instance: &str) -> Result<Journal> {
    let file = state.join("secondary-state.json");
    let expected = digest(p)?;
    if !file.try_exists().map_err(|_| E::Unavailable)? {
        return Ok(Journal {
            version: 1,
            instance: instance.into(),
            policy_digest: expected,
            pending_source: None,
            target_snapshot: None,
            phase: "idle".into(),
            completed_at: None,
            last_check: None,
            last_check_ok: None,
        });
    }
    let mut j: Journal =
        serde_json::from_slice(&fs::private_file(&file, 16384)?).map_err(|_| E::Invalid)?;
    if j.version != 1
        || j.instance != instance
        || j.pending_source
            .as_ref()
            .is_some_and(|s| !backup::snapshot_id(s))
        || j.target_snapshot
            .as_ref()
            .is_some_and(|s| !backup::snapshot_id(s))
        || !["idle", "copying", "failed", "healthy"].contains(&j.phase.as_str())
    {
        return Err(E::Conflict);
    }
    if j.policy_digest != expected {
        if j.pending_source.is_some() || relay(state).try_exists().map_err(|_| E::Unavailable)? {
            return Err(E::Conflict);
        }
        j = Journal {
            version: 1,
            instance: instance.into(),
            policy_digest: expected,
            pending_source: None,
            target_snapshot: None,
            phase: "idle".into(),
            completed_at: None,
            last_check: None,
            last_check_ok: None,
        };
    }
    Ok(j)
}
fn save(state: &Path, j: &Journal) -> Result<()> {
    fs::atomic(
        &state.join("secondary-state.json"),
        &serde_json::to_vec(j).map_err(|_| E::Invalid)?,
    )
}
fn safe_snapshot(value: &Value, instance: &str) -> Result<()> {
    let tags = value["tags"].as_array().ok_or(E::Invalid)?;
    let paths = value["paths"]
        .as_array()
        .filter(|v| v.len() == 1)
        .ok_or(E::Invalid)?;
    if value["hostname"] != instance
        || !tags.contains(&json!("operations-v1"))
        || !tags.contains(&json!(format!("instance:{instance}")))
        || paths[0]
            .as_str()
            .is_none_or(|p| !backup::absolute(Path::new(p)) || p.contains(':'))
        || value["id"].as_str().is_none_or(|s| !backup::snapshot_id(s))
    {
        return Err(E::Invalid);
    }
    Ok(())
}
async fn source(p: &backup::Policy, state: &Path, instance: &str, id: &str) -> Result<Value> {
    if !backup::snapshot_id(id) {
        return Err(E::Invalid);
    }
    let list: Vec<Value> = serde_json::from_slice(
        &p.restic(state, vec!["snapshots".into(), "--json".into(), id.into()])
            .await?,
    )
    .map_err(|_| E::Unavailable)?;
    if list.len() != 1 || list[0]["id"] != id {
        return Err(E::Conflict);
    }
    safe_snapshot(&list[0], instance)?;
    let stats: Value = serde_json::from_slice(
        &p.restic(
            state,
            vec![
                "stats".into(),
                "--json".into(),
                "--mode".into(),
                "restore-size".into(),
                id.into(),
            ],
        )
        .await?,
    )
    .map_err(|_| E::Unavailable)?;
    if stats["total_size"]
        .as_u64()
        .is_none_or(|n| n > p.max_bytes.saturating_add(32 * 1024 * 1024))
        || stats["total_file_count"]
            .as_u64()
            .is_none_or(|n| n > p.max_files as u64 + 256)
    {
        return Err(E::Capacity);
    }
    list.into_iter().next().ok_or(E::Unavailable)
}
async fn copied(
    p: &backup::Policy,
    state: &Path,
    instance: &str,
    original: &str,
) -> Result<String> {
    let rows: Vec<Value> = serde_json::from_slice(
        &p.restic(
            state,
            vec![
                "snapshots".into(),
                "--json".into(),
                "--host".into(),
                instance.into(),
                "--tag".into(),
                "operations-v1".into(),
                "--tag".into(),
                format!("instance:{instance}"),
            ],
        )
        .await?,
    )
    .map_err(|_| E::Unavailable)?;
    if rows.len() > 4096 {
        return Err(E::Capacity);
    }
    let found: Vec<_> = rows
        .into_iter()
        .filter(|v| v["original"] == original || v["id"] == original)
        .collect();
    if found.len() != 1 {
        return Err(E::Conflict);
    }
    safe_snapshot(&found[0], instance)?;
    Ok(found[0]["id"].as_str().ok_or(E::Unavailable)?.into())
}
fn copy_environment(
    from: &backup::Policy,
    to: &backup::Policy,
    state: &Path,
) -> Result<BTreeMap<String, String>> {
    if !matches!(from.repository, Repository::Local { .. })
        && !matches!(to.repository, Repository::Local { .. })
    {
        return Err(E::Invalid);
    }
    let source = from.environment(state)?;
    let mut env = to.environment(state)?;
    for (key, value) in &source {
        if (key.starts_with("AWS_") || key.starts_with("RCLONE_"))
            && env.insert(key.clone(), value.clone()).is_some()
        {
            return Err(E::Invalid);
        }
    }
    env.insert(
        "RESTIC_FROM_REPOSITORY".into(),
        source.get("RESTIC_REPOSITORY").ok_or(E::Invalid)?.clone(),
    );
    env.insert(
        "RESTIC_FROM_PASSWORD_FILE".into(),
        from.password_file.to_str().ok_or(E::Invalid)?.into(),
    );
    Ok(env)
}
async fn transfer(
    from: &backup::Policy,
    to: &backup::Policy,
    state: &Path,
    id: &str,
) -> Result<()> {
    let helper = from.rclone().or(to.rclone());
    to.execute(
        state,
        vec!["copy".into(), "--json".into(), "--quiet".into(), id.into()],
        copy_environment(from, to, state)?,
        helper,
    )
    .await?;
    Ok(())
}
fn random_password(path: &Path) -> Result<()> {
    let mut bytes = [0u8; 32];
    let mut source = std::fs::File::open("/dev/urandom").map_err(|_| E::Unavailable)?;
    source.read_exact(&mut bytes).map_err(|_| E::Unavailable)?;
    let encoded: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
    let mut file = fs::create_file(path)?;
    file.write_all(encoded.as_bytes())
        .and_then(|_| file.sync_all())
        .map_err(|_| E::Unavailable)
}
fn relay_policy(p: &backup::Policy, state: &Path) -> backup::Policy {
    let mut value = p.clone();
    value.repository = Repository::Local {
        path: relay(state).join("repository"),
    };
    value.password_file = relay(state).join("password");
    value.secondary = None;
    value
}
fn remove_relay(p: &backup::Policy, state: &Path) -> Result<()> {
    let path = relay(state);
    if !path.try_exists().map_err(|_| E::Unavailable)? {
        return Ok(());
    }
    fs::private_dir(&path)?;
    backup::walk(
        &path,
        p.max_files
            .saturating_mul(4)
            .saturating_add(131072)
            .min(1_000_000),
    )?;
    std::fs::remove_dir_all(&path).map_err(|_| E::Unavailable)?;
    fs::sync_dir(state)
}
pub async fn initialize(p: &backup::Policy, state: &Path) -> Result<Value> {
    let target = policy(p)?.as_primary(p);
    target.version().await?;
    backup::initialize(&target, state).await
}
pub async fn copy(p: &backup::Policy, state: &Path, instance: &str, id: &str) -> Result<Value> {
    let destination = policy(p)?.as_primary(p);
    let mut j = load(p, state, instance)?;
    if j.pending_source.as_ref().is_some_and(|v| v != id) {
        return Err(E::Conflict);
    }
    let operation = async {
        p.version().await?;
        destination.version().await?;
        let snapshot = source(p, state, instance, id).await?;
        let original = snapshot["original"]
            .as_str()
            .filter(|v| backup::snapshot_id(v))
            .unwrap_or(id);
        if j.pending_source.is_none() {
            if relay(state).try_exists().map_err(|_| E::Unavailable)? {
                return Err(E::Conflict);
            }
            j.pending_source = Some(id.into());
            j.phase = "copying".into();
            save(state, &j)?;
        }
        let temporary = relay_policy(p, state);
        if !relay(state).try_exists().map_err(|_| E::Unavailable)? {
            fs::create_dir(&relay(state))?;
            fs::create_dir(&relay(state).join("repository"))?;
            random_password(&temporary.password_file)?;
            fs::atomic(&relay(state).join("marker.json"),&serde_json::to_vec(&json!({"version":1,"instance":instance,"source_snapshot":id,"policy_digest":j.policy_digest})).map_err(|_|E::Invalid)?)?;
        }
        let marker: Value =
            serde_json::from_slice(&fs::private_file(&relay(state).join("marker.json"), 4096)?)
                .map_err(|_| E::Invalid)?;
        if marker["version"] != 1
            || marker["instance"] != instance
            || marker["source_snapshot"] != id
            || marker["policy_digest"] != j.policy_digest
        {
            return Err(E::Conflict);
        }
        if !relay(state)
            .join("repository/config")
            .try_exists()
            .map_err(|_| E::Unavailable)?
        {
            backup::initialize(&temporary, state).await?;
        }
        transfer(p, &temporary, state, id).await?;
        let relay_snapshot = copied(&temporary, state, instance, original).await?;
        transfer(&temporary, &destination, state, &relay_snapshot).await?;
        let target = copied(&destination, state, instance, original).await?;
        destination
            .restic(
                state,
                vec!["check".into(), "--read-data".into(), "--quiet".into()],
            )
            .await?;
        j.target_snapshot = Some(target.clone());
        j.completed_at = Some(crate::now()?);
        j.last_check = j.completed_at;
        j.last_check_ok = Some(true);
        save(state, &j)?;
        remove_relay(p, state)?;
        j.pending_source = None;
        j.phase = "healthy".into();
        save(state, &j)?;
        Ok(
            json!({"secondary_copied_and_verified":true,"source_snapshot_id":id,"snapshot_id":target,"completed_at":j.completed_at}),
        )
    };
    let result = tokio::time::timeout(Duration::from_secs(p.timeout_seconds), operation)
        .await
        .unwrap_or(Err(E::Unavailable));
    if result.is_err() {
        j.phase = "failed".into();
        save(state, &j)?;
    }
    result
}
pub async fn check(p: &backup::Policy, state: &Path, instance: &str) -> Result<Value> {
    let target = policy(p)?.as_primary(p);
    let mut j = load(p, state, instance)?;
    target.version().await?;
    let result = target
        .restic(
            state,
            vec!["check".into(), "--read-data".into(), "--quiet".into()],
        )
        .await;
    j.last_check = Some(crate::now()?);
    j.last_check_ok = Some(result.is_ok());
    save(state, &j)?;
    result?;
    Ok(json!({"secondary_checked":true,"checked_at":j.last_check}))
}
pub fn discard(p: &backup::Policy, state: &Path, instance: &str) -> Result<Value> {
    let mut j = load(p, state, instance)?;
    if j.pending_source.is_none() {
        return Err(E::Conflict);
    }
    remove_relay(p, state)?;
    j.pending_source = None;
    j.phase = "failed".into();
    save(state, &j)?;
    Ok(json!({"encrypted_relay_discarded":true}))
}
pub async fn restore(
    p: &backup::Policy,
    state: &Path,
    instance: &str,
    id: &str,
    target: &Path,
) -> Result<Value> {
    backup::restore(&policy(p)?.as_primary(p), state, instance, id, target).await
}
pub fn observations(
    p: &backup::Policy,
    state: &Path,
    instance: &str,
    now: i64,
) -> Vec<Observation> {
    if p.secondary.is_none() {
        return vec![];
    }
    let result = load(p, state, instance);
    let invalid = result.is_err();
    let j = result.ok();
    let failed = invalid
        || j.as_ref()
            .is_some_and(|j| j.phase == "failed" || j.pending_source.is_some());
    let age = j
        .as_ref()
        .and_then(|j| j.completed_at)
        .and_then(|t| now.checked_sub(t))
        .filter(|v| *v >= 0);
    let checked = j
        .as_ref()
        .and_then(|j| j.last_check)
        .and_then(|t| now.checked_sub(t))
        .filter(|v| *v >= 0);
    let good = j.as_ref().and_then(|j| j.last_check_ok);
    vec![
        Observation {
            id: "backup.secondary_age".into(),
            kind: "backup".into(),
            status: if failed || age.is_some_and(|v| v > p.stale_after_seconds as i64) {
                Status::Critical
            } else if age.is_some() {
                Status::Ok
            } else {
                Status::Unknown
            },
            code: if failed {
                "secondary_requires_review"
            } else if age.is_none() {
                "secondary_missing"
            } else if age.is_some_and(|v| v > p.stale_after_seconds as i64) {
                "secondary_stale"
            } else {
                "secondary_recent"
            }
            .into(),
            value: age,
            threshold: Some(p.stale_after_seconds as i64),
        },
        Observation {
            id: "backup.secondary_integrity".into(),
            kind: "backup".into(),
            status: if failed
                || good == Some(false)
                || checked.is_some_and(|v| v > p.stale_after_seconds as i64)
            {
                Status::Critical
            } else if good == Some(true) && checked.is_some() {
                Status::Ok
            } else {
                Status::Unknown
            },
            code: if failed {
                "secondary_requires_review"
            } else if good == Some(false) {
                "secondary_check_failed"
            } else if checked.is_none() {
                "secondary_check_missing"
            } else if checked.is_some_and(|v| v > p.stale_after_seconds as i64) {
                "secondary_check_stale"
            } else {
                "secondary_check_passed"
            }
            .into(),
            value: checked,
            threshold: Some(p.stale_after_seconds as i64),
        },
    ]
}
#[cfg(test)]
#[path = "secondary_tests.rs"]
mod tests;
