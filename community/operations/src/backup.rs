// SPDX-License-Identifier: AGPL-3.0-only
//! Offline, bounded local-store captures encrypted with the established restic tool.
use crate::{Observation, OperationError as E, Result, Status, fsutil as fs, process};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sqlx::{Connection, SqliteConnection, sqlite::SqliteConnectOptions};
use std::{
    collections::{BTreeMap, BTreeSet},
    io::{Read, Write},
    path::{Component, Path, PathBuf},
    time::Duration,
};

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    pub restic_binary: PathBuf,
    pub systemctl_binary: PathBuf,
    pub repository: Repository,
    pub password_file: PathBuf,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secondary: Option<crate::secondary::Policy>,
    pub staging_directory: PathBuf,
    pub units: Vec<String>,
    pub sources: Vec<Source>,
    #[serde(default = "default_bytes")]
    pub max_bytes: u64,
    #[serde(default = "default_files")]
    pub max_files: usize,
    #[serde(default = "default_timeout")]
    pub timeout_seconds: u64,
    #[serde(default = "default_stale")]
    pub stale_after_seconds: u64,
}
fn default_bytes() -> u64 {
    1 << 40
}
fn default_files() -> usize {
    100_000
}
fn default_timeout() -> u64 {
    3600
}
fn default_stale() -> u64 {
    172_800
}
#[derive(Clone, Deserialize, Serialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum Repository {
    Local {
        path: PathBuf,
    },
    Drive {
        rclone_binary: PathBuf,
        credentials_file: PathBuf,
        root_folder_id: String,
        prefix: String,
        #[serde(default)]
        shared_drive_id: Option<String>,
    },
    S3 {
        endpoint: String,
        bucket: String,
        prefix: String,
        region: String,
        access_key_file: PathBuf,
        secret_key_file: PathBuf,
        #[serde(default)]
        session_token_file: Option<PathBuf>,
    },
}
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Source {
    pub id: String,
    pub kind: SourceKind,
    pub path: PathBuf,
    pub roles: Vec<Role>,
    #[serde(default)]
    pub trusted_owner_uid: Option<u32>,
}
#[derive(Clone, Copy, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SourceKind {
    File,
    Tree,
    Sqlite,
}
#[derive(Clone, Copy, Deserialize, Serialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    Registry,
    MailData,
    Blobs,
    Configuration,
    RecoveryData,
    RecoveryKey,
    HistoryJournal,
    ProvisioningJournal,
    IdentityKeys,
}
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Receipt {
    pub run_id: String,
    pub snapshot_id: String,
    pub completed_at: i64,
    pub files: usize,
    pub bytes: u64,
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Journal {
    version: u8,
    instance: String,
    policy_digest: String,
    run_id: String,
    phase: Phase,
    resume_units: Vec<String>,
    last_backup: Option<Receipt>,
    last_check: Option<i64>,
    last_check_ok: Option<bool>,
}
#[derive(Clone, Copy, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum Phase {
    Idle,
    Stopping,
    Capturing,
    Restarting,
    Uploading,
    Cleanup,
    Completed,
    Failed,
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Marker {
    version: u8,
    instance: String,
    run_id: String,
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    version: u8,
    instance: String,
    run_id: String,
    created_at: i64,
    components: Vec<ComponentSpec>,
    directories: Vec<String>,
    files: Vec<Entry>,
    bytes: u64,
}
#[derive(Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct ComponentSpec {
    id: String,
    kind: SourceKind,
    roles: Vec<Role>,
}
fn components(p: &Policy) -> Vec<ComponentSpec> {
    p.sources
        .iter()
        .map(|s| {
            let mut roles = s.roles.clone();
            roles.sort();
            ComponentSpec {
                id: s.id.clone(),
                kind: s.kind,
                roles,
            }
        })
        .collect()
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    path: String,
    bytes: u64,
    sha256: String,
}
fn io<T>(r: std::io::Result<T>) -> Result<T> {
    r.map_err(|_| E::Unavailable)
}
pub fn absolute(path: &Path) -> bool {
    path.is_absolute()
        && path.as_os_str().len() <= 4096
        && path
            .components()
            .all(|p| matches!(p, Component::RootDir | Component::Normal(_)))
}
fn overlap(a: &Path, b: &Path) -> bool {
    a.starts_with(b) || b.starts_with(a)
}
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
fn digest(bytes: &[u8]) -> String {
    hex(&Sha256::digest(bytes))
}
pub fn snapshot_id(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
pub(crate) fn secret(path: &Path) -> Result<String> {
    let b = fs::private_file(path, 8192)?;
    let s = std::str::from_utf8(&b)
        .map_err(|_| E::Invalid)?
        .trim_end_matches(['\n', '\r']);
    if s.is_empty() || s.chars().any(char::is_control) {
        return Err(E::Invalid);
    }
    Ok(s.into())
}
impl Policy {
    pub fn validate_recovery(&self, state: &Path) -> Result<()> {
        fs::private_dir(state)?;
        if !absolute(&self.staging_directory) || self.units.is_empty() || self.units.len() > 16 {
            return Err(E::Invalid);
        }
        let mut units = BTreeSet::new();
        for unit in &self.units {
            if unit.len() > 128
                || !unit.ends_with(".service")
                || unit.starts_with('-')
                || !unit
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"@_.-".contains(&b))
                || !units.insert(unit)
            {
                return Err(E::Invalid);
            }
        }
        Ok(())
    }
    pub fn validate(&self, state: &Path) -> Result<()> {
        fs::private_dir(state)?;
        fs::private_dir(&self.staging_directory)?;
        fs::executable(&self.restic_binary)?;
        fs::executable(&self.systemctl_binary)?;
        if !absolute(state)
            || !absolute(&self.staging_directory)
            || fs::canonical(state)? != state
            || fs::canonical(&self.staging_directory)? != self.staging_directory
            || self
                .staging_directory
                .to_str()
                .is_none_or(|p| p.contains(':'))
            || overlap(state, &self.staging_directory)
            || !(1024..=1 << 40).contains(&self.max_bytes)
            || !(1..=100_000).contains(&self.max_files)
            || !(10..=86400).contains(&self.timeout_seconds)
            || !(60..=2_592_000).contains(&self.stale_after_seconds)
            || self.units.is_empty()
            || self.units.len() > 16
            || self.sources.is_empty()
            || self.sources.len() > 32
        {
            return Err(E::Invalid);
        }
        secret(&self.password_file)?;
        let mut protected = vec![
            state.to_path_buf(),
            self.staging_directory.clone(),
            self.password_file.clone(),
        ];
        match &self.repository {
            Repository::Local { path } => {
                fs::private_dir(path)?;
                if fs::canonical(path)? != *path {
                    return Err(E::Invalid);
                }
                protected.push(path.clone());
            }
            Repository::Drive {
                rclone_binary,
                credentials_file,
                ..
            } => {
                fs::executable(rclone_binary)?;
                protected.push(credentials_file.clone());
            }
            Repository::S3 {
                access_key_file,
                secret_key_file,
                session_token_file,
                ..
            } => {
                protected.extend([access_key_file.clone(), secret_key_file.clone()]);
                if let Some(p) = session_token_file {
                    protected.push(p.clone())
                }
            }
        }
        for (i, a) in protected.iter().enumerate() {
            if !absolute(a) || protected[..i].iter().any(|b| overlap(a, b)) {
                return Err(E::Invalid);
            }
        }
        self.environment(state)?;
        let mut ids = BTreeSet::new();
        let mut units = BTreeSet::new();
        let mut roles = BTreeSet::new();
        for unit in &self.units {
            if unit.len() > 128
                || !unit.ends_with(".service")
                || unit.starts_with('-')
                || !unit
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"@_.-".contains(&b))
                || !units.insert(unit)
            {
                return Err(E::Invalid);
            }
        }
        for (i, source) in self.sources.iter().enumerate() {
            if !crate::identifier(&source.id, 48)
                || source.id == "operations-state"
                || source.id.starts_with('.')
                || !ids.insert(&source.id)
                || !absolute(&source.path)
                || protected.iter().any(|p| overlap(&source.path, p))
                || self.sources[..i]
                    .iter()
                    .any(|s| overlap(&source.path, &s.path))
                || source.roles.is_empty()
                || source.roles.len() > 9
            {
                return Err(E::Invalid);
            }
            let unique: BTreeSet<_> = source.roles.iter().collect();
            if unique.len() != source.roles.len() {
                return Err(E::Invalid);
            }
            if source.kind == SourceKind::File
                && source.roles.iter().any(|r| {
                    matches!(
                        r,
                        Role::Registry
                            | Role::MailData
                            | Role::HistoryJournal
                            | Role::ProvisioningJournal
                    )
                })
            {
                return Err(E::Invalid);
            }
            roles.extend(source.roles.iter().copied());
        }
        if ![
            Role::Registry,
            Role::MailData,
            Role::Blobs,
            Role::Configuration,
        ]
        .iter()
        .all(|r| roles.contains(r))
            || roles.contains(&Role::RecoveryData) != roles.contains(&Role::RecoveryKey)
        {
            return Err(E::Invalid);
        }
        if let Some(secondary) = &self.secondary {
            secondary.validate(self, state)?;
        }
        Ok(())
    }
    fn fingerprint(&self) -> Result<String> {
        serde_json::to_vec(self)
            .map(|v| digest(&v))
            .map_err(|_| E::Invalid)
    }
    pub(crate) fn environment(&self, state: &Path) -> Result<BTreeMap<String, String>> {
        let mut env = BTreeMap::from([
            (
                "RESTIC_PASSWORD_FILE".into(),
                self.password_file.to_str().ok_or(E::Invalid)?.into(),
            ),
            ("GOMAXPROCS".into(), "2".into()),
            (
                "TMPDIR".into(),
                state.join("tmp").to_str().ok_or(E::Invalid)?.into(),
            ),
        ]);
        let repo = match &self.repository {
            Repository::Local { path } => path.to_str().ok_or(E::Invalid)?.to_owned(),
            Repository::Drive {
                credentials_file,
                root_folder_id,
                prefix,
                shared_drive_id,
                ..
            } => {
                env.extend(crate::drive::environment(
                    credentials_file,
                    root_folder_id,
                    shared_drive_id.as_deref(),
                    prefix,
                )?);
                format!("rclone:{}:{prefix}", crate::drive::REMOTE)
            }
            Repository::S3 {
                endpoint,
                bucket,
                prefix,
                region,
                access_key_file,
                secret_key_file,
                session_token_file,
            } => {
                let u = reqwest::Url::parse(endpoint).map_err(|_| E::Invalid)?;
                if u.scheme() != "https"
                    || u.host_str().is_none()
                    || u.path() != "/"
                    || !u.username().is_empty()
                    || u.password().is_some()
                    || u.query().is_some()
                    || u.fragment().is_some()
                    || bucket.is_empty()
                    || bucket.len() > 63
                    || !bucket
                        .bytes()
                        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b".-".contains(&b))
                    || prefix.len() > 256
                    || prefix
                        .split('/')
                        .any(|s| !crate::identifier(s, 64) || s == "." || s == "..")
                    || !crate::identifier(region, 64)
                {
                    return Err(E::Invalid);
                }
                env.insert("AWS_ACCESS_KEY_ID".into(), secret(access_key_file)?);
                env.insert("AWS_SECRET_ACCESS_KEY".into(), secret(secret_key_file)?);
                env.insert("AWS_DEFAULT_REGION".into(), region.clone());
                env.insert("AWS_EC2_METADATA_DISABLED".into(), "true".into());
                if let Some(p) = session_token_file {
                    env.insert("AWS_SESSION_TOKEN".into(), secret(p)?);
                }
                format!("s3:{}/{bucket}/{prefix}", endpoint.trim_end_matches('/'))
            }
        };
        env.insert("RESTIC_REPOSITORY".into(), repo);
        Ok(env)
    }
    pub(crate) fn rclone(&self) -> Option<&Path> {
        match &self.repository {
            Repository::Drive { rclone_binary, .. } => Some(rclone_binary),
            _ => None,
        }
    }
    pub(crate) async fn restic(&self, state: &Path, args: Vec<String>) -> Result<Vec<u8>> {
        self.execute(state, args, self.environment(state)?, self.rclone())
            .await
    }
    pub(crate) async fn execute(
        &self,
        state: &Path,
        args: Vec<String>,
        environment: BTreeMap<String, String>,
        rclone: Option<&Path>,
    ) -> Result<Vec<u8>> {
        for dir in [state.join("tmp"), state.join("cache")] {
            if !io(dir.try_exists())? {
                fs::create_dir(&dir)?;
            }
            fs::private_dir(&dir)?;
        }
        let mut command = vec![
            "--cache-dir".into(),
            state.join("cache").to_str().ok_or(E::Invalid)?.into(),
        ];
        command.extend(args);
        let out = if let Some(rclone_binary) = rclone {
            command.splice(
                0..0,
                ["-o".into(), format!("rclone.args={}", crate::drive::ARGS)],
            );
            process::run_with_rclone(
                &self.restic_binary,
                &command,
                &environment,
                None,
                Duration::from_secs(self.timeout_seconds),
                rclone_binary,
            )
            .await?
        } else {
            process::run(
                &self.restic_binary,
                &command,
                &environment,
                None,
                Duration::from_secs(self.timeout_seconds),
            )
            .await?
        };
        if !out.success {
            return Err(E::Unavailable);
        }
        Ok(out.stdout)
    }
    pub(crate) async fn version(&self) -> Result<()> {
        let o = process::run(
            &self.restic_binary,
            &["version".into()],
            &BTreeMap::new(),
            None,
            Duration::from_secs(10),
        )
        .await?;
        let text = std::str::from_utf8(&o.stdout).map_err(|_| E::Unavailable)?;
        let ver = text.split_whitespace().nth(1).ok_or(E::Invalid)?;
        let parts: Vec<u32> = ver
            .split('.')
            .map(str::parse)
            .collect::<std::result::Result<_, _>>()
            .map_err(|_| E::Invalid)?;
        if !o.success || parts.len() != 3 || parts.as_slice() < [0, 20, 0].as_slice() {
            return Err(E::Invalid);
        }
        if let Repository::Drive { rclone_binary, .. } = &self.repository {
            crate::drive::version(rclone_binary).await?;
        }
        Ok(())
    }
    async fn systemctl(&self, args: Vec<String>) -> Result<String> {
        let o = process::run(
            &self.systemctl_binary,
            &args,
            &BTreeMap::new(),
            None,
            Duration::from_secs(60),
        )
        .await?;
        if !o.success {
            return Err(E::Unavailable);
        }
        String::from_utf8(o.stdout).map_err(|_| E::Unavailable)
    }
    async fn property(&self, unit: &str, name: &str) -> Result<String> {
        Ok(self
            .systemctl(vec![
                "show".into(),
                unit.into(),
                format!("--property={name}"),
                "--value".into(),
            ])
            .await?
            .trim()
            .into())
    }
    async fn preflight(&self) -> Result<Vec<String>> {
        let mut active = vec![];
        for u in &self.units {
            for (k, v) in [
                ("LoadState", "loaded"),
                ("KillMode", "control-group"),
                ("SendSIGKILL", "yes"),
            ] {
                if self.property(u, k).await? != v {
                    return Err(E::Invalid);
                }
            }
            match self.property(u, "ActiveState").await?.as_str() {
                "active" => active.push(u.clone()),
                "inactive" | "failed" => (),
                _ => return Err(E::Conflict),
            }
        }
        Ok(active)
    }
}
fn load(p: &Policy, state: &Path, instance: &str) -> Result<Journal> {
    let path = state.join("backup-state.json");
    let fingerprint = p.fingerprint()?;
    if !io(path.try_exists())? {
        return Ok(Journal {
            version: 1,
            instance: instance.into(),
            policy_digest: fingerprint,
            run_id: String::new(),
            phase: Phase::Idle,
            resume_units: vec![],
            last_backup: None,
            last_check: None,
            last_check_ok: None,
        });
    }
    let mut j: Journal =
        serde_json::from_slice(&fs::private_file(&path, 64 * 1024)?).map_err(|_| E::Invalid)?;
    if j.version != 1
        || j.instance != instance
        || j.resume_units.len() > 16
        || j.resume_units.iter().any(|u| !p.units.contains(u))
    {
        return Err(E::Conflict);
    }
    if j.policy_digest != fingerprint {
        if !j.resume_units.is_empty() || io(p.staging_directory.join("capture").try_exists())? {
            return Err(E::Conflict);
        }
        j.policy_digest = fingerprint;
        j.last_backup = None;
        j.last_check = None;
        j.last_check_ok = None;
        j.phase = Phase::Idle;
        j.run_id.clear();
    }
    Ok(j)
}
fn save(state: &Path, j: &Journal) -> Result<()> {
    fs::atomic(
        &state.join("backup-state.json"),
        &serde_json::to_vec(j).map_err(|_| E::Invalid)?,
    )
}
async fn restart(p: &Policy, state: &Path, j: &mut Journal) -> Result<()> {
    j.phase = Phase::Restarting;
    let mut failed = save(state, j).is_err();
    // A full state disk or one failed unit must not prevent attempts to restart
    // the other originally active writers. The pre-stop journal is conservative.
    for unit in j.resume_units.clone().into_iter().rev() {
        let started = p
            .systemctl(vec!["start".into(), unit.clone()])
            .await
            .is_ok()
            && p.property(&unit, "ActiveState")
                .await
                .is_ok_and(|v| v == "active");
        if started {
            j.resume_units.retain(|u| u != &unit);
            if save(state, j).is_err() {
                failed = true;
            }
        } else {
            failed = true;
        }
    }
    if failed { Err(E::Unavailable) } else { Ok(()) }
}
pub async fn resume_services(p: &Policy, state: &Path, instance: &str) -> Result<Value> {
    let mut j = load(p, state, instance)?;
    if !j.resume_units.is_empty() {
        restart(p, state, &mut j).await?;
        j.phase = Phase::Failed;
        save(state, &j)?;
    }
    Ok(json!({"services_resumed":true}))
}
fn relative(path: &str) -> bool {
    path.len() <= 4096
        && path.starts_with("data/")
        && Path::new(path)
            .components()
            .all(|c| matches!(c, Component::Normal(_)))
        && !path
            .split('/')
            .any(|s| s.is_empty() || s == "." || s == "..")
}
/// Reject links/special nodes and bound directory enumeration before allocating.
pub(crate) fn walk(root: &Path, limit: usize) -> Result<Vec<(PathBuf, bool)>> {
    fn visit(
        root: &Path,
        depth: usize,
        out: &mut Vec<(PathBuf, bool)>,
        limit: usize,
    ) -> Result<()> {
        if depth > 32 {
            return Err(E::Capacity);
        }
        for item in io(std::fs::read_dir(root))? {
            let path = io(item)?.path();
            let meta = io(std::fs::symlink_metadata(&path))?;
            if out.len() >= limit
                || (!meta.is_dir() && !meta.is_file())
                || meta.file_type().is_symlink()
            {
                return Err(E::Capacity);
            }
            out.push((path.clone(), meta.is_dir()));
            if meta.is_dir() {
                visit(&path, depth + 1, out, limit)?;
            }
        }
        Ok(())
    }
    let mut out = vec![];
    visit(root, 0, &mut out, limit)?;
    out.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(out)
}
fn hash_file(path: &Path, maximum: u64) -> Result<(u64, String)> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    let before = io(std::fs::symlink_metadata(path))?;
    let mut file = io(std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path))?;
    let meta = io(file.metadata())?;
    if !before.is_file()
        || !meta.is_file()
        || meta.len() > maximum
        || before.dev() != meta.dev()
        || before.ino() != meta.ino()
    {
        return Err(E::Invalid);
    }
    let mut hash = Sha256::new();
    let mut total = 0u64;
    let mut buffer = [0; 65536];
    loop {
        let read = io(file.read(&mut buffer))?;
        if read == 0 {
            break;
        }
        total = total.checked_add(read as u64).ok_or(E::Capacity)?;
        if total > maximum || total > meta.len() {
            return Err(E::Capacity);
        }
        hash.update(&buffer[..read]);
    }
    let after = io(file.metadata())?;
    if total != meta.len()
        || after.len() != meta.len()
        || after.mtime() != meta.mtime()
        || after.mtime_nsec() != meta.mtime_nsec()
    {
        return Err(E::Conflict);
    }
    Ok((total, hex(&hash.finalize())))
}
fn copy_file(source: &Path, target: &Path, maximum: u64) -> Result<()> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    let before = io(std::fs::symlink_metadata(source))?;
    let mut input = io(std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(source))?;
    let meta = io(input.metadata())?;
    if !meta.is_file()
        || !before.is_file()
        || meta.len() > maximum
        || meta.dev() != before.dev()
        || meta.ino() != before.ino()
    {
        return Err(E::Capacity);
    }
    let mut output = fs::create_file(target)?;
    let copied = io(std::io::copy(
        &mut (&mut input).take(meta.len().saturating_add(1)),
        &mut output,
    ))?;
    let after = io(input.metadata())?;
    if copied != meta.len()
        || after.len() != meta.len()
        || after.mtime() != meta.mtime()
        || after.mtime_nsec() != meta.mtime_nsec()
    {
        return Err(E::Conflict);
    }
    io(output.sync_all())?;
    Ok(())
}
async fn sqlite_capture(source: &Path, target: &Path, remaining: u64) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    // Probe the dynamically linked engine before opening any source database/WAL.
    let mut probe = SqliteConnection::connect("sqlite::memory:")
        .await
        .map_err(|_| E::Unavailable)?;
    let version: String = sqlx::query_scalar("SELECT sqlite_version()")
        .fetch_one(&mut probe)
        .await
        .map_err(|_| E::Unavailable)?;
    probe.close().await.map_err(|_| E::Unavailable)?;
    let numbers: Vec<u32> = version
        .split('.')
        .map(str::parse)
        .collect::<std::result::Result<_, _>>()
        .map_err(|_| E::Invalid)?;
    if numbers.len() != 3 || numbers.as_slice() < [3, 54, 0].as_slice() {
        return Err(E::Invalid);
    }
    let main = io(std::fs::symlink_metadata(source))?;
    if !main.is_file() {
        return Err(E::Invalid);
    }
    let mut estimate = main.len();
    let wal = PathBuf::from(format!("{}-wal", source.to_str().ok_or(E::Invalid)?));
    match std::fs::symlink_metadata(&wal) {
        Ok(m) => {
            if !m.is_file() || m.file_type().is_symlink() {
                return Err(E::Invalid);
            }
            estimate = estimate.checked_add(m.len()).ok_or(E::Capacity)?;
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
        Err(_) => return Err(E::Unavailable),
    }
    if estimate > remaining {
        return Err(E::Capacity);
    }
    let opts = SqliteConnectOptions::new()
        .filename(source)
        .read_only(true)
        .create_if_missing(false);
    let mut db = SqliteConnection::connect_with(&opts)
        .await
        .map_err(|_| E::Unavailable)?;
    let result = sqlx::query("VACUUM INTO ?")
        .bind(target.to_str().ok_or(E::Invalid)?)
        .execute(&mut db)
        .await
        .map_err(|_| E::Unavailable);
    db.close().await.map_err(|_| E::Unavailable)?;
    result?;
    io(std::fs::set_permissions(
        target,
        std::fs::Permissions::from_mode(0o600),
    ))?;
    if io(std::fs::metadata(target))?.len() > remaining {
        return Err(E::Capacity);
    }
    let mut check = SqliteConnection::connect_with(
        &SqliteConnectOptions::new().filename(target).read_only(true),
    )
    .await
    .map_err(|_| E::Unavailable)?;
    let good: String = sqlx::query_scalar("PRAGMA quick_check")
        .fetch_one(&mut check)
        .await
        .map_err(|_| E::Unavailable)?;
    check.close().await.map_err(|_| E::Unavailable)?;
    if good != "ok" {
        return Err(E::Conflict);
    }
    Ok(())
}
fn entry(bundle: &Path, path: &Path, remaining: u64) -> Result<Entry> {
    let name = path
        .strip_prefix(bundle)
        .map_err(|_| E::Invalid)?
        .to_str()
        .ok_or(E::Invalid)?
        .to_owned();
    if !relative(&name) {
        return Err(E::Invalid);
    }
    let (bytes, sha256) = hash_file(path, remaining)?;
    Ok(Entry {
        path: name,
        bytes,
        sha256,
    })
}
async fn capture(
    p: &Policy,
    state: &Path,
    bundle: &Path,
    instance: &str,
    run: &str,
) -> Result<Manifest> {
    fs::create_dir(bundle)?;
    fs::create_dir(&bundle.join("data"))?;
    fs::create_dir(&bundle.join("data/operations-state"))?;
    let marker = serde_json::to_vec(&Marker {
        version: 1,
        instance: instance.into(),
        run_id: run.into(),
    })
    .map_err(|_| E::Invalid)?;
    let marker_path = bundle.join("data/operations-state/capture.json");
    let mut f = fs::create_file(&marker_path)?;
    io(f.write_all(&marker))?;
    io(f.sync_all())?;
    let mut manifest = Manifest {
        version: 1,
        instance: instance.into(),
        run_id: run.into(),
        created_at: crate::now()?,
        components: components(p),
        directories: vec!["data".into(), "data/operations-state".into()],
        files: vec![],
        bytes: 0,
    };
    manifest
        .files
        .push(entry(bundle, &marker_path, p.max_bytes)?);
    manifest.bytes = manifest.files[0].bytes;
    for source in &p.sources {
        if fs::canonical(&source.path)? != source.path {
            return Err(E::Invalid);
        }
        let handle = crate::source::open(source)?;
        let source_path = handle.path();
        if source.kind == SourceKind::Sqlite {
            for suffix in ["-wal", "-shm"] {
                let path = PathBuf::from(format!(
                    "{}{suffix}",
                    source_path.to_str().ok_or(E::Invalid)?
                ));
                match std::fs::symlink_metadata(path) {
                    Ok(meta) => handle.check(&meta)?,
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
                    Err(_) => return Err(E::Unavailable),
                }
            }
        }
        let base = bundle.join("data").join(&source.id);
        fs::create_dir(&base)?;
        manifest.directories.push(format!("data/{}", source.id));
        let remaining = p.max_bytes.checked_sub(manifest.bytes).ok_or(E::Capacity)?;
        match source.kind {
            SourceKind::File => copy_file(source_path, &base.join("file"), remaining)?,
            SourceKind::Sqlite => {
                sqlite_capture(source_path, &base.join("database.sqlite"), remaining).await?
            }
            SourceKind::Tree => {
                let m = io(std::fs::symlink_metadata(&source.path))?;
                if !m.is_dir() {
                    return Err(E::Invalid);
                }
                let mut total = 0u64;
                for (original, is_dir) in walk(source_path, p.max_files)? {
                    handle.check(&io(std::fs::symlink_metadata(&original))?)?;
                    let rel = original.strip_prefix(source_path).map_err(|_| E::Invalid)?;
                    let target = base.join(rel);
                    if is_dir {
                        fs::create_dir(&target)?;
                    } else {
                        copy_file(
                            &original,
                            &target,
                            remaining.checked_sub(total).ok_or(E::Capacity)?,
                        )?;
                        total = total
                            .checked_add(io(std::fs::metadata(&target))?.len())
                            .ok_or(E::Capacity)?;
                    }
                }
            }
        }
        handle.verify()?;
        for (path, is_dir) in walk(&base, p.max_files)? {
            if is_dir {
                manifest.directories.push(
                    path.strip_prefix(bundle)
                        .map_err(|_| E::Invalid)?
                        .to_str()
                        .ok_or(E::Invalid)?
                        .into(),
                );
            } else {
                let e = entry(
                    bundle,
                    &path,
                    p.max_bytes.checked_sub(manifest.bytes).ok_or(E::Capacity)?,
                )?;
                manifest.bytes = manifest.bytes.checked_add(e.bytes).ok_or(E::Capacity)?;
                manifest.files.push(e);
            }
            if manifest.files.len() + manifest.directories.len() > p.max_files {
                return Err(E::Capacity);
            }
        }
    }
    let report = state.join("report-state.json");
    if io(report.try_exists())? {
        let target = bundle.join("data/operations-state/report-state.json");
        fs::private_file(&report, 65536)?;
        copy_file(
            &report,
            &target,
            p.max_bytes.checked_sub(manifest.bytes).ok_or(E::Capacity)?,
        )?;
        let e = entry(bundle, &target, p.max_bytes - manifest.bytes)?;
        manifest.bytes += e.bytes;
        manifest.files.push(e);
    }
    if manifest.files.len() + manifest.directories.len() > p.max_files {
        return Err(E::Capacity);
    }
    let encoded = serde_json::to_vec(&manifest).map_err(|_| E::Invalid)?;
    if encoded.len() > 32 * 1024 * 1024 {
        return Err(E::Capacity);
    }
    let mut file = fs::create_file(&bundle.join("manifest.json"))?;
    io(file.write_all(&encoded))?;
    io(file.sync_all())?;
    for d in manifest.directories.iter().rev() {
        fs::sync_dir(&bundle.join(d))?;
    }
    fs::sync_dir(bundle)?;
    Ok(manifest)
}
fn verify(p: &Policy, bundle: &Path, instance: &str) -> Result<Manifest> {
    fs::private_dir(bundle)?;
    let m: Manifest = serde_json::from_slice(&fs::private_file(
        &bundle.join("manifest.json"),
        32 * 1024 * 1024,
    )?)
    .map_err(|_| E::Invalid)?;
    if m.version != 1
        || m.instance != instance
        || m.components != components(p)
        || m.bytes > p.max_bytes
        || m.files.len() + m.directories.len() > p.max_files
    {
        return Err(E::Invalid);
    }
    // Reject links and special entries before opening any manifest-selected file.
    let actual: BTreeMap<_, _> = walk(bundle, p.max_files + 1)?
        .into_iter()
        .map(|(p, d)| {
            p.strip_prefix(bundle)
                .map(|p| (p.to_owned(), d))
                .map_err(|_| E::Invalid)
        })
        .collect::<Result<_>>()?;
    let mut expected = BTreeMap::from([(PathBuf::from("manifest.json"), false)]);
    let mut total = 0u64;
    for name in &m.directories {
        if name != "data" && !relative(name) {
            return Err(E::Invalid);
        }
        if expected.insert(PathBuf::from(name), true).is_some() {
            return Err(E::Invalid);
        }
    }
    for e in &m.files {
        if !relative(&e.path)
            || !snapshot_id(&e.sha256)
            || expected.insert(PathBuf::from(&e.path), false).is_some()
        {
            return Err(E::Invalid);
        }
        let remaining = p.max_bytes.checked_sub(total).ok_or(E::Capacity)?;
        let (bytes, hash) = hash_file(&bundle.join(&e.path), remaining)?;
        if bytes != e.bytes || hash != e.sha256 {
            return Err(E::Conflict);
        }
        total = total.checked_add(bytes).ok_or(E::Capacity)?;
    }
    for source in &p.sources {
        if expected.get(&PathBuf::from(format!("data/{}", source.id))) != Some(&true) {
            return Err(E::Conflict);
        }
        let fixed = match source.kind {
            SourceKind::File => Some("file"),
            SourceKind::Sqlite => Some("database.sqlite"),
            SourceKind::Tree => None,
        };
        if let Some(leaf) = fixed
            && expected.get(&PathBuf::from(format!("data/{}/{leaf}", source.id))) != Some(&false)
        {
            return Err(E::Conflict);
        }
    }
    if total != m.bytes || actual != expected {
        return Err(E::Conflict);
    }
    let marker: Marker = serde_json::from_slice(&fs::private_file(
        &bundle.join("data/operations-state/capture.json"),
        4096,
    )?)
    .map_err(|_| E::Invalid)?;
    if marker.version != 1 || marker.instance != m.instance || marker.run_id != m.run_id {
        return Err(E::Conflict);
    }
    Ok(m)
}
pub async fn initialize(p: &Policy, state: &Path) -> Result<Value> {
    p.version().await?;
    p.restic(state, vec!["init".into(), "--quiet".into()])
        .await?;
    Ok(json!({"repository_initialized":true}))
}
pub async fn backup(p: &Policy, state: &Path, instance: &str) -> Result<Receipt> {
    p.version().await?;
    let mut j = load(p, state, instance)?;
    let bundle = p.staging_directory.join("capture");
    if !j.resume_units.is_empty() || io(bundle.try_exists())? {
        return Err(E::Conflict);
    }
    // Repository availability and unit/capture policy are checked before stopping writers.
    p.restic(
        state,
        vec![
            "snapshots".into(),
            "--latest".into(),
            "1".into(),
            "--json".into(),
        ],
    )
    .await?;
    for s in &p.sources {
        if fs::canonical(&s.path)? != s.path {
            return Err(E::Invalid);
        }
        crate::source::open(s)?;
    }
    j.resume_units = p.preflight().await?;
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| E::Unavailable)?
        .as_nanos();
    j.run_id = format!("{nanos}-{}", std::process::id());
    j.phase = Phase::Stopping;
    save(state, &j)?;
    let capture_result = async {
        for u in j.resume_units.clone() {
            p.systemctl(vec!["stop".into(), u]).await?;
        }
        for u in &p.units {
            if !["inactive", "failed"].contains(&p.property(u, "ActiveState").await?.as_str()) {
                return Err(E::Conflict);
            }
        }
        j.phase = Phase::Capturing;
        save(state, &j)?;
        capture(p, state, &bundle, instance, &j.run_id).await
    }
    .await;
    // Always attempt to restart originally active services, including on capture failure.
    let restarted = restart(p, state, &mut j).await;
    if restarted.is_err() || capture_result.is_err() {
        j.phase = Phase::Failed;
        save(state, &j)?;
        return Err(E::Unavailable);
    }
    let manifest = capture_result?;
    verify(p, &bundle, instance)?;
    j.phase = Phase::Uploading;
    save(state, &j)?;
    let args = vec![
        "backup".into(),
        "--json".into(),
        "--quiet".into(),
        "--host".into(),
        instance.into(),
        "--tag".into(),
        "operations-v1".into(),
        "--tag".into(),
        format!("instance:{instance}"),
        "--".into(),
        bundle.to_str().ok_or(E::Invalid)?.into(),
    ];
    let output = match p.restic(state, args).await {
        Ok(v) => v,
        Err(e) => {
            j.phase = Phase::Failed;
            save(state, &j)?;
            return Err(e);
        }
    };
    let mut id = None;
    for line in output.split(|b| *b == b'\n').filter(|l| !l.is_empty()) {
        let value: Value = serde_json::from_slice(line).map_err(|_| E::Unavailable)?;
        if value["message_type"] == "summary" {
            if id.is_some() {
                return Err(E::Conflict);
            }
            id = value["snapshot_id"]
                .as_str()
                .filter(|s| snapshot_id(s))
                .map(str::to_owned);
        }
    }
    let receipt = Receipt {
        run_id: j.run_id.clone(),
        snapshot_id: id.ok_or(E::Unavailable)?,
        completed_at: crate::now()?,
        files: manifest.files.len(),
        bytes: manifest.bytes,
    };
    j.last_backup = Some(receipt.clone());
    j.phase = Phase::Cleanup;
    save(state, &j)?;
    io(std::fs::remove_dir_all(&bundle))?;
    fs::sync_dir(&p.staging_directory)?;
    j.phase = Phase::Completed;
    save(state, &j)?;
    if automatic_secondary(p) {
        crate::secondary::copy(p, state, instance, &receipt.snapshot_id).await?;
    }
    Ok(receipt)
}
fn automatic_secondary(p: &Policy) -> bool {
    p.secondary.as_ref().is_some_and(|v| v.automatic)
}
pub async fn check(p: &Policy, state: &Path, instance: &str) -> Result<Value> {
    p.version().await?;
    let mut j = load(p, state, instance)?;
    if !j.resume_units.is_empty() {
        return Err(E::Conflict);
    }
    let result = p
        .restic(
            state,
            vec!["check".into(), "--read-data".into(), "--quiet".into()],
        )
        .await;
    j.last_check = Some(crate::now()?);
    j.last_check_ok = Some(result.is_ok());
    save(state, &j)?;
    result?;
    if p.secondary.is_some() {
        crate::secondary::check(p, state, instance).await?;
    }
    Ok(json!({"repository_checked":true,"checked_at":j.last_check}))
}
pub fn discard_capture(p: &Policy, state: &Path, instance: &str) -> Result<Value> {
    let mut j = load(p, state, instance)?;
    if !j.resume_units.is_empty() {
        return Err(E::Conflict);
    }
    let bundle = p.staging_directory.join("capture");
    fs::private_dir(&bundle)?;
    let marker: Marker = serde_json::from_slice(&fs::private_file(
        &bundle.join("data/operations-state/capture.json"),
        4096,
    )?)
    .map_err(|_| E::Invalid)?;
    if marker.version != 1 || marker.instance != instance || marker.run_id != j.run_id {
        return Err(E::Conflict);
    }
    walk(&bundle, p.max_files + 33)?;
    io(std::fs::remove_dir_all(bundle))?;
    fs::sync_dir(&p.staging_directory)?;
    j.phase = Phase::Failed;
    save(state, &j)?;
    Ok(json!({"capture_discarded":true}))
}
pub fn observations(p: &Policy, state: &Path, instance: &str, now: i64) -> Vec<Observation> {
    let journal = load(p, state, instance);
    let valid = journal.is_ok();
    let j = journal.ok();
    let failed = !valid
        || j.as_ref().is_some_and(|j| {
            !j.resume_units.is_empty() || !matches!(j.phase, Phase::Idle | Phase::Completed)
        });
    let age = j
        .as_ref()
        .and_then(|j| j.last_backup.as_ref())
        .and_then(|b| now.checked_sub(b.completed_at))
        .filter(|n| *n >= 0);
    let check_age = j
        .as_ref()
        .and_then(|j| j.last_check)
        .and_then(|t| now.checked_sub(t))
        .filter(|n| *n >= 0);
    let good_check = j.as_ref().and_then(|j| j.last_check_ok);
    let mut checks = vec![
        Observation {
            id: "backup.age".into(),
            kind: "backup".into(),
            status: if failed || age.is_some_and(|a| a > p.stale_after_seconds as i64) {
                Status::Critical
            } else if age.is_some() {
                Status::Ok
            } else {
                Status::Unknown
            },
            code: if failed {
                "backup_run_requires_review"
            } else if age.is_none() {
                "backup_missing"
            } else if age.is_some_and(|a| a > p.stale_after_seconds as i64) {
                "backup_stale"
            } else {
                "backup_recent"
            }
            .into(),
            value: age,
            threshold: Some(p.stale_after_seconds as i64),
        },
        Observation {
            id: "backup.integrity".into(),
            kind: "backup".into(),
            status: if failed
                || good_check == Some(false)
                || check_age.is_some_and(|a| a > p.stale_after_seconds as i64)
            {
                Status::Critical
            } else if good_check == Some(true) && check_age.is_some() {
                Status::Ok
            } else {
                Status::Unknown
            },
            code: if failed {
                "backup_run_requires_review"
            } else if good_check == Some(false) {
                "backup_check_failed"
            } else if check_age.is_some_and(|a| a > p.stale_after_seconds as i64) {
                "backup_check_stale"
            } else if good_check == Some(true) && check_age.is_some() {
                "backup_check_passed"
            } else {
                "backup_check_missing"
            }
            .into(),
            value: check_age,
            threshold: Some(p.stale_after_seconds as i64),
        },
    ];
    checks.extend(crate::secondary::observations(p, state, instance, now));
    checks
}
pub async fn restore(
    p: &Policy,
    state: &Path,
    instance: &str,
    snapshot: &str,
    target: &Path,
) -> Result<Value> {
    if !snapshot_id(snapshot) || !absolute(target) || io(target.try_exists())? {
        return Err(E::Invalid);
    }
    let parent = target.parent().ok_or(E::Invalid)?;
    fs::private_dir(parent)?;
    if fs::canonical(parent)? != parent {
        return Err(E::Invalid);
    }
    if overlap(target, state)
        || overlap(target, &p.staging_directory)
        || p.sources.iter().any(|s| overlap(target, &s.path))
    {
        return Err(E::Invalid);
    }
    if let Repository::Local { path } = &p.repository
        && overlap(target, path)
    {
        return Err(E::Invalid);
    }
    p.version().await?;
    let snapshots: Vec<Value> = serde_json::from_slice(
        &p.restic(
            state,
            vec!["snapshots".into(), "--json".into(), snapshot.into()],
        )
        .await?,
    )
    .map_err(|_| E::Unavailable)?;
    if snapshots.len() != 1 {
        return Err(E::Conflict);
    }
    let s = &snapshots[0];
    let tags = s["tags"].as_array().ok_or(E::Invalid)?;
    let paths = s["paths"]
        .as_array()
        .filter(|p| p.len() == 1)
        .ok_or(E::Invalid)?;
    let source = paths[0]
        .as_str()
        .filter(|p| absolute(Path::new(p)))
        .ok_or(E::Invalid)?;
    if s["id"] != snapshot
        || s["hostname"] != instance
        || !tags.contains(&json!("operations-v1"))
        || !tags.contains(&json!(format!("instance:{instance}")))
        || source.contains(':')
    {
        return Err(E::Invalid);
    }
    // Inspect the immutable authenticated snapshot's total restoration size
    // before downloading plaintext. A filesystem quota remains recommended.
    let stats: Value = serde_json::from_slice(
        &p.restic(
            state,
            vec![
                "stats".into(),
                "--json".into(),
                "--mode".into(),
                "restore-size".into(),
                snapshot.into(),
            ],
        )
        .await?,
    )
    .map_err(|_| E::Unavailable)?;
    let bytes = stats["total_size"].as_u64().ok_or(E::Invalid)?;
    let files = stats["total_file_count"].as_u64().ok_or(E::Invalid)?;
    if bytes > p.max_bytes.saturating_add(32 * 1024 * 1024) || files > p.max_files as u64 + 64 {
        return Err(E::Capacity);
    }
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| E::Unavailable)?
        .as_nanos();
    let stage = parent.join(format!(
        ".operations-restore-{}-{nanos}",
        std::process::id()
    ));
    fs::create_dir(&stage)?;
    p.restic(
        state,
        vec![
            "restore".into(),
            format!("{snapshot}:{source}"),
            "--target".into(),
            stage.to_str().ok_or(E::Invalid)?.into(),
            "--verify".into(),
            "--overwrite".into(),
            "never".into(),
            "--quiet".into(),
        ],
    )
    .await?;
    let m = verify(p, &stage, instance)?;
    // Verification reads can be satisfied from cache. Explicitly persist the
    // verified tree before exposing its final name after a power interruption.
    for e in &m.files {
        io(std::fs::File::open(stage.join(&e.path)).and_then(|f| f.sync_all()))?;
    }
    io(std::fs::File::open(stage.join("manifest.json")).and_then(|f| f.sync_all()))?;
    for d in m.directories.iter().rev() {
        fs::sync_dir(&stage.join(d))?;
    }
    fs::sync_dir(&stage)?;
    // Linux deployment: do not overwrite even an empty directory created after
    // the initial target check. Failed staging copies remain private for review.
    use std::{ffi::CString, os::unix::ffi::OsStrExt};
    let from = CString::new(stage.as_os_str().as_bytes()).map_err(|_| E::Invalid)?;
    let to = CString::new(target.as_os_str().as_bytes()).map_err(|_| E::Invalid)?;
    // SAFETY: both paths are NUL-terminated; RENAME_NOREPLACE prevents replacement.
    if unsafe {
        libc::renameat2(
            libc::AT_FDCWD,
            from.as_ptr(),
            libc::AT_FDCWD,
            to.as_ptr(),
            libc::RENAME_NOREPLACE,
        )
    } != 0
    {
        return Err(E::Conflict);
    }
    fs::sync_dir(parent)?;
    Ok(
        json!({"restored_and_verified":true,"snapshot_id":snapshot,"files":m.files.len(),"bytes":m.bytes,"run_id":m.run_id}),
    )
}

#[cfg(test)]
#[path = "backup_tests.rs"]
mod tests;
