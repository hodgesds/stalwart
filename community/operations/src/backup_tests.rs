// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use std::{
    os::unix::fs::PermissionsExt,
    sync::atomic::{AtomicU64, Ordering},
};
static NEXT: AtomicU64 = AtomicU64::new(0);
struct Fixture {
    root: PathBuf,
    state: PathBuf,
    p: Policy,
}
impl Fixture {
    fn new() -> Self {
        let root = std::env::temp_dir().join(format!(
            "operations-backup-test-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&root).unwrap();
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
        let state = root.join("state");
        let stage = root.join("staging");
        let repo = root.join("repo");
        let source = root.join("source");
        for p in [&state, &stage, &repo, &source] {
            fs::create_dir(p).unwrap();
        }
        let password = root.join("password");
        let mut f = fs::create_file(&password).unwrap();
        f.write_all(b"synthetic-backup-password").unwrap();
        let p = Policy {
            restic_binary: "/usr/bin/false".into(),
            systemctl_binary: "/usr/bin/false".into(),
            repository: Repository::Local { path: repo },
            password_file: password,
            secondary: None,
            staging_directory: stage,
            units: vec!["synthetic.service".into()],
            sources: vec![Source {
                id: "store".into(),
                kind: SourceKind::Tree,
                path: source,
                roles: vec![
                    Role::Registry,
                    Role::MailData,
                    Role::Blobs,
                    Role::Configuration,
                ],
                trusted_owner_uid: None,
            }],
            max_bytes: 1024 * 1024,
            max_files: 64,
            timeout_seconds: 10,
            stale_after_seconds: 300,
        };
        Self { root, state, p }
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}
#[test]
fn policy_guards_overlapping_secrets_and_incomplete_recovery() {
    let mut f = Fixture::new();
    f.p.validate(&f.state).unwrap();
    f.p.sources[0].path = f.root.clone();
    assert!(f.p.validate(&f.state).is_err());
    f.p.sources[0].path = f.root.join("source");
    f.p.sources[0].roles.push(Role::RecoveryData);
    assert!(f.p.validate(&f.state).is_err());
    f.p.sources[0].roles.push(Role::RecoveryKey);
    f.p.validate(&f.state).unwrap();
    f.p.units[0] = "--user.service".into();
    assert!(f.p.validate(&f.state).is_err());
}
#[tokio::test]
async fn captures_empty_directories_and_refuses_manifest_changes_or_links() {
    let f = Fixture::new();
    let source = &f.p.sources[0].path;
    fs::create_dir(&source.join("empty")).unwrap();
    let mut data = fs::create_file(&source.join("mail")).unwrap();
    data.write_all(b"synthetic mail").unwrap();
    drop(data);
    let bundle = f.p.staging_directory.join("capture");
    let m = capture(&f.p, &f.state, &bundle, "test", "run")
        .await
        .unwrap();
    assert!(m.directories.contains(&"data/store/empty".into()));
    verify(&f.p, &bundle, "test").unwrap();
    std::fs::write(bundle.join("data/store/mail"), b"changed").unwrap();
    assert!(verify(&f.p, &bundle, "test").is_err());
    std::fs::remove_file(bundle.join("data/store/mail")).unwrap();
    std::os::unix::fs::symlink(source.join("mail"), bundle.join("data/store/mail")).unwrap();
    assert!(verify(&f.p, &bundle, "test").is_err());
}
#[tokio::test]
async fn capture_has_byte_and_node_budgets_and_no_symlink_sources() {
    let mut f = Fixture::new();
    let path = f.p.sources[0].path.join("mail");
    let mut out = fs::create_file(&path).unwrap();
    out.write_all(&vec![0; 2048]).unwrap();
    drop(out);
    f.p.max_bytes = 1024;
    assert!(
        capture(
            &f.p,
            &f.state,
            &f.p.staging_directory.join("capture"),
            "test",
            "run"
        )
        .await
        .is_err()
    );
    std::fs::remove_dir_all(f.p.staging_directory.join("capture")).unwrap();
    std::fs::remove_file(path).unwrap();
    std::os::unix::fs::symlink(&f.state, f.p.sources[0].path.join("outside")).unwrap();
    assert!(
        capture(
            &f.p,
            &f.state,
            &f.p.staging_directory.join("capture"),
            "test",
            "run"
        )
        .await
        .is_err()
    );
}
#[test]
fn failed_run_and_stale_integrity_are_never_healthy() {
    let f = Fixture::new();
    let mut j = load(&f.p, &f.state, "test").unwrap();
    j.last_backup = Some(Receipt {
        run_id: "run".into(),
        snapshot_id: "a".repeat(64),
        completed_at: 1000,
        files: 1,
        bytes: 1,
    });
    j.last_check = Some(1000);
    j.last_check_ok = Some(true);
    j.phase = Phase::Completed;
    save(&f.state, &j).unwrap();
    assert!(
        observations(&f.p, &f.state, "test", 1001)
            .iter()
            .all(|o| o.status == Status::Ok)
    );
    assert!(
        observations(&f.p, &f.state, "test", 1400)
            .iter()
            .all(|o| o.status == Status::Critical)
    );
    j.phase = Phase::Failed;
    save(&f.state, &j).unwrap();
    assert!(
        observations(&f.p, &f.state, "test", 1001)
            .iter()
            .all(|o| o.status == Status::Critical)
    );
    j.phase = Phase::Completed;
    save(&f.state, &j).unwrap();
    assert!(
        observations(&f.p, &f.state, "test", 900)
            .iter()
            .all(|o| o.status != Status::Ok)
    );
}
#[test]
fn restore_policy_does_not_require_lost_source_to_exist() {
    let f = Fixture::new();
    std::fs::remove_dir(&f.p.sources[0].path).unwrap();
    f.p.validate(&f.state).unwrap();
    assert!(!absolute(Path::new("/tmp/a/../b")));
    assert!(!relative("data/store/../../outside"));
}

#[tokio::test]
async fn recovery_attempts_every_unit_even_with_journal_or_unit_failures() {
    let mut f = Fixture::new();
    let tool = f.root.join("manager");
    let log = f.root.join("started.jsonl");
    let script = format!(
        "#!/usr/bin/python3\nimport sys,json\np={}\nif sys.argv[1]=='start':\n with open(p,'a') as out: out.write(json.dumps(sys.argv[2])+chr(10))\n if sys.argv[2]=='failed.service': sys.exit(1)\nelse: print('active')\n",
        serde_json::to_string(log.to_str().unwrap()).unwrap()
    );
    std::fs::write(&tool, script).unwrap();
    std::fs::set_permissions(&tool, std::fs::Permissions::from_mode(0o700)).unwrap();
    f.p.systemctl_binary = tool;
    f.p.units = vec!["healthy.service".into(), "failed.service".into()];
    let mut j = load(&f.p, &f.state, "test").unwrap();
    j.resume_units = f.p.units.clone();
    assert!(restart(&f.p, &f.state, &mut j).await.is_err());
    assert_eq!(j.resume_units, vec!["failed.service"]);
    let lines = std::fs::read_to_string(&log).unwrap();
    assert!(lines.contains("healthy.service") && lines.contains("failed.service"));
    std::fs::remove_file(f.state.join("backup-state.json")).unwrap();
    fs::create_dir(&f.state.join("backup-state.json")).unwrap();
    std::fs::remove_file(&log).unwrap();
    j.resume_units = vec!["healthy.service".into()];
    assert!(restart(&f.p, &f.state, &mut j).await.is_err());
    assert!(
        std::fs::read_to_string(log)
            .unwrap()
            .contains("healthy.service")
    );
}
#[tokio::test]
async fn writable_source_ancestry_is_rejected() {
    let f = Fixture::new();
    std::fs::set_permissions(&f.p.sources[0].path, std::fs::Permissions::from_mode(0o777)).unwrap();
    assert!(crate::source::open(&f.p.sources[0]).is_err());
}

#[tokio::test]
async fn dangling_sqlite_sidecars_fail_before_opening_the_source_engine() {
    let mut f = Fixture::new();
    let source = f.p.sources[0].path.clone();
    std::fs::remove_dir(&source).unwrap();
    let file = fs::create_file(&source).unwrap();
    drop(file);
    f.p.sources[0].kind = SourceKind::Sqlite;
    let wal = PathBuf::from(format!("{}-wal", source.display()));
    std::os::unix::fs::symlink(f.root.join("missing"), &wal).unwrap();
    assert!(
        capture(
            &f.p,
            &f.state,
            &f.p.staging_directory.join("capture"),
            "test",
            "run"
        )
        .await
        .is_err()
    );
    assert_eq!(std::fs::metadata(&source).unwrap().len(), 0);
    assert!(
        std::fs::symlink_metadata(wal)
            .unwrap()
            .file_type()
            .is_symlink()
    );
}
