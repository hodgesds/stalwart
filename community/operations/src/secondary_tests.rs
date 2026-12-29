// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use crate::fsutil::test_support::TempDir;
fn fixture(root: &TempDir) -> backup::Policy {
    for name in ["state", "stage", "primary", "secondary", "source"] {
        fs::create_dir(&root.path.join(name)).unwrap();
    }
    let a = root.write("primary-password", b"synthetic-primary-encryption");
    let b = root.write("secondary-password", b"synthetic-secondary-encryption");
    serde_json::from_value(json!({"restic_binary":"/usr/bin/false","systemctl_binary":"/usr/bin/false","repository":{"type":"local","path":root.path.join("primary")},"password_file":a,"secondary":{"repository":{"type":"local","path":root.path.join("secondary")},"password_file":b,"automatic":false},"staging_directory":root.path.join("stage"),"units":["synthetic.service"],"sources":[{"id":"store","kind":"tree","path":root.path.join("source"),"roles":["registry","mail_data","blobs","configuration"]}],"max_bytes":1048576,"max_files":64,"timeout_seconds":10,"stale_after_seconds":300})).unwrap()
}
#[test]
fn secondary_requires_distinct_repo_password_and_protected_paths() {
    let root = TempDir::new();
    let mut p = fixture(&root);
    let state = root.path.join("state");
    p.validate(&state).unwrap();
    p.secondary.as_mut().unwrap().password_file = p.password_file.clone();
    assert!(p.validate(&state).is_err());
    let other = root.write("same-password", b"synthetic-primary-encryption");
    p.secondary.as_mut().unwrap().password_file = other;
    assert!(p.validate(&state).is_err());
    p.secondary.as_mut().unwrap().password_file = root.path.join("secondary-password");
    p.secondary.as_mut().unwrap().repository = p.repository.clone();
    assert!(p.validate(&state).is_err());
}
#[test]
fn cloud_credentials_are_scoped_to_one_side_of_each_encrypted_relay_phase() {
    let root = TempDir::new();
    let mut primary = fixture(&root);
    let state = root.path.join("state");
    let a = root.write("cloud-a", b"PRIMARY_ACCESS");
    let b = root.write("cloud-b", b"PRIMARY_SECRET");
    let c = root.write("cloud-c", b"SECONDARY_ACCESS");
    let d = root.write("cloud-d", b"SECONDARY_SECRET");
    primary.repository = Repository::S3 {
        endpoint: "https://primary.example.invalid".into(),
        bucket: "primary".into(),
        prefix: "backup/test".into(),
        region: "synthetic".into(),
        access_key_file: a,
        secret_key_file: b,
        session_token_file: None,
    };
    primary.secondary.as_mut().unwrap().repository = Repository::S3 {
        endpoint: "https://secondary.example.invalid".into(),
        bucket: "secondary".into(),
        prefix: "backup/test".into(),
        region: "synthetic".into(),
        access_key_file: c,
        secret_key_file: d,
        session_token_file: None,
    };
    primary.validate(&state).unwrap();
    let target = primary.secondary.as_ref().unwrap().as_primary(&primary);
    let relay = relay_policy(&primary, &state);
    let source_env = copy_environment(&primary, &relay, &state).unwrap();
    assert_eq!(source_env["AWS_ACCESS_KEY_ID"], "PRIMARY_ACCESS");
    assert!(
        !source_env
            .values()
            .any(|v| v == "SECONDARY_ACCESS" || v == "SECONDARY_SECRET")
    );
    let target_env = copy_environment(&relay, &target, &state).unwrap();
    assert_eq!(target_env["AWS_ACCESS_KEY_ID"], "SECONDARY_ACCESS");
    assert!(
        !target_env
            .values()
            .any(|v| v == "PRIMARY_ACCESS" || v == "PRIMARY_SECRET")
    );
    assert!(copy_environment(&primary, &target, &state).is_err());
}
#[test]
fn pending_relay_binds_policy_and_errors_or_clock_reversal_never_claim_health() {
    let root = TempDir::new();
    let mut p = fixture(&root);
    let state = root.path.join("state");
    let mut j = load(&p, &state, "test").unwrap();
    j.pending_source = Some("a".repeat(64));
    j.phase = "failed".into();
    j.completed_at = Some(1000);
    j.last_check = Some(1000);
    j.last_check_ok = Some(true);
    save(&state, &j).unwrap();
    assert!(
        observations(&p, &state, "test", 1001)
            .iter()
            .all(|o| o.status == Status::Critical)
    );
    p.secondary.as_mut().unwrap().automatic = true;
    assert!(load(&p, &state, "test").is_err());
    p.secondary.as_mut().unwrap().automatic = false;
    j.pending_source = None;
    j.phase = "healthy".into();
    save(&state, &j).unwrap();
    assert!(
        observations(&p, &state, "test", 1001)
            .iter()
            .all(|o| o.status == Status::Ok)
    );
    assert!(
        observations(&p, &state, "test", 900)
            .iter()
            .all(|o| o.status != Status::Ok)
    );
}
#[test]
fn only_fixed_instance_snapshot_metadata_can_be_copied() {
    let mut v = json!({"id":"a".repeat(64),"hostname":"test","tags":["operations-v1","instance:test"],"paths":["/synthetic/capture"]});
    safe_snapshot(&v, "test").unwrap();
    v["hostname"] = json!("other");
    assert!(safe_snapshot(&v, "test").is_err());
    v["hostname"] = json!("test");
    v["paths"] = json!(["rclone:other"]);
    assert!(safe_snapshot(&v, "test").is_err());
}
