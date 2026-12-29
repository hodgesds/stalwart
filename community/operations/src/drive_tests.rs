// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use crate::fsutil::test_support::{TempDir, mode};
use serde_json::json;
fn value() -> serde_json::Value {
    json!({"client_id":"synthetic.apps.googleusercontent.com","client_secret":"synthetic-private-secret","token":{"access_token":"synthetic-access","token_type":"Bearer","refresh_token":"synthetic-refresh","expiry":"2026-12-23T00:00:00Z"}})
}
#[test]
fn only_typed_google_credentials_and_fixed_remote_are_accepted() {
    let root = TempDir::new();
    let file = root.write("credentials.json", &serde_json::to_vec(&value()).unwrap());
    let env = environment(&file, "synthetic_folder_id", None, "backups/test").unwrap();
    assert_eq!(env["RCLONE_CONFIG_OPERATIONS_DRIVE_TYPE"], "drive");
    assert_eq!(env["RCLONE_CONFIG_OPERATIONS_DRIVE_SCOPE"], "drive.file");
    assert!(!env.keys().any(|k| k.contains("AUTH_URL")
        || k.contains("TOKEN_URL")
        || k.contains("PROGRAM")
        || k.contains("COMMAND")));
    for key in [
        "type",
        "command",
        "auth_url",
        "token_url",
        "service_account_file",
        "impersonate",
    ] {
        let mut bad = value();
        bad[key] = json!("synthetic");
        let path = root.write(
            &format!("bad-{key}.json"),
            &serde_json::to_vec(&bad).unwrap(),
        );
        assert!(credentials(&path).is_err());
    }
    mode(&file, 0o644);
    assert!(credentials(&file).is_err());
}
#[test]
fn remote_paths_tokens_and_provider_identity_cannot_inject_options() {
    for bad in [
        "",
        "../escape",
        "a/../b",
        "a//b",
        "-flag",
        "a:other",
        "a,b=x",
        "a\nb",
        "a;command",
    ] {
        assert!(!prefix(bad));
    }
    for bad in ["root", "https://example.invalid", "a\nb", "--flag"] {
        assert!(!folder(bad));
    }
    let root = TempDir::new();
    for (index, (field, bad)) in [
        ("token_type", "Other"),
        ("refresh_token", ""),
        ("access_token", "line\nsecret"),
        ("expiry", "never"),
    ]
    .into_iter()
    .enumerate()
    {
        let mut v = value();
        v["token"][field] = json!(bad);
        let path = root.write(
            &format!("invalid-{index}.json"),
            &serde_json::to_vec(&v).unwrap(),
        );
        assert!(credentials(&path).is_err());
    }
    let mut v = value();
    v["token"]["token_url"] = json!("https://example.invalid");
    let path = root.write("unknown-token.json", &serde_json::to_vec(&v).unwrap());
    assert!(credentials(&path).is_err());
}
#[tokio::test]
async fn rclone_version_floor_is_checked_without_provider_access() {
    let root = TempDir::new();
    let old = root.script("old", b"#!/bin/sh\nprintf 'rclone v1.75.0\\n'\n");
    let current = root.script("new", b"#!/bin/sh\nprintf 'rclone v1.76.1\\n'\n");
    assert!(version(&old).await.is_err());
    version(&current).await.unwrap();
}
