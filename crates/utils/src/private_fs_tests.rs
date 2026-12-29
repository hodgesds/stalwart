// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use std::{
    os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt, symlink},
    path::PathBuf,
};
struct Fixture(PathBuf);
impl Fixture {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "stalwart-native-private-fs-{}-{}-{}",
            std::process::id(),
            TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&path)
            .unwrap();
        Self(path)
    }
    fn file(&self, name: &str, bytes: &[u8]) -> std::path::PathBuf {
        let path = self.0.join(name);
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
            .unwrap();
        file.write_all(bytes).unwrap();
        path
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
#[test]
fn owned_bounded_private_files_and_read_only_policy() {
    let fixture = Fixture::new();
    let path = fixture.file("config", b"synthetic");
    assert_eq!(private_file(&path, 9).unwrap(), b"synthetic");
    assert_eq!(private_file(&path, 8), Err(E::Capacity));
    assert_eq!(private_file_mode(&path, 9, true), Err(E::Invalid));
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o400)).unwrap();
    assert_eq!(private_file_mode(&path, 9, true).unwrap(), b"synthetic");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert_eq!(private_file(&path, 9), Err(E::Invalid));
}
#[test]
fn supported_paths_require_trusted_ancestors_and_single_private_file_identity() {
    let fixture = Fixture::new();
    let path = fixture.file("key", b"synthetic");
    symlink(&path, fixture.0.join("file-alias")).unwrap();
    symlink(&fixture.0, fixture.0.join("directory-alias")).unwrap();
    assert!(private_file(&fixture.0.join("file-alias"), 32).is_err());
    assert!(private_file(&fixture.0.join("directory-alias/key"), 32).is_err());
    assert!(private_file(Path::new("relative"), 32).is_err());
    assert!(private_file(&fixture.0.join("../missing"), 32).is_err());
    std::fs::hard_link(&path, fixture.0.join("second-name")).unwrap();
    assert_eq!(private_file(&path, 32), Err(E::Invalid));
    std::fs::remove_file(fixture.0.join("second-name")).unwrap();
    std::fs::set_permissions(&fixture.0, std::fs::Permissions::from_mode(0o777)).unwrap();
    assert!(private_file(&path, 32).is_err());
    std::fs::set_permissions(&fixture.0, std::fs::Permissions::from_mode(0o700)).unwrap();
}
#[test]
fn effective_uid_owns_private_directory_and_new_entries() {
    let fixture = Fixture::new();
    let child = fixture.0.join("capsules");
    ensure_private_dir(&child).unwrap();
    private_dir(&child).unwrap();
    assert_eq!(std::fs::metadata(&child).unwrap().uid(), current_uid());
    assert_eq!(std::fs::metadata(&child).unwrap().mode() & 0o077, 0);
    if let Ok(metadata) = std::fs::symlink_metadata("/root")
        && metadata.uid() != current_uid()
    {
        // Metadata policy only: never open or read another user's directory.
        assert!(!directory_ok(&metadata, true));
    }
}
#[test]
fn lock_is_the_opened_descriptor_and_reconfiguration_invalidates_prior_identity() {
    let fixture = Fixture::new();
    let path = fixture.0.join("instance.lock");
    let held = lock(&path).unwrap();
    assert!(matches!(lock(&path), Err(E::Conflict)));
    verify_lock(&path, &held).unwrap();
    std::fs::rename(&path, fixture.0.join("previous.lock")).unwrap();
    fixture.file("instance.lock", b"");
    assert_eq!(verify_lock(&path, &held), Err(E::Conflict));
    drop(held);
    let current = lock(&path).unwrap();
    verify_lock(&path, &current).unwrap();
}
#[test]
fn atomic_state_transitions_preserve_no_replace_and_interruption_contracts() {
    let fixture = Fixture::new();
    let path = fixture.0.join("state");
    atomic(&path, b"first", false).unwrap();
    assert_eq!(atomic(&path, b"second", false), Err(E::Conflict));
    assert_eq!(private_file(&path, 32).unwrap(), b"first");
    assert_eq!(
        atomic_before_rename(&path, b"uncommitted", true, || Err(E::Unavailable)),
        Err(E::Unavailable)
    );
    assert_eq!(private_file(&path, 32).unwrap(), b"first");
    atomic(&path, b"committed", true).unwrap();
    assert_eq!(private_file(&path, 32).unwrap(), b"committed");
    assert_eq!(std::fs::read_dir(&fixture.0).unwrap().count(), 1);
    remove_file(&path).unwrap();
    remove_file(&path).unwrap();
}
