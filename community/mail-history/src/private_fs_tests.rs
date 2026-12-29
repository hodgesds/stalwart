// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use std::{
    io::Write,
    os::unix::fs::{OpenOptionsExt, PermissionsExt, symlink},
};

struct Temp(PathBuf);
impl Temp {
    fn new() -> Self {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "stalwart-private-state-{}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos(),
            NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        std::fs::create_dir(&path).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
        Self(path)
    }
    fn file(&self, name: &str, bytes: &[u8]) -> PathBuf {
        let path = self.0.join(name);
        let mut file = std::fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&path)
            .unwrap();
        file.write_all(bytes).unwrap();
        path
    }
}
impl Drop for Temp {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn private_reads_require_bounded_single_inode_and_trusted_ancestors() {
    let temp = Temp::new();
    let path = temp.file("config.json", b"private synthetic configuration");
    assert_eq!(
        read_private(&path, 64).unwrap(),
        b"private synthetic configuration"
    );
    assert!(read_private(&path, 2).is_err());
    let link = temp.0.join("link");
    symlink(&path, &link).unwrap();
    assert!(read_private(&link, 64).is_err());
    std::fs::remove_file(&link).unwrap();
    std::fs::hard_link(&path, &link).unwrap();
    assert!(read_private(&path, 64).is_err());
    std::fs::remove_file(&link).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640)).unwrap();
    assert!(read_private(&path, 64).is_err());
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    let child = temp.0.join("child");
    std::fs::create_dir(&child).unwrap();
    std::fs::set_permissions(&child, std::fs::Permissions::from_mode(0o770)).unwrap();
    std::fs::rename(&path, child.join("config.json")).unwrap();
    assert!(read_private(&child.join("config.json"), 64).is_err());
    assert!(read_private(Path::new("relative.json"), 64).is_err());
}
#[test]
fn opened_descriptor_and_final_entry_must_still_agree() {
    let temp = Temp::new();
    let path = temp.file("config", b"original");
    let (directory, name) = parent(&path, true).unwrap();
    let opened = open_at(&directory, &name, libc::O_RDONLY).unwrap();
    std::fs::rename(&path, temp.0.join("old")).unwrap();
    temp.file("config", b"replacement");
    assert!(same_entry(&directory, &name, &opened).is_err());
}
#[test]
fn database_lock_is_single_writer_and_never_truncates_existing_contents() {
    let temp = Temp::new();
    let path = temp.file("journal.sqlite", b"synthetic existing contents");
    let first = Database::open(&path).unwrap();
    let duplicate = first.lock_clone().unwrap();
    assert!(Database::open(&path).is_err());
    drop(first);
    assert!(Database::open(&path).is_err());
    drop(duplicate);
    let second = Database::open(&path).unwrap();
    assert_eq!(
        std::fs::read(second.path()).unwrap(),
        b"synthetic existing contents"
    );
}
#[test]
fn database_parent_is_pinned_and_replaced_configured_root_is_refused() {
    let temp = Temp::new();
    let parent = temp.0.join("active");
    std::fs::create_dir(&parent).unwrap();
    std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(0o700)).unwrap();
    let anchor = Database::open(&parent.join("journal.sqlite")).unwrap();
    std::fs::rename(&parent, temp.0.join("previous")).unwrap();
    std::fs::create_dir(&parent).unwrap();
    std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::write(parent.join("journal.sqlite"), b"different location").unwrap();
    assert_eq!(
        std::fs::metadata(anchor.path()).unwrap().ino(),
        anchor.file.metadata().unwrap().ino()
    );
    assert!(anchor.verify().is_err());
    let missing = temp.0.join("missing");
    assert!(Database::open(&missing.join("journal.sqlite")).is_err());
    assert!(!missing.exists());
}
#[test]
fn database_main_file_and_sidecars_reject_nonprivate_links_and_aliases() {
    let temp = Temp::new();
    let target = temp.file("target", b"synthetic");
    let database = temp.0.join("journal.sqlite");
    symlink(&target, &database).unwrap();
    assert!(Database::open(&database).is_err());
    std::fs::remove_file(&database).unwrap();
    let anchor = Database::open(&database).unwrap();
    for suffix in ["-wal", "-shm", "-journal"] {
        let name = "journal.sqlite".to_owned() + suffix;
        let sidecar = temp.file(&name, b"");
        anchor.verify().unwrap();
        std::fs::set_permissions(&sidecar, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(anchor.verify().is_err());
        std::fs::remove_file(&sidecar).unwrap();
        symlink(temp.0.join("absent"), &sidecar).unwrap();
        assert!(anchor.verify().is_err());
        std::fs::remove_file(&sidecar).unwrap();
        std::fs::hard_link(&target, &sidecar).unwrap();
        assert!(anchor.verify().is_err());
        std::fs::remove_file(&sidecar).unwrap();
    }
}
#[test]
fn startup_sidecar_identity_is_pinned_through_open_checks() {
    let temp = Temp::new();
    let database = temp.0.join("journal.sqlite");
    let anchor = Database::open(&database).unwrap();
    let sidecar = temp.file("journal.sqlite-wal", b"");
    let pins = anchor.pin_sidecars().unwrap();
    std::fs::rename(&sidecar, temp.0.join("previous-wal")).unwrap();
    temp.file("journal.sqlite-wal", b"");
    assert!(anchor.verify_pins(&pins).is_err());
    std::fs::rename(&database, temp.0.join("previous-database")).unwrap();
    temp.file("journal.sqlite", b"");
    assert!(anchor.verify().is_err());
}

#[tokio::test]
async fn actual_sqlite_pool_keeps_private_wal_and_lock_and_reopens_cleanly() {
    let temp = Temp::new();
    let path = temp.0.join("journal.sqlite");
    let (pool, lock) = crate::store::open(&path, 32).await.unwrap();
    sqlx::query("CREATE TABLE private_state_test(id INTEGER PRIMARY KEY,value INTEGER NOT NULL)")
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO private_state_test VALUES(1,42)")
        .execute(&pool)
        .await
        .unwrap();
    assert!(crate::store::open(&path, 32).await.is_err());
    for suffix in ["", "-wal", "-shm"] {
        let metadata =
            std::fs::metadata(temp.0.join("journal.sqlite".to_owned() + suffix)).unwrap();
        assert!(private(&metadata));
    }
    pool.close().await;
    drop(pool);
    drop(lock);
    let (pool, lock) = crate::store::open(&path, 32).await.unwrap();
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT value FROM private_state_test WHERE id=1")
            .fetch_one(&pool)
            .await
            .unwrap(),
        42
    );
    pool.close().await;
    drop(pool);
    drop(lock);
}
