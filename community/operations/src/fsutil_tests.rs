use super::test_support::{TempDir, mode};
use super::*;
use std::os::unix::fs::symlink;

#[test]
fn owned_private_files_are_bounded_and_symlinks_or_unsafe_ancestors_rejected() {
    let root = TempDir::new();
    let file = root.write("key", b"synthetic");
    assert_eq!(private_file(&file, 9).unwrap(), b"synthetic");
    assert!(matches!(private_file(&file, 3), Err(E::Capacity)));
    mode(&file, 0o644);
    assert!(matches!(private_file(&file, 32), Err(E::Invalid)));
    mode(&file, 0o600);
    let link = root.path.join("link");
    symlink(&file, &link).unwrap();
    assert!(private_file(&link, 32).is_err());
    let directory_link = root.path.join("dir-link");
    symlink(&root.path, &directory_link).unwrap();
    assert!(private_file(&directory_link.join("key"), 32).is_err());
    mode(&root.path, 0o777);
    assert!(private_file(&file, 32).is_err());
    mode(&root.path, 0o700);
    let hardlink = root.path.join("hardlink");
    std::fs::hard_link(&file, &hardlink).unwrap();
    assert!(private_file(&file, 32).is_err());
    assert!(private_file(&hardlink, 32).is_err());
    assert!(private_file(Path::new("relative"), 32).is_err());
    assert!(private_file(&root.path.join("../missing"), 32).is_err());
}

#[test]
fn private_directory_owner_is_current_effective_uid() {
    let root = TempDir::new();
    private_dir(&root.path).unwrap();
    let child = root.path.join("child");
    create_dir(&child).unwrap();
    let metadata = std::fs::metadata(&child).unwrap();
    assert_eq!(metadata.uid(), current_uid());
    assert_eq!(metadata.mode() & 0o077, 0);
    // Inspect metadata only; never read another user's private directory.
    if let Ok(metadata) = std::fs::symlink_metadata("/root")
        && metadata.uid() != current_uid()
        && metadata.mode() & 0o077 == 0
    {
        assert!(!directory_ok(&metadata, true));
        assert!(private_dir(Path::new("/root")).is_err());
    }
}

#[test]
fn lock_fences_one_open_fd_and_detects_replaced_entry() {
    let root = TempDir::new();
    let first = lock(&root.path).unwrap();
    assert!(matches!(lock(&root.path), Err(E::Conflict)));
    drop(first);
    let stale = root.path.join("prior.lock");
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
    let mut replaced = false;
    let result = loop {
        let result = checked_lock(&root.path, || {
            replaced = true;
            std::fs::rename(root.path.join("operations.lock"), &stale).unwrap();
            root.write("operations.lock", b"");
        });
        if replaced || !matches!(result, Err(E::Conflict)) {
            break result;
        }
        // Parallel process tests can fork with the first CLOEXEC descriptor
        // briefly inherited until exec. Retry only contention before this hook;
        // once it runs, its identity-fence result must stand without retrying.
        assert!(
            std::time::Instant::now() < deadline,
            "previous test lock holder was not released"
        );
        std::thread::sleep(std::time::Duration::from_millis(5));
    };
    assert!(
        replaced,
        "replacement hook must exercise the identity fence"
    );
    assert!(matches!(result, Err(E::Conflict)));
    let fresh = lock(&root.path).unwrap();
    drop(fresh);
    std::fs::remove_file(root.path.join("operations.lock")).unwrap();
    root.write("operations.lock", b"not-empty");
    assert!(lock(&root.path).is_err());
}

#[test]
fn interrupted_atomic_write_preserves_previous_state_and_stale_temps_do_not_block() {
    let root = TempDir::new();
    let target = root.write("state.json", b"previous");
    root.write(
        &format!(".operations-{}.next", std::process::id()),
        b"interrupted",
    );
    assert!(matches!(
        atomic_before_rename(&target, b"uncommitted", || Err(E::Unavailable)),
        Err(E::Unavailable)
    ));
    assert_eq!(private_file(&target, 64).unwrap(), b"previous");
    let leftovers: Vec<_> = std::fs::read_dir(&root.path).unwrap().collect();
    assert_eq!(leftovers.len(), 2);
    atomic(&target, b"committed").unwrap();
    assert_eq!(private_file(&target, 64).unwrap(), b"committed");
    assert_eq!(
        std::fs::read(
            root.path
                .join(format!(".operations-{}.next", std::process::id()))
        )
        .unwrap(),
        b"interrupted"
    );
    let alias = root.path.join("alias");
    symlink(&target, &alias).unwrap();
    assert!(atomic(&alias, b"bad").is_err());
    assert_eq!(private_file(&target, 64).unwrap(), b"committed");
}

#[test]
fn concurrent_atomic_writers_produce_whole_records_without_temp_collisions() {
    let root = TempDir::new();
    let target = root.path.join("state");
    let results = std::thread::scope(|scope| {
        let mut writers = Vec::new();
        for marker in b'a'..=b'h' {
            let target = &target;
            writers.push(scope.spawn(move || atomic(target, &vec![marker; 4096])));
        }
        writers
            .into_iter()
            .map(|writer| writer.join().unwrap())
            .collect::<Vec<_>>()
    });
    assert!(results.iter().any(Result::is_ok));
    assert!(
        results
            .iter()
            .all(|r| matches!(r, Ok(()) | Err(E::Conflict)))
    );
    let final_bytes = private_file(&target, 4096).unwrap();
    assert_eq!(final_bytes.len(), 4096);
    assert!(final_bytes.iter().all(|b| *b == final_bytes[0]));
    assert_eq!(std::fs::read_dir(&root.path).unwrap().count(), 1);
}

#[test]
fn interrupted_cleanup_never_unlinks_a_replaced_temporary_entry() {
    let root = TempDir::new();
    let target = root.write("state", b"prior");
    let mut replaced = None;
    let result = atomic_before_rename(&target, b"pending", || {
        let temporary = std::fs::read_dir(&root.path)
            .unwrap()
            .filter_map(|v| v.ok())
            .find(|v| v.file_name().to_string_lossy().starts_with(".operations-"))
            .unwrap()
            .path();
        std::fs::rename(&temporary, root.path.join("interrupted-temp")).unwrap();
        let name = temporary.file_name().unwrap().to_str().unwrap();
        root.write(name, b"other-owned-entry");
        replaced = Some(temporary);
        Err(E::Unavailable)
    });
    assert!(matches!(result, Err(E::Unavailable)));
    assert_eq!(
        std::fs::read(replaced.unwrap()).unwrap(),
        b"other-owned-entry"
    );
    assert_eq!(private_file(&target, 64).unwrap(), b"prior");
}
