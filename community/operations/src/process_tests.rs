use super::*;
use crate::fsutil::test_support::{TempDir, mode};

async fn pids(path: &Path) -> Vec<u32> {
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            if let Ok(text) = std::fs::read_to_string(path) {
                let pids: Vec<u32> = text.lines().filter_map(|v| v.parse().ok()).collect();
                if pids.len() == 2 {
                    break pids;
                }
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap()
}
async fn stopped(pids: &[u32]) {
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            if pids.iter().all(
                |pid| match std::fs::read_to_string(format!("/proc/{pid}/stat")) {
                    Err(_) => true,
                    Ok(s) => s.rsplit_once(") ").is_some_and(|(_, s)| s.starts_with('Z')),
                },
            ) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn fixed_executable_env_and_nonzero_exit_remain_functional() {
    let root = TempDir::new();
    let script = root.script(
        "fixture.sh",
        b"#!/bin/sh\nprintf '%s|%s|%s' \"$ONLY\" \"${HOME-unset}\" \"$PATH\"\n",
    );
    let output = run(
        &script,
        &[],
        &BTreeMap::from([("ONLY".into(), "synthetic".into())]),
        Some(&root.path),
        Duration::from_secs(2),
    )
    .await
    .unwrap();
    assert!(output.success);
    assert_eq!(output.stdout, b"synthetic|unset|/usr/bin:/bin");
    let failure = root.script("failure.sh", b"#!/bin/sh\nexit 7\n");
    assert!(
        !run(
            &failure,
            &[],
            &BTreeMap::new(),
            None,
            Duration::from_secs(2)
        )
        .await
        .unwrap()
        .success
    );
}

#[tokio::test]
async fn writable_setid_and_symlink_executables_fail_closed() {
    let root = TempDir::new();
    let script = root.script("fixture.sh", b"#!/bin/sh\nexit 0\n");
    mode(&script, 0o777);
    assert!(matches!(
        run(&script, &[], &BTreeMap::new(), None, Duration::from_secs(1)).await,
        Err(E::Invalid)
    ));
    mode(&script, 0o4700);
    assert!(
        run(&script, &[], &BTreeMap::new(), None, Duration::from_secs(1))
            .await
            .is_err()
    );
    mode(&script, 0o700);
    let alias = root.path.join("alias");
    std::os::unix::fs::symlink(&script, &alias).unwrap();
    assert!(
        run(&alias, &[], &BTreeMap::new(), None, Duration::from_secs(1))
            .await
            .is_err()
    );
    mode(&root.path, 0o777);
    assert!(
        run(&script, &[], &BTreeMap::new(), None, Duration::from_secs(1))
            .await
            .is_err()
    );
    mode(&root.path, 0o700);
}

#[tokio::test]
async fn timeout_and_future_cancellation_kill_owned_process_groups() {
    for cancel in [false, true] {
        let root = TempDir::new();
        let marker = root.path.join("pids");
        let script=root.script("sleep.sh",b"#!/bin/sh\n/usr/bin/sleep 30 &\nchild=$!\nprintf '%s\\n%s\\n' \"$$\" \"$child\" > \"$1\"\n/usr/bin/sleep 30\n");
        let args = vec![marker.to_string_lossy().into_owned()];
        let task = tokio::spawn(async move {
            run(
                &script,
                &args,
                &BTreeMap::new(),
                None,
                Duration::from_millis(if cancel { 5000 } else { 150 }),
            )
            .await
        });
        let owned = pids(&marker).await;
        if cancel {
            task.abort();
            assert!(matches!(task.await,Err(e) if e.is_cancelled()));
        } else {
            assert!(matches!(task.await.unwrap(), Err(E::Unavailable)));
        }
        stopped(&owned).await;
    }
}

#[tokio::test]
async fn normal_completion_cleans_hidden_descendants_and_output_is_bounded() {
    let root = TempDir::new();
    let marker = root.path.join("pids");
    let script=root.script("hidden.sh",b"#!/bin/sh\n/usr/bin/sleep 30 >/dev/null &\nchild=$!\nprintf '%s\\n%s\\n' \"$$\" \"$child\" > \"$1\"\nexit 0\n");
    let output = run(
        &script,
        &[marker.to_string_lossy().into_owned()],
        &BTreeMap::new(),
        None,
        Duration::from_secs(2),
    )
    .await
    .unwrap();
    assert!(output.success);
    let owned = pids(&marker).await;
    stopped(&owned).await;
    let result = run(
        Path::new("/usr/bin/head"),
        &["-c".into(), "1048577".into(), "/dev/zero".into()],
        &BTreeMap::new(),
        None,
        Duration::from_secs(2),
    )
    .await;
    assert!(matches!(result, Err(E::Capacity)));
}

#[tokio::test]
async fn pinned_rclone_program_is_inherited_with_only_explicit_environment() {
    let root = TempDir::new();
    let helper = root.script("rclone", b"#!/usr/bin/python3\nimport json,os,sys\nprint(json.dumps({'args':sys.argv[1:],'scope':os.environ.get('RCLONE_CONFIG_OPERATIONS_DRIVE_SCOPE'),'home':os.environ.get('HOME'),'proxy':os.environ.get('HTTP_PROXY')}))\n");
    let restic = root.script("restic", b"#!/usr/bin/python3\nimport os,subprocess,sys\nassert sys.argv[1]=='-o'\np=sys.argv[2].removeprefix('rclone.program=')\nassert p.startswith('/proc/self/fd/')\nassert sys.argv[3:]==['snapshots']\nsys.exit(subprocess.run([p,'serve','restic','--stdio'],close_fds=False).returncode)\n");
    let out = run_with_rclone(
        &restic,
        &["snapshots".into()],
        &BTreeMap::from([(
            "RCLONE_CONFIG_OPERATIONS_DRIVE_SCOPE".into(),
            "drive.file".into(),
        )]),
        None,
        Duration::from_secs(3),
        &helper,
    )
    .await
    .unwrap();
    assert!(out.success);
    let value: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(
        value["args"],
        serde_json::json!(["serve", "restic", "--stdio"])
    );
    assert_eq!(value["scope"], "drive.file");
    assert!(value["home"].is_null() && value["proxy"].is_null());
}
