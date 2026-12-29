// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use std::{
    os::unix::fs::PermissionsExt,
    path::PathBuf,
    sync::atomic::{AtomicU64, Ordering},
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
static NEXT: AtomicU64 = AtomicU64::new(0);
struct Fixture {
    root: PathBuf,
    c: Config,
}
impl Fixture {
    fn new(origin: &str) -> Self {
        let root = std::env::temp_dir().join(format!(
            "operations-monitor-test-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&root).unwrap();
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
        let state = root.join("state");
        fsutil::create_dir(&state).unwrap();
        let token = root.join("token");
        std::fs::write(&token, "ab".repeat(32)).unwrap();
        std::fs::set_permissions(&token, std::fs::Permissions::from_mode(0o600)).unwrap();
        let c=serde_json::from_value(json!({"version":1,"instance":"test","state_directory":state,"health":{"disks":[{"id":"data","path":root}]},"publisher":{"origin":origin,"allowed_ips":["127.0.0.1"],"allow_loopback_http":true,"token_file":token}})).unwrap();
        Self { root, c }
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}
async fn receiver(valid: bool) -> (String, tokio::task::JoinHandle<u64>) {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}/", l.local_addr().unwrap());
    let task = tokio::spawn(async move {
        let (mut stream, _) = l.accept().await.unwrap();
        let mut bytes = Vec::new();
        let mut buf = [0; 4096];
        let (start, len) = loop {
            let n = stream.read(&mut buf).await.unwrap();
            assert_ne!(n, 0);
            bytes.extend_from_slice(&buf[..n]);
            assert!(bytes.len() < 32768);
            if let Some(i) = bytes.windows(4).position(|w| w == b"\r\n\r\n") {
                let headers = std::str::from_utf8(&bytes[..i]).unwrap();
                let len = headers
                    .lines()
                    .find_map(|s| {
                        s.to_ascii_lowercase()
                            .strip_prefix("content-length: ")
                            .map(str::to_owned)
                    })
                    .unwrap()
                    .parse::<usize>()
                    .unwrap();
                break (i + 4, len);
            }
        };
        while bytes.len() < start + len {
            let n = stream.read(&mut buf).await.unwrap();
            assert_ne!(n, 0);
            bytes.extend_from_slice(&buf[..n]);
        }
        let report: Value = serde_json::from_slice(&bytes[start..start + len]).unwrap();
        assert_eq!(report["version"], 1);
        assert_eq!(report["checks"].as_array().unwrap().len(), 2);
        let seq = report["sequence"].as_u64().unwrap();
        let response=json!({"accepted":true,"sequence":if valid{seq}else{seq+1},"received_at":report["observed_at"],"check_count":2,"missing_checks":0}).to_string();
        stream
            .write_all(
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{response}",
                    response.len()
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        seq
    });
    (origin, task)
}
#[tokio::test]
async fn published_report_is_durable_and_mismatched_ack_burns_sequence() {
    let (origin, server) = receiver(true).await;
    let mut f = Fixture::new(&origin);
    f.c.validate().unwrap();
    let receipt = run(&f.c).await.unwrap();
    assert_eq!(receipt["sequence"], 1);
    assert_eq!(server.await.unwrap(), 1);
    assert_eq!(load(&f.c.state_directory, "test").unwrap().sequence, 1);
    let (origin, server) = receiver(false).await;
    f.c.publisher.as_mut().unwrap().origin = origin;
    assert!(run(&f.c).await.is_err());
    assert_eq!(server.await.unwrap(), 2);
    assert_eq!(load(&f.c.state_directory, "test").unwrap().sequence, 2);
    sequence_floor(&f.c, 50).unwrap();
    assert!(sequence_floor(&f.c, 49).is_err());
    assert_eq!(load(&f.c.state_directory, "test").unwrap().sequence, 50);
}
#[tokio::test]
async fn failed_network_is_not_replayed_and_disabled_publisher_creates_no_sequence() {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}/", l.local_addr().unwrap());
    drop(l);
    let mut f = Fixture::new(&origin);
    assert!(run(&f.c).await.is_err());
    assert_eq!(load(&f.c.state_directory, "test").unwrap().sequence, 1);
    f.c.publisher = None;
    assert_eq!(run(&f.c).await.unwrap()["published"], false);
    assert_eq!(load(&f.c.state_directory, "test").unwrap().sequence, 1);
}
