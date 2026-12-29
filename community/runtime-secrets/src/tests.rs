use super::*;
use axum::{
    Json, Router,
    extract::State,
    http::{HeaderMap, StatusCode},
    routing::get,
};
use std::{
    os::unix::fs::{DirBuilderExt, PermissionsExt},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};

struct Temp(PathBuf);
impl Temp {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let path = PathBuf::from("/dev/shm").join(format!(
            "stalwart-secrets-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&path)
            .unwrap();
        Self(path)
    }
    fn write(&self, name: &str, value: &[u8]) -> PathBuf {
        let p = self.0.join(name);
        fsutil::atomic(&p, value).unwrap();
        p
    }
}
impl Drop for Temp {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
#[derive(Clone)]
struct Fake {
    value: Value,
    requests: Arc<AtomicUsize>,
    fail: bool,
}
async fn read(State(state): State<Fake>, headers: HeaderMap) -> (StatusCode, Json<Value>) {
    state.requests.fetch_add(1, Ordering::SeqCst);
    assert_eq!(
        headers.get("x-vault-token").unwrap(),
        "test-read-abcdefghijklmnopqrstuvwxyz012345"
    );
    (
        if state.fail {
            StatusCode::SERVICE_UNAVAILABLE
        } else {
            StatusCode::OK
        },
        Json(state.value),
    )
}
async fn write(
    State(state): State<Fake>,
    headers: HeaderMap,
    Json(value): Json<Value>,
) -> (StatusCode, Json<Value>) {
    state.requests.fetch_add(1, Ordering::SeqCst);
    assert_eq!(
        headers.get("x-vault-token").unwrap(),
        "test-write-abcdefghijklmnopqrstuvwxyz012345"
    );
    assert_eq!(value["options"]["cas"], 0);
    assert_eq!(value["data"]["smtp-password"], "synthetic-value");
    (
        if state.fail {
            StatusCode::SERVICE_UNAVAILABLE
        } else {
            StatusCode::OK
        },
        Json(json!({"data":{"version":1}})),
    )
}
async fn fixture(
    root: &Temp,
    value: Value,
    fail: bool,
) -> (Secrets, Arc<AtomicUsize>, tokio::task::JoinHandle<()>) {
    let requests = Arc::new(AtomicUsize::new(0));
    let state = Fake {
        value,
        requests: requests.clone(),
        fail,
    };
    let app = Router::new()
        .route(
            "/api/test/v1/secret/data/business-a/smtp",
            get(read).post(write),
        )
        .with_state(state);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let task = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let secrets = Secrets::new(Config {
        version: 1,
        instance: "business-a".into(),
        origin: format!("http://secrets.test:{port}"),
        allowed_ips: vec!["127.0.0.1".parse().unwrap()],
        api_prefix: "/api/test/v1/secret".into(),
        secret_path: "business-a/smtp".into(),
        secret_version: 1,
        read_token_file: root.write("read-token", b"test-read-abcdefghijklmnopqrstuvwxyz012345"),
        write_token_file: Some(root.write(
            "write-token",
            b"test-write-abcdefghijklmnopqrstuvwxyz012345",
        )),
        allow_loopback_http: true,
    })
    .unwrap();
    (secrets, requests, task)
}
fn response() -> Value {
    json!({"data":{"data":{"smtp-password":"synthetic-value","account-key":"synthetic-account-key"},"metadata":{"version":1,"destroyed":false,"deletion_time":""}}})
}
#[tokio::test]
async fn pinned_delivery_private_tmpfs_and_existing_target_guard() {
    let root = Temp::new();
    let (s, requests, task) = fixture(&root, response(), false).await;
    let target = root.0.join("v1");
    let receipt = s.deliver(&target).await.unwrap();
    assert!(receipt.complete);
    assert_eq!(receipt.names, vec!["account-key", "smtp-password"]);
    assert_eq!(
        fsutil::private_file(&target.join("smtp-password"), 32).unwrap(),
        b"synthetic-value"
    );
    assert_eq!(
        std::fs::metadata(target.join("smtp-password"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    assert_eq!(s.deliver(&target).await.err(), Some(E::Conflict));
    assert_eq!(requests.load(Ordering::SeqCst), 1);
    task.abort();
}
#[tokio::test]
async fn version_or_deleted_response_cannot_create_generation() {
    for mismatch in ["version", "destroyed", "deletion_time"] {
        let root = Temp::new();
        let mut value = response();
        value["data"]["metadata"][mismatch] = match mismatch {
            "version" => json!(2),
            "destroyed" => json!(true),
            _ => json!("2026-12-23"),
        };
        let (s, _, task) = fixture(&root, value, false).await;
        let target = root.0.join("v1");
        assert_eq!(s.deliver(&target).await.err(), Some(E::Conflict));
        assert!(!target.exists());
        task.abort();
    }
}
#[tokio::test]
async fn invalid_names_and_secret_echoes_are_rejected() {
    for data in [
        json!({"../escape":"value"}),
        json!({"smtp-password":"test-read-abcdefghijklmnopqrstuvwxyz012345"}),
        json!({"receipt.json":"value"}),
    ] {
        let root = Temp::new();
        let mut value = response();
        value["data"]["data"] = data;
        let (s, _, task) = fixture(&root, value, false).await;
        assert_eq!(s.deliver(&root.0.join("v1")).await.err(), Some(E::Invalid));
        task.abort();
    }
}
#[tokio::test]
async fn enrollment_requires_separate_writer_cas_and_no_implicit_retries() {
    for fail in [false, true] {
        let root = Temp::new();
        let (mut s, count, task) = fixture(&root, response(), fail).await;
        let input = root.write("input", br#"{"smtp-password":"synthetic-value"}"#);
        assert_eq!(s.enroll(&input, 1).await.err(), Some(E::Invalid));
        assert_eq!(count.load(Ordering::SeqCst), 0);
        s.config.write_token_file = Some(s.config.read_token_file.clone());
        assert_eq!(s.enroll(&input, 0).await.err(), Some(E::Invalid));
        assert_eq!(count.load(Ordering::SeqCst), 0);
        s.config.write_token_file = Some(root.0.join("write-token"));
        let result = s.enroll(&input, 0).await;
        if fail {
            assert_eq!(result.err(), Some(E::Unavailable));
        } else {
            assert_eq!(result.unwrap()["enrolled_version"], 1);
        }
        assert_eq!(count.load(Ordering::SeqCst), 1);
        task.abort();
    }
}
#[tokio::test]
async fn malformed_scope_and_untrusted_files_are_denied() {
    let root = Temp::new();
    let (s, _, task) = fixture(&root, response(), false).await;
    let mut c = s.config;
    c.secret_path = "business-a/../business-b".into();
    assert!(Secrets::new(c).is_err());
    let path = root.write("config", b"{}");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert!(Secrets::load(&path).is_err());
    let link = root.0.join("link");
    std::os::unix::fs::symlink(&path, &link).unwrap();
    assert!(Secrets::load(&link).is_err());
    assert!(tmpfs(Path::new("/proc")).is_err());
    task.abort();
}
