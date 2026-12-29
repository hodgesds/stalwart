// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use std::os::unix::fs::PermissionsExt;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
};

struct Files(PathBuf);
impl Files {
    fn new() -> Self {
        static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let path = std::env::temp_dir().join(format!(
            "operations-test-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        std::fs::create_dir(&path).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
        Self(path)
    }
    fn token(&self) -> PathBuf {
        let path = self.0.join("read-token");
        std::fs::write(&path, "a".repeat(64)).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o400)).unwrap();
        path
    }
}
impl Drop for Files {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
fn config(token: PathBuf, endpoint: String) -> Config {
    Config {
        version: 1,
        instance: "test-instance".into(),
        source: "source-a".into(),
        endpoint,
        allowed_upstream_ips: vec!["127.0.0.1".parse().unwrap()],
        allow_loopback_http: true,
        read_token_file: token,
        operator_account_ids: vec![7],
        title: title(),
        accent: accent(),
        logo_png_file: None,
    }
}
#[derive(Default)]
struct PeerState {
    requests: Vec<(String, String, Value)>,
    mode: &'static str,
}
struct Peer {
    endpoint: String,
    state: Arc<Mutex<PeerState>>,
    task: tokio::task::JoinHandle<()>,
}
impl Drop for Peer {
    fn drop(&mut self) {
        self.task.abort();
    }
}
async fn peer() -> Peer {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}/", listener.local_addr().unwrap());
    let state = Arc::new(Mutex::new(PeerState::default()));
    let copy = state.clone();
    let task = tokio::spawn(async move {
        loop {
            let (mut stream, _) = listener.accept().await.unwrap();
            let state = copy.clone();
            tokio::spawn(async move {
                let mut bytes = Vec::new();
                let mut buffer = [0; 4096];
                let split = loop {
                    let n = stream.read(&mut buffer).await.unwrap();
                    if n == 0 {
                        return;
                    }
                    bytes.extend_from_slice(&buffer[..n]);
                    if let Some(index) = bytes.windows(4).position(|w| w == b"\r\n\r\n") {
                        break index + 4;
                    }
                    assert!(bytes.len() < 8192);
                };
                let headers = String::from_utf8(bytes[..split].to_vec()).unwrap();
                assert!(
                    headers
                        .to_ascii_lowercase()
                        .contains(&format!("authorization: bearer {}", "a".repeat(64)))
                );
                let length = headers
                    .lines()
                    .find_map(|line| {
                        line.to_ascii_lowercase()
                            .strip_prefix("content-length: ")
                            .map(|v| v.trim().parse::<usize>().unwrap())
                    })
                    .unwrap_or(0);
                while bytes.len() < split + length {
                    let n = stream.read(&mut buffer).await.unwrap();
                    if n == 0 {
                        return;
                    }
                    bytes.extend_from_slice(&buffer[..n]);
                }
                let mut first = headers.lines().next().unwrap().split_whitespace();
                let method = first.next().unwrap().to_owned();
                let path = first.next().unwrap().to_owned();
                let body = if length > 0 {
                    serde_json::from_slice(&bytes[split..split + length]).unwrap()
                } else {
                    Value::Null
                };
                let mode = {
                    let mut state = state.lock().unwrap();
                    state.requests.push((method, path.clone(), body));
                    state.mode
                };
                if mode == "slow" {
                    tokio::time::sleep(Duration::from_secs(4)).await;
                }
                let source = if mode == "wrong_source" {
                    "source-b"
                } else {
                    "source-a"
                };
                let value = match path.as_str() {
                    "/v1/history/status" => {
                        json!({"source":source,"complete_delivery_record":false})
                    }
                    "/v1/history/dashboard" => {
                        json!({"source":source,"status":{"source":source},"alerts":{"open":[],"resolved":[]}})
                    }
                    "/v1/history/query" => {
                        json!({"events":[{"source":if mode=="mixed_history"{"source-b"}else{source},"event":"delivery.delivered"}],"next_after_id":null})
                    }
                    "/v1/history/alerts/query" => {
                        json!({"open":[{"source":source}],"resolved":[],"next_before_id":null})
                    }
                    "/v1/history/alerts/1" => json!({"alert":{"source":source},"events":[]}),
                    _ => panic!("read proxy used unexpected endpoint"),
                };
                let body = if mode == "oversize" {
                    "x".repeat(MAX_RESPONSE + 1)
                } else {
                    value.to_string()
                };
                let status = if mode == "redirect" {
                    "302 Found\r\nLocation: /never-follow"
                } else if mode == "denied" {
                    "401 Unauthorized"
                } else {
                    "200 OK"
                };
                let reply = format!(
                    "HTTP/1.1 {status}\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(reply.as_bytes()).await;
            });
        }
    });
    Peer {
        endpoint,
        state,
        task,
    }
}

#[test]
fn community_operations_policy_private_files_endpoints_and_authorization() {
    let files = Files::new();
    let token = files.token();
    let build = |endpoint: &str| Policy::new(config(token.clone(), endpoint.into()));
    assert!(build("http://127.0.0.1:4319/").is_ok());
    for endpoint in [
        "http://localhost:4319/",
        "http://127.0.0.1:4319/v1/history/status",
        "http://127.0.0.1:4319/?source=other",
        "http://u:p@127.0.0.1:4319/",
        "http://169.254.169.254/",
        "http://[::ffff:127.0.0.1]/",
        "http://10.0.0.1/",
    ] {
        assert!(build(endpoint).is_err(), "{endpoint}");
    }
    let mut bad = config(token.clone(), "http://127.0.0.1/".into());
    bad.allow_loopback_http = false;
    assert!(Policy::new(bad).is_err());
    let mut bad = config(token.clone(), "https://127.0.0.1/".into());
    bad.accent = "#fff;url(x)".into();
    assert!(Policy::new(bad).is_err());
    let mut bad = config(token.clone(), "https://127.0.0.1/".into());
    bad.operator_account_ids = vec![7, 7];
    assert!(Policy::new(bad).is_err());
    let policy = build("http://127.0.0.1:4319/").unwrap();
    assert!(policy.authorized(&AccessToken::from_permissions(
        7,
        [Permission::SysAccountGet]
    )));
    assert!(!policy.authorized(&AccessToken::from_permissions(
        8,
        [Permission::SysAccountGet]
    )));
    assert!(!policy.authorized(&AccessToken::from_permissions(
        7,
        [Permission::Authenticate]
    )));
    std::fs::set_permissions(&token, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert!(build("http://127.0.0.1/").is_err());
    std::fs::set_permissions(&token, std::fs::Permissions::from_mode(0o400)).unwrap();
    let link = files.0.join("link");
    std::os::unix::fs::symlink(&token, &link).unwrap();
    assert!(private_file(&link, 128).is_err());
    assert!(private_file(&token, 10).is_err());
    std::fs::set_permissions(&token, std::fs::Permissions::from_mode(0o600)).unwrap();
    std::fs::write(&token, "b".repeat(129)).unwrap();
    std::fs::set_permissions(&token, std::fs::Permissions::from_mode(0o400)).unwrap();
    assert!(build("http://127.0.0.1/").is_err());
}
#[test]
fn community_operations_routes_reject_write_targets_and_ambiguous_filters() {
    for (path, query) in [
        ("/status", Some("source=other")),
        ("/metrics", Some("window_minutes=0")),
        ("/metrics", Some("window_minutes=1&window_minutes=2")),
        ("/history", Some("limit=101")),
        ("/history", Some("recipient=person@example.test")),
        ("/history", Some("queue_ref=short")),
        ("/history", Some("after_id=-1")),
        ("/alerts/1/ack", None),
        ("/alerts/0", None),
        ("//other", None),
        ("/history", Some("endpoint=http://127.0.0.1")),
    ] {
        assert!(ReadRoute::parse(path, query).is_err(), "{path} {query:?}");
    }
    assert!(
        matches!(ReadRoute::parse("/metrics",None).unwrap(),ReadRoute::Metrics(body) if body["window_minutes"]==60)
    );
    assert!(
        matches!(ReadRoute::parse("/history",Some(&format!("queue_ref={}&limit=100&after_id=7","a".repeat(64)))).unwrap(),ReadRoute::History(body) if body["limit"]==100&&body["after_id"]==7)
    );
    assert!(ReadRoute::parse("/alerts/1", Some("token=secret")).is_err());
}
#[test]
fn community_operations_branding_and_response_headers_are_bounded() {
    let png = include_bytes!("pixel.png");
    assert!(valid_png(png));
    let mut corrupt = png.to_vec();
    corrupt[20] ^= 1;
    assert!(!valid_png(&corrupt));
    let mut trailing = png.to_vec();
    trailing.extend(b"tracking");
    assert!(!valid_png(&trailing));
    assert!(!valid_png(b"<svg></svg>"));
    assert!(!valid_png(b"RIFFxxxxWEBP"));
    let files = Files::new();
    let image = files.0.join("logo.png");
    std::fs::write(&image, png).unwrap();
    std::fs::set_permissions(&image, std::fs::Permissions::from_mode(0o400)).unwrap();
    let mut cfg = config(files.token(), "http://127.0.0.1/".into());
    cfg.logo_png_file = Some(image);
    assert!(Policy::new(cfg).unwrap().logo.is_some());
    let response = failure(StatusCode::BAD_GATEWAY, "history_unavailable");
    let headers = response.headers().unwrap();
    let mut origin_headers = hyper::HeaderMap::new();
    origin_headers.insert(header::HOST, "mail.example.test".parse().unwrap());
    origin_headers.insert(header::ORIGIN, "https://other.invalid".parse().unwrap());
    assert!(foreign_origin(&origin_headers));
    origin_headers.insert(header::ORIGIN, "https://mail.example.test".parse().unwrap());
    assert!(!foreign_origin(&origin_headers));
    origin_headers.append(header::ORIGIN, "https://mail.example.test".parse().unwrap());
    assert!(foreign_origin(&origin_headers));
    assert_eq!(headers[header::CONTENT_SECURITY_POLICY], CSP);
    assert_eq!(headers[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
    assert!(
        headers[header::CACHE_CONTROL]
            .to_str()
            .unwrap()
            .contains("no-store")
    );
}
#[tokio::test]
async fn community_operations_actual_loopback_reads_use_fixed_source_and_protocol() {
    let peer = peer().await;
    let files = Files::new();
    let policy = Policy::new(config(files.token(), peer.endpoint.clone())).unwrap();
    for (path, query) in [
        ("/status", None),
        ("/metrics", Some("window_minutes=15")),
        ("/history", Some("after_id=4&limit=2")),
        ("/alerts", Some("before_id=5&limit=2")),
        ("/alerts/1", None),
    ] {
        let route = ReadRoute::parse(path, query).unwrap();
        let value = policy.read(&route).await.unwrap();
        assert_eq!(value["source"], "source-a");
        assert_eq!(value["instance"], "test-instance");
    }
    let state = peer.state.lock().unwrap();
    assert_eq!(state.requests.len(), 9);
    assert!(state.requests.iter().all(|(method, path, _)| {
        (method == "GET" && (path == "/v1/history/status" || path == "/v1/history/alerts/1"))
            || (method == "POST"
                && [
                    "/v1/history/dashboard",
                    "/v1/history/query",
                    "/v1/history/alerts/query",
                ]
                .contains(&path.as_str()))
    }));
    assert!(
        state
            .requests
            .iter()
            .all(|(_, _, body)| body.get("source").is_none())
    );
    assert!(
        state
            .requests
            .iter()
            .any(|(_, path, body)| path == "/v1/history/dashboard" && body["window_minutes"] == 15)
    );
}
#[tokio::test]
async fn community_operations_rejects_wrong_source_redirects_errors_and_oversize() {
    let peer = peer().await;
    let files = Files::new();
    let policy = Policy::new(config(files.token(), peer.endpoint.clone())).unwrap();
    for mode in [
        "wrong_source",
        "mixed_history",
        "redirect",
        "denied",
        "oversize",
    ] {
        peer.state.lock().unwrap().mode = mode;
        assert!(
            policy
                .read(&ReadRoute::parse("/history", None).unwrap())
                .await
                .is_err(),
            "{mode}"
        );
    }
    assert!(
        !peer
            .state
            .lock()
            .unwrap()
            .requests
            .iter()
            .any(|(_, path, _)| path == "/never-follow")
    );
}
#[tokio::test]
async fn community_operations_timeouts_concurrency_and_unauthenticated_budget_are_bounded() {
    let peer = peer().await;
    let files = Files::new();
    let policy = Policy::new(config(files.token(), peer.endpoint.clone())).unwrap();
    let permits = (0..4)
        .map(|_| policy.concurrency.try_acquire().unwrap())
        .collect::<Vec<_>>();
    assert!(policy.concurrency.try_acquire().is_err());
    drop(permits);
    assert!(policy.concurrency.try_acquire().is_ok());
    for _ in 0..120 {
        assert!(policy.admitted());
    }
    assert!(!policy.admitted());
    peer.state.lock().unwrap().mode = "slow";
    let started = Instant::now();
    assert!(policy.read(&ReadRoute::Status).await.is_err());
    assert!(started.elapsed() < Duration::from_secs(4));
}
