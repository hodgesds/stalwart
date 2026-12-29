// SPDX-License-Identifier: AGPL-3.0-only
use crate::*;
use axum::{
    Json, Router,
    body::{Body, Bytes},
    extract::State,
    http::{HeaderMap, Request, StatusCode},
    routing::post,
};
use serde_json::{Value, json};
use std::{
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    path::PathBuf,
    sync::atomic::{AtomicU64, Ordering},
};
use tower::ServiceExt;
static SEQUENCE: AtomicU64 = AtomicU64::new(0);
const INGEST: &str = "synthetic_ingest_credential_0123456789abcdef";
const API: &str = "synthetic_api_credential_0123456789abcdef";
const FROM: &str = "accounts@example.com";
const TO: &str = "recipient@example.com";
fn id(queue: u64) -> String {
    format!("<account-12345678-1234-1234-1234-{queue:012x}@example.com>")
}
#[derive(Default)]
struct Sent {
    bodies: Vec<String>,
    fail_once: bool,
    status: Option<StatusCode>,
}
struct Fixture {
    root: PathBuf,
    config: Config,
    sent: Arc<Mutex<Sent>>,
    server: tokio::task::JoinHandle<()>,
}
impl Fixture {
    async fn new() -> Self {
        let root = std::env::temp_dir().join(format!(
            "stalwart-feedback-test-{}-{}",
            std::process::id(),
            SEQUENCE.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&root)
            .unwrap();
        let state = root.join("state");
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&state)
            .unwrap();
        let write = |name: &str, bytes: &[u8]| {
            use std::io::Write;
            let path = root.join(name);
            let mut file = std::fs::OpenOptions::new()
                .create_new(true)
                .write(true)
                .mode(0o600)
                .open(&path)
                .unwrap();
            file.write_all(bytes).unwrap();
            path
        };
        let sent = Arc::new(Mutex::new(Sent::default()));
        async fn collect(
            State(sent): State<Arc<Mutex<Sent>>>,
            headers: HeaderMap,
            body: Bytes,
        ) -> (StatusCode, Json<Value>) {
            assert_eq!(headers["authorization"], format!("Bearer {API}"));
            let body = std::str::from_utf8(&body).unwrap().to_string();
            let mut state = sent.lock().await;
            let duplicate = state.bodies.contains(&body);
            state.bodies.push(body);
            if let Some(status) = state.status {
                (status, Json(json!({"error":"synthetic_api_response"})))
            } else if std::mem::take(&mut state.fail_once) {
                (
                    StatusCode::SERVICE_UNAVAILABLE,
                    Json(json!({"error":"synthetic_lost_ack"})),
                )
            } else {
                (
                    StatusCode::OK,
                    Json(json!({"accepted":true,"duplicate":duplicate})),
                )
            }
        }
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let app = Router::new()
            .route("/webhooks/email-feedback/synthetic", post(collect))
            .with_state(sent.clone());
        let server = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        let value = json!({"version":1,"listen":"127.0.0.1:0","state_dir":state,"initialize":true,"source_id":"synthetic","ingest_token_file":write("ingest",INGEST.as_bytes()),"recipient_key_file":write("recipient-key","97".repeat(32).as_bytes()),"api_token_file":write("api",API.as_bytes()),"api_origin":format!("http://{address}"),"allowed_ips":["127.0.0.1"],"allow_loopback_http":true,"bindings":[{"account_id":42,"envelope_from":FROM,"sender_identity":"a".repeat(64)}],"max_mappings":16,"max_observations":16,"max_orphans":8});
        let config: Config = serde_json::from_value(value).unwrap();
        Self {
            root,
            config,
            sent,
            server,
        }
    }
    async fn open(&self) -> Arc<Bridge> {
        Bridge::open(self.config.clone()).await.unwrap()
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        self.server.abort();
        let _ = std::fs::remove_dir_all(&self.root);
    }
}
fn varint(mut n: u64) -> Vec<u8> {
    let mut out = Vec::new();
    loop {
        let mut b = (n & 127) as u8;
        n >>= 7;
        if n != 0 {
            b |= 128;
        }
        out.push(b);
        if n == 0 {
            break;
        }
    }
    out
}
fn bytes(field: u8, value: &[u8]) -> Vec<u8> {
    let mut out = vec![(field << 3) | 2];
    out.extend(varint(value.len() as u64));
    out.extend(value);
    out
}
fn integer(value: u64) -> Vec<u8> {
    let mut out = vec![24];
    out.extend(varint(value));
    out
}
fn attr(key: &str, value: Vec<u8>) -> Vec<u8> {
    let mut out = bytes(1, key.as_bytes());
    out.extend(bytes(2, &value));
    bytes(6, &out)
}
fn text(key: &str, value: &str) -> Vec<u8> {
    attr(key, bytes(1, value.as_bytes()))
}
fn record(
    name: &str,
    queue: u64,
    code: Option<u16>,
    recipient: Option<&str>,
    mapping: bool,
) -> Vec<u8> {
    let nanos = now().unwrap() as u64 * 1_000_000_000 + queue;
    let mut out = vec![9];
    out.extend(nanos.to_le_bytes());
    out.extend(bytes(12, name.as_bytes()));
    out.extend(attr("queueId", integer(queue)));
    if let Some(code) = code {
        out.extend(attr("code", integer(u64::from(code))));
    }
    if let Some(to) = recipient {
        if mapping {
            let array = bytes(1, &bytes(1, to.as_bytes()));
            out.extend(attr("to", bytes(5, &array)));
        } else {
            out.extend(text("to", to));
        }
    }
    if mapping {
        out.extend(text("id", &id(queue)));
        out.extend(text("from", FROM));
        out.extend(attr("accountId", integer(42)));
        out.extend(text("details", &"a".repeat(64)));
    }
    out
}
fn mapping(q: u64) -> Vec<u8> {
    record(
        "queue.authenticated-message-queued",
        q,
        None,
        Some(TO),
        true,
    )
}
fn delivery(q: u64, code: u16) -> Vec<u8> {
    record("delivery.rcpt-to-rejected", q, Some(code), Some(TO), false)
}
fn request(records: &[Vec<u8>]) -> Vec<u8> {
    let scope: Vec<_> = records.iter().flat_map(|r| bytes(2, r)).collect();
    bytes(1, &bytes(2, &scope))
}
async fn ingest(b: &Arc<Bridge>, records: &[Vec<u8>]) -> (StatusCode, Value) {
    let response = router(b.clone())
        .oneshot(
            Request::post("/v1/logs")
                .header("authorization", format!("Bearer {INGEST}"))
                .header("content-type", "application/x-protobuf")
                .body(Body::from(request(records)))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 65536)
        .await
        .unwrap();
    (status, serde_json::from_slice(&bytes).unwrap())
}
#[tokio::test]
async fn attribution_source_recipient_and_explicit_outcomes_are_required() {
    let f = Fixture::new().await;
    let b = f.open().await;
    assert_eq!(ingest(&b, &[mapping(1)]).await.0, StatusCode::OK);
    let records = vec![
        record("delivery.failed", 1, Some(550), Some(TO), false),
        record("delivery.connect-error", 1, Some(550), Some(TO), false),
        record("delivery.dsn-perm-fail", 1, Some(550), Some(TO), false),
        record("delivery.rcpt-to-rejected", 1, Some(550), None, false),
        record(
            "delivery.rcpt-to-rejected",
            1,
            Some(550),
            Some("other@example.com"),
            false,
        ),
    ];
    assert_eq!(ingest(&b, &records).await.0, StatusCode::OK);
    assert_eq!(
        b.status().await.unwrap()["observations_pending"],
        Value::Null
    );
    for (code, outcome) in [(450, "temporary_failure"), (550, "hard_bounce")] {
        assert_eq!(ingest(&b, &[delivery(1, code)]).await.0, StatusCode::OK);
        let count: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM observations WHERE payload LIKE ?")
                .bind(format!("%{outcome}%"))
                .fetch_one(&b.db)
                .await
                .unwrap();
        assert_eq!(count, 1);
    }
    let delivered = record("delivery.delivered", 1, Some(250), Some(TO), false);
    assert_eq!(ingest(&b, &[delivered]).await.0, StatusCode::OK);
    let n: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM observations")
        .fetch_one(&b.db)
        .await
        .unwrap();
    assert_eq!(n, 3);
    // Unknown identities cannot create a mapping, even with a valid ID/account/from.
    let mut bad = record(
        "queue.authenticated-message-queued",
        2,
        None,
        Some(TO),
        true,
    );
    let offset = bad.windows(64).position(|v| v == vec![b'a'; 64]).unwrap();
    bad[offset..offset + 64].fill(b'b');
    assert_eq!(ingest(&b, &[bad]).await.0, StatusCode::OK);
    let n: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM mappings")
        .fetch_one(&b.db)
        .await
        .unwrap();
    assert_eq!(n, 1);
    let raw = std::fs::read(f.config.state_dir.join("feedback.sqlite-wal")).unwrap();
    assert!(!raw.windows(TO.len()).any(|v| v == TO.as_bytes()));
    b.close().await;
}
#[tokio::test]
async fn orphan_delivery_and_exact_replays_are_durable_but_expiry_never_guesses() {
    let f = Fixture::new().await;
    let b = f.open().await;
    let outcome = delivery(3, 550);
    assert_eq!(
        ingest(&b, std::slice::from_ref(&outcome)).await.0,
        StatusCode::OK
    );
    assert_eq!(b.status().await.unwrap()["orphans"], 1);
    b.close().await;
    drop(b);
    let mut config = f.config.clone();
    config.initialize = false;
    let b = Bridge::open(config).await.unwrap();
    assert_eq!(
        ingest(&b, &[mapping(3), outcome.clone()]).await.0,
        StatusCode::OK
    );
    assert_eq!(ingest(&b, &[mapping(3), outcome]).await.0, StatusCode::OK);
    assert_eq!(b.status().await.unwrap()["observations_pending"], 1);
    assert_eq!(b.status().await.unwrap()["orphans"], 0);
    assert_eq!(ingest(&b, &[delivery(4, 550)]).await.0, StatusCode::OK);
    sqlx::query("UPDATE orphans SET expires_at=0")
        .execute(&b.db)
        .await
        .unwrap();
    assert_eq!(ingest(&b, &[mapping(4)]).await.0, StatusCode::OK);
    assert_eq!(b.status().await.unwrap()["observations_pending"], 1);
    b.close().await;
}
#[tokio::test]
async fn immutable_event_retry_survives_restart_and_lost_ack_without_new_payload() {
    let f = Fixture::new().await;
    let b = f.open().await;
    f.sent.lock().await.fail_once = true;
    assert_eq!(
        ingest(&b, &[delivery(5, 550), mapping(5)]).await.0,
        StatusCode::OK
    );
    assert!(b.process_one().await.unwrap());
    assert_eq!(b.status().await.unwrap()["observations_pending"], 1);
    sqlx::query("UPDATE observations SET next_attempt_at=0")
        .execute(&b.db)
        .await
        .unwrap();
    b.close().await;
    drop(b);
    let mut config = f.config.clone();
    config.initialize = false;
    let b = Bridge::open(config).await.unwrap();
    assert!(b.process_one().await.unwrap());
    assert!(!b.process_one().await.unwrap());
    let sent = f.sent.lock().await;
    assert_eq!(sent.bodies.len(), 2);
    assert_eq!(sent.bodies[0], sent.bodies[1]);
    assert_eq!(b.status().await.unwrap()["observations_done"], 1);
    b.close().await;
}
#[tokio::test]
async fn mismatched_queue_replay_and_capacity_fail_atomically() {
    let f = Fixture::new().await;
    let b = f.open().await;
    assert_eq!(ingest(&b, &[mapping(1)]).await.0, StatusCode::OK);
    let mut changed = mapping(1);
    let original = id(1);
    let replacement = id(2);
    let offset = changed
        .windows(original.len())
        .position(|v| v == original.as_bytes())
        .unwrap();
    changed[offset..offset + replacement.len()].copy_from_slice(replacement.as_bytes());
    assert_eq!(
        ingest(&b, &[mapping(2), changed]).await.0,
        StatusCode::CONFLICT
    );
    assert_eq!(b.status().await.unwrap()["mappings"], 1);
    let all: Vec<_> = (2..=16).map(mapping).collect();
    assert_eq!(ingest(&b, &all).await.0, StatusCode::OK);
    assert_eq!(
        ingest(&b, &[delivery(1, 550), mapping(17)]).await.0,
        StatusCode::SERVICE_UNAVAILABLE
    );
    assert_eq!(b.status().await.unwrap()["mappings"], 16);
    assert_eq!(
        b.status().await.unwrap()["observations_pending"],
        Value::Null
    );
    b.close().await;
}
struct UnreadableBody;
impl http_body::Body for UnreadableBody {
    type Data = Bytes;
    type Error = std::convert::Infallible;
    fn poll_frame(
        self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<std::result::Result<http_body::Frame<Bytes>, Self::Error>>> {
        panic!("unauthorized body must not be polled");
    }
}
#[tokio::test]
async fn body_authentication_is_first_and_source_tokens_are_distinct() {
    let f = Fixture::new().await;
    let b = f.open().await;
    let response = router(b.clone())
        .oneshot(
            Request::post("/v1/logs")
                .header("content-type", "application/x-protobuf")
                .header("authorization", "Bearer incorrect_credential_0123456789")
                .body(Body::new(UnreadableBody))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    let mut req = Request::post("/v1/logs")
        .header("content-type", "application/x-protobuf")
        .header("authorization", format!("Bearer {INGEST}"))
        .body(Body::new(UnreadableBody))
        .unwrap();
    req.headers_mut()
        .append("authorization", format!("Bearer {INGEST}").parse().unwrap());
    assert_eq!(
        router(b.clone()).oneshot(req).await.unwrap().status(),
        StatusCode::UNAUTHORIZED
    );
    b.close().await;
    drop(b);
    std::fs::write(&f.config.api_token_file, INGEST).unwrap();
    assert!(matches!(
        Bridge::open(f.config.clone()).await,
        Err(Error::Invalid)
    ));
}
#[tokio::test]
async fn policy_and_state_identity_fail_closed_on_missing_store_or_changed_target() {
    let f = Fixture::new().await;
    let mut disabled = f.config.clone();
    disabled.initialize = false;
    assert!(matches!(Bridge::open(disabled).await, Err(Error::Conflict)));
    let b = f.open().await;
    b.close().await;
    drop(b);
    let mut changed = f.config.clone();
    changed.api_origin = "http://127.0.0.1:9".into();
    assert!(matches!(Bridge::open(changed).await, Err(Error::Conflict)));
    let mut bad = f.config.clone();
    bad.api_origin = "http://192.0.2.1".into();
    bad.allowed_ips = vec!["192.0.2.1".parse().unwrap()];
    assert_eq!(bad.validate(), Err(Error::Invalid));
    let path = f.root.join("config");
    use std::io::Write;
    let mut file = std::fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(&path)
        .unwrap();
    file.write_all(b"{\"version\":1,\"unexpected\":\"sensitive fixture content\"}")
        .unwrap();
    assert!(matches!(Config::from_file(&path), Err(Error::Invalid)));
}

#[tokio::test]
async fn idle_maintenance_removes_expired_correlations_and_bounds_attention_retention() {
    let f = Fixture::new().await;
    let b = f.open().await;
    assert_eq!(
        ingest(&b, &[mapping(1), delivery(1, 550), delivery(2, 450)])
            .await
            .0,
        StatusCode::OK
    );
    sqlx::query("UPDATE mappings SET expires_at=0")
        .execute(&b.db)
        .await
        .unwrap();
    sqlx::query("UPDATE orphans SET expires_at=0")
        .execute(&b.db)
        .await
        .unwrap();
    sqlx::query("UPDATE observations SET expires_at=?")
        .bind(now().unwrap() - 1)
        .execute(&b.db)
        .await
        .unwrap();
    let status = b.status().await.unwrap();
    assert_eq!(status["mappings"], 0);
    assert_eq!(status["orphans"], 0);
    assert_eq!(status["observations_attention"], 1);
    assert!(!b.process_one().await.unwrap());
    sqlx::query("UPDATE observations SET expires_at=0")
        .execute(&b.db)
        .await
        .unwrap();
    assert_eq!(
        b.status().await.unwrap()["observations_attention"],
        Value::Null
    );
    assert!(f.sent.lock().await.bodies.is_empty());
    b.close().await;
}
#[tokio::test]
async fn retry_budget_and_permanent_api_rejection_stop_automatic_publication() {
    let mut f = Fixture::new().await;
    f.config.max_attempts = 2;
    f.sent.lock().await.status = Some(StatusCode::SERVICE_UNAVAILABLE);
    let b = f.open().await;
    assert_eq!(
        ingest(&b, &[mapping(1), delivery(1, 550)]).await.0,
        StatusCode::OK
    );
    assert!(b.process_one().await.unwrap());
    sqlx::query("UPDATE observations SET next_attempt_at=0")
        .execute(&b.db)
        .await
        .unwrap();
    assert!(b.process_one().await.unwrap());
    assert!(!b.process_one().await.unwrap());
    assert_eq!(b.status().await.unwrap()["observations_attention"], 1);
    assert_eq!(f.sent.lock().await.bodies.len(), 2);
    b.close().await;
    drop(b);
    let b = f.open().await;
    assert!(!b.process_one().await.unwrap());
    f.sent.lock().await.status = Some(StatusCode::UNAUTHORIZED);
    assert_eq!(
        ingest(&b, &[mapping(2), delivery(2, 550)]).await.0,
        StatusCode::OK
    );
    assert!(b.process_one().await.unwrap());
    assert!(!b.process_one().await.unwrap());
    assert_eq!(b.status().await.unwrap()["observations_attention"], 2);
    assert_eq!(f.sent.lock().await.bodies.len(), 3);
    b.close().await;
}
#[tokio::test]
async fn observation_and_orphan_capacity_roll_back_whole_authenticated_batch() {
    let f = Fixture::new().await;
    let b = f.open().await;
    assert_eq!(ingest(&b, &[mapping(1)]).await.0, StatusCode::OK);
    let events: Vec<_> = (500..516).map(|code| delivery(1, code)).collect();
    assert_eq!(ingest(&b, &events).await.0, StatusCode::OK);
    assert_eq!(
        ingest(&b, &[mapping(2), delivery(1, 516)]).await.0,
        StatusCode::SERVICE_UNAVAILABLE
    );
    assert_eq!(b.status().await.unwrap()["mappings"], 1);
    assert_eq!(b.status().await.unwrap()["observations_pending"], 16);
    let orphans: Vec<_> = (10..18).map(|q| delivery(q, 550)).collect();
    assert_eq!(ingest(&b, &orphans).await.0, StatusCode::OK);
    assert_eq!(
        ingest(&b, &[mapping(3), delivery(18, 550)]).await.0,
        StatusCode::SERVICE_UNAVAILABLE
    );
    assert_eq!(b.status().await.unwrap()["mappings"], 1);
    assert_eq!(b.status().await.unwrap()["orphans"], 8);
    b.close().await;
}
