// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Request, StatusCode},
    routing::post,
};
use std::sync::{
    Mutex as StdMutex,
    atomic::{AtomicU64, AtomicUsize, Ordering},
};
use tower::ServiceExt;

static NEXT: AtomicU64 = AtomicU64::new(1);
struct PrivateRoot(PathBuf);
impl PrivateRoot {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "community-notification-test-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&path).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        Self(path)
    }
    fn token(&self, name: &str, byte: u8) -> PathBuf {
        let path = self.0.join(name);
        std::fs::write(&path, format!("{byte:02x}").repeat(32)).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        path
    }
}
impl Drop for PrivateRoot {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[derive(Clone)]
struct ReceiverState {
    captured: Arc<StdMutex<Vec<Value>>>,
    count: Arc<AtomicUsize>,
    codes: Vec<StatusCode>,
    delay: Duration,
}
struct Receiver {
    state: ReceiverState,
    url: String,
    task: tokio::task::JoinHandle<()>,
}
impl Receiver {
    async fn new(codes: Vec<StatusCode>, delay: Duration) -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/hook", listener.local_addr().unwrap());
        let state = ReceiverState {
            captured: Arc::new(StdMutex::new(Vec::new())),
            count: Arc::new(AtomicUsize::new(0)),
            codes,
            delay,
        };
        let app = Router::new()
            .route(
                "/hook",
                post(
                    |State(state): State<ReceiverState>,
                     headers: HeaderMap,
                     Json(payload): Json<Value>| async move {
                        let index = state.count.fetch_add(1, Ordering::Relaxed);
                        assert!(index < 64);
                        let id = headers.get("idempotency-key").unwrap().to_str().unwrap();
                        assert_eq!(payload["event_id"], id);
                        let authorized = headers.get("authorization").is_some_and(|value| {
                            value == format!("Bearer {}", "88".repeat(32)).as_str()
                                || value == format!("Bearer {}", "99".repeat(32)).as_str()
                        });
                        assert!(authorized);
                        state.captured.lock().unwrap().push(payload);
                        tokio::time::sleep(state.delay).await;
                        let status = state.codes[index.min(state.codes.len() - 1)];
                        (status, [("location", "http://127.0.0.1:9/never-follow")])
                    },
                ),
            )
            .with_state(state.clone());
        let task = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        Self { state, url, task }
    }
}
impl Drop for Receiver {
    fn drop(&mut self) {
        self.task.abort();
    }
}

fn settings(root: &PrivateRoot, url: &str) -> Config {
    serde_json::from_value(json!({
        "listen":"127.0.0.1:4319","database":root.0.join("history.sqlite"),"retention_days":30,"max_rows":100,"max_database_mib":16,
        "hmac_key_hex":"55".repeat(32),
        "sources":[{"id":"a","ingest_token":"11".repeat(32),"read_token":"22".repeat(32),"acknowledgement_token":"66".repeat(32)},
                   {"id":"b","ingest_token":"33".repeat(32),"read_token":"44".repeat(32),"acknowledgement_token":"77".repeat(32)}],
        "notifications":{"enabled":true,"destinations":[{"id":"receiver-a","source":"a","url":url,"allowed_ips":["127.0.0.1"],"token_file":root.token("destination.token",0x88),"allow_loopback_http_for_tests":true,"timeout_seconds":1,"max_attempts":2,"initial_backoff_seconds":1,"max_backoff_seconds":2,"max_pending":2,"max_terminal":2}]}
    })).unwrap()
}

async fn observation(app: &App, condition: &str, active: bool, severity: &str) -> Result<()> {
    let mut tx = app.0.db.begin().await?;
    crate::operations::observe(
        app,
        &mut tx,
        "a",
        condition,
        Some(active),
        severity,
        json!({"discarded_private_detail":"recipient@example.invalid"}),
        now()?,
    )
    .await?;
    tx.commit().await?;
    Ok(())
}
async fn send(app: &App, destination: usize) {
    deliver(
        app,
        &app.0.notifications.destinations[destination],
        now().unwrap(),
    )
    .await
    .unwrap();
}
async fn due(app: &App) {
    sqlx::query("UPDATE notification_outbox SET next_attempt=0,lease_until=0")
        .execute(&app.0.db)
        .await
        .unwrap();
}
async fn counts(app: &App, destination: &str) -> (i64, i64, i64) {
    let row = sqlx::query("SELECT SUM(status IN('pending','inflight')) AS pending,SUM(status='sent') AS sent,SUM(status='dead') AS dead FROM notification_outbox WHERE destination=?").bind(destination).fetch_one(&app.0.db).await.unwrap();
    (
        row.get::<Option<i64>, _>("pending").unwrap_or(0),
        row.get::<Option<i64>, _>("sent").unwrap_or(0),
        row.get::<Option<i64>, _>("dead").unwrap_or(0),
    )
}
async fn api(
    app: &App,
    method: &str,
    path: &str,
    token: &str,
    value: Value,
) -> (StatusCode, Value) {
    let response = app
        .router()
        .oneshot(
            Request::builder()
                .method(method)
                .uri(path)
                .header("authorization", format!("Bearer {}", token.repeat(32)))
                .header("content-type", "application/json")
                .body(Body::from(value.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let body = to_bytes(response.into_body(), 65536).await.unwrap();
    (status, serde_json::from_slice(&body).unwrap_or(Value::Null))
}

#[tokio::test]
async fn disabled_legacy_config_never_queues_or_sends() {
    let root = PrivateRoot::new();
    let mut config = settings(&root, "http://127.0.0.1:9/hook");
    config.notifications = Default::default();
    let app = App::open(config).await.unwrap();
    observation(&app, "backup.one", true, "warning")
        .await
        .unwrap();
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM notification_outbox")
            .fetch_one(&app.0.db)
            .await
            .unwrap(),
        0
    );
    app.run_notifications().await;
    assert!(
        !api(
            &app,
            "GET",
            "/v1/history/notifications/status",
            "22",
            Value::Null
        )
        .await
        .1["delivery_enabled"]
            .as_bool()
            .unwrap()
    );
}

#[tokio::test]
async fn lifecycle_is_atomic_noise_suppressed_and_credentials_remain_scoped() {
    let root = PrivateRoot::new();
    let receiver = Receiver::new(vec![StatusCode::NO_CONTENT], Duration::ZERO).await;
    let app = App::open(settings(&root, &receiver.url)).await.unwrap();
    observation(&app, "backup.one", true, "warning")
        .await
        .unwrap();
    observation(&app, "backup.one", true, "warning")
        .await
        .unwrap();
    assert_eq!(counts(&app, "receiver-a").await, (1, 0, 0));
    let alert: i64 = sqlx::query_scalar("SELECT id FROM alerts")
        .fetch_one(&app.0.db)
        .await
        .unwrap();
    let input = json!({"alert_id":alert,"expected_revision":1,"request_id":"aa".repeat(16)});
    for token in ["11", "22", "44", "88"] {
        assert_eq!(
            api(&app, "POST", "/v1/history/alerts/ack", token, input.clone())
                .await
                .0,
            StatusCode::UNAUTHORIZED
        );
    }
    assert_eq!(
        api(&app, "POST", "/v1/history/alerts/ack", "77", input.clone())
            .await
            .0,
        StatusCode::NOT_FOUND
    );
    for _ in 0..2 {
        assert_eq!(
            api(&app, "POST", "/v1/history/alerts/ack", "66", input.clone())
                .await
                .0,
            StatusCode::OK
        );
    }
    assert_eq!(counts(&app, "receiver-a").await, (2, 0, 0));
    let (status, view) = api(
        &app,
        "GET",
        "/v1/history/notifications/status",
        "22",
        Value::Null,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(view["destinations"][0]["pending"], 2);
    for private in [
        &receiver.url,
        &"88".repeat(32),
        "recipient@example.invalid",
        "destination.token",
    ] {
        assert!(!view.to_string().contains(private));
    }
    assert_eq!(
        api(
            &app,
            "GET",
            "/v1/history/notifications/status",
            "44",
            Value::Null
        )
        .await
        .1["destinations"],
        json!([])
    );
    for token in ["11", "66", "88"] {
        assert_eq!(
            api(
                &app,
                "GET",
                "/v1/history/notifications/status",
                token,
                Value::Null
            )
            .await
            .0,
            StatusCode::UNAUTHORIZED
        );
    }
    send(&app, 0).await;
    let payload = &receiver.state.captured.lock().unwrap()[0];
    assert_eq!(payload["event"], "opened");
    assert_eq!(payload["alert"]["revision"], 1);
    assert!(!payload.to_string().contains("recipient"));
}

#[tokio::test]
async fn retries_and_restart_preserve_the_same_event_and_payload() {
    let root = PrivateRoot::new();
    let receiver = Receiver::new(
        vec![StatusCode::SERVICE_UNAVAILABLE, StatusCode::NO_CONTENT],
        Duration::ZERO,
    )
    .await;
    let app = App::open(settings(&root, &receiver.url)).await.unwrap();
    observation(&app, "certificate.one", true, "critical")
        .await
        .unwrap();
    send(&app, 0).await;
    let row = sqlx::query("SELECT attempts,status,next_attempt,outcome FROM notification_outbox")
        .fetch_one(&app.0.db)
        .await
        .unwrap();
    assert_eq!(row.get::<i64, _>("attempts"), 1);
    assert_eq!(row.get::<String, _>("status"), "pending");
    assert!(row.get::<i64, _>("next_attempt") >= now().unwrap());
    send(&app, 0).await; // Not due: no immediate retry loop.
    assert_eq!(receiver.state.count.load(Ordering::Relaxed), 1);
    app.0.db.close().await;
    drop(app);
    let reopened = App::open(settings(&root, &receiver.url)).await.unwrap();
    due(&reopened).await;
    send(&reopened, 0).await;
    assert_eq!(counts(&reopened, "receiver-a").await, (0, 1, 0));
    let requests = receiver.state.captured.lock().unwrap();
    assert_eq!(requests.len(), 2);
    assert_eq!(requests[0], requests[1]);
    assert_eq!(
        requests[0]["event_id"]
            .as_str()
            .unwrap()
            .split(':')
            .next()
            .unwrap()
            .len(),
        32
    );
}

#[tokio::test]
async fn interrupted_inflight_attempt_is_recovered_only_after_lease_expiry() {
    let root = PrivateRoot::new();
    let receiver = Receiver::new(vec![StatusCode::NO_CONTENT], Duration::ZERO).await;
    let app = App::open(settings(&root, &receiver.url)).await.unwrap();
    observation(&app, "service.one", true, "warning")
        .await
        .unwrap();
    let attempt = claim(&app, &app.0.notifications.destinations[0], now().unwrap())
        .await
        .unwrap()
        .unwrap();
    app.0.db.close().await;
    drop(app);
    let reopened = App::open(settings(&root, &receiver.url)).await.unwrap();
    send(&reopened, 0).await;
    assert_eq!(receiver.state.count.load(Ordering::Relaxed), 0);
    due(&reopened).await;
    send(&reopened, 0).await;
    let row = sqlx::query("SELECT event_id,attempts,status FROM notification_outbox")
        .fetch_one(&reopened.0.db)
        .await
        .unwrap();
    assert_eq!(row.get::<String, _>("event_id"), attempt.event_id);
    assert_eq!(row.get::<i64, _>("attempts"), 2);
    assert_eq!(row.get::<String, _>("status"), "sent");
}

#[tokio::test]
async fn timeout_has_unknown_outcome_and_a_bounded_dead_letter() {
    let root = PrivateRoot::new();
    let receiver = Receiver::new(vec![StatusCode::NO_CONTENT], Duration::from_secs(3)).await;
    let app = App::open(settings(&root, &receiver.url)).await.unwrap();
    observation(&app, "service.one", true, "warning")
        .await
        .unwrap();
    send(&app, 0).await;
    assert_eq!(counts(&app, "receiver-a").await, (1, 0, 0));
    due(&app).await;
    send(&app, 0).await;
    assert_eq!(counts(&app, "receiver-a").await, (0, 0, 1));
    let row = sqlx::query("SELECT attempts,outcome FROM notification_outbox")
        .fetch_one(&app.0.db)
        .await
        .unwrap();
    assert_eq!(row.get::<i64, _>("attempts"), 2);
    assert_eq!(row.get::<String, _>("outcome"), "transport_unknown");
    let requests = receiver.state.captured.lock().unwrap();
    assert_eq!(requests.len(), 2);
    assert_eq!(requests[0]["event_id"], requests[1]["event_id"]);
}

#[tokio::test]
async fn full_destination_dead_letters_new_events_without_blocking_a_peer() {
    let root = PrivateRoot::new();
    let receiver = Receiver::new(vec![StatusCode::NO_CONTENT], Duration::ZERO).await;
    let mut config = settings(&root, &receiver.url);
    config.notifications.destinations[0].max_pending = 1;
    let mut peer = config.notifications.destinations[0].clone();
    peer.id = "receiver-peer".into();
    peer.max_pending = 5;
    peer.token_file = root.token("peer.token", 0x99);
    config.notifications.destinations.push(peer);
    let app = App::open(config).await.unwrap();
    for condition in ["backup.one", "certificate.one", "service.one", "disk.one"] {
        observation(&app, condition, true, "warning").await.unwrap();
    }
    assert_eq!(counts(&app, "receiver-a").await, (1, 0, 2));
    assert_eq!(counts(&app, "receiver-peer").await, (4, 0, 0));
    let totals: (i64, i64) = sqlx::query_as(
        "SELECT dead_total,capacity_total FROM notification_destinations WHERE id='receiver-a'",
    )
    .fetch_one(&app.0.db)
    .await
    .unwrap();
    assert_eq!(totals, (3, 3));
    send(&app, 0).await;
    assert_eq!(
        receiver.state.captured.lock().unwrap()[0]["alert"]["condition"],
        "backup.one"
    );
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM alert_events")
            .fetch_one(&app.0.db)
            .await
            .unwrap(),
        4
    );
}

#[tokio::test]
async fn age_and_terminal_retention_remain_bounded_while_delivery_is_paused() {
    let root = PrivateRoot::new();
    let mut config = settings(&root, "http://127.0.0.1:9/hook");
    config.notifications.destinations[0].max_age_seconds = 60;
    let app = App::open(config).await.unwrap();
    observation(&app, "backup.one", true, "warning")
        .await
        .unwrap();
    let time = now().unwrap();
    maintain(&app, time + 61).await.unwrap();
    assert_eq!(counts(&app, "receiver-a").await, (0, 0, 1));
    app.0.db.close().await;
    drop(app); // A restarted writer must release the previous App lifetime lock.
    let mut paused = settings(&root, "http://127.0.0.1:9/hook");
    paused.notifications.enabled = false;
    let paused = App::open(paused).await.unwrap();
    paused.run_notifications().await;
    maintain(&paused, time + 32 * 86400).await.unwrap();
    assert_eq!(counts(&paused, "receiver-a").await, (0, 0, 0));
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT dead_total FROM notification_destinations")
            .fetch_one(&paused.0.db)
            .await
            .unwrap(),
        1
    );
}

#[tokio::test]
async fn outbox_failure_rolls_back_the_alert_lifecycle_atomically() {
    let root = PrivateRoot::new();
    let app = App::open(settings(&root, "http://127.0.0.1:9/hook"))
        .await
        .unwrap();
    sqlx::raw_sql("CREATE TRIGGER notification_test_failure BEFORE INSERT ON notification_outbox BEGIN SELECT RAISE(ABORT,'synthetic storage failure'); END;").execute(&app.0.db).await.unwrap();
    assert!(
        observation(&app, "backup.one", true, "warning")
            .await
            .is_err()
    );
    for table in ["alerts", "alert_events", "notification_outbox"] {
        assert_eq!(
            sqlx::query_scalar::<_, i64>(&format!("SELECT COUNT(*) FROM {table}"))
                .fetch_one(&app.0.db)
                .await
                .unwrap(),
            0
        );
    }
}

#[tokio::test]
async fn redirects_are_terminal_and_are_never_followed() {
    let root = PrivateRoot::new();
    let receiver = Receiver::new(vec![StatusCode::FOUND], Duration::ZERO).await;
    let app = App::open(settings(&root, &receiver.url)).await.unwrap();
    observation(&app, "backup.one", true, "warning")
        .await
        .unwrap();
    send(&app, 0).await;
    assert_eq!(counts(&app, "receiver-a").await, (0, 0, 1));
    assert_eq!(
        sqlx::query_scalar::<_, String>("SELECT outcome FROM notification_outbox")
            .fetch_one(&app.0.db)
            .await
            .unwrap(),
        "http_permanent"
    );
    assert_eq!(receiver.state.count.load(Ordering::Relaxed), 1);
}

#[test]
fn destination_validation_rejects_dns_credentials_queries_and_unapproved_plaintext() {
    let root = PrivateRoot::new();
    let config = settings(&root, "http://127.0.0.1:9/hook");
    let mut destination = config.notifications.destinations[0].clone();
    for url in [
        "https://example.invalid/hook",
        "https://user:password@127.0.0.1/hook",
        "https://127.0.0.1/hook?token=private",
        "https://127.0.0.1/hook#fragment",
        "https://127.0.0.2/hook",
        "http://192.0.2.1/hook",
    ] {
        destination.url = url.into();
        assert!(endpoint(&destination).is_err(), "rejected configuration");
    }
    destination.url = "http://127.0.0.1/hook".into();
    destination.allow_loopback_http_for_tests = false;
    assert!(endpoint(&destination).is_err());
    destination.url = "https://127.0.0.1/hook".into();
    assert!(endpoint(&destination).is_ok());
    destination.url = "https://169.254.169.254/hook".into();
    destination.allowed_ips = vec!["169.254.169.254".parse().unwrap()];
    assert!(endpoint(&destination).is_err());
    destination.url = "https://[::ffff:169.254.169.254]/hook".into();
    destination.allowed_ips = vec!["::ffff:169.254.169.254".parse().unwrap()];
    assert!(endpoint(&destination).is_err());
}

#[tokio::test]
async fn private_unique_destination_credentials_and_identity_are_startup_requirements() {
    let root = PrivateRoot::new();
    let mut config = settings(&root, "http://127.0.0.1:9/hook");
    config.notifications.destinations[0].token_file = root.token("duplicate.token", 0x22);
    assert!(Notifications::prepare(&config).is_err());
    config.notifications.destinations[0].token_file = root.token("destination.token", 0x88);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(
            &config.notifications.destinations[0].token_file,
            std::fs::Permissions::from_mode(0o644),
        )
        .unwrap();
        assert!(Notifications::prepare(&config).is_err());
        std::fs::set_permissions(
            &config.notifications.destinations[0].token_file,
            std::fs::Permissions::from_mode(0o600),
        )
        .unwrap();
        let alias = root.0.join("alias.token");
        std::os::unix::fs::symlink(&config.notifications.destinations[0].token_file, &alias)
            .unwrap();
        assert!(private_token(&alias).is_err());
    }
    let app = App::open(config).await.unwrap();
    app.0.db.close().await;
    let mut changed = settings(&root, "http://127.0.0.1:10/hook");
    assert!(App::open(changed).await.is_err());
    changed = settings(&root, "http://127.0.0.1:9/hook");
    changed.notifications.destinations[0].source = "b".into();
    assert!(App::open(changed).await.is_err());
}

#[tokio::test]
async fn interrupted_final_claim_dead_letters_without_exceeding_its_attempt_budget() {
    let root = PrivateRoot::new();
    let receiver = Receiver::new(vec![StatusCode::NO_CONTENT], Duration::ZERO).await;
    let mut config = settings(&root, &receiver.url);
    config.notifications.destinations[0].max_attempts = 1;
    let app = App::open(config).await.unwrap();
    observation(&app, "backup.one", true, "warning")
        .await
        .unwrap();
    assert!(
        claim(&app, &app.0.notifications.destinations[0], now().unwrap())
            .await
            .unwrap()
            .is_some()
    );
    due(&app).await;
    send(&app, 0).await;
    assert_eq!(counts(&app, "receiver-a").await, (0, 0, 1));
    assert_eq!(receiver.state.count.load(Ordering::Relaxed), 0);
    let row = sqlx::query("SELECT attempts,outcome FROM notification_outbox")
        .fetch_one(&app.0.db)
        .await
        .unwrap();
    assert_eq!(row.get::<i64, _>("attempts"), 1);
    assert_eq!(row.get::<String, _>("outcome"), "interrupted_unknown");
}

#[tokio::test]
async fn outbox_inspection_is_bounded_and_cannot_select_another_source_or_trigger_delivery() {
    let root = PrivateRoot::new();
    let app = App::open(settings(&root, "http://127.0.0.1:9/hook"))
        .await
        .unwrap();
    for condition in ["backup.one", "certificate.one", "disk.one"] {
        observation(&app, condition, true, "warning").await.unwrap();
    }
    let mut cursor = 0;
    let mut seen = Vec::new();
    loop {
        let (status, page) = api(
            &app,
            "POST",
            "/v1/history/notifications/query",
            "22",
            json!({"after_id":cursor,"limit":1}),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let records = page["notifications"].as_array().unwrap();
        assert_eq!(records.len(), 1);
        seen.push(records[0]["id"].as_i64().unwrap());
        assert_eq!(records[0]["attempts"], 0);
        assert!(!page.to_string().contains("127.0.0.1"));
        assert!(!page.to_string().contains("destination.token"));
        if let Some(next) = page["next_after_id"].as_i64() {
            cursor = next;
        } else {
            break;
        }
    }
    assert_eq!(seen.len(), 3);
    assert!(seen.windows(2).all(|pair| pair[0] < pair[1]));
    for value in [
        json!({"source":"b"}),
        json!({"limit":0}),
        json!({"limit":101}),
        json!({"after_id":-1}),
        json!({"url":"https://192.0.2.1"}),
    ] {
        let expected = if value.get("source").is_some() || value.get("url").is_some() {
            StatusCode::UNPROCESSABLE_ENTITY
        } else {
            StatusCode::BAD_REQUEST
        };
        assert_eq!(
            api(&app, "POST", "/v1/history/notifications/query", "22", value)
                .await
                .0,
            expected
        );
    }
    assert_eq!(
        api(
            &app,
            "POST",
            "/v1/history/notifications/query",
            "44",
            json!({})
        )
        .await
        .1["notifications"],
        json!([])
    );
    for token in ["11", "66", "88"] {
        assert_eq!(
            api(
                &app,
                "POST",
                "/v1/history/notifications/query",
                token,
                json!({})
            )
            .await
            .0,
            StatusCode::UNAUTHORIZED
        );
    }
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT SUM(attempts) FROM notification_outbox")
            .fetch_one(&app.0.db)
            .await
            .unwrap(),
        0
    );
}

#[tokio::test]
async fn independent_workers_deliver_while_another_receiver_waits() {
    let root = PrivateRoot::new();
    let slow = Receiver::new(vec![StatusCode::NO_CONTENT], Duration::from_secs(3)).await;
    let fast = Receiver::new(vec![StatusCode::NO_CONTENT], Duration::ZERO).await;
    let mut config = settings(&root, &slow.url);
    let mut peer = config.notifications.destinations[0].clone();
    peer.id = "fast-peer".into();
    peer.url = fast.url.clone();
    config.notifications.destinations[0].token_file = root.token("slow-peer.token", 0x99);
    peer.token_file = root.token("fast-peer.token", 0x88);
    config.notifications.destinations.push(peer);
    let app = App::open(config).await.unwrap();
    observation(&app, "backup.one", true, "warning")
        .await
        .unwrap();
    let worker = tokio::spawn({
        let app = app.clone();
        async move {
            app.run_notifications().await;
        }
    });
    let result = tokio::time::timeout(Duration::from_millis(700), async {
        loop {
            if counts(&app, "fast-peer").await.1 == 1
                && slow.state.count.load(Ordering::Relaxed) == 1
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    worker.abort();
    assert!(result.is_ok());
    assert_eq!(fast.state.count.load(Ordering::Relaxed), 1);
}
