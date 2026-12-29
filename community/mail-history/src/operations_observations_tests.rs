// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use axum::{
    body::{Body, to_bytes},
    http::{Request, StatusCode},
};
use sqlx::{SqlitePool, sqlite::SqlitePoolOptions};
use std::os::unix::fs::PermissionsExt;
use tower::ServiceExt;

const INGEST_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const READ_A: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const ACK_A: &str = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
const OPS_A: &str = "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd";
const INGEST_B: &str = "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee";
const READ_B: &str = "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";
const OPS_B: &str = "2222222222222222222222222222222222222222222222222222222222222222";
fn config() -> crate::Config {
    serde_json::from_value(json!({"listen":"127.0.0.1:0","database":"/tmp/unused-operations.sqlite3","retention_days":1,"max_rows":100,"max_database_mib":16,"hmac_key_hex":"9999999999999999999999999999999999999999999999999999999999999999","sources":[
        {"id":"ops-a","ingest_token":INGEST_A,"read_token":READ_A,"acknowledgement_token":ACK_A,"operations_token":OPS_A,"operations":{"expected_checks":[{"id":"backup","kind":"backup"}],"stale_after_seconds":60}},
        {"id":"ops-b","ingest_token":INGEST_B,"read_token":READ_B,"operations_token":OPS_B,"operations":{"expected_checks":[{"id":"disk","kind":"storage"}],"stale_after_seconds":60}}
    ]})).unwrap()
}
async fn app() -> (App, SqlitePool) {
    let db = SqlitePoolOptions::new()
        .max_connections(1)
        .connect("sqlite::memory:")
        .await
        .unwrap();
    let app = App::with_pool(config(), db.clone()).await.unwrap();
    (app, db)
}
fn report(sequence: u64, status: &str) -> Value {
    json!({"version":1,"observed_at":now().unwrap(),"sequence":sequence,"checks":[{"id":"backup","kind":"backup","status":status,"code":"backup_complete","value":42,"threshold":100}]})
}
async fn call(
    app: &App,
    method: &str,
    path: &str,
    token: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    raw(
        app,
        method,
        path,
        token,
        body.map(|value| value.to_string()).unwrap_or_default(),
    )
    .await
}
async fn raw(
    app: &App,
    method: &str,
    path: &str,
    token: &str,
    body: String,
) -> (StatusCode, Value) {
    let response = app
        .router()
        .oneshot(
            Request::builder()
                .method(method)
                .uri(path)
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(body))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 128 * 1024).await.unwrap();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}
async fn submit(app: &App, value: Value) -> (StatusCode, Value) {
    call(
        app,
        "POST",
        "/v1/operations/observations",
        OPS_A,
        Some(value),
    )
    .await
}
async fn alerts(app: &App) -> Value {
    let (status, value) = call(
        app,
        "POST",
        "/v1/history/alerts/query",
        READ_A,
        Some(json!({})),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    value
}
async fn read(app: &App, token: &str) -> Value {
    let (status, value) = call(app, "GET", "/v1/operations/status", token, None).await;
    assert_eq!(status, StatusCode::OK);
    value
}

#[tokio::test]
async fn operations_roles_source_scope_and_typed_payloads_do_not_disclose_data() {
    let (app, db) = app().await;
    for token in [INGEST_A, READ_A, ACK_A, READ_B] {
        assert_eq!(
            call(
                &app,
                "POST",
                "/v1/operations/observations",
                token,
                Some(report(1, "critical"))
            )
            .await
            .0,
            StatusCode::UNAUTHORIZED
        );
    }
    for token in [OPS_A, OPS_B, INGEST_A, ACK_A] {
        assert_eq!(
            call(&app, "GET", "/v1/operations/status", token, None)
                .await
                .0,
            StatusCode::UNAUTHORIZED
        );
    }
    assert_eq!(
        call(&app, "POST", "/v1/logs", OPS_A, Some(json!({})))
            .await
            .0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        call(
            &app,
            "POST",
            "/v1/history/alerts/ack",
            OPS_A,
            Some(json!({"id": 1, "revision": 1})),
        )
        .await
        .0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(submit(&app, report(1, "critical")).await.0, StatusCode::OK);
    let mine = read(&app, READ_A).await;
    assert_eq!(mine["source"], "ops-a");
    assert_eq!(mine["checks"][0]["value"], 42);
    let other = read(&app, READ_B).await;
    assert_eq!(other["source"], "ops-b");
    assert_eq!(other["sequence"], 0);
    assert_eq!(other["checks"][0]["id"], "disk");
    assert!(other["checks"][0]["value"].is_null());
    assert_eq!(
        call(
            &app,
            "POST",
            "/v1/operations/observations",
            OPS_B,
            Some(report(1, "ok"))
        )
        .await
        .0,
        StatusCode::BAD_REQUEST
    );
    let private = "private-person@example.invalid";
    for field in ["source", "message", "details", "url", "credential"] {
        let mut value = report(2, "ok");
        value[field] = json!(private);
        let rejected = submit(&app, value).await;
        assert_eq!(rejected.0, StatusCode::BAD_REQUEST);
        assert!(!rejected.1.to_string().contains(private));
    }
    let mut value = report(2, "ok");
    value["checks"][0]["code"] = json!(private);
    assert_eq!(submit(&app, value).await.0, StatusCode::BAD_REQUEST);
    let mut value = report(2, "ok");
    value["checks"][0]["details"] = json!(private);
    assert_eq!(submit(&app, value).await.0, StatusCode::BAD_REQUEST);
    let stored: String =
        sqlx::query_scalar("SELECT code FROM operation_checks WHERE source='ops-a'")
            .fetch_one(&db)
            .await
            .unwrap();
    assert_eq!(stored, "backup_complete");
    assert!(!read(&app, READ_A).await.to_string().contains(private));
    let response = app
        .router()
        .oneshot(
            Request::post("/v1/operations/observations")
                .header(header::AUTHORIZATION, format!("Bearer {OPS_A}"))
                .header(header::AUTHORIZATION, format!("Bearer {OPS_B}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(report(2, "ok").to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn operations_replay_ordering_skew_and_bounds_leave_latest_state_unchanged() {
    let (app, db) = app().await;
    assert_eq!(submit(&app, report(3, "warning")).await.0, StatusCode::OK);
    let old = now().unwrap() - 20;
    sqlx::query("UPDATE operation_sources SET received_at=? WHERE source='ops-a'")
        .bind(old)
        .execute(&db)
        .await
        .unwrap();
    sqlx::query("UPDATE operation_checks SET received_at=? WHERE source='ops-a'")
        .bind(old)
        .execute(&db)
        .await
        .unwrap();
    for sequence in [2, 3] {
        assert_eq!(
            submit(&app, report(sequence, "ok")).await.0,
            StatusCode::CONFLICT
        );
    }
    assert_eq!(read(&app, READ_A).await["received_at"], old);
    for change in [0, 1, 2, 3, 4, 5, 6, 7, 8] {
        let mut value = report(4, "ok");
        match change {
            0 => value["observed_at"] = json!(now().unwrap() - 301),
            1 => value["observed_at"] = json!(now().unwrap() + 61),
            2 => value["sequence"] = json!(0),
            3 => value["sequence"] = json!(i64::MAX as u64 + 1),
            4 => value["version"] = json!(2),
            5 => value["checks"][0]["kind"] = json!("certificate"),
            6 => value["checks"][0]["status"] = json!("healthy"),
            7 => value["checks"][0]["id"] = json!("not-configured"),
            _ => {
                let duplicate = value["checks"][0].clone();
                value["checks"].as_array_mut().unwrap().push(duplicate);
            }
        }
        assert_eq!(submit(&app, value).await.0, StatusCode::BAD_REQUEST);
    }
    assert_eq!(
        raw(
            &app,
            "POST",
            "/v1/operations/observations",
            OPS_A,
            "x".repeat(MAX_BODY + 1)
        )
        .await
        .0,
        StatusCode::PAYLOAD_TOO_LARGE
    );
    assert_eq!(read(&app, READ_A).await["sequence"], 3);
    assert_eq!(read(&app, READ_A).await["checks"][0]["status"], "warning");
}

#[tokio::test]
async fn operations_lifecycle_reuses_shared_alerts_and_preserves_critical_episodes() {
    let (app, db) = app().await;
    assert_eq!(submit(&app, report(1, "warning")).await.0, StatusCode::OK);
    let warning = alerts(&app).await["open"][0].clone();
    assert_eq!(warning["condition"], "ops.backup");
    assert_eq!(warning["episode"], 1);
    let ack = json!({"alert_id":warning["id"],"expected_revision":warning["revision"],"request_id":"1234567890abcdef1234567890abcdef"});
    assert_eq!(
        call(&app, "POST", "/v1/history/alerts/ack", ACK_A, Some(ack))
            .await
            .0,
        StatusCode::OK
    );
    assert_eq!(submit(&app, report(2, "critical")).await.0, StatusCode::OK);
    let critical = alerts(&app).await["open"][0].clone();
    assert_eq!(critical["id"], warning["id"]);
    assert_eq!(critical["severity"], "critical");
    assert!(critical["acknowledged_at"].is_null());
    assert_eq!(submit(&app, report(3, "warning")).await.0, StatusCode::OK);
    assert_eq!(alerts(&app).await["open"][0]["severity"], "critical");
    app.maintain().await.unwrap();
    assert_eq!(alerts(&app).await["open"].as_array().unwrap().len(), 1);
    assert_eq!(submit(&app, report(4, "ok")).await.0, StatusCode::OK);
    let resolved = alerts(&app).await;
    assert!(resolved["open"].as_array().unwrap().is_empty());
    assert_eq!(resolved["resolved"][0]["id"], warning["id"]);
    assert_eq!(submit(&app, report(5, "unknown")).await.0, StatusCode::OK);
    let fresh = alerts(&app).await["open"][0].clone();
    assert_eq!(fresh["episode"], 2);
    assert_ne!(fresh["id"], warning["id"]);
    let events: Vec<String> =
        sqlx::query_scalar("SELECT event FROM alert_events WHERE source='ops-a' ORDER BY id")
            .fetch_all(&db)
            .await
            .unwrap();
    assert_eq!(
        events,
        ["opened", "acknowledged", "escalated", "resolved", "opened"]
    );
}

#[tokio::test]
async fn operations_receipt_clock_grace_gap_and_missing_checks_are_explicit_unknowns() {
    let (app, db) = app().await;
    app.maintain().await.unwrap();
    assert!(alerts(&app).await["open"].as_array().unwrap().is_empty());
    let registration: Option<i64> =
        sqlx::query_scalar("SELECT registered_at FROM operation_checks WHERE source='ops-a'")
            .fetch_optional(&db)
            .await
            .unwrap();
    initialize(&app, now().unwrap() + 30).await.unwrap();
    assert_eq!(
        sqlx::query_scalar::<_, i64>(
            "SELECT registered_at FROM operation_checks WHERE source='ops-a'"
        )
        .fetch_one(&db)
        .await
        .unwrap(),
        registration.unwrap()
    );
    sqlx::query("UPDATE operation_checks SET registered_at=? WHERE source='ops-a'")
        .bind(now().unwrap() - 61)
        .execute(&db)
        .await
        .unwrap();
    app.maintain().await.unwrap();
    assert_eq!(alerts(&app).await["open"][0]["details"]["code"], "stale");
    assert_eq!(submit(&app, report(1, "ok")).await.0, StatusCode::OK);
    assert!(alerts(&app).await["open"].as_array().unwrap().is_empty());
    // A future producer timestamp cannot conceal old server receipt freshness.
    sqlx::query("UPDATE operation_sources SET observed_at=? WHERE source='ops-a'")
        .bind(now().unwrap() + 60)
        .execute(&db)
        .await
        .unwrap();
    sqlx::query("UPDATE operation_checks SET received_at=? WHERE source='ops-a'")
        .bind(now().unwrap() - 61)
        .execute(&db)
        .await
        .unwrap();
    app.maintain().await.unwrap();
    let stale = read(&app, READ_A).await;
    assert_eq!(stale["checks"][0]["status"], "unknown");
    assert_eq!(stale["checks"][0]["code"], "stale");
    assert!(stale["checks"][0]["value"].is_null());
    let mut missing = report(2, "ok");
    missing["checks"] = json!([]);
    let accepted = submit(&app, missing).await;
    assert_eq!(accepted.0, StatusCode::OK);
    assert_eq!(accepted.1["missing_checks"], 1);
    assert_eq!(read(&app, READ_A).await["checks"][0]["code"], "missing");
    sqlx::query("UPDATE operation_checks SET received_at=? WHERE source='ops-a'")
        .bind(now().unwrap() + 10)
        .execute(&db)
        .await
        .unwrap();
    assert_eq!(
        read(&app, READ_A).await["checks"][0]["code"],
        "clock_uncertain"
    );
}

#[tokio::test]
async fn operations_restart_preserves_sequence_registration_and_pending_alert_state() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let directory = std::env::temp_dir().join(format!(
        "operations-restart-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir(&directory).unwrap();
    std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700)).unwrap();
    let mut settings = config();
    settings.database = directory.join("history.sqlite3");
    let app = App::open(settings).await.unwrap();
    assert_eq!(submit(&app, report(10, "critical")).await.0, StatusCode::OK);
    let before = read(&app, READ_A).await;
    let original = alerts(&app).await["open"][0].clone();
    app.0.db.close().await;
    drop(app);
    let mut settings = config();
    settings.database = directory.join("history.sqlite3");
    let app = App::open(settings).await.unwrap();
    let after = read(&app, READ_A).await;
    for field in ["source", "sequence", "observed_at", "received_at"] {
        assert_eq!(after[field], before[field]);
    }
    for field in [
        "id",
        "kind",
        "status",
        "code",
        "value",
        "registered_at",
        "received_at",
    ] {
        assert_eq!(after["checks"][0][field], before["checks"][0][field]);
    }
    assert_eq!(alerts(&app).await["open"][0]["id"], original["id"]);
    assert_eq!(submit(&app, report(9, "ok")).await.0, StatusCode::CONFLICT);
    assert_eq!(submit(&app, report(11, "ok")).await.0, StatusCode::OK);
    app.0.db.close().await;
    drop(app);
    std::fs::remove_dir_all(directory).unwrap();
}

#[tokio::test]
async fn operations_policy_changes_preserve_binding_and_bound_all_latest_rows() {
    let (app, db) = app().await;
    assert_eq!(submit(&app, report(1, "warning")).await.0, StatusCode::OK);
    let mut changed = config();
    changed.sources[0].operations.expected_checks[0].kind = "certificate".into();
    assert!(App::with_pool(changed, db.clone()).await.is_err());
    let mut removed = config();
    removed.sources[0].operations_token = None;
    removed.sources[0].operations.expected_checks.clear();
    drop(app);
    let app = App::with_pool(removed, db.clone()).await.unwrap();
    assert_eq!(read(&app, READ_A).await["enabled"], false);
    assert!(alerts(&app).await["open"].as_array().unwrap().is_empty());
    let mut rebound = config();
    rebound.sources[0].operations.expected_checks[0].kind = "certificate".into();
    assert!(App::with_pool(rebound, db.clone()).await.is_err());
    let mut full = config();
    full.sources[0].operations.expected_checks = (0..63)
        .map(|index| ExpectedCheck {
            id: format!("check-{index}"),
            kind: "backup".into(),
        })
        .collect();
    full.sources[0]
        .operations
        .expected_checks
        .push(ExpectedCheck {
            id: "backup".into(),
            kind: "backup".into(),
        });
    drop(app);
    let app = App::with_pool(full, db.clone()).await.unwrap();
    let mut value = report(2, "unknown");
    value["checks"] = json!([]);
    assert_eq!(submit(&app, value).await.1["missing_checks"], 64);
    assert_eq!(alerts(&app).await["open"].as_array().unwrap().len(), 64);
    assert_eq!(
        read(&app, READ_A).await["checks"].as_array().unwrap().len(),
        64
    );
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM operation_checks")
        .fetch_one(&db)
        .await
        .unwrap();
    assert_eq!(count, 65);
    let mut overflow = config();
    overflow.sources[0].operations.expected_checks[0].id = "check-65".into();
    assert!(App::with_pool(overflow, db.clone()).await.is_err());
    let bindings: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM operation_check_bindings")
        .fetch_one(&db)
        .await
        .unwrap();
    assert_eq!(bindings, 65);
}

#[test]
fn operations_configuration_bounds_and_credentials_fail_closed() {
    config().validate().unwrap();
    for id in ["", "Uppercase", "../escape", "private@example.invalid"] {
        let mut settings = config();
        settings.sources[0].operations.expected_checks[0].id = id.into();
        assert!(settings.validate().is_err());
    }
    for ttl in [0, 59, 86401] {
        let mut settings = config();
        settings.sources[0].operations.stale_after_seconds = ttl;
        assert!(settings.validate().is_err());
    }
    let mut settings = config();
    settings.sources[0].operations.expected_checks = vec![
        ExpectedCheck {
            id: "duplicate".into(),
            kind: "backup".into()
        };
        2
    ];
    assert!(settings.validate().is_err());
    let mut settings = config();
    settings.sources[0].operations.expected_checks = (0..65)
        .map(|index| ExpectedCheck {
            id: format!("check-{index}"),
            kind: "backup".into(),
        })
        .collect();
    assert!(settings.validate().is_err());
    for token in [INGEST_A, READ_A, ACK_A, OPS_B] {
        let mut settings = config();
        settings.sources[0].operations_token = Some(token.into());
        assert!(settings.validate().is_err());
    }
    let mut settings = config();
    settings.sources[0].operations_token = None;
    assert!(settings.validate().is_err());
    let mut settings = config();
    settings.sources[0].operations.expected_checks.clear();
    assert!(settings.validate().is_err());
    let legacy: crate::SourceConfig =
        serde_json::from_value(json!({"id":"legacy","ingest_token":INGEST_A,"read_token":READ_A}))
            .unwrap();
    assert!(legacy.operations_token.is_none());
    assert!(legacy.operations.expected_checks.is_empty());
}

#[tokio::test]
async fn operations_source_retirement_cannot_reset_replay_or_leave_unbounded_open_checks() {
    let (app, db) = app().await;
    assert_eq!(submit(&app, report(7, "critical")).await.0, StatusCode::OK);
    let mut removed = config();
    removed.sources.remove(0);
    drop(app);
    let app = App::with_pool(removed, db.clone()).await.unwrap();
    assert_eq!(
        call(
            &app,
            "POST",
            "/v1/operations/observations",
            OPS_A,
            Some(report(8, "ok"))
        )
        .await
        .0,
        StatusCode::UNAUTHORIZED
    );
    let open: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM alerts WHERE source='ops-a' AND status='open'")
            .fetch_one(&db)
            .await
            .unwrap();
    assert_eq!(open, 0);
    let checks: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM operation_checks WHERE source='ops-a'")
            .fetch_one(&db)
            .await
            .unwrap();
    assert_eq!(checks, 0);
    let sequence: i64 =
        sqlx::query_scalar("SELECT sequence FROM operation_sources WHERE source='ops-a'")
            .fetch_one(&db)
            .await
            .unwrap();
    assert_eq!(sequence, 7);
    let mut returned = config();
    returned.sources[0].operations.expected_checks[0].id = "replacement".into();
    drop(app);
    let app = App::with_pool(returned, db.clone()).await.unwrap();
    let mut replay = report(7, "ok");
    replay["checks"][0]["id"] = json!("replacement");
    assert_eq!(submit(&app, replay).await.0, StatusCode::CONFLICT);
    let accepted = submit(
        &app,
        json!({"version":1,"observed_at":now().unwrap(),"sequence":8,"checks":[]}),
    )
    .await;
    assert_eq!(accepted.0, StatusCode::OK);
    let page = alerts(&app).await;
    assert_eq!(page["open"].as_array().unwrap().len(), 1);
    assert_eq!(page["open"][0]["condition"], "ops.replacement");
    assert_eq!(page["resolved"][0]["details"]["code"], "source_removed");
    // Sequence namespaces have a fixed lifetime bound, not an unbounded table
    // of retired source IDs. Exhaustion requires an explicit reviewed migration.
    for index in 0..62 {
        sqlx::query("INSERT INTO operation_sources(source,registered_at) VALUES(?,?)")
            .bind(format!("retired-{index}"))
            .bind(now().unwrap())
            .execute(&db)
            .await
            .unwrap();
    }
    let mut overflow = config();
    overflow.sources[0].id = "new-source".into();
    assert!(App::with_pool(overflow, db.clone()).await.is_err());
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM operation_sources")
        .fetch_one(&db)
        .await
        .unwrap();
    assert_eq!(count, 64);
}
