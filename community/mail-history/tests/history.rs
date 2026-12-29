// SPDX-License-Identifier: AGPL-3.0-only
use axum::{
    body::{Body, to_bytes},
    http::{Request, StatusCode},
};
use serde_json::{Value, json};
use sqlx::{Row, SqlitePool, sqlite::SqlitePoolOptions};
use stalwart_community_mail_history::{App, Config, MAX_BODY, SourceConfig};
use std::time::{SystemTime, UNIX_EPOCH};
use tower::ServiceExt;

const INGEST_A: &str = "1111111111111111111111111111111111111111111111111111111111111111";
const READ_A: &str = "2222222222222222222222222222222222222222222222222222222222222222";
const INGEST_B: &str = "3333333333333333333333333333333333333333333333333333333333333333";
const READ_B: &str = "4444444444444444444444444444444444444444444444444444444444444444";
const ACK_A: &str = "6666666666666666666666666666666666666666666666666666666666666666";
const ACK_B: &str = "7777777777777777777777777777777777777777777777777777777777777777";

fn config() -> Config {
    Config {
        listen: "127.0.0.1:4319".parse().unwrap(),
        database: "/tmp/unused-history.sqlite".into(),
        retention_days: 30,
        max_rows: 100,
        max_database_mib: 16,
        hmac_key_hex: "5555555555555555555555555555555555555555555555555555555555555555".into(),
        sources: vec![
            SourceConfig {
                id: "outbound-a".into(),
                ingest_token: INGEST_A.into(),
                read_token: READ_A.into(),
                acknowledgement_token: Some(ACK_A.into()),
                operations_token: None,
                operations: Default::default(),
            },
            SourceConfig {
                id: "outbound-b".into(),
                ingest_token: INGEST_B.into(),
                read_token: READ_B.into(),
                acknowledgement_token: Some(ACK_B.into()),
                operations_token: None,
                operations: Default::default(),
            },
        ],
        alerts: Default::default(),
        notifications: Default::default(),
    }
}
async fn app() -> (App, SqlitePool) {
    let pool = SqlitePoolOptions::new()
        .max_connections(1)
        .connect("sqlite::memory:")
        .await
        .unwrap();
    (App::with_pool(config(), pool.clone()).await.unwrap(), pool)
}
fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}
fn varint(mut value: u64) -> Vec<u8> {
    let mut bytes = Vec::new();
    while value >= 128 {
        bytes.push((value as u8 & 127) | 128);
        value >>= 7;
    }
    bytes.push(value as u8);
    bytes
}
fn bytes(number: u64, value: &[u8]) -> Vec<u8> {
    [
        varint(number * 8 + 2),
        varint(value.len() as u64),
        value.to_vec(),
    ]
    .concat()
}
fn integer(number: u64, value: u64) -> Vec<u8> {
    [varint(number * 8), varint(value)].concat()
}
fn attr(key: &str, value: &[u8]) -> Vec<u8> {
    bytes(6, &[bytes(1, key.as_bytes()), bytes(2, value)].concat())
}
fn record(queue: u64, seconds: u64, name: &str, recipient: &str) -> Vec<u8> {
    let queue = if queue > i64::MAX as u64 {
        bytes(1, queue.to_string().as_bytes())
    } else {
        integer(3, queue)
    };
    [
        varint(9),
        (seconds * 1_000_000_000).to_le_bytes().to_vec(),
        bytes(12, name.as_bytes()),
        attr("queueId", &queue),
        attr("to", &bytes(1, recipient.as_bytes())),
        attr("code", &integer(3, 250)),
        attr("elapsed", &integer(3, 123)),
        bytes(9, &[7; 16]),
        bytes(10, &[8; 8]),
        bytes(5, &bytes(1, b"MESSAGE BODY SENTINEL")),
        attr("details", &bytes(1, b"PASSWORD=SECRET SMTP RESPONSE")),
        attr("from", &bytes(1, b"sender@example.invalid")),
    ]
    .concat()
}
fn batch(records: Vec<Vec<u8>>) -> Vec<u8> {
    let records = records
        .into_iter()
        .flat_map(|record| bytes(2, &record))
        .collect::<Vec<_>>();
    bytes(1, &bytes(2, &records))
}
async fn call(
    app: &App,
    path: &str,
    token: Option<&str>,
    content: &str,
    body: Vec<u8>,
) -> (StatusCode, axum::http::HeaderMap, Vec<u8>) {
    let mut request = Request::post(path).header("content-type", content);
    if let Some(token) = token {
        request = request.header("authorization", format!("Bearer {token}"));
    }
    let response = app
        .router()
        .oneshot(request.body(Body::from(body)).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let headers = response.headers().clone();
    let bytes = to_bytes(response.into_body(), MAX_BODY + 1024)
        .await
        .unwrap()
        .to_vec();
    (status, headers, bytes)
}
async fn ingest(app: &App, token: &str, records: Vec<Vec<u8>>) -> StatusCode {
    call(
        app,
        "/v1/logs",
        Some(token),
        "application/x-protobuf",
        batch(records),
    )
    .await
    .0
}
async fn query(app: &App, token: &str, input: Value) -> (StatusCode, Value) {
    let (status, _, bytes) = call(
        app,
        "/v1/history/query",
        Some(token),
        "application/json",
        serde_json::to_vec(&input).unwrap(),
    )
    .await;
    (
        status,
        serde_json::from_slice(&bytes)
            .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&bytes).into_owned())),
    )
}

#[tokio::test]
async fn retains_only_allowlisted_pseudonymous_fields_and_deduplicates_native_otlp() {
    let (app, db) = app().await;
    let fixture = record(
        u64::MAX,
        now() - 5,
        "delivery.delivered",
        "Buyer@Example.invalid",
    );
    assert_eq!(
        ingest(&app, INGEST_A, vec![fixture.clone()]).await,
        StatusCode::OK
    );
    assert_eq!(ingest(&app, INGEST_A, vec![fixture]).await, StatusCode::OK);
    let (status, page) = query(&app, READ_A, json!({})).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(page["events"].as_array().unwrap().len(), 1);
    let event = &page["events"][0];
    assert_eq!(event["smtp_code"], 250);
    assert_eq!(event["elapsed_ms"], 123);
    assert_eq!(
        event["queue_ref"],
        app.reference("outbound-a", "queue", &u64::MAX.to_be_bytes())
    );
    assert_eq!(
        event["recipient_ref"],
        app.reference("outbound-a", "recipient", b"buyer@example.invalid")
    );
    assert_eq!(event["event"], "delivery.delivered");
    let row = sqlx::query("SELECT * FROM events")
        .fetch_one(&db)
        .await
        .unwrap();
    for name in [
        "source",
        "queue_ref",
        "recipient_ref",
        "attempt_ref",
        "event",
    ] {
        let value: String = row.get(name);
        for sentinel in [
            "Buyer",
            "Example.invalid",
            "MESSAGE BODY",
            "PASSWORD",
            "SECRET",
            "sender@",
        ] {
            assert!(!value.contains(sentinel));
        }
    }
    let encoded = page.to_string();
    for sentinel in [
        "Buyer",
        "Example.invalid",
        "MESSAGE BODY",
        "PASSWORD",
        "SECRET",
        "sender@",
        INGEST_A,
        READ_A,
    ] {
        assert!(!encoded.contains(sentinel));
    }
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT used FROM capacity")
            .fetch_one(&db)
            .await
            .unwrap(),
        1
    );
}

#[tokio::test]
async fn credentials_cannot_cross_source_or_ingest_read_boundaries() {
    let (app, _) = app().await;
    let fixture = record(42, now() - 1, "delivery.completed", "buyer@example.invalid");
    assert_eq!(
        ingest(&app, READ_A, vec![fixture.clone()]).await,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        ingest(&app, INGEST_A, vec![fixture.clone()]).await,
        StatusCode::OK
    );
    assert_eq!(ingest(&app, INGEST_B, vec![fixture]).await, StatusCode::OK);
    for path in [
        "/v1/history/query",
        "/v1/history/export",
        "/v1/history/references",
    ] {
        assert_eq!(
            call(
                &app,
                path,
                Some(INGEST_A),
                "application/json",
                b"{}".to_vec()
            )
            .await
            .0,
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            call(&app, path, None, "application/json", b"{}".to_vec())
                .await
                .0,
            StatusCode::UNAUTHORIZED
        );
    }
    let (_, a) = query(&app, READ_A, json!({})).await;
    let (_, b) = query(&app, READ_B, json!({})).await;
    assert_eq!(a["events"][0]["source"], "outbound-a");
    assert_eq!(b["events"][0]["source"], "outbound-b");
    assert_ne!(a["events"][0]["queue_ref"], b["events"][0]["queue_ref"]);
    let (_, b) = query(
        &app,
        READ_B,
        json!({"queue_ref":a["events"][0]["queue_ref"]}),
    )
    .await;
    assert!(b["events"].as_array().unwrap().is_empty());
    assert_eq!(
        query(&app, READ_B, json!({"source":"outbound-a"})).await.0,
        StatusCode::UNPROCESSABLE_ENTITY
    );
    let (status, headers, _) =
        call(&app, "/v1/logs", None, "application/x-protobuf", vec![0xff]).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(headers["cache-control"], "no-store");
}

#[tokio::test]
async fn search_pagination_and_export_keep_event_times_and_scope() {
    let (app, _) = app().await;
    let time = now() - 10;
    let recipient = "buyer';DROP TABLE events;--@example.invalid";
    assert_eq!(
        ingest(
            &app,
            INGEST_A,
            vec![
                record(100, time + 2, "delivery.completed", recipient),
                record(100, time, "queue.message-queued", recipient),
                record(101, time + 1, "delivery.delivered", "other@example.invalid")
            ]
        )
        .await,
        StatusCode::OK
    );
    let (status, _, refs) = call(
        &app,
        "/v1/history/references",
        Some(READ_A),
        "application/json",
        serde_json::to_vec(&json!({"queue_id":"100","recipient":recipient})).unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let refs: Value = serde_json::from_slice(&refs).unwrap();
    let (_, first) = query(
        &app,
        READ_A,
        json!({"queue_ref":refs["queue_ref"],"limit":1}),
    )
    .await;
    assert_eq!(first["events"][0]["event"], "delivery.completed");
    let (_, second) = query(
        &app,
        READ_A,
        json!({"queue_ref":refs["queue_ref"],"after_id":first["next_after_id"],"limit":1}),
    )
    .await;
    assert_eq!(second["events"][0]["event"], "queue.message-queued");
    assert!(
        second["events"][0]["happened_at_unix_nanos"]
            .as_i64()
            .unwrap()
            < first["events"][0]["happened_at_unix_nanos"]
                .as_i64()
                .unwrap()
    );
    let (status, headers, body) = call(
        &app,
        "/v1/history/export",
        Some(READ_A),
        "application/json",
        serde_json::to_vec(&json!({"recipient_ref":refs["recipient_ref"],"limit":1})).unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers["content-type"], "application/x-ndjson");
    assert!(headers.contains_key("x-next-after-id"));
    assert_eq!(String::from_utf8(body).unwrap().lines().count(), 1);
    for input in [
        json!({"limit":501}),
        json!({"after_id":-1}),
        json!({"from":0,"until":i64::MAX}),
        json!({"queue_ref":"';DROP TABLE events;--"}),
    ] {
        assert_eq!(query(&app, READ_A, input).await.0, StatusCode::BAD_REQUEST);
    }
}

#[tokio::test]
async fn capacity_is_atomic_per_source_and_retention_releases_it() {
    let (app, db) = app().await;
    let time = now() - 1;
    assert_eq!(
        ingest(
            &app,
            INGEST_A,
            (1..=51)
                .map(|id| record(id, time, "delivery.delivered", "x@example.invalid"))
                .collect()
        )
        .await,
        StatusCode::SERVICE_UNAVAILABLE
    );
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM events")
            .fetch_one(&db)
            .await
            .unwrap(),
        0
    );
    assert_eq!(
        ingest(
            &app,
            INGEST_A,
            (1..=50)
                .map(|id| record(id, time, "delivery.delivered", "x@example.invalid"))
                .collect()
        )
        .await,
        StatusCode::OK
    );
    assert_eq!(
        ingest(
            &app,
            INGEST_A,
            vec![record(1, time, "delivery.delivered", "x@example.invalid")]
        )
        .await,
        StatusCode::OK
    );
    assert_eq!(
        ingest(
            &app,
            INGEST_A,
            vec![record(51, time, "delivery.delivered", "x@example.invalid")]
        )
        .await,
        StatusCode::SERVICE_UNAVAILABLE
    );
    assert_eq!(
        ingest(
            &app,
            INGEST_B,
            vec![record(51, time, "delivery.delivered", "x@example.invalid")]
        )
        .await,
        StatusCode::OK
    );
    sqlx::query("UPDATE events SET observed_at=? WHERE source='outbound-a'")
        .bind(time as i64 - 31 * 86400)
        .execute(&db)
        .await
        .unwrap();
    assert!(
        query(&app, READ_A, json!({})).await.1["events"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    assert_eq!(app.prune().await.unwrap(), 50);
    assert_eq!(app.prune().await.unwrap(), 0);
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT used FROM capacity")
            .fetch_one(&db)
            .await
            .unwrap(),
        1
    );
    assert_eq!(
        ingest(
            &app,
            INGEST_A,
            vec![record(51, time, "delivery.delivered", "x@example.invalid")]
        )
        .await,
        StatusCode::OK
    );
    assert_eq!(
        ingest(
            &app,
            INGEST_A,
            vec![record(
                52,
                time - 31 * 86400,
                "delivery.delivered",
                "x@example.invalid"
            )]
        )
        .await,
        StatusCode::OK
    );
    assert_eq!(
        query(&app, READ_A, json!({})).await.1["events"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
}

#[tokio::test]
async fn malformed_oversized_or_compressed_input_fails_without_partial_ingestion() {
    let (app, db) = app().await;
    let time = now() - 1;
    for wire in [
        vec![0x0a, 0xff],
        vec![0x0b],
        vec![0x80; 11],
        vec![0],
        bytes(1, &bytes(2, &bytes(2, &[0x80; 11]))),
    ] {
        assert_eq!(
            call(
                &app,
                "/v1/logs",
                Some(INGEST_A),
                "application/x-protobuf",
                wire
            )
            .await
            .0,
            StatusCode::BAD_REQUEST
        );
    }
    let mut duplicate = record(1, time, "delivery.delivered", "x@example.invalid");
    duplicate.extend(attr("queueId", &integer(3, 2)));
    assert_eq!(
        ingest(
            &app,
            INGEST_A,
            vec![
                record(2, time, "delivery.completed", "x@example.invalid"),
                duplicate
            ]
        )
        .await,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        ingest(
            &app,
            INGEST_A,
            vec![record(
                1,
                now() + 600,
                "delivery.delivered",
                "x@example.invalid"
            )]
        )
        .await,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT used FROM capacity")
            .fetch_one(&db)
            .await
            .unwrap(),
        0
    );
    assert_eq!(
        call(
            &app,
            "/v1/logs",
            Some(INGEST_A),
            "application/x-protobuf",
            vec![0; MAX_BODY + 1]
        )
        .await
        .0,
        StatusCode::PAYLOAD_TOO_LARGE
    );
    let too_many = batch((0..4097).map(|_| Vec::new()).collect());
    assert_eq!(
        call(
            &app,
            "/v1/logs",
            Some(INGEST_A),
            "application/x-protobuf",
            too_many
        )
        .await
        .0,
        StatusCode::PAYLOAD_TOO_LARGE
    );
    let response = app
        .router()
        .oneshot(
            Request::post("/v1/logs")
                .header("authorization", format!("Bearer {INGEST_A}"))
                .header("content-type", "application/x-protobuf")
                .header("content-encoding", "gzip")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);
    assert_eq!(
        call(
            &app,
            "/v1/logs",
            Some(INGEST_A),
            "application/json",
            b"{}".to_vec()
        )
        .await
        .0,
        StatusCode::UNSUPPORTED_MEDIA_TYPE
    );
    assert_eq!(
        call(
            &app,
            "/v1/logs",
            Some(INGEST_A),
            "application/x-protobuf",
            Vec::new()
        )
        .await
        .0,
        StatusCode::OK
    );
}

#[tokio::test]
async fn unrelated_events_and_complex_sensitive_values_are_not_interpreted_or_retained() {
    let (app, _) = app().await;
    let time = now() - 1;
    let unrelated = [
        record(1, time, "auth.failed", "private@example.invalid"),
        attr("code", &bytes(1, b"non-SMTP-code")),
    ]
    .concat();
    let queued = [
        varint(9),
        (time * 1_000_000_000).to_le_bytes().to_vec(),
        bytes(12, b"queue.message-queued"),
        attr("queueId", &integer(3, 123)),
        attr(
            "to",
            &bytes(5, &bytes(1, &bytes(1, b"private@example.invalid"))),
        ),
    ]
    .concat();
    assert_eq!(
        ingest(&app, INGEST_A, vec![unrelated, queued]).await,
        StatusCode::OK
    );
    let (_, page) = query(&app, READ_A, json!({})).await;
    assert_eq!(page["events"].as_array().unwrap().len(), 1);
    assert!(page["events"][0]["recipient_ref"].is_null());
}

#[tokio::test]
async fn operational_counters_expose_attribution_gaps_only_to_the_source_reader() {
    let (app, _) = app().await;
    let time = now() - 1;
    let delivered = record(1, time, "delivery.delivered", "x@example.invalid");
    let no_queue = [
        varint(9),
        (time * 1_000_000_000).to_le_bytes().to_vec(),
        bytes(12, b"delivery.completed"),
    ]
    .concat();
    assert_eq!(
        ingest(
            &app,
            INGEST_A,
            vec![
                delivered.clone(),
                delivered,
                record(
                    2,
                    time - 31 * 86400,
                    "delivery.completed",
                    "x@example.invalid"
                ),
                no_queue,
                record(3, time, "auth.failed", "x@example.invalid")
            ]
        )
        .await,
        StatusCode::OK
    );
    for (token, expected_received) in [(READ_A, 5), (READ_B, 0)] {
        let response = app
            .router()
            .oneshot(
                Request::get("/v1/history/status")
                    .header("authorization", format!("Bearer {token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let value: Value =
            serde_json::from_slice(&to_bytes(response.into_body(), 8192).await.unwrap()).unwrap();
        assert_eq!(value["ingestion"]["received"], expected_received);
        assert_eq!(value["complete_delivery_record"], false);
        if token == READ_A {
            for key in [
                "inserted",
                "duplicate",
                "expired",
                "unattributed",
                "ignored",
            ] {
                assert_eq!(value["ingestion"][key], 1);
            }
        }
    }
    let response = app
        .router()
        .oneshot(
            Request::get("/v1/history/status")
                .header("authorization", format!("Bearer {INGEST_A}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn concurrent_retried_batches_record_one_durable_event() {
    let (app, db) = app().await;
    let time = now() - 1;
    let mut tasks = Vec::new();
    for _ in 0..8 {
        let app = app.clone();
        tasks.push(tokio::spawn(async move {
            ingest(
                &app,
                INGEST_A,
                vec![record(1, time, "delivery.delivered", "x@example.invalid")],
            )
            .await
        }));
    }
    for task in tasks {
        assert_eq!(task.await.unwrap(), StatusCode::OK);
    }
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT used FROM capacity")
            .fetch_one(&db)
            .await
            .unwrap(),
        1
    );
}

#[cfg(unix)]
#[tokio::test]
async fn file_database_survives_restart_with_private_permissions() {
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
    let dir = std::env::temp_dir().join(format!(
        "community-history-test-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
    let path = dir.join("events.sqlite");
    let mut settings = config();
    settings.database = path.clone();
    let app = App::open(settings).await.unwrap();
    assert_eq!(
        ingest(
            &app,
            INGEST_A,
            vec![record(
                1,
                now() - 1,
                "delivery.delivered",
                "x@example.invalid"
            )]
        )
        .await,
        StatusCode::OK
    );
    app.close().await;
    drop(app);
    let mut settings = config();
    settings.database = path.clone();
    let app = App::open(settings).await.unwrap();
    assert_eq!(
        query(&app, READ_A, json!({})).await.1["events"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        std::fs::metadata(&path).unwrap().permissions().mode() & 0o077,
        0
    );
    drop(app);
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn invalid_configuration_cannot_share_credentials_or_bind_publicly() {
    let mut settings = config();
    settings.sources[1].read_token = INGEST_A.into();
    assert!(settings.validate().is_err());
    let mut settings = config();
    settings.listen = "0.0.0.0:4319".parse().unwrap();
    assert!(settings.validate().is_err());
    let mut settings = config();
    settings.sources[1].id = settings.sources[0].id.clone();
    assert!(settings.validate().is_err());
    let mut settings = config();
    settings.hmac_key_hex = "00".repeat(32);
    assert!(settings.validate().is_err());
}

include!("support/operations.rs");
