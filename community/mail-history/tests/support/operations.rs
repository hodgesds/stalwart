// SPDX-License-Identifier: AGPL-3.0-only
// Included by history.rs to share the synthetic wire and route fixtures.
async fn operations_app() -> (App, SqlitePool) {
    let pool = SqlitePoolOptions::new()
        .max_connections(1)
        .connect("sqlite::memory:")
        .await
        .unwrap();
    let mut settings = config();
    settings.alerts.enabled = true;
    settings.alerts.window_minutes = 1;
    settings.alerts.failure_threshold = 2;
    settings.alerts.ingest_gap_seconds = Some(60);
    settings.alerts.max_history_per_source = 4;
    (App::with_pool(settings, pool.clone()).await.unwrap(), pool)
}
async fn operations_post(app: &App, path: &str, token: &str, input: Value) -> (StatusCode, Value) {
    let (status, _, value) = call(
        app,
        path,
        Some(token),
        "application/json",
        serde_json::to_vec(&input).unwrap(),
    )
    .await;
    (
        status,
        serde_json::from_slice(&value).unwrap_or(Value::Null),
    )
}
async fn alerts(app: &App, token: &str) -> Value {
    let (status, value) = operations_post(app, "/v1/history/alerts/query", token, json!({})).await;
    assert_eq!(status, StatusCode::OK);
    value
}
async fn acknowledge(app: &App, token: &str, alert: &Value, key: u8) -> (StatusCode, Value) {
    operations_post(app,"/v1/history/alerts/ack",token,json!({"alert_id":alert["id"],"expected_revision":alert["revision"],"request_id":format!("{key:02x}").repeat(16)})).await
}
async fn add_failures(app: &App, first: u64) {
    assert_eq!(
        ingest(
            app,
            INGEST_A,
            vec![
                record(first, now() - 1, "delivery.failed", "x@example.invalid"),
                record(
                    first + 1,
                    now() - 1,
                    "delivery.dsn-perm-fail",
                    "y@example.invalid"
                )
            ]
        )
        .await,
        StatusCode::OK
    );
}

#[tokio::test]
async fn alerts_are_scoped_deduplicated_acknowledged_and_reopened_as_new_episodes() {
    let (app, db) = operations_app().await;
    add_failures(&app, 1).await;
    app.maintain().await.unwrap();
    let page = alerts(&app, READ_A).await;
    let alert = &page["open"][0];
    assert_eq!(alert["condition"], "failure_observations");
    assert_eq!(alert["episode"], 1);
    assert!(
        alerts(&app, READ_B).await["open"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        acknowledge(&app, ACK_B, alert, 1).await.0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        acknowledge(&app, INGEST_A, alert, 1).await.0,
        StatusCode::UNAUTHORIZED
    );
    for token in [READ_A, READ_B] {
        assert_eq!(
            acknowledge(&app, token, alert, 1).await.0,
            StatusCode::UNAUTHORIZED
        );
    }
    assert_eq!(
        operations_post(&app, "/v1/history/alerts/query", ACK_A, json!({}))
            .await
            .0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(ingest(&app, ACK_A, vec![]).await, StatusCode::UNAUTHORIZED);
    let (status, first) = acknowledge(&app, ACK_A, alert, 1).await;
    assert_eq!(status, StatusCode::OK);
    let (status, retry) = acknowledge(&app, ACK_A, alert, 1).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(first["receipt"], retry["receipt"]);
    assert_eq!(retry["replayed"], true);
    app.maintain().await.unwrap();
    app.maintain().await.unwrap();
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM alerts")
            .fetch_one(&db)
            .await
            .unwrap(),
        1
    );
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM alert_events")
            .fetch_one(&db)
            .await
            .unwrap(),
        2
    );
    assert_eq!(
        acknowledge(&app, ACK_A, &first["alert"], 1).await.0,
        StatusCode::CONFLICT
    );
    sqlx::query("UPDATE events SET observed_at=?")
        .bind(now() as i64 - 120)
        .execute(&db)
        .await
        .unwrap();
    app.maintain().await.unwrap();
    let page = alerts(&app, READ_A).await;
    assert!(page["open"].as_array().unwrap().is_empty());
    assert_eq!(page["resolved"][0]["id"], alert["id"]);
    add_failures(&app, 3).await;
    app.maintain().await.unwrap();
    let page = alerts(&app, READ_A).await;
    assert_eq!(page["open"][0]["episode"], 2);
    assert_ne!(page["open"][0]["id"], alert["id"]);
    assert!(page["open"][0]["acknowledged_at"].is_null());
    let replay = acknowledge(&app, ACK_A, alert, 1).await;
    assert_eq!(replay.0, StatusCode::OK);
    assert_eq!(replay.1["alert"]["status"], "resolved");
    assert_eq!(
        acknowledge(&app, ACK_A, alert, 2).await.0,
        StatusCode::CONFLICT
    );
    let path = format!("/v1/history/alerts/{}", alert["id"]);
    for (token, expected) in [
        (READ_A, StatusCode::OK),
        (READ_B, StatusCode::NOT_FOUND),
        (INGEST_A, StatusCode::UNAUTHORIZED),
    ] {
        let response = app
            .router()
            .oneshot(
                Request::get(&path)
                    .header("authorization", format!("Bearer {token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), expected);
        if expected == StatusCode::OK {
            let value: Value =
                serde_json::from_slice(&to_bytes(response.into_body(), 8192).await.unwrap())
                    .unwrap();
            assert_eq!(value["events"].as_array().unwrap().len(), 3);
        }
    }
}

#[tokio::test]
async fn critical_capacity_escalation_requires_new_acknowledgement_without_duplicate_alerts() {
    let (app, db) = operations_app().await;
    assert_eq!(
        ingest(
            &app,
            INGEST_A,
            (1..=45)
                .map(|id| record(id, now() - 1, "delivery.delivered", "x@example.invalid"))
                .collect()
        )
        .await,
        StatusCode::OK
    );
    app.maintain().await.unwrap();
    let page = alerts(&app, READ_A).await;
    let warning = &page["open"][0];
    assert_eq!(warning["severity"], "warning");
    assert_eq!(acknowledge(&app, ACK_A, warning, 1).await.0, StatusCode::OK);
    assert_eq!(
        ingest(
            &app,
            INGEST_A,
            (46..=50)
                .map(|id| record(id, now() - 1, "delivery.delivered", "x@example.invalid"))
                .collect()
        )
        .await,
        StatusCode::OK
    );
    app.maintain().await.unwrap();
    let page = alerts(&app, READ_A).await;
    let critical = &page["open"][0];
    assert_eq!(critical["id"], warning["id"]);
    assert_eq!(critical["severity"], "critical");
    assert!(critical["acknowledged_at"].is_null());
    assert_eq!(
        acknowledge(&app, ACK_A, warning, 2).await.0,
        StatusCode::CONFLICT
    );
    let old_retry = acknowledge(&app, ACK_A, warning, 1).await;
    assert_eq!(old_retry.0, StatusCode::OK);
    assert!(old_retry.1["alert"]["acknowledged_at"].is_null());
    assert_eq!(
        acknowledge(&app, ACK_A, critical, 3).await.0,
        StatusCode::OK
    );
    sqlx::query("DELETE FROM events WHERE source='outbound-a' AND id IN(SELECT id FROM events WHERE source='outbound-a' LIMIT 2)").execute(&db).await.unwrap();
    app.maintain().await.unwrap();
    app.maintain().await.unwrap();
    let page = alerts(&app, READ_A).await;
    assert_eq!(page["open"][0]["severity"], "critical");
    assert!(page["open"][0]["acknowledged_at"].is_number());
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM alert_events")
            .fetch_one(&db)
            .await
            .unwrap(),
        4
    );
    sqlx::query("DELETE FROM events WHERE source='outbound-a'")
        .execute(&db)
        .await
        .unwrap();
    app.maintain().await.unwrap();
    assert!(
        alerts(&app, READ_A).await["open"]
            .as_array()
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn ingestion_gap_is_armed_only_after_a_successful_batch_and_attribution_uses_bounded_buckets()
{
    let (app, db) = operations_app().await;
    app.maintain().await.unwrap();
    assert!(
        alerts(&app, READ_A).await["open"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    assert_eq!(ingest(&app, INGEST_A, vec![]).await, StatusCode::OK);
    sqlx::query("UPDATE ingest_stats SET last_received=? WHERE source='outbound-a'")
        .bind(now() as i64 - 61)
        .execute(&db)
        .await
        .unwrap();
    app.maintain().await.unwrap();
    assert_eq!(
        alerts(&app, READ_A).await["open"][0]["condition"],
        "ingestion_gap"
    );
    assert_eq!(ingest(&app, INGEST_A, vec![]).await, StatusCode::OK);
    app.maintain().await.unwrap();
    assert!(
        alerts(&app, READ_A).await["open"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    let time = now() - 1;
    let missing = [
        varint(9),
        (time * 1_000_000_000).to_le_bytes().to_vec(),
        bytes(12, b"delivery.completed"),
    ]
    .concat();
    assert_eq!(ingest(&app, INGEST_A, vec![missing]).await, StatusCode::OK);
    app.maintain().await.unwrap();
    let page = alerts(&app, READ_A).await;
    assert_eq!(page["open"][0]["condition"], "unattributed_records");
    assert!(
        alerts(&app, READ_B).await["open"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    let (status, dashboard) = operations_post(
        &app,
        "/v1/history/dashboard",
        READ_A,
        json!({"window_minutes":1}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(dashboard["summary"]["unattributed_records"], 1);
    assert_eq!(
        operations_post(
            &app,
            "/v1/history/dashboard",
            READ_B,
            json!({"window_minutes":1})
        )
        .await
        .1["summary"]["unattributed_records"],
        0
    );
}

#[tokio::test]
async fn dashboard_sampling_is_bounded_and_insufficient_evidence_does_not_resolve_an_alert() {
    let pool = SqlitePoolOptions::new()
        .max_connections(1)
        .connect("sqlite::memory:")
        .await
        .unwrap();
    let mut settings = config();
    settings.max_rows = 100000;
    settings.alerts.enabled = true;
    settings.alerts.failure_threshold = 2;
    let app = App::with_pool(settings, pool.clone()).await.unwrap();
    add_failures(&app, 1).await;
    app.maintain().await.unwrap();
    sqlx::query("WITH RECURSIVE seq(n) AS(SELECT 1 UNION ALL SELECT n+1 FROM seq WHERE n<5001) INSERT INTO events(source,event_key,queue_ref,event,happened_at,observed_at) SELECT 'outbound-a',randomblob(32),?,'delivery.delivered',?,? FROM seq")
        .bind("a".repeat(64)).bind((now() as i64-1)*1_000_000_000).bind(now() as i64).execute(&pool).await.unwrap();
    let (status, page) = operations_post(&app, "/v1/history/dashboard", READ_A, json!({})).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(page["summary"]["sampled_events"], 5000);
    assert_eq!(page["summary"]["truncated"], true);
    assert_eq!(page["summary"]["failure_observations"], 0);
    app.maintain().await.unwrap();
    assert_eq!(
        alerts(&app, READ_A).await["open"][0]["condition"],
        "failure_observations"
    );
    let plans=sqlx::query("EXPLAIN QUERY PLAN SELECT event FROM events WHERE source=? AND observed_at>? ORDER BY observed_at DESC,id DESC LIMIT ?").bind("outbound-a").bind(0i64).bind(5001i64).fetch_all(&pool).await.unwrap();
    assert!(plans.iter().any(|row| {
        row.get::<String, _>("detail")
            .contains("events_source_observed")
    }));
    for input in [
        json!({"window_minutes":0}),
        json!({"window_minutes":1441}),
        json!({"source":"outbound-b"}),
    ] {
        assert!(
            operations_post(&app, "/v1/history/dashboard", READ_A, input)
                .await
                .0
                .is_client_error()
        );
    }
    assert_eq!(
        operations_post(&app, "/v1/history/dashboard", INGEST_A, json!({}))
            .await
            .0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        operations_post(
            &app,
            "/v1/history/alerts/query",
            READ_A,
            json!({"limit":101})
        )
        .await
        .0,
        StatusCode::BAD_REQUEST
    );
}

#[tokio::test]
async fn alert_history_receipts_and_pagination_expire_without_reusing_episode_numbers() {
    let (app, db) = operations_app().await;
    for episode in 1..=8 {
        add_failures(&app, episode * 2).await;
        app.maintain().await.unwrap();
        let page = alerts(&app, READ_A).await;
        assert_eq!(page["open"][0]["episode"], episode);
        assert_eq!(
            acknowledge(&app, ACK_A, &page["open"][0], episode as u8)
                .await
                .0,
            StatusCode::OK
        );
        sqlx::query("UPDATE events SET observed_at=?")
            .bind(now() as i64 - 120)
            .execute(&db)
            .await
            .unwrap();
        app.maintain().await.unwrap();
    }
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM alerts")
            .fetch_one(&db)
            .await
            .unwrap(),
        4
    );
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM alert_ack_receipts")
            .fetch_one(&db)
            .await
            .unwrap(),
        4
    );
    let (_, first) =
        operations_post(&app, "/v1/history/alerts/query", READ_A, json!({"limit":1})).await;
    let (_, second) = operations_post(
        &app,
        "/v1/history/alerts/query",
        READ_A,
        json!({"limit":1,"before_id":first["next_before_id"]}),
    )
    .await;
    assert!(
        first["resolved"][0]["episode"].as_i64().unwrap()
            > second["resolved"][0]["episode"].as_i64().unwrap()
    );
    sqlx::query("UPDATE alerts SET resolved_at=? WHERE status='resolved'")
        .bind(now() as i64 - 31 * 86400)
        .execute(&db)
        .await
        .unwrap();
    app.maintain().await.unwrap();
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM alerts")
            .fetch_one(&db)
            .await
            .unwrap(),
        0
    );
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM alert_events")
            .fetch_one(&db)
            .await
            .unwrap(),
        0
    );
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM alert_ack_receipts")
            .fetch_one(&db)
            .await
            .unwrap(),
        0
    );
    add_failures(&app, 100).await;
    app.maintain().await.unwrap();
    assert_eq!(alerts(&app, READ_A).await["open"][0]["episode"], 9);
}

#[tokio::test]
async fn realistic_community_exporter_shape_preserves_inherited_context_without_sensitive_fields() {
    // Field layout checked against Community telemetry/{otlp/logs,otlp/request,
    // otlp/resource,otlp/value}.rs at afc56f6ed. This is synthetic, not a live send.
    let (app, _) = app().await;
    let time = now() - 1;
    let queue = u64::MAX;
    // Replace the single recipient with the native attempt-start array shape.
    let start = [
        varint(9),
        (time * 1_000_000_000).to_le_bytes().to_vec(),
        bytes(12, b"delivery.attempt-start"),
        attr("queueId", &bytes(1, queue.to_string().as_bytes())),
        attr(
            "to",
            &bytes(
                5,
                &bytes(1, &bytes(1, b"private-recipient@example.invalid")),
            ),
        ),
        bytes(9, &[7; 16]),
        bytes(10, &[8; 8]),
    ]
    .concat();
    let mut delivered = record(
        queue,
        time,
        "delivery.delivered",
        "private-recipient@example.invalid",
    );
    delivered.extend(
        [
            varint(89),
            (time * 1_000_000_000 + 10).to_le_bytes().to_vec(),
            integer(2, 9),
            bytes(3, b"INFO"),
            attr("hostname", &bytes(1, b"private-mx.example.invalid")),
        ]
        .concat(),
    );
    let completed = [
        varint(9),
        (time * 1_000_000_000).to_le_bytes().to_vec(),
        bytes(12, b"delivery.completed"),
        attr("queueId", &bytes(1, queue.to_string().as_bytes())),
        attr("elapsed", &integer(3, 5 * 86400 * 1000)),
        bytes(9, &[7; 16]),
        bytes(10, &[8; 8]),
    ]
    .concat();
    let resource_attributes = bytes(
        1,
        &[bytes(1, b"service.name"), bytes(2, &bytes(1, b"stalwart"))].concat(),
    );
    let resource = bytes(1, &resource_attributes);
    let scope = bytes(1, &[bytes(1, b"stalwart"), bytes(2, b"1.3.2")].concat());
    let logs = [bytes(2, &start), bytes(2, &delivered), bytes(2, &completed)].concat();
    let wire = bytes(1, &[resource, bytes(2, &[scope, logs].concat())].concat());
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
        StatusCode::OK
    );
    let (_, page) = query(&app, READ_A, json!({})).await;
    let events = page["events"].as_array().unwrap();
    assert_eq!(events.len(), 3);
    assert_eq!(events[0]["queue_ref"], events[1]["queue_ref"]);
    assert_eq!(events[1]["queue_ref"], events[2]["queue_ref"]);
    assert_eq!(events[0]["attempt_ref"], events[1]["attempt_ref"]);
    assert!(events[0]["recipient_ref"].is_null());
    assert_eq!(events[2]["elapsed_ms"], 5 * 86400 * 1000);
    for secret in [
        "private-recipient",
        "private-mx",
        "MESSAGE BODY",
        "PASSWORD",
    ] {
        assert!(!page.to_string().contains(secret));
    }
}

#[tokio::test]
async fn operations_schema_upgrades_existing_history_without_rebuilding_it() {
    let (app, db) = app().await;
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
    let original = query(&app, READ_A, json!({})).await.1;
    sqlx::raw_sql("DROP TABLE IF EXISTS operation_check_bindings;DROP TABLE operation_checks;DROP TABLE operation_sources;DROP TABLE notification_outbox;DROP TABLE notification_destinations;DROP TABLE notification_identity;DROP TABLE alert_ack_receipts;DROP TABLE alert_events;DROP TABLE alerts;DROP TABLE alert_state;DROP TABLE ingest_windows;DROP INDEX events_source_observed;PRAGMA user_version=1;").execute(&db).await.unwrap();
    let upgraded = App::with_pool(config(), db.clone()).await.unwrap();
    assert_eq!(query(&upgraded, READ_A, json!({})).await.1, original);
    assert_eq!(
        sqlx::query_scalar::<_, i64>("PRAGMA user_version")
            .fetch_one(&db)
            .await
            .unwrap(),
        3
    );
    let (status, page) =
        operations_post(&upgraded, "/v1/history/dashboard", READ_A, json!({})).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(page["summary"]["server_acceptance_observations"], 1);
    assert_eq!(page["alert_policy"]["enabled"], false);
}

#[tokio::test]
async fn legacy_configs_without_acknowledgement_credentials_remain_read_only() {
    let legacy: SourceConfig = serde_json::from_value(
        json!({"id":"outbound-a","ingest_token":INGEST_A,"read_token":READ_A}),
    )
    .unwrap();
    assert!(legacy.acknowledgement_token.is_none());
    let mut settings = config();
    settings.sources[0] = legacy;
    settings.alerts.enabled = true;
    settings.alerts.failure_threshold = 2;
    let db = SqlitePoolOptions::new()
        .max_connections(1)
        .connect("sqlite::memory:")
        .await
        .unwrap();
    let app = App::with_pool(settings, db.clone()).await.unwrap();
    add_failures(&app, 1).await;
    app.maintain().await.unwrap();
    let page = alerts(&app, READ_A).await;
    let alert = &page["open"][0];
    assert_eq!(alert["condition"], "failure_observations");
    for token in [READ_A, INGEST_A, ACK_A] {
        assert_eq!(
            acknowledge(&app, token, alert, 1).await.0,
            StatusCode::UNAUTHORIZED
        );
    }
    assert_eq!(
        acknowledge(&app, ACK_B, alert, 1).await.0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM alert_ack_receipts")
            .fetch_one(&db)
            .await
            .unwrap(),
        0
    );
    assert_eq!(
        operations_post(&app, "/v1/history/dashboard", READ_A, json!({}))
            .await
            .0,
        StatusCode::OK
    );
}

#[test]
fn acknowledgement_credentials_must_be_distinct_from_every_other_secret() {
    for duplicate in [
        INGEST_A,
        READ_A,
        INGEST_B,
        READ_B,
        ACK_B,
        "5555555555555555555555555555555555555555555555555555555555555555",
    ] {
        let mut settings = config();
        settings.sources[0].acknowledgement_token = Some(duplicate.into());
        assert!(settings.validate().is_err());
    }
    let mut settings = config();
    settings.sources[0].acknowledgement_token = None;
    assert!(settings.validate().is_ok());
}
