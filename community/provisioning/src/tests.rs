// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use axum::{body::Body, extract::State, http::Request};
use base64::Engine;
use http_body_util::BodyExt;
use std::{
    collections::BTreeMap,
    net::{IpAddr, Ipv4Addr},
};
use tower::ServiceExt;
fn admin_key(byte: u8) -> String {
    format!(
        "API_{}",
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([byte; 28])
    )
}

#[derive(Default)]
struct MockState {
    users: BTreeMap<String, Value>,
    calls: Vec<Value>,
    creates: usize,
    fail_after_write: bool,
    fail_all: bool,
    oversize: bool,
    redirect: Option<String>,
    admin_byte: u8,
    domain_name: Option<String>,
    missing_domain: bool,
    denied_domain: bool,
}
struct Mock {
    state: Arc<Mutex<MockState>>,
    task: tokio::task::JoinHandle<()>,
    endpoint: String,
}
impl Drop for Mock {
    fn drop(&mut self) {
        self.task.abort();
    }
}
async fn spawn_mock() -> Mock {
    let state = Arc::new(Mutex::new(MockState::default()));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}/jmap", listener.local_addr().unwrap());
    let router = Router::new()
        .route("/jmap", post(mock_request))
        .with_state(state.clone());
    let task = tokio::spawn(async move {
        axum::serve(listener, router).await.unwrap();
    });
    Mock {
        state,
        task,
        endpoint,
    }
}
async fn mock_request(
    State(state): State<Arc<Mutex<MockState>>>,
    headers: HeaderMap,
    Json(call): Json<Value>,
) -> Response {
    let mut state = state.lock().await;
    assert_eq!(
        headers[header::AUTHORIZATION],
        format!(
            "Bearer {}",
            admin_key(if state.admin_byte == 0 {
                b'u'
            } else {
                state.admin_byte
            })
        )
    );
    assert_eq!(
        call["using"],
        json!(["urn:ietf:params:jmap:core", "urn:stalwart:jmap"])
    );
    assert_eq!(call["methodCalls"].as_array().unwrap().len(), 1);
    state.calls.push(call.clone());
    if state.fail_all {
        return (StatusCode::UNAUTHORIZED, "UPSTREAM PRIVATE SECRET").into_response();
    }
    if state.oversize {
        return Json(json!({"secret":"x".repeat(70000)})).into_response();
    }
    if let Some(target) = &state.redirect {
        return (StatusCode::TEMPORARY_REDIRECT, [(header::LOCATION, target)]).into_response();
    }
    let method = call["methodCalls"][0][0].as_str().unwrap();
    let args = &call["methodCalls"][0][1];
    assert_eq!(args["accountId"], "admin1");
    let mut result = json!({"accountId":"admin1"});
    match method {
        "x:Domain/get" => {
            assert_eq!(args["properties"], json!(["id", "name"]));
            if state.denied_domain {
                return Json(
                    json!({"methodResponses":[["error",{"type":"forbidden"},"provision"]]}),
                )
                .into_response();
            }
            result["list"] = if state.missing_domain {
                json!([])
            } else {
                json!([{"id":"domain1","name":state.domain_name.as_deref().unwrap_or("example.test")}])
            };
        }
        "x:Account/query" => {
            assert_eq!(args["limit"], 2);
            let local = args["filter"]["conditions"][0]["name"].as_str().unwrap();
            let domain = args["filter"]["conditions"][1]["domainId"]
                .as_str()
                .unwrap();
            let ids = state
                .users
                .iter()
                .filter(|(_, u)| u["name"] == local && u["domainId"] == domain)
                .map(|(id, _)| id)
                .collect::<Vec<_>>();
            result["ids"] = json!(ids);
            result["total"] = json!(ids.len());
        }
        "x:Account/get" => {
            let id = args["ids"][0].as_str().unwrap();
            assert!(
                args["properties"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .all(|p| p != "credentials")
            );
            result["list"] = json!(state.users.get(id).into_iter().collect::<Vec<_>>());
        }
        "x:Account/set" => {
            assert!(args.get("destroy").is_none());
            if let Some(value) = args.get("create") {
                state.creates += 1;
                let id = format!("remote{}", state.creates);
                let mut user = value["managed"].clone();
                assert_eq!(user["@type"], "User");
                assert_eq!(user["roles"]["@type"], "User");
                assert_eq!(user["credentials"], json!({}));
                assert!(!user["name"].as_str().unwrap().contains('@'));
                user["id"] = json!(&id);
                state.users.insert(id.clone(), user);
                result["created"] = json!({"managed":{"id":id}});
            } else {
                let updates = args["update"].as_object().unwrap();
                assert_eq!(updates.len(), 1);
                for (id, values) in updates {
                    let user = state.users.get_mut(id).unwrap();
                    for (field, value) in values.as_object().unwrap() {
                        if let Some(quota) = field.strip_prefix("quotas/") {
                            assert!(config::valid_quota(quota, value.as_u64().unwrap()));
                            if user.get("quotas").is_none() {
                                user["quotas"] = json!({});
                            }
                            user["quotas"][quota] = value.clone();
                        } else {
                            assert!(
                                ["name", "description", "permissions"].contains(&field.as_str())
                            );
                            user[field] = value.clone();
                        }
                    }
                    result["updated"] = json!({id:null});
                }
            }
            if state.fail_after_write {
                state.fail_after_write = false;
                return (StatusCode::SERVICE_UNAVAILABLE, "UPSTREAM PRIVATE SECRET")
                    .into_response();
            }
        }
        _ => panic!("unexpected method"),
    }
    Json(json!({"methodResponses":[[method,result,"provision"]]})).into_response()
}
fn config(mock: &Mock) -> Config {
    Config {
        listen: "127.0.0.1:8889".parse().unwrap(),
        database: "/tmp/not-used.db".into(),
        allowed_upstream_ips: vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
        allow_loopback_http: true,
        max_users_per_tenant: 100,
        requests_per_minute: 1000,
        global_requests_per_minute: 10000,
        tenants: vec![config::Tenant {
            id: "tenant1".into(),
            scim_token: "s".repeat(48),
            endpoint: mock.endpoint.clone(),
            admin_bearer: admin_key(b'u'),
            account_id: "admin1".into(),
            domain_id: "domain1".into(),
            email_domain: "example.test".into(),
            account_quotas: BTreeMap::new(),
        }],
    }
}
async fn app(mock: &Mock) -> App {
    App::build(
        config(mock),
        sqlx::sqlite::SqlitePoolOptions::new()
            .max_connections(1)
            .connect("sqlite::memory:")
            .await
            .unwrap(),
        None,
    )
    .await
    .unwrap()
}
fn user() -> Value {
    json!({"schemas":[USER_SCHEMA],"externalId":"idp-opaque-42","userName":"ada@example.test","displayName":"Ada","active":true})
}
async fn request(
    app: &App,
    method: &str,
    path: &str,
    value: Option<Value>,
    version: Option<i64>,
) -> (StatusCode, HeaderMap, Value) {
    raw(
        app,
        method,
        path,
        value.map(|v| v.to_string()).unwrap_or_default(),
        Some(&"s".repeat(48)),
        version,
    )
    .await
}
async fn raw(
    app: &App,
    method: &str,
    path: &str,
    body: String,
    token: Option<&str>,
    version: Option<i64>,
) -> (StatusCode, HeaderMap, Value) {
    let mut request = Request::builder()
        .method(method)
        .uri(path)
        .header(header::CONTENT_TYPE, "application/scim+json");
    if let Some(token) = token {
        request = request.header(header::AUTHORIZATION, format!("Bearer {token}"));
    }
    if let Some(version) = version {
        request = request.header(header::IF_MATCH, format!("W/\"{version}\""));
    }
    let response = app
        .router()
        .oneshot(request.body(Body::from(body)).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let headers = response.headers().clone();
    let body = response.into_body().collect().await.unwrap().to_bytes();
    let value = if body.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&body)
            .unwrap_or_else(|_| panic!("non-JSON response: {}", String::from_utf8_lossy(&body)))
    };
    assert_eq!(headers[header::CACHE_CONTROL], "no-store");
    assert_eq!(headers[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
    assert!(
        headers[header::CONTENT_TYPE]
            .to_str()
            .unwrap()
            .starts_with("application/scim+json")
    );
    (status, headers, value)
}

#[tokio::test]
async fn users_lifecycle_versions_filters_and_delete_is_non_destructive() {
    let mock = spawn_mock().await;
    let app = app(&mock).await;
    let (status, headers, created) =
        request(&app, "POST", "/scim/v2/Users", Some(user()), None).await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(headers[header::ETAG], "W/\"1\"");
    let path = format!("/scim/v2/Users/{}", created["id"].as_str().unwrap());
    assert_eq!(request(&app, "GET", &path, None, None).await.2, created);
    assert_eq!(
        request(&app, "POST", "/scim/v2/Users", Some(user()), None)
            .await
            .0,
        StatusCode::OK
    );
    assert_eq!(
        request(
            &app,
            "GET",
            "/scim/v2/Users?filter=externalId%20eq%20%22idp-opaque-42%22",
            None,
            None
        )
        .await
        .2["totalResults"],
        1
    );
    let patch = json!({"schemas":[PATCH_SCHEMA],"Operations":[{"op":"replace","path":"active","value":false}]});
    let result = request(&app, "PATCH", &path, Some(patch), Some(1)).await;
    assert_eq!(result.0, StatusCode::OK);
    assert_eq!(result.2["active"], false);
    assert_eq!(
        mock.state.lock().await.users["remote1"]["permissions"]["disabledPermissions"]["authenticate"],
        true
    );
    let mut changed = user();
    changed["userName"] = json!("lovelace@example.test");
    changed["displayName"] = json!("A. Lovelace");
    let mut changed_external = changed.clone();
    changed_external["externalId"] = json!("different-id");
    assert_eq!(
        request(&app, "PUT", &path, Some(changed_external), Some(2))
            .await
            .0,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        request(&app, "PUT", &path, Some(changed.clone()), Some(1))
            .await
            .0,
        StatusCode::PRECONDITION_FAILED
    );
    let result = request(&app, "PUT", &path, Some(changed), Some(2)).await;
    assert_eq!(result.0, StatusCode::OK);
    assert_eq!(result.2["meta"]["version"], "W/\"3\"");
    assert_eq!(
        mock.state.lock().await.users["remote1"]["permissions"]["@type"],
        "Inherit"
    );
    assert_eq!(
        request(&app, "DELETE", &path, None, Some(3)).await.0,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        request(&app, "GET", &path, None, None).await.0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        request(&app, "DELETE", &path, None, Some(3)).await.0,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        request(&app, "POST", "/scim/v2/Users", Some(user()), None)
            .await
            .0,
        StatusCode::CONFLICT
    );
    assert_eq!(mock.state.lock().await.users.len(), 1);
    assert_eq!(
        request(&app, "GET", "/scim/v2/Users", None, None).await.2["totalResults"],
        0
    );
    let actions: i64 =
        sqlx::query_scalar("SELECT count(*) FROM operations WHERE phase='completed'")
            .fetch_one(&app.inner.db)
            .await
            .unwrap();
    assert_eq!(actions, 4);
}

#[tokio::test]
async fn lost_create_reply_is_reconciled_without_duplicate_or_unowned_adoption() {
    let mock = spawn_mock().await;
    let app = app(&mock).await;
    mock.state.lock().await.fail_after_write = true;
    let failure = request(&app, "POST", "/scim/v2/Users", Some(user()), None).await;
    assert_eq!(failure.0, StatusCode::BAD_GATEWAY);
    assert!(!failure.2.to_string().contains("PRIVATE"));
    assert_eq!(
        request(&app, "GET", "/scim/v2/Users", None, None).await.2["totalResults"],
        0
    );
    let id: String = sqlx::query_scalar("SELECT id FROM users")
        .fetch_one(&app.inner.db)
        .await
        .unwrap();
    assert_eq!(
        request(&app, "GET", &format!("/scim/v2/Users/{id}"), None, None)
            .await
            .0,
        StatusCode::SERVICE_UNAVAILABLE
    );
    assert_eq!(
        request(&app, "POST", "/scim/v2/Users", Some(user()), None)
            .await
            .0,
        StatusCode::OK
    );
    assert_eq!(mock.state.lock().await.creates, 1);
    assert_eq!(mock.state.lock().await.users["remote1"]["id"], "remote1");
    // An upstream administrator's role change is outside companion authority.
    // The sidecar must not edit a now-privileged mapped account.
    mock.state.lock().await.users.get_mut("remote1").unwrap()["roles"] = json!({"@type":"Admin"});
    let mut changed = user();
    changed["active"] = json!(false);
    assert_eq!(
        request(
            &app,
            "PUT",
            &format!("/scim/v2/Users/{id}"),
            Some(changed),
            Some(1)
        )
        .await
        .0,
        StatusCode::CONFLICT
    );
    assert_eq!(
        mock.state.lock().await.users["remote1"]["roles"]["@type"],
        "Admin"
    );
    let mut other = user();
    other["externalId"] = json!("other");
    other["userName"] = json!("unmanaged@example.test");
    mock.state.lock().await.users.insert("unmanaged".into(),json!({"id":"unmanaged","@type":"User","name":"unmanaged","domainId":"domain1","description":"not owned","roles":{"@type":"User"}}));
    assert_eq!(
        request(&app, "POST", "/scim/v2/Users", Some(other), None)
            .await
            .0,
        StatusCode::CONFLICT
    );
    assert_eq!(
        mock.state.lock().await.users["unmanaged"]["description"],
        "not owned"
    );
}

#[tokio::test]
async fn pending_update_retry_and_reconciler_preserve_versions_and_credentials() {
    let mock = spawn_mock().await;
    let app = app(&mock).await;
    let created = request(&app, "POST", "/scim/v2/Users", Some(user()), None)
        .await
        .2;
    let path = format!("/scim/v2/Users/{}", created["id"].as_str().unwrap());
    mock.state.lock().await.users.get_mut("remote1").unwrap()["credentials"] =
        json!({"0":{"secret":"DO NOT READ OR CHANGE"}});
    mock.state.lock().await.fail_after_write = true;
    let mut changed = user();
    changed["active"] = json!(false);
    assert_eq!(
        request(&app, "PUT", &path, Some(changed.clone()), Some(1))
            .await
            .0,
        StatusCode::BAD_GATEWAY
    );
    assert_eq!(
        request(&app, "PUT", &path, Some(changed), Some(1)).await.0,
        StatusCode::OK
    );
    assert_eq!(
        request(&app, "GET", &path, None, None).await.2["meta"]["version"],
        "W/\"2\""
    );
    assert_eq!(
        mock.state.lock().await.users["remote1"]["credentials"]["0"]["secret"],
        "DO NOT READ OR CHANGE"
    );
    mock.state.lock().await.fail_after_write = true;
    assert_eq!(
        request(&app, "DELETE", &path, None, Some(2)).await.0,
        StatusCode::BAD_GATEWAY
    );
    assert_eq!(app.reconcile_pending().await.unwrap(), 1);
    assert_eq!(
        request(&app, "GET", &path, None, None).await.0,
        StatusCode::NOT_FOUND
    );
}

#[tokio::test]
async fn tenant_credentials_cannot_read_or_reconcile_other_instance() {
    let mock1 = spawn_mock().await;
    let mock2 = spawn_mock().await;
    mock2.state.lock().await.admin_byte = b'v';
    let mut cfg = config(&mock1);
    let mut tenant = cfg.tenants[0].clone();
    tenant.id = "tenant2".into();
    tenant.endpoint = mock2.endpoint.clone();
    tenant.scim_token = "t".repeat(48);
    tenant.admin_bearer = admin_key(b'v');
    cfg.tenants.push(tenant);
    let app = App::build(
        cfg,
        sqlx::sqlite::SqlitePoolOptions::new()
            .max_connections(1)
            .connect("sqlite::memory:")
            .await
            .unwrap(),
        None,
    )
    .await
    .unwrap();
    let created = request(&app, "POST", "/scim/v2/Users", Some(user()), None)
        .await
        .2;
    let path = format!("/scim/v2/Users/{}", created["id"].as_str().unwrap());
    let (status, _, _) = raw(
        &app,
        "GET",
        &path,
        String::new(),
        Some(&"t".repeat(48)),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let response = raw(
        &app,
        "GET",
        "/scim/v2/Users",
        String::new(),
        Some(&"t".repeat(48)),
        None,
    )
    .await;
    assert_eq!(response.2["totalResults"], 0);
    let response = raw(
        &app,
        "POST",
        "/scim/v2/_reconcile",
        String::new(),
        Some(&"t".repeat(48)),
        None,
    )
    .await;
    assert_eq!(response.2["attempted"], 0);
    assert!(
        mock2
            .state
            .lock()
            .await
            .calls
            .iter()
            .all(|call| call["methodCalls"][0][0] == "x:Domain/get")
    );
    assert_eq!(
        raw(&app, "GET", &path, String::new(), None, None).await.0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        raw(&app, "GET", &path, String::new(), Some("incorrect"), None)
            .await
            .0,
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn bounded_input_pagination_strict_subset_and_query_binding() {
    let mock = spawn_mock().await;
    let app = app(&mock).await;
    for path in [
        "/scim/v2/Users?count=101",
        "/scim/v2/Users?startIndex=0",
        "/scim/v2/Users?sortBy=userName",
        "/scim/v2/Users?filter=userName%20co%20%22a%22",
    ] {
        assert_eq!(
            request(&app, "GET", path, None, None).await.0,
            StatusCode::BAD_REQUEST
        );
    }
    assert_eq!(
        request(&app, "GET", "/scim/v2/Users?count=0", None, None)
            .await
            .2["itemsPerPage"],
        0
    );
    assert_eq!(
        request(
            &app,
            "GET",
            "/scim/v2/Users?filter=externalId%20eq%20%22%27%20OR%201%3D1--%22",
            None,
            None
        )
        .await
        .2["totalResults"],
        0
    );
    assert_eq!(
        raw(
            &app,
            "POST",
            "/scim/v2/Users",
            "x".repeat(17000),
            Some(&"s".repeat(48)),
            None
        )
        .await
        .0,
        StatusCode::PAYLOAD_TOO_LARGE
    );
    for field in [
        "password",
        "roles",
        "domainId",
        "emails",
        "quotas",
        "account_quotas",
    ] {
        let mut value = user();
        value[field] = json!("forbidden");
        assert_eq!(
            request(&app, "POST", "/scim/v2/Users", Some(value), None)
                .await
                .0,
            StatusCode::BAD_REQUEST
        );
    }
    let mut value = user();
    value["userName"] = json!("ADA@other.test");
    assert_eq!(
        request(&app, "POST", "/scim/v2/Users", Some(value), None)
            .await
            .0,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        request(&app, "GET", "/scim/v2/Groups", None, None).await.0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        request(&app, "GET", "/scim/v2/ServiceProviderConfig", None, None)
            .await
            .2["changePassword"]["supported"],
        false
    );
    assert!(
        mock.state
            .lock()
            .await
            .calls
            .iter()
            .all(|call| call["methodCalls"][0][0] == "x:Domain/get")
    );
}

#[tokio::test]
async fn request_and_lifetime_identity_capacity_limits_are_enforced() {
    let mock = spawn_mock().await;
    let mut cfg = config(&mock);
    cfg.requests_per_minute = 1;
    let app = App::build(
        cfg,
        sqlx::sqlite::SqlitePoolOptions::new()
            .max_connections(1)
            .connect("sqlite::memory:")
            .await
            .unwrap(),
        None,
    )
    .await
    .unwrap();
    assert_eq!(
        request(&app, "GET", "/scim/v2/Users", None, None).await.0,
        StatusCode::OK
    );
    let response = request(&app, "GET", "/scim/v2/Users", None, None).await;
    assert_eq!(response.0, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(response.1[header::RETRY_AFTER], "60");
    let mut cfg = config(&mock);
    cfg.max_users_per_tenant = 1;
    let app = App::build(
        cfg,
        sqlx::sqlite::SqlitePoolOptions::new()
            .max_connections(1)
            .connect("sqlite::memory:")
            .await
            .unwrap(),
        None,
    )
    .await
    .unwrap();
    assert_eq!(
        request(&app, "POST", "/scim/v2/Users", Some(user()), None)
            .await
            .0,
        StatusCode::CREATED
    );
    let mut value = user();
    value["externalId"] = json!("second");
    value["userName"] = json!("second@example.test");
    assert_eq!(
        request(&app, "POST", "/scim/v2/Users", Some(value), None)
            .await
            .0,
        StatusCode::TOO_MANY_REQUESTS
    );
    let identity = store::external(&app.inner.db, "tenant1", "idp-opaque-42")
        .await
        .unwrap()
        .unwrap();
    sqlx::query("UPDATE users SET revision=1000 WHERE id=?")
        .bind(&identity.id)
        .execute(&app.inner.db)
        .await
        .unwrap();
    let path = format!("/scim/v2/Users/{}", identity.id);
    assert_eq!(
        request(&app, "PUT", &path, Some(user()), Some(1000))
            .await
            .0,
        StatusCode::TOO_MANY_REQUESTS
    );
    let mut deactivate = user();
    deactivate["active"] = json!(false);
    assert_eq!(
        request(&app, "PUT", &path, Some(deactivate), Some(1000))
            .await
            .0,
        StatusCode::OK
    );
    assert_eq!(
        request(&app, "DELETE", &path, None, Some(1001)).await.0,
        StatusCode::NO_CONTENT
    );
}

#[tokio::test]
async fn global_ingress_budget_includes_unauthenticated_requests() {
    let mock = spawn_mock().await;
    let mut cfg = config(&mock);
    cfg.global_requests_per_minute = 2;
    let app = App::build(
        cfg,
        sqlx::sqlite::SqlitePoolOptions::new()
            .max_connections(1)
            .connect("sqlite::memory:")
            .await
            .unwrap(),
        None,
    )
    .await
    .unwrap();
    assert_eq!(
        raw(&app, "GET", "/scim/v2/Users", String::new(), None, None)
            .await
            .0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        raw(
            &app,
            "GET",
            "/scim/v2/Users",
            String::new(),
            Some("invalid"),
            None
        )
        .await
        .0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        request(&app, "GET", "/scim/v2/Users", None, None).await.0,
        StatusCode::TOO_MANY_REQUESTS
    );
    assert!(
        mock.state
            .lock()
            .await
            .calls
            .iter()
            .all(|call| call["methodCalls"][0][0] == "x:Domain/get")
    );
}

#[tokio::test]
async fn upstream_errors_and_oversize_are_redacted_and_redirects_are_not_followed() {
    let mock = spawn_mock().await;
    let destination = spawn_mock().await;
    let app = app(&mock).await;
    mock.state.lock().await.redirect = Some(destination.endpoint.clone());
    let response = request(&app, "POST", "/scim/v2/Users", Some(user()), None).await;
    assert_eq!(response.0, StatusCode::BAD_GATEWAY);
    assert!(destination.state.lock().await.calls.is_empty());
    {
        let mut state = mock.state.lock().await;
        state.redirect = None;
        state.oversize = true;
    }
    assert_eq!(
        request(&app, "POST", "/scim/v2/Users", Some(user()), None)
            .await
            .0,
        StatusCode::BAD_GATEWAY
    );
    {
        let mut state = mock.state.lock().await;
        state.oversize = false;
        state.fail_all = true;
    }
    let response = request(&app, "POST", "/scim/v2/Users", Some(user()), None).await;
    assert_eq!(response.0, StatusCode::BAD_GATEWAY);
    assert!(!response.2.to_string().contains("PRIVATE"));
    assert!(!response.2.to_string().contains(&admin_key(b'u')));
}

#[tokio::test]
async fn endpoint_allowlist_and_secret_configuration_fail_closed() {
    let mock = spawn_mock().await;
    let good = config(&mock);
    good.validate().unwrap();
    for endpoint in [
        "http://example.test/jmap",
        "https://169.254.169.254/jmap",
        "http://10.0.0.1/jmap",
        "http://127.0.0.1/jmap?secret=x",
        "http://u:p@127.0.0.1/jmap",
        "http://127.0.0.1/elsewhere",
        "http://[::ffff:127.0.0.1]/jmap",
    ] {
        let mut cfg = good.clone();
        cfg.tenants[0].endpoint = endpoint.into();
        assert!(cfg.validate().is_err(), "{endpoint}");
    }
    let mut cfg = good.clone();
    cfg.tenants[0].admin_bearer = cfg.tenants[0].scim_token.clone();
    assert!(cfg.validate().is_err());
    let mut cfg = good.clone();
    cfg.tenants[0].admin_bearer = "not-a-stalwart-issued-credential".repeat(2);
    assert!(cfg.validate().is_err());
    let mut cfg = good.clone();
    cfg.tenants.push(cfg.tenants[0].clone());
    assert!(cfg.validate().is_err());
    let mut cfg = good.clone();
    cfg.listen = "0.0.0.0:8889".parse().unwrap();
    assert!(cfg.validate().is_err());
    let mut cfg = good.clone();
    cfg.allow_loopback_http = false;
    assert!(cfg.validate().is_err());
    let app = app(&mock).await;
    let mut cfg = good;
    cfg.tenants[0].domain_id = "changed".into();
    assert!(App::build(cfg, app.inner.db.clone(), None).await.is_err());
}

#[tokio::test]
async fn disk_journal_survives_restart_and_only_one_writer_can_open() {
    use std::os::unix::fs::PermissionsExt;
    let mock = spawn_mock().await;
    let root = std::env::temp_dir().join(format!("provisioning-test-{}", Uuid::new_v4()));
    std::fs::create_dir(&root).unwrap();
    std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
    let mut cfg = config(&mock);
    cfg.database = root.join("journal.sqlite3");
    let app = App::open(cfg.clone()).await.unwrap();
    assert!(App::open(cfg.clone()).await.is_err());
    mock.state.lock().await.fail_after_write = true;
    assert_eq!(
        request(&app, "POST", "/scim/v2/Users", Some(user()), None)
            .await
            .0,
        StatusCode::BAD_GATEWAY
    );
    app.inner.db.close().await;
    drop(app);
    let app = App::open(cfg.clone()).await.unwrap();
    assert_eq!(app.reconcile_pending().await.unwrap(), 1);
    let response = request(&app, "GET", "/scim/v2/Users", None, None).await;
    assert_eq!(response.2["totalResults"], 1);
    assert_eq!(mock.state.lock().await.creates, 1);
    assert_eq!(
        std::fs::metadata(&cfg.database)
            .unwrap()
            .permissions()
            .mode()
            & 0o077,
        0
    );
    app.inner.db.close().await;
    drop(app);
    std::fs::remove_dir_all(root).unwrap();
}

#[tokio::test]
async fn simultaneous_identical_creates_share_one_mapping_and_upstream_account() {
    let mock = spawn_mock().await;
    let app = app(&mock).await;
    let (first, second) = tokio::join!(
        request(&app, "POST", "/scim/v2/Users", Some(user()), None),
        request(&app, "POST", "/scim/v2/Users", Some(user()), None)
    );
    assert!(matches!(first.0, StatusCode::OK | StatusCode::CREATED));
    assert!(matches!(second.0, StatusCode::OK | StatusCode::CREATED));
    assert_eq!(first.2["id"], second.2["id"]);
    assert_eq!(mock.state.lock().await.creates, 1);
}

#[tokio::test]
async fn configured_quotas_preserve_unmanaged_keys_and_reconcile_durably() {
    let mock = spawn_mock().await;
    let mut cfg = config(&mock);
    cfg.tenants[0]
        .account_quotas
        .insert("maxDiskQuota".into(), 1_000_000);
    let db = sqlx::sqlite::SqlitePoolOptions::new()
        .max_connections(1)
        .connect("sqlite::memory:")
        .await
        .unwrap();
    let app = App::build(cfg.clone(), db.clone(), None).await.unwrap();
    let created = request(&app, "POST", "/scim/v2/Users", Some(user()), None).await;
    assert_eq!(created.0, StatusCode::CREATED);
    assert_eq!(
        mock.state.lock().await.users["remote1"]["quotas"],
        json!({"maxDiskQuota":1_000_000})
    );
    mock.state.lock().await.users.get_mut("remote1").unwrap()["quotas"]["maxMailboxes"] = json!(19);
    drop(app);
    cfg.tenants[0]
        .account_quotas
        .insert("maxDiskQuota".into(), 2_000_000);
    cfg.tenants[0].account_quotas.insert("maxEmails".into(), 30);
    let app = App::build(cfg.clone(), db.clone(), None).await.unwrap();
    mock.state.lock().await.fail_after_write = true;
    let failed = request(&app, "POST", "/scim/v2/_reconcile", None, None).await;
    assert_eq!(failed.2["policyStaged"], 1);
    assert_eq!(failed.2["completed"], 0);
    let pending = store::external(&db, "tenant1", "idp-opaque-42")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(pending.revision, 2);
    assert_eq!(pending.quota_policy, "{\"maxDiskQuota\":1000000}");
    drop(app);
    let app = App::build(cfg.clone(), db.clone(), None).await.unwrap();
    assert_eq!(app.reconcile_pending().await.unwrap(), 1);
    assert_eq!(app.reconcile_pending().await.unwrap(), 0);
    assert_eq!(
        mock.state.lock().await.users["remote1"]["quotas"],
        json!({"maxDiskQuota":2_000_000,"maxEmails":30,"maxMailboxes":19})
    );
    assert_eq!(mock.state.lock().await.creates, 1);
    let settled = store::external(&db, "tenant1", "idp-opaque-42")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(settled.revision, 2);
    assert_eq!(
        settled.quota_policy,
        "{\"maxDiskQuota\":2000000,\"maxEmails\":30}"
    );
    drop(app);
    // Removing a configured limit does not silently remove an upstream cap.
    cfg.tenants[0].account_quotas.clear();
    let app = App::build(cfg, db.clone(), None).await.unwrap();
    assert_eq!(app.reconcile_pending().await.unwrap(), 1);
    assert_eq!(
        mock.state.lock().await.users["remote1"]["quotas"]["maxDiskQuota"],
        2_000_000
    );
    let settled = store::external(&db, "tenant1", "idp-opaque-42")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(settled.revision, 3);
    assert_eq!(settled.quota_policy, "{}");
    let policy_operations: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM operations WHERE action='quota_policy' AND phase='completed'",
    )
    .fetch_one(&db)
    .await
    .unwrap();
    assert_eq!(policy_operations, 2);
}

#[tokio::test]
async fn fixed_domain_binding_is_verified_at_startup_and_before_every_write() {
    let mock = spawn_mock().await;
    let cfg = config(&mock);
    let db = sqlx::sqlite::SqlitePoolOptions::new()
        .max_connections(1)
        .connect("sqlite::memory:")
        .await
        .unwrap();
    for fault in [0, 1, 2] {
        {
            let mut state = mock.state.lock().await;
            state.domain_name = (fault == 0).then(|| "wrong.test".into());
            state.missing_domain = fault == 1;
            state.denied_domain = fault == 2;
        }
        assert!(App::build(cfg.clone(), db.clone(), None).await.is_err());
    }
    {
        let mut state = mock.state.lock().await;
        state.domain_name = Some("EXAMPLE.TEST".into());
        state.missing_domain = false;
        state.denied_domain = false;
    }
    let app = App::build(cfg, db.clone(), None).await.unwrap();
    mock.state.lock().await.domain_name = Some("renamed.test".into());
    assert_eq!(
        request(&app, "POST", "/scim/v2/Users", Some(user()), None)
            .await
            .0,
        StatusCode::BAD_GATEWAY
    );
    assert_eq!(mock.state.lock().await.creates, 0);
    mock.state.lock().await.domain_name = None;
    assert_eq!(app.reconcile_pending().await.unwrap(), 1);
    let record = store::external(&db, "tenant1", "idp-opaque-42")
        .await
        .unwrap()
        .unwrap();
    let path = format!("/scim/v2/Users/{}", record.id);
    mock.state.lock().await.denied_domain = true;
    assert_eq!(
        request(&app, "DELETE", &path, None, Some(1)).await.0,
        StatusCode::BAD_GATEWAY
    );
    assert_eq!(
        mock.state.lock().await.users["remote1"]["permissions"]["@type"],
        "Inherit"
    );
    mock.state.lock().await.denied_domain = false;
    assert_eq!(app.reconcile_pending().await.unwrap(), 1);
    assert_eq!(
        mock.state.lock().await.users["remote1"]["permissions"]["disabledPermissions"]["authenticate"],
        true
    );
    let state = mock.state.lock().await;
    for (index, call) in state.calls.iter().enumerate() {
        if call["methodCalls"][0][0] == "x:Account/set" {
            assert!(index > 0);
            assert_eq!(state.calls[index - 1]["methodCalls"][0][0], "x:Domain/get");
        }
    }
}

#[tokio::test]
async fn quota_configuration_is_bounded_and_policy_batches_are_limited() {
    let mock = spawn_mock().await;
    let good = config(&mock);
    for (key, value) in [
        ("maxDiskQuota", 0),
        ("maxDiskQuota", (1 << 50) + 1),
        ("maxEmails", 1_000_000_001),
        ("maxAccounts", 1),
        ("maxEmails/other", 1),
    ] {
        let mut cfg = good.clone();
        cfg.tenants[0].account_quotas.insert(key.into(), value);
        assert!(cfg.validate().is_err());
    }
    let app = app(&mock).await;
    for n in 0..7 {
        let mut value = user();
        value["externalId"] = json!(format!("external-{n}"));
        value["userName"] = json!(format!("user{n}@example.test"));
        assert_eq!(
            request(&app, "POST", "/scim/v2/Users", Some(value), None)
                .await
                .0,
            StatusCode::CREATED
        );
    }
    let db = app.inner.db.clone();
    drop(app);
    let mut cfg = good;
    cfg.tenants[0].account_quotas.insert("maxEmails".into(), 5);
    let app = App::build(cfg, db.clone(), None).await.unwrap();
    let first = request(&app, "POST", "/scim/v2/_reconcile", None, None).await;
    assert_eq!(first.2["attempted"], 5);
    assert_eq!(first.2["policyStaged"], 5);
    assert_eq!(app.reconcile_pending().await.unwrap(), 2);
    assert_eq!(app.reconcile_pending().await.unwrap(), 0);
}

#[tokio::test]
async fn schema_one_journal_upgrades_without_changing_identity_records() {
    let db = sqlx::sqlite::SqlitePoolOptions::new()
        .max_connections(1)
        .connect("sqlite::memory:")
        .await
        .unwrap();
    store::initialize(&db).await.unwrap();
    sqlx::raw_sql("DROP INDEX users_tenant_quota_phase; ALTER TABLE users DROP COLUMN quota_policy; PRAGMA user_version=1;").execute(&db).await.unwrap();
    sqlx::query("INSERT INTO bindings VALUES('tenant1','http://127.0.0.1/jmap','admin1','domain1','example.test')").execute(&db).await.unwrap();
    sqlx::query("INSERT INTO users(tenant,id,external_id,user_name,desired,remote_id,phase,revision) VALUES('tenant1','stable-id','idp-opaque-42','ada@example.test',?,'remote1','ready',7)")
        .bind(serde_json::to_string(&user()).unwrap()).execute(&db).await.unwrap();
    store::initialize(&db).await.unwrap();
    let migrated = store::find(&db, "tenant1", "stable-id").await.unwrap();
    assert_eq!(migrated.quota_policy, "{}");
    assert_eq!(migrated.remote_id.as_deref(), Some("remote1"));
    assert_eq!(migrated.phase, "ready");
    assert_eq!(migrated.revision, 7);
    assert_eq!(migrated.desired.external_id, "idp-opaque-42");
    let version: i64 = sqlx::query_scalar("PRAGMA user_version")
        .fetch_one(&db)
        .await
        .unwrap();
    assert_eq!(version, 2);
    let columns: Vec<String> = sqlx::query("PRAGMA table_info(users)")
        .fetch_all(&db)
        .await
        .unwrap()
        .into_iter()
        .map(|row| row.get("name"))
        .collect();
    assert_eq!(
        columns
            .iter()
            .filter(|column| column.as_str() == "quota_policy")
            .count(),
        1
    );
    store::initialize(&db).await.unwrap();
}
