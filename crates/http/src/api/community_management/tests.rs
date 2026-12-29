// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use std::os::unix::fs::PermissionsExt;

struct Files(PathBuf);
impl Files {
    fn new() -> Self {
        static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let path = std::env::temp_dir().join(format!(
            "community-management-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        std::fs::create_dir(&path).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
        Self(path)
    }
    fn file(&self, name: &str, value: &Value) -> PathBuf {
        let path = self.0.join(name);
        utils::private_fs::atomic(&path, &serde_json::to_vec(value).unwrap(), false).unwrap();
        path
    }
    fn config(&self) -> Config {
        serde_json::from_value(json!({"version":1,"instance":"test-instance","origin":"https://mail.example.test","grants":[{"account_id":7,"read":["history","recovery","backups","branding"],"write":["history","backups","branding"]}],"journal_directory":self.0,"documents":[],"actions":[]})).unwrap()
    }
}
impl Drop for Files {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
fn body(response: &HttpResponse) -> Value {
    match response.body() {
        http_proto::HttpResponseBody::Text(s) => serde_json::from_str(s).unwrap(),
        _ => panic!("expected JSON text"),
    }
}
#[test]
fn management_grants_require_native_permission_and_exact_operator() {
    let files = Files::new();
    let policy = Policy::new(files.config()).unwrap();
    assert!(
        policy
            .grant(&AccessToken::from_permissions(
                7,
                [Permission::SysAccountGet]
            ))
            .is_some()
    );
    assert!(
        policy
            .grant(&AccessToken::from_permissions(
                8,
                [Permission::SysAccountGet]
            ))
            .is_none()
    );
    assert!(
        policy
            .grant(&AccessToken::from_permissions(
                7,
                [Permission::Authenticate]
            ))
            .is_none()
    );
    let capabilities = capabilities(
        &policy,
        policy
            .grant(&AccessToken::from_permissions(
                7,
                [Permission::SysAccountGet],
            ))
            .unwrap(),
    );
    assert_eq!(capabilities["features"][1]["write"], false);
    assert_eq!(capabilities["shared_instance_tenants"], false);
    assert_eq!(capabilities["jmap_account_id"], "h");
    let output = capabilities.to_string();
    assert!(
        !output.contains("journal_directory")
            && !output.contains("/tmp/")
            && !output.contains("token")
    );
}
#[test]
fn management_config_rejects_widening_unsafe_origins_and_units() {
    let files = Files::new();
    for origin in [
        "http://mail.example.test",
        "https://mail.example.test/",
        "https://user:pass@mail.example.test",
        "https://mail.example.test/path",
        "https://mail.example.test?x=y",
    ] {
        let mut config = files.config();
        config.origin = origin.into();
        assert!(Policy::new(config).is_err(), "{origin}");
    }
    let mut config = files.config();
    config.grants[0].write.push(Feature::Certificates);
    assert!(Policy::new(config).is_err());
    let mut config = files.config();
    config.grants.push(config.grants[0].clone());
    assert!(Policy::new(config).is_err());
    let mut config = files.config();
    config.grants[0].account_id = u32::MAX;
    assert!(Policy::new(config).is_err());
    for unit in [
        "--system.service",
        "../../root.service",
        "foo.timer",
        "foo.service;id",
        "foo service",
        "foo\\x20.service",
        "/tmp/a.service",
    ] {
        assert!(!jobs::unit_valid(unit), "{unit}");
    }
    assert!(jobs::unit_valid("stalwart-backup@business-a.service"));
}
#[test]
fn management_csrf_requires_pinned_origin_json_and_custom_header() {
    let mut headers = hyper::HeaderMap::new();
    headers.insert(header::HOST, "mail.example.test".parse().unwrap());
    assert!(origin_allowed(&headers, "https://mail.example.test", false));
    assert!(!origin_allowed(&headers, "https://mail.example.test", true));
    headers.insert(header::ORIGIN, "https://mail.example.test".parse().unwrap());
    headers.insert(header::CONTENT_TYPE, "application/json".parse().unwrap());
    headers.insert("x-community-action", "confirm".parse().unwrap());
    assert!(origin_allowed(&headers, "https://mail.example.test", true));
    headers.insert("sec-fetch-site", "same-site".parse().unwrap());
    assert!(!origin_allowed(&headers, "https://mail.example.test", true));
    headers.remove("sec-fetch-site");
    headers.insert(
        header::ORIGIN,
        "https://mail.example.test.evil.invalid".parse().unwrap(),
    );
    assert!(!origin_allowed(&headers, "https://mail.example.test", true));
    headers.insert(header::ORIGIN, "null".parse().unwrap());
    assert!(!origin_allowed(&headers, "https://mail.example.test", true));
    headers.insert(header::ORIGIN, "https://mail.example.test".parse().unwrap());
    headers.append(header::ORIGIN, "https://mail.example.test".parse().unwrap());
    assert!(!origin_allowed(
        &headers,
        "https://mail.example.test",
        false
    ));
}
#[test]
fn management_bearer_is_explicit_and_security_headers_cover_failures() {
    let mut headers = hyper::HeaderMap::new();
    headers.insert(header::AUTHORIZATION, "Basic dGVzdDpwYXNz".parse().unwrap());
    assert!(!bearer(&headers));
    headers.insert(
        header::AUTHORIZATION,
        "Bearer a-native-token".parse().unwrap(),
    );
    assert!(bearer(&headers));
    headers.append(header::AUTHORIZATION, "Bearer another".parse().unwrap());
    assert!(!bearer(&headers));
    let response = failure(StatusCode::FORBIDDEN, "permission_denied");
    let headers = response.headers().unwrap();
    assert!(
        headers[header::CACHE_CONTROL]
            .to_str()
            .unwrap()
            .contains("no-store")
    );
    assert_eq!(headers[header::REFERRER_POLICY], "no-referrer");
    assert_eq!(headers[header::X_FRAME_OPTIONS], "DENY");
    assert_eq!(headers[header::CONTENT_SECURITY_POLICY], CSP);
}
#[test]
fn management_document_read_redacts_secrets_and_arbitrary_json() {
    let files = Files::new();
    let path=files.file("history.json",&json!({"retention_days":30,"max_rows":100000,"max_database_mib":64,"hmac_key_hex":"synthetic-secret-must-not-leak","sources":[{"read_token":"synthetic-read-secret"}],"private_path":"/etc/secret"}));
    let mut config = files.config();
    config.documents.push(Document {
        feature: Feature::History,
        path,
        writable: true,
    });
    let policy = Policy::new(config).unwrap();
    let response = documents::read(&policy, Feature::History);
    assert_eq!(response.status(), StatusCode::OK);
    let data = body(&response);
    assert_eq!(data["fields"].as_array().unwrap().len(), 3);
    let output = data.to_string();
    for value in [
        "synthetic-secret",
        "synthetic-read",
        "hmac_key",
        "sources",
        "private_path",
        "/etc/secret",
    ] {
        assert!(!output.contains(value), "{value}");
    }
}
#[test]
fn management_save_is_revision_checked_atomic_and_preserves_secrets() {
    let files = Files::new();
    let path=files.file("branding.json",&json!({"title":"Original","accent":"#176b63","grants":[{"admin":true}],"credential":"synthetic-private"}));
    let mut config = files.config();
    config.documents.push(Document {
        feature: Feature::Branding,
        path: path.clone(),
        writable: true,
    });
    let policy = Policy::new(config).unwrap();
    let revision = body(&documents::read(&policy, Feature::Branding))["revision"]
        .as_str()
        .unwrap()
        .to_owned();
    let request=json!({"revision":revision,"request_id":"1".repeat(32),"confirmation":"SAVE","changes":{"/title":"Updated","/accent":"#205b45"}}).to_string();
    let response = documents::save(&policy, Feature::Branding, request.as_bytes(), 7);
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(body(&response)["restart_required"], true);
    let saved: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    assert_eq!(saved["title"], "Updated");
    assert_eq!(saved["credential"], "synthetic-private");
    assert_eq!(saved["grants"][0]["admin"], true);
    assert_eq!(
        documents::save(&policy, Feature::Branding, request.as_bytes(), 7).status(),
        StatusCode::OK
    );
    assert_eq!(
        documents::save(&policy, Feature::Branding, request.as_bytes(), 8).status(),
        StatusCode::CONFLICT
    );
    let stale=json!({"revision":revision,"request_id":"2".repeat(32),"confirmation":"SAVE","changes":{"/title":"Stale"}}).to_string();
    assert_eq!(
        documents::save(&policy, Feature::Branding, stale.as_bytes(), 7).status(),
        StatusCode::CONFLICT
    );
    assert_eq!(
        std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o600
    );
}
#[test]
fn management_save_rejects_permissions_paths_injection_duplicate_keys_and_read_only() {
    let files = Files::new();
    let path = files.file(
        "branding.json",
        &json!({"title":"Original","accent":"#176b63","read_token_file":"/private/token"}),
    );
    let mut config = files.config();
    config.documents.push(Document {
        feature: Feature::Branding,
        path: path.clone(),
        writable: true,
    });
    let mut policy = Policy::new(config).unwrap();
    let rev = body(&documents::read(&policy, Feature::Branding))["revision"]
        .as_str()
        .unwrap()
        .to_owned();
    for changes in [
        json!({"/grants":[{"admin":true}]}),
        json!({"/read_token_file":"/etc/passwd"}),
        json!({"/accent":"#fff;url(x)"}),
        json!({"/title":"bad\nvalue"}),
        json!({}),
    ] {
        let request=json!({"revision":rev,"request_id":"3".repeat(32),"confirmation":"SAVE","changes":changes}).to_string();
        assert_eq!(
            documents::save(&policy, Feature::Branding, request.as_bytes(), 7).status(),
            StatusCode::BAD_REQUEST
        );
    }
    let duplicate = format!(
        "{{\"revision\":\"{rev}\",\"request_id\":\"{}\",\"confirmation\":\"SAVE\",\"changes\":{{\"/title\":\"A\",\"/title\":\"B\"}}}}",
        "4".repeat(32)
    );
    assert_eq!(
        documents::save(&policy, Feature::Branding, duplicate.as_bytes(), 7).status(),
        StatusCode::BAD_REQUEST
    );
    policy.config.documents[0].writable = false;
    assert_eq!(
        documents::save(&policy, Feature::Branding, duplicate.as_bytes(), 7).status(),
        StatusCode::FORBIDDEN
    );
}
#[test]
fn management_recovery_retention_and_certificate_constraints_are_enforced() {
    let files = Files::new();
    let path = files.file(
        "recovery.json",
        &json!({"maxRecords":100,"maxBytes":1000000,"maxMessageBytes":1000}),
    );
    let mut config = files.config();
    config.documents.push(Document {
        feature: Feature::Recovery,
        path,
        writable: true,
    });
    let policy = Policy::new(config).unwrap();
    let rev = body(&documents::read(&policy, Feature::Recovery))["revision"]
        .as_str()
        .unwrap()
        .to_owned();
    for changes in [
        json!({"/maxRecords":1001}),
        json!({"/maxBytes":1}),
        json!({"/maxMessageBytes":-1}),
    ] {
        let request=json!({"revision":rev,"request_id":"5".repeat(32),"confirmation":"SAVE","changes":changes}).to_string();
        assert_eq!(
            documents::save(&policy, Feature::Recovery, request.as_bytes(), 7).status(),
            StatusCode::BAD_REQUEST
        );
    }
}
#[test]
fn management_component_bounds_and_cross_field_constraints_match_policies() {
    for (feature, document, changes) in [
        (
            Feature::Recovery,
            json!({"retentionSeconds":600,"maxRecords":100,"maxBytes":1048576,"maxMessageBytes":1000}),
            json!({"/retentionSeconds":2592001}),
        ),
        (
            Feature::Feedback,
            json!({"max_mappings":1000}),
            json!({"/max_mappings":15}),
        ),
        (
            Feature::Provisioning,
            json!({"requests_per_minute":100}),
            json!({"/requests_per_minute":1001}),
        ),
        (
            Feature::Backups,
            json!({"backup":{"max_bytes":1048576}}),
            json!({"/backup/max_bytes":1023}),
        ),
        (
            Feature::Certificates,
            json!({"certificates":{"warning_days":30,"critical_days":7}}),
            json!({"/certificates/critical_days":31}),
        ),
        (
            Feature::Directories,
            json!({"ldap_replicas":[{"connection_timeout_ms":100,"total_timeout_ms":500}]}),
            json!({"/ldap_replicas/0/connection_timeout_ms":600}),
        ),
    ] {
        let files = Files::new();
        let path = files.file("component.json", &document);
        let mut config = files.config();
        config.documents.push(Document {
            feature,
            path,
            writable: true,
        });
        let policy = Policy::new(config).unwrap();
        let revision = body(&documents::read(&policy, feature))["revision"].clone();
        let request = json!({"revision":revision,"request_id":"5".repeat(32),"confirmation":"SAVE","changes":changes}).to_string();
        assert_eq!(
            documents::save(&policy, feature, request.as_bytes(), 7).status(),
            StatusCode::BAD_REQUEST
        );
    }
}
#[test]
fn management_journal_scopes_receipts_and_fences_uncertain_requests() {
    let files = Files::new();
    let policy = Policy::new(files.config()).unwrap();
    let id = "6".repeat(32);
    jobs::reserve(&files.0, &id, 7, "backup", "fingerprint", Feature::Backups).unwrap();
    assert_eq!(
        jobs::replay(&files.0, &id, 7, "backup", "fingerprint")
            .unwrap()
            .status(),
        StatusCode::CONFLICT
    );
    assert!(jobs::reserve(&files.0, &id, 7, "backup", "fingerprint", Feature::Backups).is_err());
    assert!(
        jobs::reserve(
            &files.0,
            &"7".repeat(32),
            8,
            "backup",
            "different",
            Feature::Backups
        )
        .is_err()
    );
    jobs::finish(&files.0, &id, &json!({"accepted":true,"completed":false})).unwrap();
    assert_eq!(
        jobs::replay(&files.0, &id, 7, "backup", "fingerprint")
            .unwrap()
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        jobs::replay(&files.0, &id, 8, "backup", "fingerprint")
            .unwrap()
            .status(),
        StatusCode::CONFLICT
    );
    assert_eq!(
        body(&jobs::list(&policy, &policy.config.grants[0]))["jobs"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    let mut foreign = policy.config.grants[0].clone();
    foreign.account_id = 8;
    assert!(
        body(&jobs::list(&policy, &foreign))["jobs"]
            .as_array()
            .unwrap()
            .is_empty()
    );
}
#[test]
fn management_private_policy_rejects_public_files_and_symlinks() {
    let files = Files::new();
    let path = files.file("private.json", &json!({"title":"Private"}));
    let mut config = files.config();
    config.documents.push(Document {
        feature: Feature::Branding,
        path: path.clone(),
        writable: true,
    });
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert!(Policy::new(config).is_err());
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    let link = files.0.join("link");
    std::os::unix::fs::symlink(&path, &link).unwrap();
    let mut config = files.config();
    config.documents.push(Document {
        feature: Feature::Branding,
        path: link,
        writable: true,
    });
    assert!(Policy::new(config).is_err());
}
