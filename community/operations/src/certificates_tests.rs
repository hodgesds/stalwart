use super::*;
use std::{collections::VecDeque, sync::Mutex};

struct Fake {
    responses: Mutex<VecDeque<(&'static str, Result<Value, OperationError>)>>,
    calls: Mutex<Vec<(&'static str, Value)>>,
}
impl Fake {
    fn new(responses: Vec<(&'static str, Result<Value, OperationError>)>) -> Self {
        Self {
            responses: Mutex::new(responses.into()),
            calls: Mutex::new(Vec::new()),
        }
    }
}
impl NativeApi for Fake {
    async fn call(&self, method: &str, args: Value) -> Result<Value, OperationError> {
        let (expected, response) = self
            .responses
            .lock()
            .unwrap()
            .pop_front()
            .expect("unexpected native call");
        assert_eq!(expected, method);
        self.calls.lock().unwrap().push((expected, args));
        response
    }
}
const NOW: i64 = 1_800_000_000;
fn date(at: i64) -> String {
    OffsetDateTime::from_unix_timestamp(at)
        .unwrap()
        .format(&Rfc3339)
        .unwrap()
}
fn cert(id: &str, before: i64, after: i64) -> Value {
    json!({"id":id,"subjectAlternativeNames":{"synthetic.invalid":true},
        "notValidBefore":date(before),"notValidAfter":date(after),"issuer":"Synthetic issuer"})
}
fn query(ids: Vec<String>, position: usize, total: usize) -> Value {
    json!({"position":position,"total":total,"ids":ids})
}
fn automatic() -> Value {
    json!({"list":[{"id":"domain","certificateManagement":{
        "@type":"Automatic","acmeProviderId":"provider","subjectAlternativeNames":{"synthetic.invalid":true}
    }}],"notFound":[]})
}
fn policy() -> CertificatePolicy {
    CertificatePolicy {
        expected_certificate_ids: vec!["certone".into()],
        renewal_domain_ids: vec!["domain".into()],
        ..Default::default()
    }
}

#[tokio::test]
async fn metadata_projection_and_expiry_are_bounded_and_redacted() {
    let fake = Fake::new(vec![
        (
            "x:Certificate/query",
            Ok(query(vec!["certone".into()], 0, 1)),
        ),
        (
            "x:Certificate/get",
            Ok(json!({"list":[cert("certone",NOW-DAY,NOW+5*DAY)],"notFound":[]})),
        ),
    ]);
    let result = inventory(&fake, &policy(), NOW).await.unwrap();
    assert_eq!(result.certificates.len(), 1);
    let observation = result
        .observations
        .iter()
        .find(|v| v.id == "cert.certone")
        .unwrap();
    assert!(matches!(&observation.status, Status::Critical));
    assert_eq!(observation.value, Some(5 * DAY));
    assert_eq!(observation.threshold, Some(7 * DAY));
    let alerts = serde_json::to_string(&result.observations).unwrap();
    assert!(!alerts.contains("synthetic.invalid"));
    assert!(!alerts.contains("Synthetic issuer"));
    let calls = fake.calls.lock().unwrap();
    assert_eq!(calls[1].1["properties"], json!(PROPERTIES));
    assert!(
        !serde_json::to_string(&calls[..])
            .unwrap()
            .contains("privateKey")
    );
}

#[test]
fn expiry_boundaries_include_expired_future_and_warning() {
    let p = policy();
    for (before, after, status, code) in [
        (NOW - DAY, NOW, Status::Critical, "certificate_expired"),
        (
            NOW + DAY,
            NOW + 100 * DAY,
            Status::Critical,
            "certificate_not_yet_valid",
        ),
        (
            NOW - DAY,
            NOW + 7 * DAY,
            Status::Critical,
            "certificate_expiring",
        ),
        (
            NOW - DAY,
            NOW + 30 * DAY,
            Status::Warning,
            "certificate_expiring",
        ),
        (NOW - DAY, NOW + 31 * DAY, Status::Ok, "certificate_valid"),
    ] {
        let summary = parse_summary(&cert("certone", before, after)).unwrap();
        let value = certificate_observation(&summary, &p, NOW).unwrap();
        assert_eq!(
            serde_json::to_value(value.status).unwrap(),
            serde_json::to_value(status).unwrap()
        );
        assert_eq!(value.code, code);
    }
    assert!(parse_summary(&cert("certone", NOW, NOW)).is_err());
    let mut secret = cert("certone", NOW - DAY, NOW + DAY);
    secret["privateKey"] = json!({"secret":"DO-NOT-DISPLAY"});
    assert!(parse_summary(&secret).is_err());
}

#[tokio::test]
async fn missing_expected_and_empty_inventory_never_report_healthy() {
    let fake = Fake::new(vec![("x:Certificate/query", Ok(query(vec![], 0, 0)))]);
    let result = inventory(&fake, &policy(), NOW).await.unwrap();
    assert!(result.observations.iter().any(|v| v.id == "cert.certone"
        && v.code == "certificate_missing"
        && matches!(&v.status, Status::Critical)));
    assert!(
        result
            .observations
            .iter()
            .any(|v| v.id == "certificates" && matches!(&v.status, Status::Unknown))
    );
}

#[tokio::test]
async fn newly_discovered_certificates_do_not_create_unconfigured_alert_ids() {
    let fake = Fake::new(vec![
        (
            "x:Certificate/query",
            Ok(query(vec!["newcert".into()], 0, 1)),
        ),
        (
            "x:Certificate/get",
            Ok(json!({"list":[cert("newcert",NOW-DAY,NOW+DAY)],"notFound":[]})),
        ),
    ]);
    let result = inventory(&fake, &CertificatePolicy::default(), NOW)
        .await
        .unwrap();
    assert_eq!(result.certificates.len(), 1);
    assert_eq!(result.observations.len(), 1);
    assert_eq!(
        result.observations[0].code,
        "certificate_monitoring_unconfigured"
    );
}

#[tokio::test]
async fn pagination_is_complete_and_detects_changed_or_missing_snapshots() {
    let ids: Vec<_> = (0..51)
        .map(|i| {
            format!(
                "cert{}",
                [
                    "a", "b", "c", "d", "e", "f", "g", "h", "i", "j", "k", "l", "m", "n", "o", "p",
                    "q", "r", "s", "t", "u", "v", "w", "x", "y", "z"
                ][i % 26]
            )
            .replace("cert", if i < 26 { "first" } else { "last" })
        })
        .collect();
    let fake = Fake::new(vec![
        ("x:Certificate/query", Ok(query(ids[..50].to_vec(), 0, 51))),
        ("x:Certificate/query", Ok(query(ids[50..].to_vec(), 50, 51))),
        (
            "x:Certificate/get",
            Ok(
                json!({"list":ids[..50].iter().map(|id|cert(id,NOW-DAY,NOW+100*DAY)).collect::<Vec<_>>(),"notFound":[]}),
            ),
        ),
        (
            "x:Certificate/get",
            Ok(json!({"list":[cert(&ids[50],NOW-DAY,NOW+100*DAY)],"notFound":[]})),
        ),
    ]);
    assert_eq!(
        inventory(&fake, &CertificatePolicy::default(), NOW)
            .await
            .unwrap()
            .certificates
            .len(),
        51
    );
    let changed = Fake::new(vec![
        ("x:Certificate/query", Ok(query(ids[..50].to_vec(), 0, 51))),
        ("x:Certificate/query", Ok(query(vec![], 50, 50))),
    ]);
    assert!(matches!(
        inventory(&changed, &policy(), NOW).await,
        Err(OperationError::Conflict)
    ));
    let missing = Fake::new(vec![
        (
            "x:Certificate/query",
            Ok(query(vec!["certone".into()], 0, 1)),
        ),
        (
            "x:Certificate/get",
            Ok(json!({"list":[],"notFound":["certone"]})),
        ),
    ]);
    assert!(matches!(
        inventory(&missing, &policy(), NOW).await,
        Err(OperationError::Conflict)
    ));
    let duplicate = Fake::new(vec![(
        "x:Certificate/query",
        Ok(query(vec!["certone".into(), "certone".into()], 0, 2)),
    )]);
    assert!(matches!(
        inventory(&duplicate, &policy(), NOW).await,
        Err(OperationError::Conflict)
    ));
    let capacity = Fake::new(vec![("x:Certificate/query", Ok(query(vec![], 0, 501)))]);
    assert!(matches!(
        inventory(&capacity, &policy(), NOW).await,
        Err(OperationError::Capacity)
    ));
}

#[tokio::test]
async fn renewal_requires_opt_in_and_existing_automatic_domain() {
    let none = Fake::new(vec![]);
    assert!(matches!(
        request_renewal(&none, &CertificatePolicy::default(), "domain", NOW).await,
        Err(OperationError::Invalid)
    ));
    assert!(none.calls.lock().unwrap().is_empty());
    let manual = Fake::new(vec![(
        "x:Domain/get",
        Ok(
            json!({"list":[{"id":"domain","certificateManagement":{"@type":"Manual"}}],"notFound":[]}),
        ),
    )]);
    assert!(matches!(
        request_renewal(&manual, &policy(), "domain", NOW).await,
        Err(OperationError::Conflict)
    ));
    assert_eq!(manual.calls.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn renewal_schedules_native_task_without_claiming_issuance() {
    let fake = Fake::new(vec![
        ("x:Domain/get", Ok(automatic())),
        (
            "x:Task/set",
            Ok(json!({"created":{"renewal":{"id":"task"}}})),
        ),
    ]);
    let receipt = request_renewal(&fake, &policy(), "domain", NOW)
        .await
        .unwrap();
    assert_eq!(receipt.task_id, "task");
    assert_eq!(
        fake.calls.lock().unwrap()[1].1,
        json!({"create":{"renewal":{
            "@type":"AcmeRenewal","domainId":"domain",
            "status":{"@type":"Pending","due":date(NOW)}
        }}})
    );
}

#[tokio::test]
async fn ambiguous_renewal_and_native_denial_are_not_retried() {
    for response in [
        Err(OperationError::Unavailable),
        Ok(json!({"notCreated":{"renewal":{
        "type":"forbidden","description":"DO-NOT-DISPLAY"}}})),
    ] {
        let fake = Fake::new(vec![
            ("x:Domain/get", Ok(automatic())),
            ("x:Task/set", response),
        ]);
        assert!(
            request_renewal(&fake, &policy(), "domain", NOW)
                .await
                .is_err()
        );
        assert_eq!(fake.calls.lock().unwrap().len(), 2);
        assert!(fake.responses.lock().unwrap().is_empty());
    }
}

#[test]
fn policy_rejects_unknown_fields_duplicate_ids_and_unbounded_values() {
    assert!(serde_json::from_value::<CertificatePolicy>(json!({"auto_renew":true})).is_err());
    let mut p = policy();
    p.max_certificates = 501;
    assert!(p.validate().is_err());
    let mut p = policy();
    p.expected_certificate_ids.push("certone".into());
    assert!(p.validate().is_err());
    let mut p = policy();
    p.renewal_domain_ids = vec!["../bad".into()];
    assert!(p.validate().is_err());
    let mut p = policy();
    p.critical_days = 31;
    assert!(p.validate().is_err());
}
