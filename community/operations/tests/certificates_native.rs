// SPDX-License-Identifier: AGPL-3.0-only
//! Invoked only by tests/native_certificates.py against its disposable loopback server.
use serde::Deserialize;
use stalwart_community_operations::{
    NativeApi, OperationError, Status,
    certificates::{self, CertificatePolicy},
    client::{NativeClient, NativePolicy},
    fsutil,
};
use std::{
    net::{IpAddr, Ipv4Addr},
    path::PathBuf,
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Fixture {
    native: NativePolicy,
    certificate_id: String,
    automatic_domain_id: String,
    manual_domain_id: String,
}

#[tokio::test]
#[ignore = "requires the owned disposable native Community fixture runner"]
async fn actual_native_certificate_inventory_and_task_scheduling() {
    let path = PathBuf::from(
        std::env::var_os("STALWART_CERTIFICATE_TEST_FILE").expect("fixture file required"),
    );
    assert!(
        path.parent()
            .and_then(|p| p.file_name())
            .and_then(|v| v.to_str())
            .is_some_and(|v| v.starts_with("stalwart-native-acceptance-"))
    );
    let fixture: Fixture =
        serde_json::from_slice(&fsutil::private_file(&path, 16_384).unwrap()).unwrap();
    assert_eq!(
        fixture.native.allowed_ips,
        vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]
    );
    assert!(fixture.native.allow_loopback_http);
    assert!(fixture.native.origin.starts_with("http://127.0.0.1:"));
    let read = NativeClient::new(&fixture.native, false).unwrap();
    let policy = CertificatePolicy {
        expected_certificate_ids: vec![fixture.certificate_id.clone()],
        renewal_domain_ids: vec![
            fixture.automatic_domain_id.clone(),
            fixture.manual_domain_id.clone(),
        ],
        ..Default::default()
    };
    let now = stalwart_community_operations::now().unwrap();
    let inventory = certificates::inventory(&read, &policy, now).await.unwrap();
    let certificate = inventory
        .certificates
        .iter()
        .find(|v| v.id == fixture.certificate_id)
        .unwrap();
    assert!(certificate.not_valid_before <= now && certificate.not_valid_after > now + 60 * 86_400);
    assert_eq!(
        certificate.subject_alternative_names,
        vec!["synthetic.invalid"]
    );
    assert!(
        inventory
            .observations
            .iter()
            .any(|o| o.id == format!("cert.{}", fixture.certificate_id) && o.status == Status::Ok)
    );
    let alert = serde_json::to_string(&inventory.observations).unwrap();
    assert!(!alert.contains("synthetic.invalid") && !alert.contains("BEGIN"));
    assert!(matches!(
        read.call("x:Task/set", serde_json::json!({})).await,
        Err(OperationError::Invalid)
    ));
    // This credential has only certificate query/get: the server must deny its domain preflight.
    assert!(
        certificates::request_renewal(&read, &policy, &fixture.automatic_domain_id, now)
            .await
            .is_err()
    );
    let renew = NativeClient::new(&fixture.native, true).unwrap();
    assert!(matches!(
        certificates::request_renewal(&renew, &policy, &fixture.manual_domain_id, now).await,
        Err(OperationError::Conflict)
    ));
    let denied = CertificatePolicy::default();
    assert!(matches!(
        certificates::request_renewal(&renew, &denied, &fixture.automatic_domain_id, now).await,
        Err(OperationError::Invalid)
    ));
    let receipt = certificates::request_renewal(&renew, &policy, &fixture.automatic_domain_id, now)
        .await
        .unwrap();
    assert_eq!(receipt.domain_id, fixture.automatic_domain_id);
    assert!(!receipt.task_id.is_empty());
    // Renewal client cannot inventory or request any certificate/private-key properties.
    assert!(matches!(
        renew.call("x:Certificate/get", serde_json::json!({})).await,
        Err(OperationError::Invalid)
    ));
}
