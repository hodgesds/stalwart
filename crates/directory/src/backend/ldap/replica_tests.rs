// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use crate::IntoError;
use registry::schema::prelude::Id;
use serde_json::{Value, json};
use std::{
    fs,
    io::{BufRead, BufReader},
    net::TcpListener,
    num::NonZeroUsize,
    path::PathBuf,
    process::{Child, Command, Stdio},
    sync::atomic::{AtomicU64, Ordering},
};
static NEXT_PEER: AtomicU64 = AtomicU64::new(0);
struct Peer {
    child: Child,
    root: PathBuf,
    name: String,
    endpoint: String,
    certificate: String,
}
impl Peer {
    fn start(name: &str, mode: &str) -> Self {
        let root = std::env::temp_dir().join(format!(
            "stalwart-native-ldap-{}-{}",
            std::process::id(),
            NEXT_PEER.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&root).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        }
        fs::write(root.join(format!("{name}.mode")), mode).unwrap();
        let mut child = Command::new("python3")
            .arg(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/native_ldap_peer.py"))
            .arg(&root)
            .arg(name)
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("Python 3 and OpenSSL are required for native LDAP functional tests");
        let mut line = String::new();
        BufReader::new(child.stdout.take().unwrap())
            .read_line(&mut line)
            .unwrap();
        let info: Value = serde_json::from_str(&line).expect("synthetic TLS LDAP peer must start");
        Self {
            child,
            root,
            name: name.into(),
            endpoint: info["endpoint"].as_str().unwrap().into(),
            certificate: info["certificate"].as_str().unwrap().into(),
        }
    }
    fn stats(&self, field: &str) -> u64 {
        let value: Value = serde_json::from_slice(
            &fs::read(self.root.join(format!("{}.stats", self.name))).unwrap(),
        )
        .unwrap();
        value[field].as_u64().unwrap()
    }
    fn mode(&self, mode: &str) {
        fs::write(self.root.join(format!("{}.mode", self.name)), mode).unwrap();
    }
}
impl Drop for Peer {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = fs::remove_dir_all(&self.root);
    }
}
fn template(peers: &[&Peer]) -> structs::LdapDirectory {
    serde_json::from_value(json!({"url":peers[0].endpoint,"baseDn":"dc=example,dc=test","bindDn":"cn=service","bindSecret":{"@type":"Value","secret":"service-secret"},"bindAuthentication":true,"filterMemberOf":null,"attrMemberOf":{},"poolMaxConnections":2,"tlsSettings":{"@type":"Custom","verifyHostname":true,"caCertificates":{"@type":"Text","value":peers.iter().map(|peer|peer.certificate.as_str()).collect::<String>()}}})).unwrap()
}
fn policy(endpoints: Vec<String>) -> LdapReplicaPolicy {
    LdapReplicaPolicy {
        directory_id: Id::from(7u32).to_string(),
        endpoints,
        connection_timeout_ms: 250,
        total_timeout_ms: 1500,
        unavailable_cooldown_ms: 150,
    }
}
fn credentials(secret: &str) -> Credentials {
    Credentials::Basic {
        username: "ada@example.test".into(),
        secret: secret.into(),
        mfa_token: None,
    }
}
fn verifier() -> PasswordVerifier {
    PasswordVerifier::new(NonZeroUsize::new(1).unwrap())
}

#[tokio::test]
async fn native_ldap_transport_failover_reaches_tls_replica() {
    let peer = Peer::start("secondary", "accept");
    let refused = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = refused.local_addr().unwrap();
    drop(refused);
    let dir = LdapReplicaGroup::open(
        template(&[&peer]),
        &policy(vec![format!("ldaps://{address}"), peer.endpoint.clone()]),
    )
    .await
    .unwrap();
    let account = dir
        .authenticate(&credentials("correct-test-secret"), &verifier())
        .await
        .unwrap();
    assert_eq!(account.email, "ada@example.test");
    assert_eq!(peer.stats("user_binds"), 1);
    assert!(peer.stats("service_binds") >= 1);
}

#[tokio::test]
async fn native_ldap_invalid_credentials_do_not_reach_fallback() {
    let primary = Peer::start("primary", "invalid");
    let secondary = Peer::start("secondary", "accept");
    let dir = LdapReplicaGroup::open(
        template(&[&primary, &secondary]),
        &policy(vec![primary.endpoint.clone(), secondary.endpoint.clone()]),
    )
    .await
    .unwrap();
    let error = dir
        .authenticate(&credentials("correct-test-secret"), &verifier())
        .await
        .unwrap_err();
    assert!(error.matches(trc::EventType::Auth(trc::AuthEvent::Failed)));
    assert_eq!(primary.stats("user_binds"), 1);
    assert_eq!(secondary.stats("connections"), 0);
}

#[tokio::test]
async fn native_ldap_missing_accounts_and_authority_denials_are_terminal() {
    for mode in ["missing", "authority-denied", "service-denied"] {
        let primary = Peer::start("primary", mode);
        let secondary = Peer::start("secondary", "accept");
        let dir = LdapReplicaGroup::open(
            template(&[&primary, &secondary]),
            &policy(vec![primary.endpoint.clone(), secondary.endpoint.clone()]),
        )
        .await
        .unwrap();
        assert!(
            dir.authenticate(&credentials("correct-test-secret"), &verifier())
                .await
                .is_err()
        );
        assert_eq!(secondary.stats("connections"), 0, "{mode}");
        if mode == "missing" {
            assert!(matches!(
                dir.recipient("ada@example.test").await.unwrap(),
                Recipient::Invalid
            ));
            assert_eq!(secondary.stats("connections"), 0);
        }
    }
}

#[tokio::test]
async fn native_ldap_certificate_authority_errors_never_fail_over() {
    let primary = Peer::start("wrong-cert", "accept");
    let secondary = Peer::start("secondary", "accept");
    let dir = LdapReplicaGroup::open(
        template(&[&primary, &secondary]),
        &policy(vec![primary.endpoint.clone(), secondary.endpoint.clone()]),
    )
    .await
    .unwrap();
    assert!(
        dir.authenticate(&credentials("correct-test-secret"), &verifier())
            .await
            .is_err()
    );
    assert_eq!(primary.stats("user_binds"), 0);
    assert_eq!(secondary.stats("connections"), 0);
}

#[tokio::test]
async fn native_ldap_health_cooldown_and_primary_recovery_are_deterministic() {
    let primary = Peer::start("primary", "close");
    let secondary = Peer::start("secondary", "accept");
    let dir = LdapReplicaGroup::open(
        template(&[&primary, &secondary]),
        &policy(vec![primary.endpoint.clone(), secondary.endpoint.clone()]),
    )
    .await
    .unwrap();
    assert!(
        dir.authenticate(&credentials("correct-test-secret"), &verifier())
            .await
            .is_ok()
    );
    let before = primary.stats("connections");
    primary.mode("accept");
    assert!(
        dir.authenticate(&credentials("correct-test-secret"), &verifier())
            .await
            .is_ok()
    );
    assert_eq!(primary.stats("connections"), before);
    tokio::time::sleep(Duration::from_millis(180)).await;
    assert!(
        dir.authenticate(&credentials("correct-test-secret"), &verifier())
            .await
            .is_ok()
    );
    assert!(primary.stats("connections") > before);
    assert_eq!(primary.stats("user_binds"), 1);
}

#[tokio::test]
async fn native_ldap_total_deadline_does_not_restart_the_budget_on_a_replica() {
    let primary = Peer::start("primary", "stall");
    let secondary = Peer::start("secondary", "stall");
    let mut limits = policy(vec![primary.endpoint.clone(), secondary.endpoint.clone()]);
    limits.connection_timeout_ms = 100;
    limits.total_timeout_ms = 150;
    let dir = LdapReplicaGroup::open(template(&[&primary, &secondary]), &limits)
        .await
        .unwrap();
    let start = Instant::now();
    assert!(
        dir.authenticate(&credentials("correct-test-secret"), &verifier())
            .await
            .is_err()
    );
    assert!(start.elapsed() < Duration::from_millis(600));
    assert_eq!(secondary.stats("connections"), 1);
    assert_eq!(secondary.stats("user_binds"), 0);
}

#[tokio::test]
async fn native_ldap_rejects_unverified_or_cleartext_endpoint_policy() {
    let primary = Peer::start("primary", "accept");
    let secondary = Peer::start("secondary", "accept");
    let limits = policy(vec![primary.endpoint.clone(), secondary.endpoint.clone()]);
    let mut config = template(&[&primary, &secondary]);
    config.allow_invalid_certs = true;
    assert!(LdapReplicaGroup::open(config, &limits).await.is_err());
    let mut config = template(&[&primary, &secondary]);
    if let structs::TlsClientSettings::Custom(custom) = &mut config.tls_settings {
        custom.verify_hostname = false;
    }
    assert!(LdapReplicaGroup::open(config, &limits).await.is_err());
    let mut limits = limits;
    limits.endpoints[0] = "LDAP://localhost:389".into();
    assert!(
        LdapReplicaGroup::open(template(&[&primary, &secondary]), &limits)
            .await
            .is_err()
    );
}

#[test]
fn native_ldap_error_classification_is_transport_only() {
    assert!(retryable(
        &LdapError::from(io::Error::from(io::ErrorKind::ConnectionRefused)).into_error()
    ));
    for error in [
        LdapError::FilterParsing,
        LdapError::from(io::Error::from(io::ErrorKind::InvalidData)),
        LdapError::from(ldap3::LdapResult {
            rc: 49,
            matched: String::new(),
            text: String::new(),
            refs: Vec::new(),
            ctrls: Vec::new(),
        }),
    ] {
        assert!(!retryable(&error.into_error()));
    }
}
