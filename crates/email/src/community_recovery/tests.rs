// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use encodify::base64::STANDARD;
use std::{fs::OpenOptions, io::Write};
use utils::private_fs::create_file;

struct Fixture {
    path: PathBuf,
    retention: Option<Arc<Retention>>,
}
impl Fixture {
    fn new(max_records: usize) -> Self {
        let path = std::env::temp_dir().join(format!(
            "stalwart-community-recovery-{:032x}",
            rand::random::<u128>()
        ));
        private_dir(&path).unwrap();
        let key_file = path.join("key");
        let mut key = create_file(&key_file).unwrap();
        key.write_all(STANDARD.encode([7u8; 32]).as_bytes())
            .unwrap();
        drop(key);
        let config = Config {
            instance_id: "00000000000000000000000000000001".into(),
            initialize: true,
            directory: path.join("capsules"),
            key_file,
            retention_seconds: 60,
            max_bytes: 1024 * 1024,
            max_records,
            max_message_bytes: 65536,
            operator_ids: vec![1],
            capture_account_ids: vec![10],
            capture_all_accounts: false,
            allow_cross_account_restore: false,
        };
        let retention = Retention::open(config).unwrap();
        Self {
            path,
            retention: Some(retention),
        }
    }
    fn store(&self) -> &Arc<Retention> {
        self.retention.as_ref().unwrap()
    }
    fn reopen(&mut self) {
        let config=serde_json::from_value::<Config>(serde_json::json!({
            "instanceId":"00000000000000000000000000000001","directory":self.path.join("capsules"),"keyFile":self.path.join("key"),
            "retentionSeconds":60,"maxBytes":1048576,"maxRecords":10,"maxMessageBytes":65536,"operatorIds":[1],"captureAccountIds":[10]
        })).unwrap();
        self.retention.take();
        self.retention = Some(Retention::open(config).unwrap());
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        self.retention.take();
        let _ = std::fs::remove_dir_all(&self.path);
    }
}
fn source() -> Identity {
    Identity {
        account_id: 10,
        name: "private-account-name".into(),
        created_at: 123,
    }
}
fn envelope(document_id: u32) -> Envelope {
    Envelope {
        instance_id: "00000000000000000000000000000001".into(),
        source: source(),
        document_id,
        received_at: 111,
        message_bytes: 0,
        keywords: vec!["$seen".into()],
        mailbox_ids: vec![0],
        change_id: 12,
        created_at: 0,
        expires_at: 0,
    }
}
const RAW:&[u8]=b"From: synthetic@example.invalid\r\nTo: recipient@example.invalid\r\nSubject: secret-retained-subject\r\n\r\nprivate retained payload\r\n";
const REQUEST: &str = "000000000000000000000000000000ff";

#[test]
fn encrypted_capture_deduplicates_and_fences_single_process_and_plaintext() {
    let fixture = Fixture::new(10);
    let store = fixture.store();
    let id = store.capture(envelope(1), RAW).unwrap();
    assert_eq!(store.capture(envelope(1), RAW).unwrap(), id);
    for path in [
        store.payload_path(&id).unwrap(),
        store.state_path(&id).unwrap(),
    ] {
        let bytes = std::fs::read(path).unwrap();
        assert!(!bytes.windows(b"private".len()).any(|w| w == b"private"));
        assert!(BlobFormat::of(&bytes).is_some_and(|f| f.key_id == Some(KEY_ID)));
    }
    assert_eq!(
        store.decode("capsule/untrusted", RAW.to_vec()).unwrap_err(),
        Failure::Invalid
    );
    let path = store.payload_path(&id).unwrap();
    std::fs::write(&path, RAW).unwrap();
    assert!(matches!(
        store.claim(&id, REQUEST, source()),
        Err(Failure::Invalid)
    ));
    assert_eq!(store.record(&id).unwrap().status, Status::Ready);
    let policy = Config {
        instance_id: store.config.instance_id.clone(),
        initialize: false,
        directory: store.config.directory.clone(),
        key_file: store.config.key_file.clone(),
        retention_seconds: 60,
        max_bytes: 1048576,
        max_records: 10,
        max_message_bytes: 65536,
        operator_ids: vec![1],
        capture_account_ids: vec![10],
        capture_all_accounts: false,
        allow_cross_account_restore: false,
    };
    assert!(matches!(Retention::open(policy), Err(Failure::Unavailable)));
}

#[test]
fn restore_claim_is_durable_idempotent_and_unknown_requires_review() {
    let mut fixture = Fixture::new(10);
    let id = fixture.store().capture(envelope(1), RAW).unwrap();
    assert!(
        matches!(fixture.store().claim(&id,REQUEST,source()).unwrap(),Claim::New(_,raw) if raw==RAW)
    );
    assert!(matches!(
        fixture.store().claim(&id, REQUEST, source()),
        Err(Failure::NeedsAttention)
    ));
    assert_eq!(
        fixture.store().erase(&id).unwrap_err(),
        Failure::NeedsAttention
    );
    fixture.reopen();
    assert_eq!(
        fixture.store().record(&id).unwrap().status,
        Status::NeedsAttention
    );
    assert!(matches!(
        fixture.store().claim(&id, REQUEST, source()),
        Err(Failure::NeedsAttention)
    ));
    fixture.store().erase(&id).unwrap();
    let id = fixture.store().capture(envelope(2), RAW).unwrap();
    fixture.store().claim(&id, REQUEST, source()).unwrap();
    fixture
        .store()
        .finish(
            &id,
            REQUEST,
            Some(Receipt {
                document_id: 77,
                target: source(),
            }),
        )
        .unwrap();
    fixture.reopen();
    assert_eq!(
        fixture
            .store()
            .completed(&id, REQUEST, &source())
            .unwrap()
            .unwrap()
            .document_id,
        77
    );
    assert!(
        matches!(fixture.store().claim(&id,REQUEST,source()).unwrap(),Claim::Completed(receipt) if receipt.document_id==77)
    );
    assert!(matches!(
        fixture
            .store()
            .claim(&id, "000000000000000000000000000000fe", source()),
        Err(Failure::Conflict)
    ));
}

#[test]
fn concurrent_requests_claim_a_capsule_once() {
    let fixture = Fixture::new(10);
    let id = fixture.store().capture(envelope(1), RAW).unwrap();
    let barrier = Arc::new(std::sync::Barrier::new(12));
    let threads = (0..12)
        .map(|_| {
            let store = fixture.store().clone();
            let id = id.clone();
            let barrier = barrier.clone();
            std::thread::spawn(move || {
                barrier.wait();
                matches!(store.claim(&id, REQUEST, source()), Ok(Claim::New(..)))
            })
        })
        .collect::<Vec<_>>();
    assert_eq!(
        threads
            .into_iter()
            .map(|t| t.join().unwrap())
            .filter(|won| *won)
            .count(),
        1
    );
}

#[test]
fn capacity_limits_include_orphans_and_restore_state_reservations() {
    let fixture = Fixture::new(1);
    let store = fixture.store();
    let id = store.capture(envelope(1), RAW).unwrap();
    assert_eq!(store.capture(envelope(1), RAW).unwrap(), id);
    assert_eq!(
        store.capture(envelope(2), RAW).unwrap_err(),
        Failure::Capacity
    );
    store.erase(&id).unwrap();
    let orphan = "000000000000000000000000000000aa";
    store
        .atomic(&store.payload_path(orphan).unwrap(), b"orphan", false)
        .unwrap();
    assert_eq!(
        store.capture(envelope(2), RAW).unwrap_err(),
        Failure::Capacity
    );
    assert_eq!(
        store.ensure_capacity(store.config.max_bytes).unwrap_err(),
        Failure::Capacity
    );
}

#[test]
fn expiry_removes_pending_and_restored_mail_and_identity_bindings() {
    let fixture = Fixture::new(10);
    let store = fixture.store();
    store.save_identity(&source()).unwrap();
    let mut replacement = source();
    replacement.created_at += 1;
    assert_eq!(
        store.save_identity(&replacement).unwrap_err(),
        Failure::Conflict
    );
    let mut expired = Vec::new();
    for (doc, status) in [
        (1, Status::Ready),
        (2, Status::Pending),
        (3, Status::Restored),
    ] {
        let id = store.capture(envelope(doc), RAW).unwrap();
        expired.push((store.record(&id).unwrap(), status));
    }
    for (mut record, status) in expired {
        record.status = status;
        record.envelope.expires_at = 0;
        store.write_state(&record).unwrap();
    }
    store
        .write_json(
            &store.config.directory.join("identities/10"),
            "identity/10",
            &IdentityBinding {
                identity: source(),
                expires_at: 0,
            },
            true,
        )
        .unwrap();
    assert_eq!(store.purge_expired().unwrap(), 3);
    assert!(store.list(None, None, 100).unwrap().is_empty());
    assert!(store.identity(10).is_err());
    store.save_identity(&replacement).unwrap();
    assert_eq!(store.identity(10).unwrap(), replacement);
}

#[test]
fn startup_rejects_wrong_key_instance_and_public_policy() {
    let mut fixture = Fixture::new(10);
    let id = fixture.store().capture(envelope(1), RAW).unwrap();
    let policy = fixture.path.join("policy");
    let value = serde_json::json!({"instanceId":"00000000000000000000000000000001","directory":fixture.path.join("capsules"),"keyFile":fixture.path.join("key"),"retentionSeconds":60,"maxBytes":1048576,"maxRecords":10,"maxMessageBytes":65536,"operatorIds":[1],"captureAccountIds":[10]});
    let mut file = create_file(&policy).unwrap();
    file.write_all(value.to_string().as_bytes()).unwrap();
    drop(file);
    assert!(Config::read(&policy).unwrap().captures(10));
    fixture.retention.take();
    let mut other_instance = Config::read(&policy).unwrap();
    other_instance.instance_id = "00000000000000000000000000000002".into();
    assert!(matches!(
        Retention::open(other_instance),
        Err(Failure::Invalid)
    ));
    let mut key = OpenOptions::new()
        .write(true)
        .truncate(true)
        .open(fixture.path.join("key"))
        .unwrap();
    key.write_all(STANDARD.encode([8u8; 32]).as_bytes())
        .unwrap();
    drop(key);
    assert!(matches!(
        Retention::open(Config::read(&policy).unwrap()),
        Err(Failure::Invalid)
    ));
    assert!(fixture.path.join("capsules/records").join(id).exists());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&policy, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(matches!(Config::read(&policy), Err(Failure::Invalid)));
    }
}

#[test]
fn near_limit_metadata_has_reserved_space_for_every_restore_state() {
    let fixture = Fixture::new(10);
    let store = fixture.store();
    let mut metadata = envelope(1);
    metadata.keywords = vec!["k".repeat(META_LIMIT - 1024)];
    let id = store.capture(metadata, RAW).unwrap();
    let ready = store.record(&id).unwrap();
    assert!(serde_json::to_vec(&ready.envelope).unwrap().len() > META_LIMIT - 1024);
    let mut target = source();
    target.name = "t".repeat(META_LIMIT - 256);
    store.claim(&id, REQUEST, target.clone()).unwrap();
    store
        .finish(
            &id,
            REQUEST,
            Some(Receipt {
                document_id: 99,
                target: target.clone(),
            }),
        )
        .unwrap();
    let restored = store.record(&id).unwrap();
    let bytes = serde_json::to_vec(&restored).unwrap();
    assert!(bytes.len() > META_LIMIT * 2 && bytes.len() <= STATE_LIMIT);
    assert_eq!(
        store
            .completed(&id, REQUEST, &target)
            .unwrap()
            .unwrap()
            .document_id,
        99
    );
}

#[test]
fn dedup_does_not_acknowledge_an_interrupted_retained_copy_erase() {
    let fixture = Fixture::new(10);
    let store = fixture.store();
    let id = store.capture(envelope(1), RAW).unwrap();
    // Ordinary interrupted erase: payload unlink is durable, state remains.
    std::fs::remove_file(store.payload_path(&id).unwrap()).unwrap();
    File::open(store.config.directory.join("records"))
        .unwrap()
        .sync_all()
        .unwrap();
    assert_eq!(store.record(&id).unwrap().status, Status::Ready);
    assert!(store.capture(envelope(1), RAW).is_err());
    assert!(store.claim(&id, REQUEST, source()).is_err());
    store.erase(&id).unwrap();
    let id = store.capture(envelope(1), RAW).unwrap();
    assert!(matches!(store.claim(&id,REQUEST,source()).unwrap(),Claim::New(_,raw) if raw==RAW));
}

#[test]
fn established_missing_directories_require_an_operator_decision() {
    let mut fixture = Fixture::new(10);
    let id = fixture.store().capture(envelope(1), RAW).unwrap();
    let policy = fixture.path.join("policy");
    let value = serde_json::json!({"instanceId":"00000000000000000000000000000001","directory":fixture.path.join("capsules"),"keyFile":fixture.path.join("key"),"retentionSeconds":60,"maxBytes":1048576,"maxRecords":10,"maxMessageBytes":65536,"operatorIds":[1],"captureAccountIds":[10]});
    let mut file = create_file(&policy).unwrap();
    file.write_all(value.to_string().as_bytes()).unwrap();
    drop(file);
    fixture.retention.take();
    let mut bootstrap = Config::read(&policy).unwrap();
    bootstrap.initialize = true;
    assert!(matches!(Retention::open(bootstrap), Err(Failure::Conflict)));
    std::fs::rename(
        fixture.path.join("capsules/records"),
        fixture.path.join("saved-records"),
    )
    .unwrap();
    assert!(matches!(
        Retention::open(Config::read(&policy).unwrap()),
        Err(Failure::Unavailable)
    ));
    assert!(!fixture.path.join("capsules/records").exists());
    assert!(fixture.path.join("saved-records").join(id).exists());
    std::fs::rename(
        fixture.path.join("capsules"),
        fixture.path.join("saved-root"),
    )
    .unwrap();
    assert!(matches!(
        Retention::open(Config::read(&policy).unwrap()),
        Err(Failure::Unavailable)
    ));
    assert!(!fixture.path.join("capsules").exists());
}

#[test]
fn recovery_operations_keep_the_exact_lifetime_lock_identity() {
    let fixture = Fixture::new(10);
    let store = fixture.store();
    let id = store.capture(envelope(1), RAW).unwrap();
    let lock = store.config.directory.join("instance.lock");
    std::fs::rename(&lock, store.config.directory.join("previous.lock")).unwrap();
    drop(create_file(&lock).unwrap());
    assert!(matches!(store.record(&id), Err(Failure::Conflict)));
    assert!(matches!(
        store.capture(envelope(2), RAW),
        Err(Failure::Conflict)
    ));
    assert!(store.payload_path(&id).unwrap().exists());
    assert_eq!(
        std::fs::read_dir(store.config.directory.join("states"))
            .unwrap()
            .count(),
        1
    );
}
