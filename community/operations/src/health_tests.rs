use super::*;

fn listener(id: &str, address: SocketAddr) -> ListenerPolicy {
    ListenerPolicy {
        id: id.into(),
        address,
        timeout_ms: 100,
    }
}
fn disk() -> DiskPolicy {
    DiskPolicy {
        id: "mail".into(),
        path: std::env::temp_dir(),
        warning_percent: 80,
        critical_percent: 90,
    }
}

#[tokio::test]
async fn loopback_listener_acceptance_and_rejection_send_no_application_data() {
    let server = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let available = server.local_addr().unwrap();
    let unused = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let unavailable = unused.local_addr().unwrap();
    drop(unused);
    let policy = HealthPolicy {
        listeners: vec![
            listener("mail", available),
            listener("stopped", unavailable),
        ],
        disks: vec![],
    };
    let accept = tokio::spawn(async move {
        let (stream, _) = server.accept().await.unwrap();
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                stream.readable().await.unwrap();
                match stream.try_read(&mut [0; 1]) {
                    Ok(size) => {
                        assert_eq!(size, 0);
                        break;
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => continue,
                    Err(e) => panic!("unexpected local fixture read: {e}"),
                }
            }
        })
        .await
        .unwrap();
    });
    let result = check_listeners(&policy).await.unwrap();
    accept.await.unwrap();
    assert_eq!(result.len(), 2);
    assert!(matches!(&result[0].status, Status::Ok));
    assert_eq!(result[0].id, "listener.mail");
    assert!(matches!(&result[1].status, Status::Critical));
    let output = serde_json::to_string(&result).unwrap();
    assert!(!output.contains("127.0.0.1"));
}

#[test]
fn disk_and_inode_pressure_boundaries_and_unknown_capacity() {
    let disk = disk();
    for (available, status, percent) in [
        (21, Status::Ok, 79),
        (20, Status::Warning, 80),
        (10, Status::Critical, 90),
        (0, Status::Critical, 100),
    ] {
        let value = capacity_observation(
            &disk,
            "disk",
            Some(Capacity {
                total: 100,
                available,
            }),
        );
        assert_eq!(
            serde_json::to_value(value.status).unwrap(),
            serde_json::to_value(status).unwrap()
        );
        assert_eq!(value.value, Some(percent));
    }
    let fraction = capacity_observation(
        &disk,
        "disk",
        Some(Capacity {
            total: 1000,
            available: 199,
        }),
    );
    assert_eq!(fraction.value, Some(81));
    for capacity in [
        None,
        Some(Capacity {
            total: 0,
            available: 0,
        }),
        Some(Capacity {
            total: 1,
            available: 2,
        }),
    ] {
        let value = capacity_observation(&disk, "inode", capacity);
        assert!(matches!(&value.status, Status::Unknown));
        assert_eq!(value.value, None);
    }
}

#[test]
fn local_statvfs_and_missing_path_are_redacted() {
    let existing = disk();
    let missing = DiskPolicy {
        id: "missing".into(),
        path: std::env::temp_dir()
            .join(format!("no-such-operations-fixture-{}", std::process::id())),
        ..disk()
    };
    let result = check_disks(&HealthPolicy {
        listeners: vec![],
        disks: vec![existing, missing],
    })
    .unwrap();
    assert_eq!(result.len(), 4);
    #[cfg(unix)]
    assert!(
        result
            .iter()
            .any(|v| v.id == "disk.mail" && v.value.is_some())
    );
    assert!(
        result
            .iter()
            .filter(|v| v.id.ends_with("missing"))
            .all(|v| matches!(&v.status, Status::Unknown))
    );
    assert!(
        !serde_json::to_string(&result)
            .unwrap()
            .contains("no-such-operations-fixture")
    );
}

#[test]
fn invalid_scope_and_resource_bounds_are_rejected() {
    for address in [
        "0.0.0.0:25",
        "224.0.0.1:25",
        "255.255.255.255:25",
        "169.254.1.1:25",
        "[::]:25",
        "[::ffff:127.0.0.1]:25",
        "[ff02::1]:25",
        "127.0.0.1:0",
    ] {
        let p = HealthPolicy {
            listeners: vec![listener("invalid", address.parse().unwrap())],
            disks: vec![],
        };
        assert!(p.validate().is_err());
    }
    let mut p = HealthPolicy {
        listeners: vec![listener("mail", "127.0.0.1:25".parse().unwrap())],
        disks: vec![disk()],
    };
    p.listeners.push(p.listeners[0].clone());
    assert!(p.validate().is_err());
    p.listeners.pop();
    p.listeners[0].timeout_ms = 2001;
    assert!(p.validate().is_err());
    p.listeners[0].timeout_ms = 100;
    p.disks[0].path = "relative".into();
    assert!(p.validate().is_err());
    p.disks[0] = disk();
    p.disks[0].warning_percent = 90;
    assert!(p.validate().is_err());
    assert!(
        serde_json::from_value::<HealthPolicy>(serde_json::json!({"scan_network":true})).is_err()
    );
    assert!(
        serde_json::from_value::<ListenerPolicy>(
            serde_json::json!({"id":"bad","address":"mail.invalid:25"})
        )
        .is_err()
    );
}
