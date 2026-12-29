// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use crate::{
    Store, Subspace,
    backend::postgres::PostgresStore,
    write::{AnyKey, serialize::RawValue},
};
use registry::schema::structs;
use std::sync::atomic::AtomicBool;

fn configured(name: &str) -> structs::PostgreSqlStore {
    let path =
        std::env::var(name).expect("Run the disposable Community replica PostgreSQL harness");
    serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
}

fn ready(replica: &ReadReplicas<crate::backend::postgres::pool::PgPool>) {
    for target in &replica.targets {
        *target.retry_after.lock() = None;
    }
}

#[tokio::test]
#[ignore = "requires disposable PostgreSQL primary, lagging copy and blackhole endpoint; run validate-community-replicas.py"]
async fn native_postgres_replica_delivery_fallback_consistency_and_concurrent_writes() {
    let Store::PostgreSQL(primary) =
        PostgresStore::open(configured("STALWART_REPLICA_TEST_POSTGRES_PRIMARY"))
            .await
            .unwrap()
    else {
        panic!("Expected native PostgreSQL store")
    };
    let Store::PostgreSQL(copy) =
        PostgresStore::open(configured("STALWART_REPLICA_TEST_POSTGRES_COPY"))
            .await
            .unwrap()
    else {
        panic!("Expected native PostgreSQL store")
    };
    assert!(
        copy.community_reads.is_none(),
        "The profile must never attach to an unrelated database/user"
    );
    primary.create_storage_tables().await.unwrap();
    copy.create_storage_tables().await.unwrap();
    let replicas = primary
        .community_reads
        .as_ref()
        .expect("Native constructor did not bind the exact profile");
    assert_eq!(replicas.targets.len(), 2);
    let key = b"native-replica-blob";
    primary.put_blob(key, b"version-0").await.unwrap();
    copy.put_blob(key, b"version-0").await.unwrap();
    assert_eq!(
        primary.get_blob(key, 0..usize::MAX).await.unwrap().unwrap(),
        b"version-0"
    );
    assert_eq!(
        replicas.hits.load(Ordering::Relaxed),
        1,
        "Replica payload was never served"
    );

    let before = Instant::now();
    assert_eq!(
        primary.get_blob(key, 0..usize::MAX).await.unwrap().unwrap(),
        b"version-0"
    );
    assert!(
        before.elapsed() < Duration::from_secs(2),
        "Replica timeout did not fall back promptly"
    );
    assert_eq!(replicas.fallbacks.load(Ordering::Relaxed), 1);
    assert!(replicas.targets[1].retry_after.lock().is_some());
    assert_eq!(
        primary.get_blob(key, 2..7).await.unwrap().unwrap(),
        b"rsion"
    );
    assert_eq!(
        replicas.hits.load(Ordering::Relaxed),
        2,
        "Healthy replica was not selected around an open breaker"
    );

    primary.put_blob(key, b"version-1").await.unwrap();
    assert_eq!(
        primary.get_blob(key, 0..usize::MAX).await.unwrap().unwrap(),
        b"version-1",
        "A stale replica escaped the primary version fence"
    );
    assert_eq!(replicas.hits.load(Ordering::Relaxed), 2);
    copy.put_blob(key, b"version-1").await.unwrap();
    ready(replicas);
    assert_eq!(
        primary.get_blob(key, 0..usize::MAX).await.unwrap().unwrap(),
        b"version-1"
    );

    let control = b"native-replica-control";
    primary
        .conn_pool
        .get()
        .await
        .unwrap()
        .execute(
            "INSERT INTO p(k,v) VALUES($1,$2)",
            &[&control.as_slice(), &b"primary-state".as_slice()],
        )
        .await
        .unwrap();
    copy.conn_pool
        .get()
        .await
        .unwrap()
        .execute(
            "INSERT INTO p(k,v) VALUES($1,$2)",
            &[&control.as_slice(), &b"stale-state".as_slice()],
        )
        .await
        .unwrap();
    let control = primary
        .get_value::<RawValue>(AnyKey {
            subspace: Subspace::Property,
            key: control,
        })
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        control.0, b"primary-state",
        "Correctness/state reads must never consult a replica"
    );

    primary.delete_blob(key).await.unwrap();
    ready(replicas);
    assert!(
        primary
            .get_blob(key, 0..usize::MAX)
            .await
            .unwrap()
            .is_none(),
        "Replica resurrected a primary-deleted blob"
    );
    assert!(copy.get_blob(key, 0..usize::MAX).await.unwrap().is_some());
    let large = vec![77; replicas.max_blob_bytes + 1];
    primary.put_blob(b"oversized", &large).await.unwrap();
    copy.put_blob(b"oversized", &large).await.unwrap();
    let old_hits = replicas.hits.load(Ordering::Relaxed);
    assert_eq!(
        primary
            .get_blob(b"oversized", 0..usize::MAX)
            .await
            .unwrap()
            .unwrap(),
        large
    );
    assert_eq!(
        replicas.hits.load(Ordering::Relaxed),
        old_hits,
        "Oversized payload consulted a replica"
    );

    primary.put_blob(b"concurrent", b"0").await.unwrap();
    copy.put_blob(b"concurrent", b"0").await.unwrap();
    let acknowledged = Arc::new(AtomicUsize::new(0));
    let finished = Arc::new(AtomicBool::new(false));
    let (writer, seen, done) = (primary.clone(), acknowledged.clone(), finished.clone());
    let writing = tokio::spawn(async move {
        for version in 1..=50 {
            writer
                .put_blob(b"concurrent", version.to_string().as_bytes())
                .await
                .unwrap();
            seen.store(version, Ordering::Release);
            tokio::task::yield_now().await;
        }
        done.store(true, Ordering::Release);
    });
    let mut reads = 0;
    while !finished.load(Ordering::Acquire) || reads < 20 {
        let minimum = acknowledged.load(Ordering::Acquire);
        let bytes = primary
            .get_blob(b"concurrent", 0..usize::MAX)
            .await
            .unwrap()
            .unwrap();
        let version = std::str::from_utf8(&bytes)
            .unwrap()
            .parse::<usize>()
            .unwrap();
        assert!(
            version >= minimum,
            "A read returned a version older than an acknowledged primary write"
        );
        reads += 1;
    }
    writing.await.unwrap();
    assert_eq!(
        primary
            .get_blob(b"concurrent", 0..usize::MAX)
            .await
            .unwrap()
            .unwrap(),
        b"50"
    );
    assert_eq!(
        copy.get_blob(b"concurrent", 0..usize::MAX)
            .await
            .unwrap()
            .unwrap(),
        b"0",
        "Writes unexpectedly reached the replica"
    );
}
