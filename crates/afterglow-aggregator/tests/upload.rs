mod common;
use common::*;

use std::time::Duration;

use afterglow_aggregator::{blobs, http::router, upload, worker};
use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use futures_util::StreamExt;
use http_body_util::BodyExt;
use object_store::{ObjectStore, ObjectStoreExt};
use sqlx::PgPool;
use tokio_util::sync::CancellationToken;
use tower::ServiceExt;

/// Finalize `slot` with signers 0, 1, 3 (60) and return its bundle sha.
async fn finalize(fx: &Fx, slot: u64) -> [u8; 32] {
    for i in [0, 1, 3] {
        fx.sign(i, slot, MSG_A).await;
    }
    worker::run_once(&fx.st).await.unwrap();
    fx.bundle_sha(slot).await.expect("finalized")
}

/// `GET /v1/slots/{slot}/bundle`: status, ETag and body.
async fn get_bundle(fx: &Fx, slot: u64) -> (StatusCode, Option<String>, Vec<u8>) {
    let resp = router(fx.st.clone())
        .oneshot(
            Request::get(format!("/v1/slots/{slot}/bundle"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let status = resp.status();
    let etag = resp
        .headers()
        .get(header::ETAG)
        .map(|v| v.to_str().unwrap().to_string());
    let body = resp
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes()
        .to_vec();
    (status, etag, body)
}

#[sqlx::test(migrator = "afterglow_aggregator::db::MIGRATOR")]
async fn uploads_outbox_row_and_serves_from_store(db: PgPool) {
    let fx = fixture(&db).await;
    let slot = slot_in(10, 1);
    let sha = finalize(&fx, slot).await;
    let bytes = fx.outbox_bytes(slot, &sha).await.expect("outbox row");
    assert!(fx.object_bytes(slot, &sha).await.is_none());
    let (status, etag, served) = get_bundle(&fx, slot).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(served, bytes);

    let stats = upload::run_once(&fx.st).await.unwrap();
    assert_eq!(
        stats,
        upload::UploadStats {
            created: 1,
            ..Default::default()
        }
    );
    assert_eq!(fx.object_bytes(slot, &sha).await.unwrap(), bytes);
    assert!(fx.outbox().await.is_empty());
    // Same bytes and headers, now from the store.
    let (status2, etag2, served2) = get_bundle(&fx, slot).await;
    assert_eq!(status2, StatusCode::OK);
    assert_eq!(etag2, etag);
    assert_eq!(etag2, Some(format!("\"{}\"", hex::encode(sha))));
    assert_eq!(served2, bytes);

    // Nothing left: a second pass does nothing.
    assert_eq!(
        upload::run_once(&fx.st).await.unwrap(),
        upload::UploadStats::default()
    );
}

#[sqlx::test(migrator = "afterglow_aggregator::db::MIGRATOR")]
async fn store_failure_keeps_row_until_a_later_pass(db: PgPool) {
    let fx = fixture(&db).await;
    let slot = slot_in(10, 2);
    let sha = finalize(&fx, slot).await;
    let bytes = fx.outbox_bytes(slot, &sha).await.unwrap();

    fx.flaky.fail_puts(true);
    let stats = upload::run_once(&fx.st).await.unwrap();
    assert_eq!(
        stats,
        upload::UploadStats {
            error: 1,
            ..Default::default()
        }
    );
    let rows = fx.outbox().await;
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].2, 1);
    let err = rows[0].3.as_deref().expect("last_error set");
    assert!(err.contains("injected put failure"), "{err}");
    assert!(fx.object_bytes(slot, &sha).await.is_none());
    assert_eq!(get_bundle(&fx, slot).await.2, bytes);
    // Backoff: upload_interval_ms (500) * 2^1 = 1 s.
    let due = fx.outbox_due_in_secs().await[0];
    assert!((0.5..=1.0).contains(&due), "{due}");

    // Not retried before its next_attempt_at, even with a working store.
    fx.flaky.fail_puts(false);
    assert_eq!(
        upload::run_once(&fx.st).await.unwrap(),
        upload::UploadStats::default()
    );
    assert_eq!(fx.outbox().await[0].2, 1);

    // Retried once due.
    fx.make_outbox_due().await;
    assert_eq!(upload::run_once(&fx.st).await.unwrap().created, 1);
    assert!(fx.outbox().await.is_empty());
    assert_eq!(fx.object_bytes(slot, &sha).await.unwrap(), bytes);
}

#[sqlx::test(migrator = "afterglow_aggregator::db::MIGRATOR")]
async fn row_whose_bytes_do_not_match_its_sha_is_never_uploaded(db: PgPool) {
    let fx = fixture(&db).await;
    let slot = slot_in(10, 3);
    let sha = [0x5A; 32];
    sqlx::query("INSERT INTO bundle_outbox (slot, sha256, bytes) VALUES ($1, $2, $3)")
        .bind(slot as i64)
        .bind(sha.to_vec())
        .bind(b"not a bundle".to_vec())
        .execute(&db)
        .await
        .unwrap();

    for attempt in 1..=2 {
        let stats = upload::run_once(&fx.st).await.unwrap();
        assert_eq!(
            stats,
            upload::UploadStats {
                mismatch: 1,
                ..Default::default()
            }
        );
        let rows = fx.outbox().await;
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].2, attempt);
        assert!(rows[0].3.is_some());
        fx.make_outbox_due().await;
    }
    assert!(fx.object_bytes(slot, &sha).await.is_none());
    assert_eq!(fx.store.list(None).count().await, 0);
}

#[sqlx::test(migrator = "afterglow_aggregator::db::MIGRATOR")]
async fn run_drains_outbox_and_stops_on_shutdown(db: PgPool) {
    let fx = fixture(&db).await;
    let slot = slot_in(10, 4);
    let sha = finalize(&fx, slot).await;
    let token = CancellationToken::new();
    let handle = tokio::spawn(upload::run(fx.st.clone(), token.clone()));
    for _ in 0..100 {
        if fx.outbox().await.is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(fx.outbox().await.is_empty());
    assert!(fx.object_bytes(slot, &sha).await.is_some());
    token.cancel();
    tokio::time::timeout(Duration::from_secs(5), handle)
        .await
        .expect("uploader stops on shutdown")
        .unwrap();
    // The key is the content address the worker recorded.
    let key = blobs::bundle_key(slot, &sha);
    let obj = fx.store.get(&key).await.unwrap().bytes().await.unwrap();
    assert_eq!(fx.bundle_bytes(slot).await.unwrap(), obj.to_vec());
}

#[sqlx::test(migrator = "afterglow_aggregator::db::MIGRATOR")]
async fn failing_rows_do_not_block_newer_rows(db: PgPool) {
    let fx = fixture(&db).await;
    // A full batch and more of older rows that can never be uploaded.
    for i in 0..70i64 {
        sqlx::query(
            "INSERT INTO bundle_outbox (slot, sha256, bytes, created_at)
             VALUES ($1, $2, $3, now() - interval '1 hour')",
        )
        .bind(1_000 + i)
        .bind(vec![0x5Au8; 32])
        .bind(b"not a bundle".to_vec())
        .execute(&db)
        .await
        .unwrap();
    }
    let slot = slot_in(10, 5);
    let sha = finalize(&fx, slot).await;
    let bytes = fx.outbox_bytes(slot, &sha).await.unwrap();

    let mut created = 0;
    for _ in 0..3 {
        created += upload::run_once(&fx.st).await.unwrap().created;
    }
    assert_eq!(created, 1);
    assert!(fx.outbox_bytes(slot, &sha).await.is_none());
    assert_eq!(fx.object_bytes(slot, &sha).await.unwrap(), bytes);
    assert_eq!(fx.outbox().await.len(), 70);
}

#[sqlx::test(migrator = "afterglow_aggregator::db::MIGRATOR")]
async fn backoff_is_capped_at_five_minutes(db: PgPool) {
    let fx = fixture(&db).await;
    let slot = slot_in(10, 6);
    finalize(&fx, slot).await;
    fx.flaky.fail_puts(true);
    // 2000 attempts: 2^2001 overflows float8, so the cap must apply to the
    // exponent, not only to the product.
    for attempts in [40, 2000] {
        sqlx::query("UPDATE bundle_outbox SET attempts = $1, next_attempt_at = now()")
            .bind(attempts)
            .execute(&db)
            .await
            .unwrap();
        assert_eq!(upload::run_once(&fx.st).await.unwrap().error, 1);
        assert_eq!(fx.outbox().await[0].2, attempts + 1);
        let due = fx.outbox_due_in_secs().await[0];
        assert!((299.0..=300.0).contains(&due), "attempts {attempts}: {due}");
    }
}

#[sqlx::test(migrator = "afterglow_aggregator::db::MIGRATOR")]
async fn shutdown_abandons_a_hung_put(db: PgPool) {
    let fx = fixture(&db).await;
    let slot = slot_in(10, 7);
    let sha = finalize(&fx, slot).await;
    fx.flaky.hang_puts(true);
    let token = CancellationToken::new();
    let handle = tokio::spawn(upload::run(fx.st.clone(), token.clone()));
    tokio::time::sleep(Duration::from_millis(200)).await;
    token.cancel();
    tokio::time::timeout(Duration::from_secs(2), handle)
        .await
        .expect("uploader stops despite a hung put")
        .unwrap();
    // The row is kept for the next start; nothing was written.
    assert_eq!(fx.outbox().await.len(), 1);
    assert!(fx.object_bytes(slot, &sha).await.is_none());
}
