mod common;
use common::*;

use afterglow_aggregator::prune::{self, PruneStats};
use afterglow_aggregator::{http::router, worker};
use afterglow_core::api::SlotStatusResponse;
use afterglow_core::archive::{self, ArchiveRecord};
use afterglow_core::crypto::verify_attestation;
use axum::body::Body;
use axum::http::Request;
use chrono::{Duration, Utc};
use http_body_util::BodyExt;
use object_store::path::Path;
use object_store::{ObjectStore, ObjectStoreExt};
use sqlx::PgPool;
use tower::ServiceExt;

/// A time far enough ahead that every row is past the hot window.
fn later() -> chrono::DateTime<Utc> {
    Utc::now() + Duration::days(30)
}

async fn count(db: &PgPool) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM attestations")
        .fetch_one(db)
        .await
        .unwrap()
}

async fn keys(fx: &Fx, prefix: &str) -> Vec<String> {
    use futures_util::TryStreamExt;
    let p = Path::from(prefix);
    let mut v: Vec<String> = fx
        .store
        .list(Some(&p))
        .map_ok(|m| m.location.to_string())
        .try_collect()
        .await
        .unwrap();
    v.sort();
    v
}

async fn read(fx: &Fx, key: &str) -> Vec<ArchiveRecord> {
    let b = fx
        .store
        .get(&Path::from(key))
        .await
        .unwrap()
        .bytes()
        .await
        .unwrap();
    archive::decode(&b).unwrap()
}

/// The fixture with the current epoch at 13, so epoch-10 slots no longer
/// accept rows (and are past the one-epoch margin): their rows may be pruned.
async fn closed_fixture(db: &PgPool) -> Fx {
    let fx = fixture(db).await;
    fx.st.chain.set_current(13);
    fx
}

async fn finalize(fx: &Fx, slot: u64) {
    for i in [0, 1, 3] {
        fx.sign(i, slot, MSG_A).await;
    }
    worker::run_once(&fx.st).await.unwrap();
}

#[sqlx::test(migrator = "afterglow_aggregator::db::MIGRATOR")]
async fn late_signatures_archived_then_deleted(db: PgPool) {
    let fx = closed_fixture(&db).await;
    let slot = slot_in(10, 1);
    finalize(&fx, slot).await;
    let late = fx.sign(4, slot, MSG_A).await;
    worker::run_once(&fx.st).await.unwrap();

    let stats = prune::run_once(&fx.st, later()).await.unwrap();
    assert_eq!(
        stats,
        PruneStats {
            archived_late: 1,
            archived_evidence: 0,
            deleted: 4
        }
    );
    assert_eq!(count(&db).await, 0);

    let objs = keys(&fx, "late").await;
    assert_eq!(objs.len(), 1);
    assert!(objs[0].starts_with(&format!("late/{:010}/{:020}-", 10, late)));
    let recs = read(&fx, &objs[0]).await;
    assert_eq!(recs.len(), 1);
    let r = &recs[0];
    let s = &fx.signers[4];
    assert_eq!((r.slot, r.block_id, r.bank_hash), (slot, MSG_A.0, MSG_A.1));
    assert_eq!(r.identity, s.identity);
    assert_eq!(r.mldsa44_public_key, s.key.public_key());
    assert!(verify_attestation(
        &r.mldsa44_public_key,
        &att(slot, MSG_A),
        &GENESIS,
        &r.signature
    ));
    assert!(keys(&fx, "evidence").await.is_empty());
}

#[sqlx::test(migrator = "afterglow_aggregator::db::MIGRATOR")]
async fn bundled_rows_deleted_without_archive(db: PgPool) {
    let fx = closed_fixture(&db).await;
    finalize(&fx, slot_in(10, 1)).await;
    // An unverified row is deleted unarchived too.
    fx.sign(4, slot_in(10, 2), MSG_A).await;
    let stats = prune::run_once(&fx.st, later()).await.unwrap();
    assert_eq!(
        stats,
        PruneStats {
            archived_late: 0,
            archived_evidence: 0,
            deleted: 4
        }
    );
    assert_eq!(count(&db).await, 0);
    assert!(keys(&fx, "late").await.is_empty());
    assert!(keys(&fx, "evidence").await.is_empty());
}

#[sqlx::test(migrator = "afterglow_aggregator::db::MIGRATOR")]
async fn conflict_evidence_archived(db: PgPool) {
    let fx = closed_fixture(&db).await;
    let slot = slot_in(10, 3);
    fx.sign(0, slot, MSG_A).await;
    fx.sign(1, slot, MSG_B).await;
    let last = fx.sign(2, slot, MSG_B).await;
    worker::run_once(&fx.st).await.unwrap();
    let status: i16 = sqlx::query_scalar("SELECT status FROM slots WHERE slot = $1")
        .bind(slot as i64)
        .fetch_one(&db)
        .await
        .unwrap();
    assert_eq!(status, 2);

    let stats = prune::run_once(&fx.st, later()).await.unwrap();
    assert_eq!(
        stats,
        PruneStats {
            archived_late: 0,
            archived_evidence: 3,
            deleted: 3
        }
    );
    assert_eq!(count(&db).await, 0);
    let objs = keys(&fx, "evidence").await;
    assert_eq!(objs.len(), 1);
    assert!(objs[0].starts_with(&format!("evidence/{slot:020}/{last:020}-")));
    let recs = read(&fx, &objs[0]).await;
    assert_eq!(recs.len(), 3);
    let blocks: Vec<_> = recs.iter().map(|r| r.block_id).collect();
    assert_eq!(blocks, vec![MSG_A.0, MSG_B.0, MSG_B.0]);
    for r in &recs {
        assert!(verify_attestation(
            &r.mldsa44_public_key,
            &att(slot, (r.block_id, r.bank_hash)),
            &GENESIS,
            &r.signature
        ));
    }
}

#[sqlx::test(migrator = "afterglow_aggregator::db::MIGRATOR")]
async fn rows_inside_window_untouched(db: PgPool) {
    let fx = closed_fixture(&db).await;
    let slot = slot_in(10, 1);
    finalize(&fx, slot).await;
    fx.sign(4, slot, MSG_A).await;
    worker::run_once(&fx.st).await.unwrap();
    let stats = prune::run_once(&fx.st, Utc::now()).await.unwrap();
    assert_eq!(stats, PruneStats::default());
    assert_eq!(count(&db).await, 4);
    assert!(keys(&fx, "late").await.is_empty());
}

#[sqlx::test(migrator = "afterglow_aggregator::db::MIGRATOR")]
async fn slot_status_survives_pruning(db: PgPool) {
    let fx = closed_fixture(&db).await;
    let slot = slot_in(10, 1);
    finalize(&fx, slot).await;
    prune::run_once(&fx.st, later()).await.unwrap();
    assert_eq!(count(&db).await, 0);

    let resp = router(fx.st.clone())
        .oneshot(
            Request::get(format!("/v1/slots/{slot}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let b = resp.into_body().collect().await.unwrap().to_bytes();
    let r: SlotStatusResponse = serde_json::from_slice(&b).unwrap();
    assert_eq!(r.status, "finalized");
    assert_eq!(r.messages.len(), 1);
    assert_eq!(r.messages[0].signed_stake, 60);
    assert_eq!(r.messages[0].signers, 3);
    assert!(r.bundle.is_some());
}

#[sqlx::test(migrator = "afterglow_aggregator::db::MIGRATOR")]
async fn rerun_after_partial_failure_is_safe(db: PgPool) {
    let fx = closed_fixture(&db).await;
    let slot = slot_in(10, 1);
    finalize(&fx, slot).await;
    let late = fx.sign(4, slot, MSG_A).await;
    worker::run_once(&fx.st).await.unwrap();

    // A previous run wrote the object, then crashed before deleting the rows.
    sqlx::query("CREATE TABLE saved AS SELECT * FROM attestations")
        .execute(&db)
        .await
        .unwrap();
    let first = prune::run_once(&fx.st, later()).await.unwrap();
    assert_eq!(first.archived_late, 1);
    assert_eq!(count(&db).await, 0);
    sqlx::query("INSERT INTO attestations SELECT * FROM saved")
        .execute(&db)
        .await
        .unwrap();
    let key = keys(&fx, "late").await.remove(0);
    assert!(key.starts_with(&format!("late/{:010}/{:020}-", 10, late)));
    let before = fx
        .store
        .get(&Path::from(key.as_str()))
        .await
        .unwrap()
        .bytes()
        .await
        .unwrap();
    assert_eq!(count(&db).await, 4);

    let stats = prune::run_once(&fx.st, later()).await.unwrap();
    assert_eq!(stats.archived_late, 1);
    assert_eq!(count(&db).await, 0);
    let after = fx
        .store
        .get(&Path::from(key.as_str()))
        .await
        .unwrap()
        .bytes()
        .await
        .unwrap();
    assert_eq!(after, before);
}

#[sqlx::test(migrator = "afterglow_aggregator::db::MIGRATOR")]
async fn retry_with_changed_records_writes_new_object(db: PgPool) {
    let fx = closed_fixture(&db).await;
    let slot = slot_in(10, 1);
    finalize(&fx, slot).await;
    // Late rows: signer 2 (unverified at first), signer 4 (verified, higher id).
    let r2 = fx.sign(2, slot, MSG_A).await;
    let r4 = fx.sign(4, slot, MSG_A).await;
    sqlx::query("UPDATE attestations SET state = 1, signer_index = 4 WHERE id = $1")
        .bind(r4)
        .execute(&db)
        .await
        .unwrap();
    assert!(r2 < r4);
    sqlx::query("CREATE TABLE saved AS SELECT * FROM attestations")
        .execute(&db)
        .await
        .unwrap();

    // First run archives only r4 (r2 is unverified), then "crashes" before the delete.
    let first = prune::run_once(&fx.st, later()).await.unwrap();
    assert_eq!(first.archived_late, 1);
    sqlx::query("INSERT INTO attestations SELECT * FROM saved")
        .execute(&db)
        .await
        .unwrap();
    // Before the retry the lower-id row becomes verified: same max id, different set.
    sqlx::query("UPDATE attestations SET state = 1, signer_index = 2 WHERE id = $1")
        .bind(r2)
        .execute(&db)
        .await
        .unwrap();

    let stats = prune::run_once(&fx.st, later()).await.unwrap();
    assert_eq!(stats.archived_late, 2);
    assert_eq!(count(&db).await, 0);
    let objs = keys(&fx, "late").await;
    assert_eq!(objs.len(), 2);
    let sizes: Vec<usize> = {
        let mut v = Vec::new();
        for o in &objs {
            v.push(read(&fx, o).await.len());
        }
        v.sort();
        v
    };
    assert_eq!(sizes, vec![1, 2]);
}

#[sqlx::test(migrator = "afterglow_aggregator::db::MIGRATOR")]
async fn prune_skips_rows_changed_after_select(db: PgPool) {
    let fx = closed_fixture(&db).await;
    let slot = slot_in(10, 1);
    // Both rows are pending, with no slots row, when the pruner selects them.
    let changed = fx.sign(0, slot, MSG_A).await;
    let unchanged = fx.sign(1, slot_in(10, 2), MSG_A).await;
    let seen = |id| prune::Observed {
        id,
        state: 0,
        in_bundle: false,
        status: None,
    };
    // Between the select and the delete, the worker verifies `changed`.
    sqlx::query("UPDATE attestations SET state = 1 WHERE id = $1")
        .bind(changed)
        .execute(&db)
        .await
        .unwrap();
    let deleted = prune::delete_unchanged(&db, &[seen(changed), seen(unchanged)])
        .await
        .unwrap();
    assert_eq!(deleted, 1);
    let left: Vec<i64> = sqlx::query_scalar("SELECT id FROM attestations ORDER BY id")
        .fetch_all(&db)
        .await
        .unwrap();
    assert_eq!(left, vec![changed]);

    // A slot status change alone also counts as a change.
    let other = fx.sign(2, slot_in(10, 3), MSG_A).await;
    sqlx::query("INSERT INTO slots (slot, epoch, status) VALUES ($1, 10, 0)")
        .bind(slot_in(10, 3) as i64)
        .execute(&db)
        .await
        .unwrap();
    assert_eq!(
        prune::delete_unchanged(&db, &[seen(other)]).await.unwrap(),
        0
    );
    let with_status = prune::Observed {
        status: Some(0),
        ..seen(other)
    };
    assert_eq!(
        prune::delete_unchanged(&db, &[with_status]).await.unwrap(),
        1
    );
}

#[sqlx::test(migrator = "afterglow_aggregator::db::MIGRATOR")]
async fn rows_of_open_slots_kept_past_hot_window(db: PgPool) {
    let fx = fixture(&db).await;
    let slot = slot_in(10, 3);
    fx.sign(0, slot, MSG_A).await;
    fx.sign(1, slot, MSG_B).await;
    worker::run_once(&fx.st).await.unwrap();

    // Current epoch 11: slot 10 still accepts rows, so its dissent is kept.
    fx.st.chain.set_current(11);
    let stats = prune::run_once(&fx.st, later()).await.unwrap();
    assert_eq!(stats, PruneStats::default());
    assert_eq!(count(&db).await, 2);
    assert!(keys(&fx, "evidence").await.is_empty());

    // Current epoch 12: the slot no longer accepts rows, but a row accepted
    // just before the turn may still be unprocessed, so the margin keeps them.
    fx.st.chain.set_current(12);
    let stats = prune::run_once(&fx.st, later()).await.unwrap();
    assert_eq!(stats, PruneStats::default());
    assert_eq!(count(&db).await, 2);

    // Current epoch 13: past the margin, the rows are archived.
    fx.st.chain.set_current(13);
    let stats = prune::run_once(&fx.st, later()).await.unwrap();
    assert_eq!(stats.archived_evidence, 2);
    assert_eq!(count(&db).await, 0);
}
