mod common;
use common::*;

use afterglow_aggregator::{
    blobs, config::ObjectStoreConfig, http::router, registry, state::AppState, upload, worker,
};
use afterglow_core::bundle::{Bundle, verify_bundle};
use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use http_body_util::BodyExt;
use object_store::{ObjectStoreExt, PutPayload, memory::InMemory};
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use tower::ServiceExt;

type SlotRow = (
    i16,
    Option<String>,
    Option<Vec<u8>>,
    Option<Vec<u8>>,
    Option<Vec<u8>>,
    Option<i64>,
    bool,
);

async fn slot_row(db: &PgPool, slot: u64) -> SlotRow {
    sqlx::query_as(
        "SELECT status, reason, block_id, bank_hash, bundle_sha256, bundle_signed_stake,
                frozen_at IS NOT NULL
         FROM slots WHERE slot = $1",
    )
    .bind(slot as i64)
    .fetch_one(db)
    .await
    .unwrap()
}

async fn messages(db: &PgPool, slot: u64) -> Vec<(Vec<u8>, i64, i32)> {
    sqlx::query_as(
        "SELECT block_id, signed_stake, signers FROM slot_messages WHERE slot = $1
         ORDER BY signed_stake DESC",
    )
    .bind(slot as i64)
    .fetch_all(db)
    .await
    .unwrap()
}

async fn row_state(db: &PgPool, id: i64) -> Option<(i16, Option<i32>, bool)> {
    sqlx::query_as("SELECT state, signer_index, in_bundle FROM attestations WHERE id = $1")
        .bind(id)
        .fetch_optional(db)
        .await
        .unwrap()
}

async fn verify_stored(fx: &Fx, db: &PgPool, bytes: &[u8]) -> Result<u64, String> {
    let b = Bundle::decode(bytes).map_err(|e| e.to_string())?;
    let entries: Vec<_> = registry::load(db, b.epoch)
        .await
        .unwrap()
        .into_iter()
        .map(|(e, _)| e)
        .collect();
    verify_bundle(&b, &entries, &fx.stakes(), 100, 6000).map_err(|e| e.to_string())
}

#[sqlx::test(migrator = "afterglow_aggregator::db::MIGRATOR")]
async fn finalizes_at_threshold_and_bundle_verifies(db: PgPool) {
    let fx = fixture(&db).await;
    let slot = slot_in(10, 1);
    let mut ids = Vec::new();
    for i in [0, 1, 3] {
        ids.push(fx.sign(i, slot, MSG_A).await);
    }
    assert_eq!(worker::run_once(&fx.st).await.unwrap(), 3);
    assert_eq!(worker::run_once(&fx.st).await.unwrap(), 0);

    let bytes = fx.bundle_bytes(slot).await.expect("bundle stored");
    let row = slot_row(&db, slot).await;
    assert_eq!(row.0, 1);
    assert_eq!(row.1, None);
    assert_eq!(row.2, Some(MSG_A.0.to_vec()));
    assert_eq!(row.3, Some(MSG_A.1.to_vec()));
    assert_eq!(row.4, Some(Sha256::digest(&bytes).to_vec()));
    assert_eq!(row.5, Some(60));
    assert!(row.6);

    let b = Bundle::decode(&bytes).unwrap();
    assert_eq!(b.attestation, att(slot, MSG_A));
    assert_eq!(b.epoch, 10);
    assert_eq!(b.genesis_hash, GENESIS);
    assert_eq!(b.threshold_bps, 6000);
    assert_eq!(b.total_stake, 100);
    assert_eq!(b.signed_stake, 60);
    assert_eq!(b.registry_len, 5);
    let idx: Vec<u32> = b.signers.iter().map(|s| s.0).collect();
    assert_eq!(idx, vec![0, 1, 3]);
    assert_eq!(verify_stored(&fx, &db, &bytes).await, Ok(60));

    for (id, want) in ids.iter().zip([0, 1, 3]) {
        assert_eq!(row_state(&db, *id).await, Some((1, Some(want), true)));
    }
    assert_eq!(messages(&db, slot).await, vec![(MSG_A.0.to_vec(), 60, 3)]);
}

#[sqlx::test(migrator = "afterglow_aggregator::db::MIGRATOR")]
async fn below_threshold_stays_pending(db: PgPool) {
    let fx = fixture(&db).await;
    let slot = slot_in(10, 2);
    fx.sign(0, slot, MSG_A).await;
    fx.sign(1, slot, MSG_A).await;
    assert_eq!(worker::run_once(&fx.st).await.unwrap(), 2);
    let row = slot_row(&db, slot).await;
    assert_eq!(row.0, 0);
    assert_eq!(row.4, None);
    assert_eq!(messages(&db, slot).await, vec![(MSG_A.0.to_vec(), 50, 2)]);
    assert!(fx.bundle_bytes(slot).await.is_none());
}

#[sqlx::test(migrator = "afterglow_aggregator::db::MIGRATOR")]
async fn invalid_signature_deleted_and_counted(db: PgPool) {
    let fx = fixture(&db).await;
    let slot = slot_in(10, 3);
    let victim = &fx.signers[2];
    // Junk arrives first for the same identity and message.
    let junk = insert_row(
        &db,
        victim.identity,
        victim.reg_id,
        slot,
        MSG_A,
        &[7u8; 2420],
    )
    .await;
    let real = fx.sign(2, slot, MSG_A).await;
    fx.sign(0, slot, MSG_A).await;
    fx.sign(1, slot, MSG_A).await;
    assert_eq!(worker::run_once(&fx.st).await.unwrap(), 4);

    assert_eq!(row_state(&db, junk).await, None);
    assert_eq!(row_state(&db, real).await, Some((1, Some(2), true)));
    let stats: (i64, Option<i64>) = sqlx::query_as(
        "SELECT invalid_signatures, last_invalid_slot FROM validator_stats WHERE identity = $1",
    )
    .bind(victim.identity.to_vec())
    .fetch_one(&db)
    .await
    .unwrap();
    assert_eq!(stats, (1, Some(slot as i64)));
    assert_eq!(messages(&db, slot).await, vec![(MSG_A.0.to_vec(), 65, 3)]);
    assert_eq!(slot_row(&db, slot).await.0, 1);
    let bytes = fx.bundle_bytes(slot).await.unwrap();
    assert_eq!(verify_stored(&fx, &db, &bytes).await, Ok(65));
}

#[sqlx::test(migrator = "afterglow_aggregator::db::MIGRATOR")]
async fn late_signature_does_not_change_bundle(db: PgPool) {
    let fx = fixture(&db).await;
    let slot = slot_in(10, 4);
    for i in [0, 1, 3] {
        fx.sign(i, slot, MSG_A).await;
    }
    worker::run_once(&fx.st).await.unwrap();
    let before = fx.bundle_bytes(slot).await.unwrap();
    let sha_before = slot_row(&db, slot).await.4;

    let late = fx.sign(4, slot, MSG_A).await;
    assert_eq!(worker::run_once(&fx.st).await.unwrap(), 1);
    assert_eq!(fx.bundle_bytes(slot).await.unwrap(), before);
    let row = slot_row(&db, slot).await;
    assert_eq!(row.0, 1);
    assert_eq!(row.4, sha_before);
    assert_eq!(row.5, Some(60));
    assert_eq!(row_state(&db, late).await, Some((1, Some(4), false)));
    assert_eq!(messages(&db, slot).await, vec![(MSG_A.0.to_vec(), 65, 4)]);
}

#[sqlx::test(migrator = "afterglow_aggregator::db::MIGRATOR")]
async fn conflict_after_finalization_unserves(db: PgPool) {
    let fx = fixture(&db).await;
    let slot = slot_in(10, 5);
    for i in [0, 1, 3] {
        fx.sign(i, slot, MSG_A).await;
    }
    worker::run_once(&fx.st).await.unwrap();
    let before = fx.bundle_bytes(slot).await.unwrap();
    fx.sign(2, slot, MSG_B).await;
    fx.sign(4, slot, MSG_B).await;
    assert_eq!(worker::run_once(&fx.st).await.unwrap(), 2);
    let row = slot_row(&db, slot).await;
    assert_eq!(row.0, 2);
    assert_eq!(row.1.as_deref(), Some("conflict_after_finalization"));
    assert_eq!(fx.bundle_bytes(slot).await.unwrap(), before);
    assert_eq!(
        messages(&db, slot).await,
        vec![(MSG_A.0.to_vec(), 60, 3), (MSG_B.0.to_vec(), 20, 2)]
    );
}

/// Bundle as the worker would build it for `signers` (indices == signer
/// positions), using the signatures stored in `attestations`.
async fn bundle_for(db: &PgPool, slot: u64, signers: &[usize], stake: u64) -> Bundle {
    let h: Vec<u8> = sqlx::query_scalar(
        "SELECT hash_after FROM registry_entries WHERE epoch = 10 ORDER BY idx DESC LIMIT 1",
    )
    .fetch_one(db)
    .await
    .unwrap();
    let mut sigs = Vec::new();
    for &i in signers {
        let sig: Vec<u8> = sqlx::query_scalar(
            "SELECT a.signature FROM attestations a
             JOIN registry_entries e ON e.epoch = a.epoch AND e.registration_id = a.registration_id
             WHERE a.slot = $1 AND e.idx = $2",
        )
        .bind(slot as i64)
        .bind(i as i32)
        .fetch_one(db)
        .await
        .unwrap();
        sigs.push((i as u32, sig));
    }
    Bundle {
        genesis_hash: GENESIS,
        epoch: 10,
        attestation: att(slot, MSG_A),
        threshold_bps: 6000,
        total_stake: 100,
        signed_stake: stake,
        registry_len: 5,
        registry_hash: h.try_into().unwrap(),
        signers: sigs,
    }
}

#[sqlx::test(migrator = "afterglow_aggregator::db::MIGRATOR")]
async fn store_failure_still_finalizes_from_outbox(db: PgPool) {
    let fx = fixture(&db).await;
    let slot = slot_in(10, 30);
    // The worker never touches the store: a store that refuses every write
    // does not keep the slot from finalizing.
    fx.flaky.fail_puts(true);
    for i in [0, 1, 3] {
        fx.sign(i, slot, MSG_A).await;
    }
    assert_eq!(worker::run_once(&fx.st).await.unwrap(), 3);
    let row = slot_row(&db, slot).await;
    assert_eq!((row.0, row.5), (1, Some(60)));
    let sha = fx.bundle_sha(slot).await.unwrap();
    let outbox = fx.outbox().await;
    assert_eq!(outbox, vec![(slot as i64, sha.to_vec(), 0, None)]);
    let bytes = fx.outbox_bytes(slot, &sha).await.unwrap();
    assert_eq!(Sha256::digest(&bytes).as_slice(), sha);
    assert_eq!(verify_stored(&fx, &db, &bytes).await, Ok(60));
    assert!(all_store_objects(&fx).await.is_empty());

    let (status, etag, body) = get_bundle(&fx.st, slot).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        etag.as_deref(),
        Some(format!("\"{}\"", hex::encode(sha)).as_str())
    );
    assert_eq!(body, bytes);
}

#[sqlx::test(migrator = "afterglow_aggregator::db::MIGRATOR")]
async fn crash_recovery_adopts_existing_object(db: PgPool) {
    let fx = fixture(&db).await;
    let slot = slot_in(10, 6);
    let ids = [
        fx.sign(0, slot, MSG_A).await,
        fx.sign(1, slot, MSG_A).await,
        fx.sign(3, slot, MSG_A).await,
    ];
    // A previous uploader pass stored this exact bundle but crashed before
    // deleting its outbox row.
    let pre = bundle_for(&db, slot, &[0, 1, 3], 60).await.encode();
    let sha: [u8; 32] = Sha256::digest(&pre).into();
    fx.store
        .put(
            &blobs::bundle_key(slot, &sha),
            PutPayload::from(pre.clone()),
        )
        .await
        .unwrap();
    assert_eq!(worker::run_once(&fx.st).await.unwrap(), 3);
    let row = slot_row(&db, slot).await;
    assert_eq!(row.0, 1);
    assert_eq!(row.4, Some(sha.to_vec()));
    assert_eq!(row.5, Some(60));
    assert_eq!(fx.outbox_bytes(slot, &sha).await.unwrap(), pre);
    for id in ids {
        assert!(row_state(&db, id).await.unwrap().2);
    }

    let stats = upload::run_once(&fx.st).await.unwrap();
    assert_eq!(
        stats,
        upload::UploadStats {
            already_present: 1,
            ..Default::default()
        }
    );
    assert!(fx.outbox().await.is_empty());
    assert_eq!(fx.object_bytes(slot, &sha).await.unwrap(), pre);
    assert_eq!(fx.bundle_bytes(slot).await.unwrap(), pre);
}

#[sqlx::test(migrator = "afterglow_aggregator::db::MIGRATOR")]
async fn mismatched_object_at_content_address_keeps_outbox_row(db: PgPool) {
    let fx = fixture(&db).await;
    let slot = slot_in(10, 7);
    for i in [0, 1, 3] {
        fx.sign(i, slot, MSG_A).await;
    }
    // Corrupt store: other bytes at the key the worker will compute.
    let want = bundle_for(&db, slot, &[0, 1, 3], 60).await.encode();
    let sha: [u8; 32] = Sha256::digest(&want).into();
    let key = blobs::bundle_key(slot, &sha);
    fx.store
        .put(&key, PutPayload::from_static(b"junk"))
        .await
        .unwrap();
    // The worker does not see the store: the slot finalizes.
    assert_eq!(worker::run_once(&fx.st).await.unwrap(), 3);
    let row = slot_row(&db, slot).await;
    assert_eq!((row.0, row.4), (1, Some(sha.to_vec())));

    // The uploader refuses to adopt the junk and keeps the row.
    let stats = upload::run_once(&fx.st).await.unwrap();
    assert_eq!(
        stats,
        upload::UploadStats {
            mismatch: 1,
            ..Default::default()
        }
    );
    let outbox = fx.outbox().await;
    assert_eq!(outbox.len(), 1);
    assert_eq!(outbox[0].2, 1);
    assert_eq!(
        outbox[0].3.as_deref(),
        Some("different object at content address")
    );
    // The object was not overwritten; the endpoint serves the outbox bytes.
    let got = fx.store.get(&key).await.unwrap().bytes().await.unwrap();
    assert_eq!(&got[..], b"junk");
    let (status, _, body) = get_bundle(&fx.st, slot).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, want);
}

#[sqlx::test(migrator = "afterglow_aggregator::db::MIGRATOR")]
async fn next_epoch_waits_for_snapshot(db: PgPool) {
    let fx = fixture(&db).await;
    let slot = slot_in(11, 1);
    let ids = [
        fx.sign(0, slot, MSG_A).await,
        fx.sign(1, slot, MSG_A).await,
        fx.sign(3, slot, MSG_A).await,
    ];
    assert_eq!(worker::run_once(&fx.st).await.unwrap(), 0);
    assert_eq!(row_state(&db, ids[0]).await.unwrap().0, 0);

    let snap: Vec<_> = fx
        .signers
        .iter()
        .zip(STAKES)
        .map(|(s, st)| (s.identity, s.reg_id, st))
        .collect();
    snapshot(&db, 11, &snap).await;
    assert_eq!(worker::run_once(&fx.st).await.unwrap(), 3);
    assert_eq!(slot_row(&db, slot).await.0, 1);
    for id in ids {
        assert_eq!(row_state(&db, id).await.unwrap().0, 1);
    }
    let bytes = fx.bundle_bytes(slot).await.unwrap();
    assert_eq!(verify_stored(&fx, &db, &bytes).await, Ok(60));
}

#[sqlx::test(migrator = "afterglow_aggregator::db::MIGRATOR")]
async fn missed_epoch_marks_no_stake_snapshot(db: PgPool) {
    let fx = fixture(&db).await;
    let slot = slot_in(9, 1);
    let ids = [
        fx.sign(0, slot, MSG_A).await,
        fx.sign(1, slot, MSG_A).await,
        fx.sign(3, slot, MSG_A).await,
    ];
    assert_eq!(worker::run_once(&fx.st).await.unwrap(), 3);
    let row = slot_row(&db, slot).await;
    assert_eq!(row.0, 3);
    assert_eq!(row.4, None);
    for id in ids {
        assert_eq!(row_state(&db, id).await, Some((1, None, false)));
    }
    assert!(fx.bundle_bytes(slot).await.is_none());
}

#[sqlx::test(migrator = "afterglow_aggregator::db::MIGRATOR")]
async fn rotated_key_signs_with_new_index(db: PgPool) {
    let mut fx = fixture(&db).await;
    // Signer 0 rotates to a new ML-DSA key; the new registration is appended as index 5.
    let (new_reg, rotated) = register(&db, &fx.st, &fx.signers[0].kp, 50).await;
    assert_eq!(append(&db, 10, new_reg, 30).await, 5);
    fx.signers[0].key = rotated;
    fx.signers[0].reg_id = new_reg;

    let slot = slot_in(10, 8);
    let r0 = fx.sign(0, slot, MSG_A).await;
    fx.sign(1, slot, MSG_A).await;
    fx.sign(3, slot, MSG_A).await;
    assert_eq!(worker::run_once(&fx.st).await.unwrap(), 3);
    assert_eq!(row_state(&db, r0).await, Some((1, Some(5), true)));
    assert_eq!(slot_row(&db, slot).await.0, 1);
    let bytes = fx.bundle_bytes(slot).await.unwrap();
    let b = Bundle::decode(&bytes).unwrap();
    assert_eq!(b.registry_len, 6);
    let idx: Vec<u32> = b.signers.iter().map(|s| s.0).collect();
    assert_eq!(idx, vec![1, 3, 5]);
    assert_eq!(verify_stored(&fx, &db, &bytes).await, Ok(60));
}

#[sqlx::test(migrator = "afterglow_aggregator::db::MIGRATOR")]
async fn equivocator_excluded(db: PgPool) {
    let fx = fixture(&db).await;
    let slot = slot_in(10, 9);
    fx.sign(0, slot, MSG_A).await;
    fx.sign(0, slot, MSG_B).await;
    fx.sign(1, slot, MSG_A).await;
    fx.sign(3, slot, MSG_B).await;
    assert_eq!(worker::run_once(&fx.st).await.unwrap(), 4);
    let eq: Vec<Vec<u8>> = sqlx::query_scalar("SELECT identity FROM equivocations WHERE slot = $1")
        .bind(slot as i64)
        .fetch_all(&db)
        .await
        .unwrap();
    assert_eq!(eq, vec![fx.signers[0].identity.to_vec()]);
    assert_eq!(
        messages(&db, slot).await,
        vec![(MSG_A.0.to_vec(), 20, 1), (MSG_B.0.to_vec(), 10, 1)]
    );
    assert_eq!(slot_row(&db, slot).await.0, 0);
}

#[tokio::test]
async fn bundle_key_and_put_once() {
    let mut sha = [0u8; 32];
    sha[0] = 0xAB;
    sha[31] = 0x01;
    assert_eq!(
        blobs::bundle_key(42, &sha).as_ref(),
        format!("bundles/00000000000000000042/ab{}01.bin", "00".repeat(30))
    );
    let store = InMemory::new();
    let p = blobs::bundle_key(1, &sha);
    let first = blobs::put_once(&store, &p, bytes::Bytes::from_static(b"one"))
        .await
        .unwrap();
    assert!(matches!(first, blobs::PutOutcome::Created));
    match blobs::put_once(&store, &p, bytes::Bytes::from_static(b"two"))
        .await
        .unwrap()
    {
        blobs::PutOutcome::AlreadyExists(b) => assert_eq!(&b[..], b"one"),
        blobs::PutOutcome::Created => panic!("overwrote"),
    }
}

#[tokio::test]
async fn local_store_from_config_creates_dir() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("nested/bundles");
    let store = blobs::from_config(&ObjectStoreConfig::Local { path: path.clone() }).unwrap();
    assert!(path.is_dir());
    blobs::put_once(
        store.as_ref(),
        &blobs::bundle_key(3, &[0xCD; 32]),
        bytes::Bytes::from_static(b"x"),
    )
    .await
    .unwrap();
    assert!(
        path.join(format!(
            "bundles/00000000000000000003/{}.bin",
            "cd".repeat(32)
        ))
        .is_file()
    );
}

#[sqlx::test(migrator = "afterglow_aggregator::db::MIGRATOR")]
async fn run_processes_and_stops_on_shutdown(db: PgPool) {
    let fx = fixture(&db).await;
    let slot = slot_in(10, 10);
    for i in [0, 1, 3] {
        fx.sign(i, slot, MSG_A).await;
    }
    let token = tokio_util::sync::CancellationToken::new();
    let handle = tokio::spawn(worker::run(fx.st.clone(), token.clone()));
    for _ in 0..100 {
        let status: Option<i16> = sqlx::query_scalar("SELECT status FROM slots WHERE slot = $1")
            .bind(slot as i64)
            .fetch_optional(&db)
            .await
            .unwrap();
        if status == Some(1) {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert_eq!(slot_row(&db, slot).await.0, 1);
    token.cancel();
    tokio::time::timeout(std::time::Duration::from_secs(5), handle)
        .await
        .expect("worker stops on shutdown")
        .unwrap();
}

#[sqlx::test(migrator = "afterglow_aggregator::db::MIGRATOR")]
async fn equivocation_after_finalization_unserves(db: PgPool) {
    let fx = fixture(&db).await;
    let slot = slot_in(10, 11);
    let x = fx.sign(0, slot, MSG_A).await;
    fx.sign(1, slot, MSG_A).await;
    fx.sign(3, slot, MSG_A).await;
    worker::run_once(&fx.st).await.unwrap();
    assert_eq!(slot_row(&db, slot).await.0, 1);
    assert!(row_state(&db, x).await.unwrap().2);
    let before = fx.bundle_bytes(slot).await.unwrap();

    fx.sign(0, slot, MSG_B).await;
    assert_eq!(worker::run_once(&fx.st).await.unwrap(), 1);
    let row = slot_row(&db, slot).await;
    assert_eq!(row.0, 2);
    assert_eq!(row.1.as_deref(), Some("equivocation_after_finalization"));
    assert_eq!(fx.bundle_bytes(slot).await.unwrap(), before);
    assert_eq!(messages(&db, slot).await, vec![(MSG_A.0.to_vec(), 30, 2)]);
}

#[sqlx::test(migrator = "afterglow_aggregator::db::MIGRATOR")]
async fn equivocation_after_finalization_with_enough_honest_stake_rebuilds(db: PgPool) {
    let fx = fixture(&db).await;
    let slot = slot_in(10, 12);
    let mut ids = Vec::new();
    for i in [0, 1, 2, 3] {
        ids.push(fx.sign(i, slot, MSG_A).await);
    }
    worker::run_once(&fx.st).await.unwrap();
    let before = fx.bundle_bytes(slot).await.unwrap();
    let b = Bundle::decode(&before).unwrap();
    assert_eq!(b.signed_stake, 75);
    for id in &ids {
        assert!(row_state(&db, *id).await.unwrap().2);
    }

    // The 10-stake bundled signer equivocates: honest 65 >= 60, so the bundle
    // is rebuilt without it.
    fx.sign(3, slot, MSG_B).await;
    worker::run_once(&fx.st).await.unwrap();
    let row = slot_row(&db, slot).await;
    assert_eq!(row.0, 1);
    assert_eq!(row.1, None);
    assert_eq!(row.5, Some(65));
    let after = fx.bundle_bytes(slot).await.unwrap();
    assert_ne!(after, before);
    assert_eq!(signer_indices(&after), vec![0, 1, 2]);
    assert_eq!(verify_stored(&fx, &db, &after).await, Ok(65));
    assert!(!row_state(&db, ids[3]).await.unwrap().2);
    assert_eq!(messages(&db, slot).await, vec![(MSG_A.0.to_vec(), 65, 3)]);
}

#[sqlx::test(migrator = "afterglow_aggregator::db::MIGRATOR")]
async fn worker_loads_key_missing_from_cache(db: PgPool) {
    let fx = fixture(&db).await;
    // A registration written by another process (e.g. during an overlapping
    // deploy): it is in Postgres and the registry, but not in this cache.
    let key = afterglow_core::crypto::AttestationSigner::from_seed([42; 32]);
    let identity = [42u8; 32];
    let reg_id: i64 = sqlx::query_scalar(
        "INSERT INTO registrations (identity, mldsa44_public_key, message, identity_signature, timestamp)
         VALUES ($1, $2, 'm', $3, 1) RETURNING id",
    )
    .bind(identity.to_vec())
    .bind(key.public_key())
    .bind(vec![0u8; 64])
    .fetch_one(&db)
    .await
    .unwrap();
    sqlx::query("INSERT INTO registry_entries (epoch, idx, registration_id, stake, hash_after) VALUES (10, 5, $1, 1, $2)")
        .bind(reg_id)
        .bind(vec![0u8; 32])
        .execute(&db)
        .await
        .unwrap();
    assert!(fx.st.keys.key_for(reg_id).is_none());
    assert!(fx.st.keys.current(&identity).is_none());

    let slot = slot_in(10, 7);
    let sig = key.sign(&att(slot, MSG_A), &GENESIS);
    let id = insert_row(&db, identity, reg_id, slot, MSG_A, &sig).await;
    assert_eq!(worker::run_once(&fx.st).await.unwrap(), 1);
    assert_eq!(row_state(&db, id).await, Some((1, Some(5), false)));
    let stats: i64 = sqlx::query_scalar("SELECT count(*) FROM validator_stats")
        .fetch_one(&db)
        .await
        .unwrap();
    assert_eq!(stats, 0);
    // Loaded into by_id only: ingest's notion of the current key is unchanged.
    assert_eq!(
        fx.st.keys.key_for(reg_id).as_deref(),
        Some(&key.public_key())
    );
    assert!(fx.st.keys.current(&identity).is_none());
}

fn signer_indices(bytes: &[u8]) -> Vec<u32> {
    Bundle::decode(bytes)
        .unwrap()
        .signers
        .iter()
        .map(|s| s.0)
        .collect()
}

/// Every object under `bundles/` after an uploader pass, as bytes.
async fn all_bundle_objects(fx: &Fx) -> Vec<Vec<u8>> {
    upload::run_once(&fx.st).await.unwrap();
    all_store_objects(fx).await
}

/// Every object stored under `bundles/`, as bytes.
async fn all_store_objects(fx: &Fx) -> Vec<Vec<u8>> {
    use futures_util::TryStreamExt;
    use object_store::ObjectStore;
    let metas: Vec<_> = fx
        .store
        .list(Some(&object_store::path::Path::from("bundles")))
        .try_collect()
        .await
        .unwrap();
    let mut out = Vec::new();
    for m in metas {
        out.push(
            fx.store
                .get(&m.location)
                .await
                .unwrap()
                .bytes()
                .await
                .unwrap()
                .to_vec(),
        );
    }
    out
}

#[sqlx::test(migrator = "afterglow_aggregator::db::MIGRATOR")]
async fn equivocator_fake_first_then_real_finalizes(db: PgPool) {
    let fx = fixture(&db).await;
    let slot = slot_in(10, 20);
    // Signer 1 (20%) signs a fake; it is processed before signer 1's real one.
    fx.sign(1, slot, MSG_B).await;
    fx.sign(0, slot, MSG_A).await;
    assert_eq!(worker::run_once(&fx.st).await.unwrap(), 2);
    let row = slot_row(&db, slot).await;
    assert_eq!((row.0, row.1.as_deref()), (2, Some("multiple_messages")));

    // Signer 1's real one exposes it as an equivocator; honest 30+15+10+5 = 60.
    let real = fx.sign(1, slot, MSG_A).await;
    for i in [2, 3, 4] {
        fx.sign(i, slot, MSG_A).await;
    }
    assert_eq!(worker::run_once(&fx.st).await.unwrap(), 4);
    let row = slot_row(&db, slot).await;
    assert_eq!(row.0, 1);
    assert_eq!(row.1, None);
    assert_eq!(row.2, Some(MSG_A.0.to_vec()));
    assert_eq!(row.5, Some(60));
    let bytes = fx.bundle_bytes(slot).await.expect("bundle stored");
    assert_eq!(row.4, Some(Sha256::digest(&bytes).to_vec()));
    assert_eq!(verify_stored(&fx, &db, &bytes).await, Ok(60));
    assert_eq!(signer_indices(&bytes), vec![0, 2, 3, 4]);
    assert!(!row_state(&db, real).await.unwrap().2);
    assert_eq!(messages(&db, slot).await, vec![(MSG_A.0.to_vec(), 60, 4)]);
}

#[sqlx::test(migrator = "afterglow_aggregator::db::MIGRATOR")]
async fn bundle_rebuilt_when_bundled_signer_equivocates(db: PgPool) {
    let fx = fixture(&db).await;
    let slot = slot_in(10, 21);
    let mut ids = Vec::new();
    for i in [0, 1, 3] {
        ids.push(fx.sign(i, slot, MSG_A).await);
    }
    worker::run_once(&fx.st).await.unwrap();
    let before = fx.bundle_bytes(slot).await.unwrap();
    let sha_before = slot_row(&db, slot).await.4;
    assert_eq!(signer_indices(&before), vec![0, 1, 3]);

    // A late honest signature (15) and the bundled 10-stake signer equivocating,
    // in the same pass: honest 30+20+15 = 65 still finalizes.
    let late = fx.sign(2, slot, MSG_A).await;
    fx.sign(3, slot, MSG_B).await;
    assert_eq!(worker::run_once(&fx.st).await.unwrap(), 2);
    let row = slot_row(&db, slot).await;
    assert_eq!(row.0, 1);
    assert_eq!(row.1, None);
    assert_eq!(row.2, Some(MSG_A.0.to_vec()));
    assert_ne!(row.4, sha_before);
    assert_eq!(row.5, Some(65));
    let after = fx.bundle_bytes(slot).await.unwrap();
    assert_eq!(row.4, Some(Sha256::digest(&after).to_vec()));
    assert_eq!(signer_indices(&after), vec![0, 1, 2]);
    assert_eq!(verify_stored(&fx, &db, &after).await, Ok(65));
    // Only the new bundle's signers are flagged.
    assert!(row_state(&db, ids[0]).await.unwrap().2);
    assert!(row_state(&db, ids[1]).await.unwrap().2);
    assert!(!row_state(&db, ids[2]).await.unwrap().2);
    assert!(row_state(&db, late).await.unwrap().2);
    // Both bundles are in the outbox until uploaded; the old one is kept.
    let sha_after: [u8; 32] = Sha256::digest(&after).into();
    let mut want = vec![sha_before.clone().unwrap(), sha_after.to_vec()];
    want.sort();
    let mut got: Vec<Vec<u8>> = fx.outbox().await.into_iter().map(|r| r.1).collect();
    got.sort();
    assert_eq!(got, want);
    // After upload the old object is left in place next to the new one.
    let objects = all_bundle_objects(&fx).await;
    assert!(objects.contains(&before));
    assert!(objects.contains(&after));
}

#[sqlx::test(migrator = "afterglow_aggregator::db::MIGRATOR")]
async fn equivocation_after_finalization_recovers_with_more_honest_stake(db: PgPool) {
    let fx = fixture(&db).await;
    let slot = slot_in(10, 22);
    for i in [0, 1, 3] {
        fx.sign(i, slot, MSG_A).await;
    }
    worker::run_once(&fx.st).await.unwrap();
    assert_eq!(slot_row(&db, slot).await.0, 1);

    // Bundled signer 3 equivocates: honest 50 < 60.
    fx.sign(3, slot, MSG_B).await;
    worker::run_once(&fx.st).await.unwrap();
    let row = slot_row(&db, slot).await;
    assert_eq!(
        (row.0, row.1.as_deref()),
        (2, Some("equivocation_after_finalization"))
    );

    // Signer 2 (15) arrives: honest 65.
    fx.sign(2, slot, MSG_A).await;
    assert_eq!(worker::run_once(&fx.st).await.unwrap(), 1);
    let row = slot_row(&db, slot).await;
    assert_eq!(row.0, 1);
    assert_eq!(row.1, None);
    assert_eq!(row.5, Some(65));
    let bytes = fx.bundle_bytes(slot).await.unwrap();
    assert_eq!(row.4, Some(Sha256::digest(&bytes).to_vec()));
    assert_eq!(signer_indices(&bytes), vec![0, 1, 2]);
    assert_eq!(verify_stored(&fx, &db, &bytes).await, Ok(65));
}

#[sqlx::test(migrator = "afterglow_aggregator::db::MIGRATOR")]
async fn honest_dissent_stays_conflicting(db: PgPool) {
    let fx = fixture(&db).await;
    let slot = slot_in(10, 23);
    fx.sign(0, slot, MSG_A).await;
    fx.sign(1, slot, MSG_B).await;
    worker::run_once(&fx.st).await.unwrap();
    let row = slot_row(&db, slot).await;
    assert_eq!((row.0, row.1.as_deref()), (2, Some("multiple_messages")));

    // MSG_A reaches 60, but honest MSG_B still holds 20.
    for i in [2, 3, 4] {
        fx.sign(i, slot, MSG_A).await;
    }
    assert_eq!(worker::run_once(&fx.st).await.unwrap(), 3);
    let row = slot_row(&db, slot).await;
    assert_eq!((row.0, row.1.as_deref()), (2, Some("multiple_messages")));
    assert_eq!(row.4, None);
    assert!(all_bundle_objects(&fx).await.is_empty());
    assert_eq!(
        messages(&db, slot).await,
        vec![(MSG_A.0.to_vec(), 60, 4), (MSG_B.0.to_vec(), 20, 1)]
    );
}

#[sqlx::test(migrator = "afterglow_aggregator::db::MIGRATOR")]
async fn finalized_message_change_stays_conflicting(db: PgPool) {
    let fx = fixture(&db).await;
    let slot = slot_in(10, 24);
    for i in [0, 1, 3] {
        fx.sign(i, slot, MSG_A).await;
    }
    worker::run_once(&fx.st).await.unwrap();
    let sha_before = slot_row(&db, slot).await.4;

    // Signers 0 and 1 equivocate to MSG_B; honest MSG_B 15 leads honest MSG_A 10.
    fx.sign(0, slot, MSG_B).await;
    fx.sign(1, slot, MSG_B).await;
    fx.sign(2, slot, MSG_B).await;
    worker::run_once(&fx.st).await.unwrap();
    let row = slot_row(&db, slot).await;
    assert_eq!(
        (row.0, row.1.as_deref()),
        (2, Some("equivocation_after_finalization"))
    );

    // More stake for the new leader never re-freezes it or unfreezes the slot.
    fx.sign(4, slot, MSG_B).await;
    assert_eq!(worker::run_once(&fx.st).await.unwrap(), 1);
    let row = slot_row(&db, slot).await;
    assert_eq!(
        (row.0, row.1.as_deref()),
        (2, Some("equivocation_after_finalization"))
    );
    assert_eq!(row.2, Some(MSG_A.0.to_vec()));
    assert_eq!(row.4, sha_before);
    assert_eq!(
        messages(&db, slot).await,
        vec![(MSG_B.0.to_vec(), 20, 2), (MSG_A.0.to_vec(), 10, 1)]
    );
}

#[sqlx::test(migrator = "afterglow_aggregator::db::MIGRATOR")]
async fn equivocation_only_conflict_unfreezes_to_pending(db: PgPool) {
    let fx = fixture(&db).await;
    let slot = slot_in(10, 25);
    fx.sign(0, slot, MSG_A).await;
    fx.sign(1, slot, MSG_B).await;
    worker::run_once(&fx.st).await.unwrap();
    let row = slot_row(&db, slot).await;
    assert_eq!((row.0, row.1.as_deref()), (2, Some("multiple_messages")));

    // Signer 1 equivocates: no conflict remains, but honest 30 < 60.
    fx.sign(1, slot, MSG_A).await;
    assert_eq!(worker::run_once(&fx.st).await.unwrap(), 1);
    let row = slot_row(&db, slot).await;
    assert_eq!(row, (0, None, None, None, None, None, false));

    // More honest stake then finalizes it normally.
    for i in [2, 3, 4] {
        fx.sign(i, slot, MSG_A).await;
    }
    worker::run_once(&fx.st).await.unwrap();
    let row = slot_row(&db, slot).await;
    assert_eq!((row.0, row.5), (1, Some(60)));
    let bytes = fx.bundle_bytes(slot).await.unwrap();
    assert_eq!(signer_indices(&bytes), vec![0, 2, 3, 4]);
    assert_eq!(verify_stored(&fx, &db, &bytes).await, Ok(60));
}

/// `GET /v1/slots/{slot}/bundle`: status, ETag and body.
async fn get_bundle(st: &AppState, slot: u64) -> (StatusCode, Option<String>, Vec<u8>) {
    let resp = router(st.clone())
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

/// Status code of `GET /v1/slots/{slot}/bundle`.
async fn bundle_status(st: &AppState, slot: u64) -> StatusCode {
    router(st.clone())
        .oneshot(
            Request::get(format!("/v1/slots/{slot}/bundle"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap()
        .status()
}

#[sqlx::test(migrator = "afterglow_aggregator::db::MIGRATOR")]
async fn recorded_equivocator_excluded_after_its_rows_are_gone(db: PgPool) {
    let fx = fixture(&db).await;
    let slot = slot_in(10, 26);
    fx.sign(0, slot, MSG_A).await;
    let fake = fx.sign(0, slot, MSG_B).await;
    fx.sign(1, slot, MSG_A).await;
    fx.sign(3, slot, MSG_A).await;
    worker::run_once(&fx.st).await.unwrap();
    assert_eq!(slot_row(&db, slot).await.0, 0);

    // Signer 0's fake disappears (e.g. pruned); the equivocation stays recorded.
    sqlx::query("DELETE FROM attestations WHERE id = $1")
        .bind(fake)
        .execute(&db)
        .await
        .unwrap();
    fx.sign(2, slot, MSG_A).await;
    worker::run_once(&fx.st).await.unwrap();
    // Honest 20+15+10 = 45: signer 0's 30 must not count.
    let row = slot_row(&db, slot).await;
    assert_eq!(row.0, 0);
    assert_eq!(messages(&db, slot).await, vec![(MSG_A.0.to_vec(), 45, 3)]);
}

#[sqlx::test(migrator = "afterglow_aggregator::db::MIGRATOR")]
async fn rebuild_with_failing_store_serves_rebuilt_bundle(db: PgPool) {
    let fx = fixture(&db).await;
    let slot = slot_in(10, 27);
    for i in [0, 1, 2, 3] {
        fx.sign(i, slot, MSG_A).await;
    }
    worker::run_once(&fx.st).await.unwrap();
    let sha_before = fx.bundle_sha(slot).await.unwrap();

    // The store refuses every write; the tainted bundle is still replaced,
    // since the worker only writes the outbox.
    fx.flaky.fail_puts(true);
    fx.sign(3, slot, MSG_B).await;
    assert_eq!(worker::run_once(&fx.st).await.unwrap(), 1);
    let row = slot_row(&db, slot).await;
    assert_eq!((row.0, row.1.as_deref(), row.5), (1, None, Some(65)));
    let sha_after = fx.bundle_sha(slot).await.unwrap();
    assert_ne!(sha_after, sha_before);
    let after = fx.outbox_bytes(slot, &sha_after).await.unwrap();
    assert_eq!(signer_indices(&after), vec![0, 1, 2]);
    assert_eq!(verify_stored(&fx, &db, &after).await, Ok(65));
    let (status, _, body) = get_bundle(&fx.st, slot).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, after);

    // Uploads fail and keep both rows; once the store works both are uploaded.
    let failed = upload::run_once(&fx.st).await.unwrap();
    assert_eq!(failed.error, 2);
    assert_eq!(fx.outbox().await.len(), 2);
    fx.flaky.fail_puts(false);
    fx.make_outbox_due().await;
    let ok = upload::run_once(&fx.st).await.unwrap();
    assert_eq!(ok.created, 2);
    assert!(fx.outbox().await.is_empty());
    assert!(fx.object_bytes(slot, &sha_before).await.is_some());
    assert_eq!(fx.object_bytes(slot, &sha_after).await.unwrap(), after);
    assert_eq!(get_bundle(&fx.st, slot).await.2, after);
}

#[sqlx::test(migrator = "afterglow_aggregator::db::MIGRATOR")]
async fn rebuild_with_mismatched_object_serves_outbox_bytes(db: PgPool) {
    let fx = fixture(&db).await;
    let slot = slot_in(10, 28);
    for i in [0, 1, 2, 3] {
        fx.sign(i, slot, MSG_A).await;
    }
    worker::run_once(&fx.st).await.unwrap();
    // Junk at the address the rebuild (signers 0,1,2; 65) will compute.
    let want = bundle_for(&db, slot, &[0, 1, 2], 65).await.encode();
    let sha: [u8; 32] = Sha256::digest(&want).into();
    fx.store
        .put(
            &blobs::bundle_key(slot, &sha),
            PutPayload::from_static(b"junk"),
        )
        .await
        .unwrap();

    fx.sign(3, slot, MSG_B).await;
    assert_eq!(worker::run_once(&fx.st).await.unwrap(), 1);
    let row = slot_row(&db, slot).await;
    assert_eq!((row.0, row.4, row.5), (1, Some(sha.to_vec()), Some(65)));
    let stats = upload::run_once(&fx.st).await.unwrap();
    assert_eq!((stats.created, stats.mismatch), (1, 1));
    // The rebuilt bundle stays in the outbox and is served from there.
    assert_eq!(fx.outbox_bytes(slot, &sha).await.unwrap(), want);
    let (status, _, body) = get_bundle(&fx.st, slot).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, want);
}

#[sqlx::test(migrator = "afterglow_aggregator::db::MIGRATOR")]
async fn conflict_after_finalization_refreezes_when_dissenter_equivocates(db: PgPool) {
    let fx = fixture(&db).await;
    let slot = slot_in(10, 29);
    for i in [0, 1, 3] {
        fx.sign(i, slot, MSG_A).await;
    }
    worker::run_once(&fx.st).await.unwrap();
    let sha_before = slot_row(&db, slot).await.4;

    // Signers 2 and 4 sign MSG_B: 20 of dissent.
    fx.sign(2, slot, MSG_B).await;
    fx.sign(4, slot, MSG_B).await;
    worker::run_once(&fx.st).await.unwrap();
    let row = slot_row(&db, slot).await;
    assert_eq!(
        (row.0, row.1.as_deref()),
        (2, Some("conflict_after_finalization"))
    );

    // Signer 2 also signs MSG_A: it equivocates, MSG_B falls to 5.
    fx.sign(2, slot, MSG_A).await;
    assert_eq!(worker::run_once(&fx.st).await.unwrap(), 1);
    let row = slot_row(&db, slot).await;
    assert_eq!(row.0, 1);
    assert_eq!(row.1, None);
    assert_eq!(row.5, Some(60));
    let bytes = fx.bundle_bytes(slot).await.unwrap();
    assert_eq!(signer_indices(&bytes), vec![0, 1, 3]);
    assert_eq!(verify_stored(&fx, &db, &bytes).await, Ok(60));
    // Same honest signers as the first freeze: the same content address.
    assert_eq!(row.4, sha_before);
    assert_eq!(bundle_status(&fx.st, slot).await, StatusCode::OK);
}
