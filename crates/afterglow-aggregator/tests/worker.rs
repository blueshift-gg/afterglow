mod common;
use common::*;

use afterglow_aggregator::{blobs, config::ObjectStoreConfig, registry, worker};
use afterglow_core::bundle::{Bundle, verify_bundle};
use object_store::{ObjectStoreExt, PutPayload, memory::InMemory};
use sha2::{Digest, Sha256};
use sqlx::PgPool;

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

/// Bundle as the worker would build it for `signers` (indices == signer positions).
fn bundle_for(fx: &Fx, reg_hash: [u8; 32], slot: u64, signers: &[usize], stake: u64) -> Bundle {
    Bundle {
        genesis_hash: GENESIS,
        epoch: 10,
        attestation: att(slot, MSG_A),
        threshold_bps: 6000,
        total_stake: 100,
        signed_stake: stake,
        registry_len: 5,
        registry_hash: reg_hash,
        signers: signers
            .iter()
            .map(|&i| {
                (
                    i as u32,
                    fx.signers[i].key.sign(&att(slot, MSG_A), &GENESIS),
                )
            })
            .collect(),
    }
}

async fn last_hash(db: &PgPool) -> [u8; 32] {
    let h: Vec<u8> = sqlx::query_scalar(
        "SELECT hash_after FROM registry_entries WHERE epoch = 10 ORDER BY idx DESC LIMIT 1",
    )
    .fetch_one(db)
    .await
    .unwrap();
    h.try_into().unwrap()
}

#[sqlx::test(migrator = "afterglow_aggregator::db::MIGRATOR")]
async fn crash_recovery_adopts_existing_object(db: PgPool) {
    let fx = fixture(&db).await;
    let slot = slot_in(10, 6);
    // A previous run stored a bundle (with signer 2 too) but crashed before committing.
    let pre = bundle_for(&fx, last_hash(&db).await, slot, &[0, 1, 2, 3], 75).encode();
    fx.store
        .put(&blobs::bundle_key(slot), PutPayload::from(pre.clone()))
        .await
        .unwrap();
    let ids = [
        fx.sign(0, slot, MSG_A).await,
        fx.sign(1, slot, MSG_A).await,
        fx.sign(3, slot, MSG_A).await,
    ];
    assert_eq!(worker::run_once(&fx.st).await.unwrap(), 3);
    let row = slot_row(&db, slot).await;
    assert_eq!(row.0, 1);
    assert_eq!(row.4, Some(Sha256::digest(&pre).to_vec()));
    assert_eq!(row.5, Some(75));
    assert_eq!(fx.bundle_bytes(slot).await.unwrap(), pre);
    for id in ids {
        assert!(row_state(&db, id).await.unwrap().2);
    }
}

#[sqlx::test(migrator = "afterglow_aggregator::db::MIGRATOR")]
async fn existing_object_for_other_message_leaves_pending(db: PgPool) {
    let fx = fixture(&db).await;
    let slot = slot_in(10, 7);
    let mut other = bundle_for(&fx, last_hash(&db).await, slot, &[0], 30);
    other.attestation.block_id = [0xEE; 32];
    let pre = other.encode();
    fx.store
        .put(&blobs::bundle_key(slot), PutPayload::from(pre.clone()))
        .await
        .unwrap();
    for i in [0, 1, 3] {
        fx.sign(i, slot, MSG_A).await;
    }
    assert_eq!(worker::run_once(&fx.st).await.unwrap(), 3);
    let row = slot_row(&db, slot).await;
    assert_eq!(row.0, 0);
    assert_eq!(row.4, None);
    assert_eq!(fx.bundle_bytes(slot).await.unwrap(), pre);
    // The rest of the batch was still committed.
    assert_eq!(messages(&db, slot).await, vec![(MSG_A.0.to_vec(), 60, 3)]);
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
    assert_eq!(
        blobs::bundle_key(42).as_ref(),
        "bundles/00000000000000000042.bin"
    );
    let store = InMemory::new();
    let p = blobs::bundle_key(1);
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
        &blobs::bundle_key(3),
        bytes::Bytes::from_static(b"x"),
    )
    .await
    .unwrap();
    assert!(path.join("bundles/00000000000000000003.bin").is_file());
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
async fn equivocation_after_finalization_with_enough_honest_stake_stays(db: PgPool) {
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

    // The 10-stake bundled signer equivocates: honest 65 >= 60.
    fx.sign(3, slot, MSG_B).await;
    worker::run_once(&fx.st).await.unwrap();
    let row = slot_row(&db, slot).await;
    assert_eq!(row.0, 1);
    assert_eq!(row.1, None);
    assert_eq!(fx.bundle_bytes(slot).await.unwrap(), before);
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
