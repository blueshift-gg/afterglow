use std::sync::Arc;

use afterglow_aggregator::{
    config::{Config, ObjectStoreConfig},
    epoch::{ChainView, EpochClock},
    http::router,
    state::{AppState, Inner, KeyCache},
};
use afterglow_core::api::{
    AttestationBatch, AttestationBatchResponse, AttestationWire, ErrorBody, Rejected,
};
use afterglow_core::crypto::AttestationSigner;
use afterglow_core::message::Attestation;
use afterglow_core::token::ApiToken;
use axum::{
    body::Body,
    http::{Request, StatusCode},
};
use http_body_util::BodyExt;
use sqlx::PgPool;
use tower::ServiceExt;

type Row = (Vec<u8>, i64, i64, i64, i16, Vec<u8>, Vec<u8>);

const EPOCH_LEN: u64 = 432_000;
const IDENTITY: [u8; 32] = [7; 32];
const OTHER: [u8; 32] = [6; 32];
const GENESIS: [u8; 32] = [9; 32];

fn config(max_batch: u32, burst: u32) -> Config {
    Config {
        listen_addr: "127.0.0.1:0".into(),
        database_url: String::new(),
        genesis_hash: [9; 32],
        rpc_url: String::new(),
        threshold_bps: 6000,
        conflict_threshold_bps: 2000,
        hot_window_secs: 604_800,
        workers: 1,
        claim_batch: 512,
        max_batch_items: max_batch,
        rate_limit_per_sec: 1,
        rate_limit_burst: burst,
        min_rotation_interval_secs: 600,
        max_clock_skew_secs: 300,
        stake_poll_secs: 30,
        prune_interval_secs: 300,
        db_max_connections: 4,
        verify_wait_ms: 1000,
        upload_interval_ms: 500,
        object_store: ObjectStoreConfig::Local {
            path: "/tmp/x".into(),
        },
    }
}

fn state_with(db: &PgPool, max_batch: u32, burst: u32, current: Option<u64>) -> AppState {
    state_with_config(db, config(max_batch, burst), current)
}

fn state_with_config(db: &PgPool, config: Config, current: Option<u64>) -> AppState {
    let chain = Arc::new(ChainView::new(EpochClock::new(
        solana_epoch_schedule::EpochSchedule::without_warmup(),
    )));
    if let Some(e) = current {
        chain.set_current(e);
    }
    Inner::new(
        db.clone(),
        config,
        chain,
        KeyCache::new(),
        Arc::new(object_store::memory::InMemory::new()),
    )
}

/// Registered identity, current epoch 10, epoch 10 snapshotted with the identity staked.
async fn setup(db: &PgPool) -> (AppState, i64) {
    let st = state_with(db, 256, 20_000, Some(10));
    let reg_id = register(db, &st, IDENTITY).await;
    snapshot(db, 10, &[(IDENTITY, 100)]).await;
    (st, reg_id)
}

/// The ML-DSA key registered for `identity` (seeded by the identity bytes).
fn key_of(identity: [u8; 32]) -> AttestationSigner {
    AttestationSigner::from_seed(identity)
}

async fn register(db: &PgPool, st: &AppState, identity: [u8; 32]) -> i64 {
    register_with_seed(db, st, identity, identity).await
}

/// Register `identity` with the ML-DSA key and API token derived from `seed`.
async fn register_with_seed(db: &PgPool, st: &AppState, identity: [u8; 32], seed: [u8; 32]) -> i64 {
    let pk = AttestationSigner::from_seed(seed).public_key();
    let id: i64 = sqlx::query_scalar(
        "INSERT INTO registrations (identity, mldsa44_public_key, message, identity_signature, timestamp)
         VALUES ($1, $2, 'm', $3, 1) RETURNING id",
    )
    .bind(identity.to_vec())
    .bind(&pk)
    .bind(vec![2u8; 64])
    .fetch_one(db)
    .await
    .unwrap();
    st.keys.insert(
        identity,
        id,
        Arc::new(pk),
        ApiToken::from_seed(&seed).sha256(),
    );
    id
}

async fn snapshot(db: &PgPool, epoch: i64, stakes: &[([u8; 32], i64)]) {
    let total: i64 = stakes.iter().map(|s| s.1).sum::<i64>().max(1);
    sqlx::query("INSERT INTO epochs (epoch, total_stake) VALUES ($1, $2)")
        .bind(epoch)
        .bind(total)
        .execute(db)
        .await
        .unwrap();
    for (id, stake) in stakes {
        sqlx::query("INSERT INTO epoch_stakes (epoch, identity, stake) VALUES ($1, $2, $3)")
            .bind(epoch)
            .bind(id.to_vec())
            .bind(stake)
            .execute(db)
            .await
            .unwrap();
    }
}

/// An item validly signed by `identity`'s registered key.
fn item_for(identity: [u8; 32], slot: u64, tag: u8) -> AttestationWire {
    let a = Attestation {
        slot,
        block_id: [tag; 32],
        bank_hash: [tag.wrapping_add(1); 32],
    };
    AttestationWire::new(&a, &key_of(identity).sign(&a, &GENESIS))
}

/// An item validly signed by `IDENTITY`'s registered key.
fn item(slot: u64, tag: u8) -> AttestationWire {
    item_for(IDENTITY, slot, tag)
}

/// Correct length, but not a signature by anyone.
fn junk(slot: u64, tag: u8) -> AttestationWire {
    AttestationWire {
        slot,
        block_id: [tag; 32],
        bank_hash: [tag.wrapping_add(1); 32],
        signature: vec![tag; 2420],
    }
}

async fn stats_rows(db: &PgPool) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM validator_stats")
        .fetch_one(db)
        .await
        .unwrap()
}

fn slot_in(epoch: u64, off: u64) -> u64 {
    epoch * EPOCH_LEN + off
}

async fn post_raw_with_auth(
    st: &AppState,
    body: Vec<u8>,
    auth: Option<&str>,
) -> (StatusCode, Vec<u8>) {
    let mut req = Request::post("/v1/attestations").header("content-type", "application/json");
    if let Some(a) = auth {
        req = req.header("authorization", a);
    }
    let req = req.body(Body::from(body)).unwrap();
    let resp = router(st.clone()).oneshot(req).await.unwrap();
    let status = resp.status();
    let b = resp
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes()
        .to_vec();
    (status, b)
}

/// Bearer header for the token registered alongside `key_of(identity)`.
fn bearer_of(identity: [u8; 32]) -> String {
    ApiToken::from_seed(&identity).bearer()
}

async fn post_raw(st: &AppState, body: Vec<u8>) -> (StatusCode, Vec<u8>) {
    post_raw_with_auth(st, body, Some(&bearer_of(IDENTITY))).await
}

async fn post_batch_with_auth(
    st: &AppState,
    batch: AttestationBatch,
    auth: Option<&str>,
) -> (StatusCode, Vec<u8>) {
    post_raw_with_auth(st, serde_json::to_vec(&batch).unwrap(), auth).await
}

/// Posts with the valid bearer token for `identity`.
async fn post_batch(
    st: &AppState,
    identity: [u8; 32],
    items: Vec<AttestationWire>,
) -> (StatusCode, Vec<u8>) {
    let b = AttestationBatch {
        identity,
        attestations: items,
    };
    post_batch_with_auth(st, b, Some(&bearer_of(identity))).await
}

fn resp(b: &[u8]) -> AttestationBatchResponse {
    serde_json::from_slice(b).unwrap_or_else(|e| panic!("{e}: {}", String::from_utf8_lossy(b)))
}

fn code(b: &[u8]) -> String {
    serde_json::from_slice::<ErrorBody>(b).unwrap().error
}

async fn rows(db: &PgPool) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM attestations")
        .fetch_one(db)
        .await
        .unwrap()
}

#[sqlx::test(migrator = "afterglow_aggregator::db::MIGRATOR")]
async fn accepts_and_enqueues(db: PgPool) {
    let (st, reg_id) = setup(&db).await;
    let items = vec![item(slot_in(10, 1), 1), item(slot_in(10, 2), 2)];
    let (s, b) = post_batch(&st, IDENTITY, items.clone()).await;
    assert_eq!(s, StatusCode::ACCEPTED);
    assert_eq!(
        resp(&b),
        AttestationBatchResponse {
            queued: 2,
            rejected: vec![]
        }
    );
    let got: Vec<Row> = sqlx::query_as(
        "SELECT identity, registration_id, slot, epoch, state, signature, sig_sha256
         FROM attestations ORDER BY slot",
    )
    .fetch_all(&db)
    .await
    .unwrap();
    assert_eq!(got.len(), 2);
    for (row, it) in got.iter().zip(&items) {
        assert_eq!(row.0, IDENTITY.to_vec());
        assert_eq!(row.1, reg_id);
        assert_eq!(row.2, it.slot as i64);
        assert_eq!(row.3, 10);
        assert_eq!(row.4, 0);
        assert_eq!(row.5, it.signature);
        use sha2::{Digest, Sha256};
        assert_eq!(row.6, Sha256::digest(&it.signature).to_vec());
    }
}

#[sqlx::test(migrator = "afterglow_aggregator::db::MIGRATOR")]
async fn duplicate_batch_is_idempotent(db: PgPool) {
    let (st, _) = setup(&db).await;
    let items = vec![item(slot_in(10, 1), 1), item(slot_in(10, 2), 2)];
    for _ in 0..2 {
        let (s, b) = post_batch(&st, IDENTITY, items.clone()).await;
        assert_eq!(s, StatusCode::ACCEPTED);
        assert_eq!(resp(&b).queued, 2);
    }
    assert_eq!(rows(&db).await, 2);
}

#[sqlx::test(migrator = "afterglow_aggregator::db::MIGRATOR")]
async fn unregistered_is_403_without_rows(db: PgPool) {
    let (st, _) = setup(&db).await;
    let (s, b) = post_batch(&st, [8; 32], vec![item(slot_in(10, 1), 1)]).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    assert_eq!(code(&b), "unregistered");
    assert_eq!(rows(&db).await, 0);
}

#[sqlx::test(migrator = "afterglow_aggregator::db::MIGRATOR")]
async fn not_ready_is_503(db: PgPool) {
    let st = state_with(&db, 256, 20_000, None);
    register(&db, &st, IDENTITY).await;
    let (s, b) = post_batch(&st, IDENTITY, vec![item(slot_in(10, 1), 1)]).await;
    assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(code(&b), "not_ready");
    assert_eq!(rows(&db).await, 0);
}

#[sqlx::test(migrator = "afterglow_aggregator::db::MIGRATOR")]
async fn rate_limited_is_429(db: PgPool) {
    let st = state_with(&db, 256, 3, Some(10));
    register(&db, &st, IDENTITY).await;
    snapshot(&db, 10, &[(IDENTITY, 100)]).await;
    // A batch only needs one token up front; it is then charged for what it stored.
    let items: Vec<_> = (0..4).map(|i| item(slot_in(10, i as u64), i)).collect();
    let (s, b) = post_batch(&st, IDENTITY, items).await;
    assert_eq!(s, StatusCode::ACCEPTED);
    assert_eq!(resp(&b).queued, 4);
    // The bucket is now in debt: the next batch is refused before any work.
    let (s, b) = post_batch(&st, IDENTITY, vec![item(slot_in(10, 9), 9)]).await;
    assert_eq!(s, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(code(&b), "rate_limited");
    assert_eq!(rows(&db).await, 4);
}

#[sqlx::test(migrator = "afterglow_aggregator::db::MIGRATOR")]
async fn per_item_rejections(db: PgPool) {
    let (st, _) = setup(&db).await;
    let mut short = item(slot_in(10, 1), 1);
    short.signature = vec![1; 10];
    let items = vec![
        short,
        item(slot_in(12, 1), 2),
        item(u64::MAX, 3),
        item(slot_in(8, 1), 4),
        item(slot_in(10, 5), 5),
    ];
    let (s, b) = post_batch(&st, IDENTITY, items).await;
    assert_eq!(s, StatusCode::ACCEPTED);
    let r = |index, reason: &str| Rejected {
        index,
        reason: reason.into(),
    };
    assert_eq!(
        resp(&b),
        AttestationBatchResponse {
            queued: 1,
            rejected: vec![
                r(0, "bad_signature_length"),
                r(1, "slot_out_of_range"),
                r(2, "slot_out_of_range"),
                r(3, "slot_out_of_range"),
            ]
        }
    );
    assert_eq!(rows(&db).await, 1);
}

#[sqlx::test(migrator = "afterglow_aggregator::db::MIGRATOR")]
async fn all_rejected_is_still_202(db: PgPool) {
    let (st, _) = setup(&db).await;
    let (s, b) = post_batch(&st, IDENTITY, vec![item(slot_in(12, 1), 2)]).await;
    assert_eq!(s, StatusCode::ACCEPTED);
    let r = resp(&b);
    assert_eq!(r.queued, 0);
    assert_eq!(r.rejected.len(), 1);
}

#[sqlx::test(migrator = "afterglow_aggregator::db::MIGRATOR")]
async fn unstaked_identity_rejected_when_snapshot_exists(db: PgPool) {
    let st = state_with(&db, 256, 20_000, Some(10));
    register(&db, &st, IDENTITY).await;
    // Epoch 10 snapshotted without this identity; epoch 9 snapshotted with zero stake;
    // epoch 11 has no snapshot, so epoch 10's applies to it.
    snapshot(&db, 10, &[([1; 32], 100)]).await;
    snapshot(&db, 9, &[(IDENTITY, 0), ([1; 32], 5)]).await;
    let items = vec![
        item(slot_in(10, 1), 1),
        item(slot_in(11, 1), 2),
        item(slot_in(9, 1), 3),
    ];
    let (s, b) = post_batch(&st, IDENTITY, items).await;
    assert_eq!(s, StatusCode::ACCEPTED);
    let unstaked = |index| Rejected {
        index,
        reason: "unstaked".into(),
    };
    assert_eq!(
        resp(&b),
        AttestationBatchResponse {
            queued: 0,
            rejected: vec![unstaked(0), unstaked(1), unstaked(2)]
        }
    );
    assert_eq!(rows(&db).await, 0);
}

#[sqlx::test(migrator = "afterglow_aggregator::db::MIGRATOR")]
async fn next_epoch_items_require_stake_in_latest_snapshot(db: PgPool) {
    let st = state_with(&db, 256, 20_000, Some(10));
    register(&db, &st, IDENTITY).await;
    register(&db, &st, OTHER).await;
    // Only epoch 10 is snapshotted; OTHER is staked there, IDENTITY is not.
    snapshot(&db, 10, &[(OTHER, 100)]).await;
    let (s, b) = post_batch(&st, IDENTITY, vec![item(slot_in(11, 1), 1)]).await;
    assert_eq!(s, StatusCode::ACCEPTED);
    assert_eq!(
        resp(&b),
        AttestationBatchResponse {
            queued: 0,
            rejected: vec![Rejected {
                index: 0,
                reason: "unstaked".into()
            }]
        }
    );
    let (s, b) = post_batch(&st, OTHER, vec![item_for(OTHER, slot_in(11, 1), 1)]).await;
    assert_eq!(s, StatusCode::ACCEPTED);
    assert_eq!(
        resp(&b),
        AttestationBatchResponse {
            queued: 1,
            rejected: vec![]
        }
    );
    let epoch: i64 = sqlx::query_scalar("SELECT epoch FROM attestations")
        .fetch_one(&db)
        .await
        .unwrap();
    assert_eq!(epoch, 11);
}

#[sqlx::test(migrator = "afterglow_aggregator::db::MIGRATOR")]
async fn no_snapshot_at_all_is_unstaked(db: PgPool) {
    let st = state_with(&db, 256, 20_000, Some(10));
    register(&db, &st, IDENTITY).await;
    let items = vec![
        item(slot_in(9, 1), 1),
        item(slot_in(10, 1), 2),
        item(slot_in(11, 1), 3),
    ];
    let (s, b) = post_batch(&st, IDENTITY, items).await;
    assert_eq!(s, StatusCode::ACCEPTED);
    let r = resp(&b);
    assert_eq!(r.queued, 0);
    assert_eq!(r.rejected.len(), 3);
    assert!(r.rejected.iter().all(|r| r.reason == "unstaked"), "{r:?}");
    assert_eq!(rows(&db).await, 0);
}

#[sqlx::test(migrator = "afterglow_aggregator::db::MIGRATOR")]
async fn junk_with_valid_token_is_charged(db: PgPool) {
    // Burst 5, batches of 4, 1 token/s: 5 -> 1 -> -3. The third send is
    // refused unless about 3 s pass, which leaves ample slack for slow runs.
    let st = state_with(&db, 4, 5, Some(10));
    register(&db, &st, IDENTITY).await;
    snapshot(&db, 10, &[(IDENTITY, 100)]).await;
    for round in 0..2u8 {
        let items: Vec<_> = (0..4u8)
            .map(|i| junk(slot_in(10, u64::from(round * 4 + i)), round * 4 + i))
            .collect();
        let (s, b) = post_batch(&st, IDENTITY, items).await;
        assert_eq!(s, StatusCode::ACCEPTED, "{}", String::from_utf8_lossy(&b));
        let r = resp(&b);
        assert_eq!(r.queued, 0);
        assert_eq!(
            r.rejected,
            (0..4)
                .map(|index| Rejected {
                    index,
                    reason: "bad_signature".into()
                })
                .collect::<Vec<_>>()
        );
    }
    let (s, b) = post_batch(&st, IDENTITY, vec![item(slot_in(10, 100), 100)]).await;
    assert_eq!(s, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(code(&b), "rate_limited");
    assert_eq!(rows(&db).await, 0);
    assert_eq!(stats_rows(&db).await, 0);
}

fn batch_of(identity: [u8; 32], items: Vec<AttestationWire>) -> AttestationBatch {
    AttestationBatch {
        identity,
        attestations: items,
    }
}

#[sqlx::test(migrator = "afterglow_aggregator::db::MIGRATOR")]
async fn missing_token_is_401_without_rows(db: PgPool) {
    let (st, _) = setup(&db).await;
    let b = batch_of(IDENTITY, vec![item(slot_in(10, 1), 1)]);
    let (s, b) = post_batch_with_auth(&st, b, None).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    assert_eq!(code(&b), "unauthorized");
    assert_eq!(rows(&db).await, 0);
}

#[sqlx::test(migrator = "afterglow_aggregator::db::MIGRATOR")]
async fn wrong_or_malformed_token_is_401(db: PgPool) {
    let (st, _) = setup(&db).await;
    let wrong = bearer_of(OTHER);
    for auth in [wrong.as_str(), "Bearer xyz"] {
        let b = batch_of(IDENTITY, vec![item(slot_in(10, 1), 1)]);
        let (s, b) = post_batch_with_auth(&st, b, Some(auth)).await;
        assert_eq!(s, StatusCode::UNAUTHORIZED, "{auth}");
        assert_eq!(code(&b), "unauthorized");
    }
    assert_eq!(rows(&db).await, 0);
}

#[sqlx::test(migrator = "afterglow_aggregator::db::MIGRATOR")]
async fn unregistered_still_403_before_auth(db: PgPool) {
    let (st, _) = setup(&db).await;
    let b = batch_of([8; 32], vec![item(slot_in(10, 1), 1)]);
    let (s, b) = post_batch_with_auth(&st, b, None).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    assert_eq!(code(&b), "unregistered");
}

#[sqlx::test(migrator = "afterglow_aggregator::db::MIGRATOR")]
async fn rotated_key_old_token_401_new_token_202(db: PgPool) {
    let (st, _) = setup(&db).await;
    let seed_b = [0x55u8; 32];
    register_with_seed(&db, &st, IDENTITY, seed_b).await;
    // Old token (seed A) is rejected.
    let b = batch_of(IDENTITY, vec![item(slot_in(10, 1), 1)]);
    let (s, b) = post_batch_with_auth(&st, b, Some(&bearer_of(IDENTITY))).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    assert_eq!(code(&b), "unauthorized");
    // New token with items signed by the new key is accepted.
    let a = Attestation {
        slot: slot_in(10, 2),
        block_id: [2; 32],
        bank_hash: [3; 32],
    };
    let sig = AttestationSigner::from_seed(seed_b).sign(&a, &GENESIS);
    let b = batch_of(IDENTITY, vec![AttestationWire::new(&a, &sig)]);
    let auth = ApiToken::from_seed(&seed_b).bearer();
    let (s, b) = post_batch_with_auth(&st, b, Some(&auth)).await;
    assert_eq!(s, StatusCode::ACCEPTED, "{}", String::from_utf8_lossy(&b));
    assert_eq!(resp(&b).queued, 1);
    assert_eq!(rows(&db).await, 1);
}

#[sqlx::test(migrator = "afterglow_aggregator::db::MIGRATOR")]
async fn replay_of_stored_signature_costs_nothing(db: PgPool) {
    let st = state_with(&db, 4, 5, Some(10));
    register(&db, &st, IDENTITY).await;
    snapshot(&db, 10, &[(IDENTITY, 100)]).await;
    let items: Vec<_> = (0..4u8)
        .map(|i| item(slot_in(10, u64::from(i)), i))
        .collect();
    for _ in 0..20 {
        let (s, b) = post_batch(&st, IDENTITY, items.clone()).await;
        assert_eq!(s, StatusCode::ACCEPTED, "{}", String::from_utf8_lossy(&b));
        assert_eq!(
            resp(&b),
            AttestationBatchResponse {
                queued: 4,
                rejected: vec![]
            }
        );
    }
    assert_eq!(rows(&db).await, 4);
}

#[sqlx::test(migrator = "afterglow_aggregator::db::MIGRATOR")]
async fn bad_signature_rejected_per_item(db: PgPool) {
    let (st, _) = setup(&db).await;
    let mut tampered = item(slot_in(10, 2), 2);
    tampered.signature[100] ^= 0x01;
    let items = vec![item(slot_in(10, 1), 1), tampered];
    let (s, b) = post_batch(&st, IDENTITY, items).await;
    assert_eq!(s, StatusCode::ACCEPTED);
    assert_eq!(
        resp(&b),
        AttestationBatchResponse {
            queued: 1,
            rejected: vec![Rejected {
                index: 1,
                reason: "bad_signature".into()
            }]
        }
    );
    assert_eq!(rows(&db).await, 1);
    assert_eq!(stats_rows(&db).await, 0);
}

#[sqlx::test(migrator = "afterglow_aggregator::db::MIGRATOR")]
async fn batch_too_large_is_413(db: PgPool) {
    let st = state_with(&db, 2, 20_000, Some(10));
    register(&db, &st, IDENTITY).await;
    let items = (0..3).map(|i| item(slot_in(10, i as u64), i)).collect();
    let (s, b) = post_batch(&st, IDENTITY, items).await;
    assert_eq!(s, StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(code(&b), "batch_too_large");
}

#[sqlx::test(migrator = "afterglow_aggregator::db::MIGRATOR")]
async fn empty_batch_is_400(db: PgPool) {
    let (st, _) = setup(&db).await;
    let (s, b) = post_batch(&st, IDENTITY, vec![]).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    assert_eq!(code(&b), "empty_batch");
}

#[sqlx::test(migrator = "afterglow_aggregator::db::MIGRATOR")]
async fn bad_json_is_400(db: PgPool) {
    let (st, _) = setup(&db).await;
    let (s, b) = post_raw(&st, b"{nope".to_vec()).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    assert_eq!(code(&b), "bad_json");
}

/// A validly signed item for `IDENTITY` at `slot` voting for message `tag`.
fn msg(slot: u64, tag: u8) -> AttestationWire {
    item(slot, tag)
}

async fn rows_for_slot(db: &PgPool, slot: u64) -> Vec<(Vec<u8>, Vec<u8>)> {
    sqlx::query_as("SELECT block_id, bank_hash FROM attestations WHERE slot = $1 ORDER BY id")
        .bind(slot as i64)
        .fetch_all(db)
        .await
        .unwrap()
}

#[sqlx::test(migrator = "afterglow_aggregator::db::MIGRATOR")]
async fn resent_batch_skips_verification_and_charge(db: PgPool) {
    // Burst is one full batch plus the single token the `has_tokens` pre-check
    // needs. After the first batch one token is left; a charged resend would put
    // the bucket in debt and the following send would be 429.
    let st = state_with(&db, 4, 5, Some(10));
    register(&db, &st, IDENTITY).await;
    snapshot(&db, 10, &[(IDENTITY, 100)]).await;
    let items: Vec<_> = (0..4u8)
        .map(|i| item(slot_in(10, u64::from(i)), i))
        .collect();
    for _ in 0..3 {
        let (s, b) = post_batch(&st, IDENTITY, items.clone()).await;
        assert_eq!(s, StatusCode::ACCEPTED, "{}", String::from_utf8_lossy(&b));
        assert_eq!(
            resp(&b),
            AttestationBatchResponse {
                queued: 4,
                rejected: vec![]
            }
        );
    }
    assert_eq!(rows(&db).await, 4);
}

#[sqlx::test(migrator = "afterglow_aggregator::db::MIGRATOR")]
async fn second_message_kept_third_refused(db: PgPool) {
    let (st, _) = setup(&db).await;
    let slot = slot_in(10, 7);
    let (a, b_, c) = (msg(slot, 1), msg(slot, 3), msg(slot, 5));
    for it in [&a, &b_] {
        let (s, b) = post_batch(&st, IDENTITY, vec![it.clone()]).await;
        assert_eq!(s, StatusCode::ACCEPTED);
        assert_eq!(resp(&b).queued, 1);
    }
    assert_eq!(rows_for_slot(&db, slot).await.len(), 2);

    let (s, b) = post_batch(&st, IDENTITY, vec![c]).await;
    assert_eq!(s, StatusCode::ACCEPTED);
    assert_eq!(
        resp(&b),
        AttestationBatchResponse {
            queued: 0,
            rejected: vec![Rejected {
                index: 0,
                reason: "too_many_messages".into()
            }]
        }
    );
    assert_eq!(rows_for_slot(&db, slot).await.len(), 2);

    let (s, b) = post_batch(&st, IDENTITY, vec![a]).await;
    assert_eq!(s, StatusCode::ACCEPTED);
    assert_eq!(
        resp(&b),
        AttestationBatchResponse {
            queued: 1,
            rejected: vec![]
        }
    );
    let got = rows_for_slot(&db, slot).await;
    assert_eq!(
        got,
        vec![(vec![1; 32], vec![2; 32]), (vec![3; 32], vec![4; 32])]
    );
}

#[sqlx::test(migrator = "afterglow_aggregator::db::MIGRATOR")]
async fn in_batch_cap(db: PgPool) {
    let (st, _) = setup(&db).await;
    let slot = slot_in(10, 7);
    let items = vec![msg(slot, 1), msg(slot, 3), msg(slot, 5)];
    let (s, b) = post_batch(&st, IDENTITY, items).await;
    assert_eq!(s, StatusCode::ACCEPTED);
    assert_eq!(
        resp(&b),
        AttestationBatchResponse {
            queued: 2,
            rejected: vec![Rejected {
                index: 2,
                reason: "too_many_messages".into()
            }]
        }
    );
    assert_eq!(rows_for_slot(&db, slot).await.len(), 2);

    // The same item twice in one batch: one row, both counted queued.
    let other = slot_in(10, 8);
    let it = msg(other, 1);
    let (s, b) = post_batch(&st, IDENTITY, vec![it.clone(), it]).await;
    assert_eq!(s, StatusCode::ACCEPTED);
    assert_eq!(
        resp(&b),
        AttestationBatchResponse {
            queued: 2,
            rejected: vec![]
        }
    );
    assert_eq!(rows_for_slot(&db, other).await.len(), 1);
}

#[sqlx::test(migrator = "afterglow_aggregator::db::MIGRATOR")]
async fn in_batch_duplicate_of_rejected_item_is_rejected_alike(db: PgPool) {
    let (st, _) = setup(&db).await;
    let mut bad = msg(slot_in(10, 7), 1);
    bad.signature[100] ^= 0x01;
    let (s, b) = post_batch(&st, IDENTITY, vec![bad.clone(), bad]).await;
    assert_eq!(s, StatusCode::ACCEPTED);
    let r = |index| Rejected {
        index,
        reason: "bad_signature".into(),
    };
    assert_eq!(
        resp(&b),
        AttestationBatchResponse {
            queued: 0,
            rejected: vec![r(0), r(1)]
        }
    );
    assert_eq!(rows(&db).await, 0);
}

#[sqlx::test(migrator = "afterglow_aggregator::db::MIGRATOR")]
async fn saturated_verifier_is_503_busy(db: PgPool) {
    // Burst 1: a busy answer that kept its charge would leave the bucket empty
    // and the retry below would be 429.
    let mut cfg = config(256, 1);
    cfg.verify_wait_ms = 50;
    let st = state_with_config(&db, cfg, Some(10));
    register(&db, &st, IDENTITY).await;
    snapshot(&db, 10, &[(IDENTITY, 100)]).await;
    let n = st.verify_permits.available_permits() as u32;
    let held = st
        .verify_permits
        .clone()
        .acquire_many_owned(n)
        .await
        .unwrap();
    let items = vec![item(slot_in(10, 1), 1)];
    let (s, b) = post_batch(&st, IDENTITY, items.clone()).await;
    assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(code(&b), "busy");
    assert_eq!(rows(&db).await, 0);
    drop(held);
    let (s, b) = post_batch(&st, IDENTITY, items).await;
    assert_eq!(s, StatusCode::ACCEPTED, "{}", String::from_utf8_lossy(&b));
    assert_eq!(resp(&b).queued, 1);
    assert_eq!(rows(&db).await, 1);
}

#[sqlx::test(migrator = "afterglow_aggregator::db::MIGRATOR")]
async fn concurrent_batches_cannot_overspend_budget(db: PgPool) {
    // Burst is one full batch. Eight distinct full batches race; at most one
    // batch's worth may be verified and stored, the rest are refused with 429.
    let st = state_with(&db, 4, 4, Some(10));
    register(&db, &st, IDENTITY).await;
    snapshot(&db, 10, &[(IDENTITY, 100)]).await;
    let sends = (0..8u8).map(|r| {
        let items: Vec<_> = (0..4u8)
            .map(|i| {
                let tag = r * 4 + i;
                item(slot_in(10, u64::from(tag)), tag)
            })
            .collect();
        let st = st.clone();
        tokio::spawn(async move { post_batch(&st, IDENTITY, items).await })
    });
    let results = futures_util::future::join_all(sends).await;
    let mut accepted = 0;
    for r in results {
        let (s, b) = r.unwrap();
        if s == StatusCode::ACCEPTED {
            accepted += 1;
        } else {
            assert_eq!(
                s,
                StatusCode::TOO_MANY_REQUESTS,
                "{}",
                String::from_utf8_lossy(&b)
            );
            let c = code(&b);
            assert!(c == "rate_limited" || c == "concurrent_request", "{c}");
        }
    }
    assert!(accepted <= 1, "{accepted} batches accepted");
    assert!(rows(&db).await <= 4, "{} rows stored", rows(&db).await);
}

#[sqlx::test(migrator = "afterglow_aggregator::db::MIGRATOR")]
async fn verification_in_flight_refuses_second_request(db: PgPool) {
    let mut cfg = config(256, 20_000);
    cfg.verify_wait_ms = 2_000;
    let st = state_with_config(&db, cfg, Some(10));
    register(&db, &st, IDENTITY).await;
    snapshot(&db, 10, &[(IDENTITY, 100)]).await;
    // Hold every verification permit so the first request parks while holding
    // the identity's in-flight slot.
    let n = st.verify_permits.available_permits() as u32;
    let held = st
        .verify_permits
        .clone()
        .acquire_many_owned(n)
        .await
        .unwrap();
    let first = {
        let st = st.clone();
        tokio::spawn(async move { post_batch(&st, IDENTITY, vec![item(slot_in(10, 1), 1)]).await })
    };
    // Let the first request reach the permit wait.
    for _ in 0..200 {
        tokio::task::yield_now().await;
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        if st.in_flight.contains(&IDENTITY) {
            break;
        }
    }
    assert!(st.in_flight.contains(&IDENTITY));
    let (s, b) = post_batch(&st, IDENTITY, vec![item(slot_in(10, 2), 2)]).await;
    assert_eq!(s, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(code(&b), "concurrent_request");
    drop(held);
    let (s, b) = first.await.unwrap();
    assert_eq!(s, StatusCode::ACCEPTED, "{}", String::from_utf8_lossy(&b));
    // The in-flight slot was released: the refused batch now goes through.
    let (s, _) = post_batch(&st, IDENTITY, vec![item(slot_in(10, 2), 2)]).await;
    assert_eq!(s, StatusCode::ACCEPTED);
    assert_eq!(rows(&db).await, 2);
}

#[sqlx::test(migrator = "afterglow_aggregator::db::MIGRATOR")]
async fn missing_token_is_401_before_not_ready(db: PgPool) {
    let st = state_with(&db, 256, 20_000, None);
    register(&db, &st, IDENTITY).await;
    let b = batch_of(IDENTITY, vec![item(slot_in(10, 1), 1)]);
    let (s, b) = post_batch_with_auth(&st, b, None).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    assert_eq!(code(&b), "unauthorized");
}

#[sqlx::test(migrator = "afterglow_aggregator::db::MIGRATOR")]
async fn mixed_batch_outcomes(db: PgPool) {
    let (st, _) = setup(&db).await;
    let slot = slot_in(10, 7);
    // Store two messages for `slot` so a third is refused.
    let stored = msg(slot, 1);
    let (s, _) = post_batch(&st, IDENTITY, vec![stored.clone(), msg(slot, 3)]).await;
    assert_eq!(s, StatusCode::ACCEPTED);
    let new = msg(slot_in(10, 8), 1);
    let mut bad = msg(slot_in(10, 9), 1);
    bad.signature[100] ^= 0x01;
    let items = vec![
        stored,       // 0: stored duplicate -> queued
        new.clone(),  // 1: new valid -> queued
        new,          // 2: in-batch duplicate of 1 -> queued
        msg(slot, 5), // 3: third message -> too_many_messages
        bad,          // 4: bad_signature
    ];
    let (s, b) = post_batch(&st, IDENTITY, items).await;
    assert_eq!(s, StatusCode::ACCEPTED);
    let r = |index, reason: &str| Rejected {
        index,
        reason: reason.into(),
    };
    assert_eq!(
        resp(&b),
        AttestationBatchResponse {
            queued: 3,
            rejected: vec![r(3, "too_many_messages"), r(4, "bad_signature")]
        }
    );
    assert_eq!(rows(&db).await, 3);
}
