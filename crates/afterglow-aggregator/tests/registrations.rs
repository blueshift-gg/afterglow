use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use afterglow_aggregator::{
    config::{Config, ObjectStoreConfig},
    epoch::{ChainView, EpochClock},
    http::router,
    registry,
    state::{AppState, Inner, KeyCache},
};
use afterglow_core::api::{ErrorBody, RegistrationAccepted, RegistrationRequest};
use afterglow_core::crypto::AttestationSigner;
use afterglow_core::registration::Registration;
use afterglow_core::token::ApiToken;
use axum::{
    body::Body,
    http::{Request, StatusCode},
};
use http_body_util::BodyExt;
use solana_keypair::Keypair;
use solana_signer::Signer;
use sqlx::PgPool;
use tower::ServiceExt;

const GENESIS: [u8; 32] = [9; 32];

fn config(min_rotation: u64) -> Config {
    Config {
        listen_addr: "127.0.0.1:0".into(),
        database_url: String::new(),
        genesis_hash: GENESIS,
        rpc_url: String::new(),
        threshold_bps: 6000,
        conflict_threshold_bps: 2000,
        hot_window_secs: 604_800,
        workers: 1,
        claim_batch: 512,
        max_batch_items: 256,
        rate_limit_per_sec: 50,
        rate_limit_burst: 20_000,
        min_rotation_interval_secs: min_rotation,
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

fn state(db: &PgPool, min_rotation: u64) -> AppState {
    Inner::new(
        db.clone(),
        config(min_rotation),
        Arc::new(ChainView::new(EpochClock::new(
            solana_epoch_schedule::EpochSchedule::without_warmup(),
        ))),
        KeyCache::new(),
        Arc::new(object_store::memory::InMemory::new()),
    )
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn reg_for(kp: &Keypair, seed: u8, genesis: [u8; 32], ts: u64) -> Registration {
    Registration {
        genesis_hash: genesis,
        identity: kp.pubkey().to_bytes(),
        mldsa44_public_key: AttestationSigner::from_seed([seed; 32]).public_key(),
        api_token_sha256: ApiToken::from_seed(&[seed; 32]).sha256(),
        timestamp: ts,
    }
}

fn sign(kp: &Keypair, reg: &Registration) -> RegistrationRequest {
    let msg = reg.to_message();
    let om = solana_offchain_message::OffchainMessage::new(0, msg.as_bytes()).unwrap();
    RegistrationRequest {
        message: msg,
        identity_signature: om.sign(kp).unwrap().into(),
        mldsa44_public_key: reg.mldsa44_public_key.clone(),
    }
}

fn signed(kp: &Keypair, seed: u8, ts: u64) -> RegistrationRequest {
    sign(kp, &reg_for(kp, seed, GENESIS, ts))
}

async fn post_raw(st: &AppState, body: Vec<u8>) -> (StatusCode, Vec<u8>) {
    let req = Request::post("/v1/registrations")
        .header("content-type", "application/json")
        .body(Body::from(body))
        .unwrap();
    let resp = router(st.clone()).oneshot(req).await.unwrap();
    let status = resp.status();
    (
        status,
        resp.into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
}

async fn post(st: &AppState, r: &RegistrationRequest) -> (StatusCode, Vec<u8>) {
    post_raw(st, serde_json::to_vec(r).unwrap()).await
}

fn ok(body: &[u8]) -> RegistrationAccepted {
    serde_json::from_slice(body).unwrap()
}

async fn expect_err(st: &AppState, r: &RegistrationRequest, status: StatusCode, code: &str) {
    let (s, b) = post(st, r).await;
    assert_eq!(s, status, "{}", String::from_utf8_lossy(&b));
    let e: ErrorBody = serde_json::from_slice(&b).unwrap();
    assert_eq!(e.error, code);
}

async fn count(db: &PgPool) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM registrations")
        .fetch_one(db)
        .await
        .unwrap()
}

#[sqlx::test(migrator = "afterglow_aggregator::db::MIGRATOR")]
async fn healthz(db: PgPool) {
    let st = state(&db, 600);
    let resp = router(st)
        .oneshot(Request::get("/healthz").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.into_body().collect().await.unwrap().to_bytes(), "ok");
}

#[sqlx::test(migrator = "afterglow_aggregator::db::MIGRATOR")]
async fn register_new_identity(db: PgPool) {
    let st = state(&db, 600);
    let kp = Keypair::new();
    let r = signed(&kp, 1, now());
    let (s, b) = post(&st, &r).await;
    assert_eq!(s, StatusCode::OK);
    let acc = ok(&b);
    assert!(!acc.replaced);
    assert_eq!(acc.identity, kp.pubkey().to_bytes());
    let v: serde_json::Value = serde_json::from_slice(&b).unwrap();
    assert_eq!(v["identity"], kp.pubkey().to_string());
    let cur = st.keys.current(&kp.pubkey().to_bytes()).unwrap();
    assert_eq!(cur.registration_id, acc.registration_id);
    assert_eq!(*cur.public_key, r.mldsa44_public_key);
    assert_eq!(
        *st.keys.key_for(acc.registration_id).unwrap(),
        r.mldsa44_public_key
    );
}

#[sqlx::test(migrator = "afterglow_aggregator::db::MIGRATOR")]
async fn retry_is_idempotent(db: PgPool) {
    let st = state(&db, 600);
    let kp = Keypair::new();
    let r = signed(&kp, 1, now());
    let (s1, b1) = post(&st, &r).await;
    let (s2, b2) = post(&st, &r).await;
    assert_eq!((s1, s2), (StatusCode::OK, StatusCode::OK));
    assert_eq!(ok(&b1).registration_id, ok(&b2).registration_id);
    assert!(!ok(&b2).replaced);
    assert_eq!(count(&db).await, 1);
}

#[sqlx::test(migrator = "afterglow_aggregator::db::MIGRATOR")]
async fn malformed_json_is_400(db: PgPool) {
    let st = state(&db, 600);
    let (s, b) = post_raw(&st, b"{".to_vec()).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    assert_eq!(
        serde_json::from_slice::<ErrorBody>(&b).unwrap().error,
        "bad_json"
    );
}

#[sqlx::test(migrator = "afterglow_aggregator::db::MIGRATOR")]
async fn rejections(db: PgPool) {
    let st = state(&db, 600);
    let kp = Keypair::new();

    let mut short = signed(&kp, 1, now());
    short.mldsa44_public_key.truncate(100);
    expect_err(&st, &short, StatusCode::BAD_REQUEST, "bad_public_key").await;

    let mut edited = signed(&kp, 1, now());
    edited.message = edited.message.replace("afterglow-registration v2", "x");
    expect_err(&st, &edited, StatusCode::BAD_REQUEST, "bad_registration").await;

    let too_big = sign(&kp, &reg_for(&kp, 1, GENESIS, i64::MAX as u64 + 1));
    expect_err(&st, &too_big, StatusCode::BAD_REQUEST, "bad_registration").await;

    let wrong = sign(&kp, &reg_for(&kp, 1, [1; 32], now()));
    expect_err(&st, &wrong, StatusCode::BAD_REQUEST, "wrong_genesis").await;

    let future = signed(&kp, 1, now() + 10_000);
    expect_err(&st, &future, StatusCode::BAD_REQUEST, "timestamp_in_future").await;

    let mut forged = signed(&kp, 1, now());
    forged.identity_signature = signed(&Keypair::new(), 1, now()).identity_signature;
    expect_err(
        &st,
        &forged,
        StatusCode::UNAUTHORIZED,
        "bad_identity_signature",
    )
    .await;

    assert_eq!(count(&db).await, 0);
}

#[sqlx::test(migrator = "afterglow_aggregator::db::MIGRATOR")]
async fn stale_and_too_soon(db: PgPool) {
    let st = state(&db, 600);
    let kp = Keypair::new();
    let t = now() - 100;
    let (s, _) = post(&st, &signed(&kp, 1, t)).await;
    assert_eq!(s, StatusCode::OK);
    expect_err(
        &st,
        &signed(&kp, 2, t),
        StatusCode::CONFLICT,
        "stale_registration",
    )
    .await;
    expect_err(
        &st,
        &signed(&kp, 2, t - 1),
        StatusCode::CONFLICT,
        "stale_registration",
    )
    .await;
    expect_err(
        &st,
        &signed(&kp, 2, t + 1),
        StatusCode::TOO_MANY_REQUESTS,
        "rotation_too_soon",
    )
    .await;
    assert_eq!(count(&db).await, 1);
}

#[sqlx::test(migrator = "afterglow_aggregator::db::MIGRATOR")]
async fn rotation_after_interval_replaces(db: PgPool) {
    let st = state(&db, 600);
    let kp = Keypair::new();
    let old = signed(&kp, 1, now() - 7200);
    let old_id: i64 = sqlx::query_scalar(
        "INSERT INTO registrations (identity, mldsa44_public_key, message, identity_signature, timestamp, received_at)
         VALUES ($1, $2, $3, $4, $5, now() - interval '1 hour') RETURNING id",
    )
    .bind(kp.pubkey().to_bytes().to_vec())
    .bind(&old.mldsa44_public_key)
    .bind(&old.message)
    .bind(old.identity_signature.to_vec())
    .bind((now() - 7200) as i64)
    .fetch_one(&db)
    .await
    .unwrap();
    let new = signed(&kp, 2, now());
    let (s, b) = post(&st, &new).await;
    assert_eq!(s, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
    let acc = ok(&b);
    assert!(acc.replaced);
    assert!(acc.registration_id > old_id);
    let cur = st.keys.current(&kp.pubkey().to_bytes()).unwrap();
    assert_eq!(cur.registration_id, acc.registration_id);
    assert_eq!(count(&db).await, 2);
}

#[sqlx::test(migrator = "afterglow_aggregator::db::MIGRATOR")]
async fn rotation_appends_registry_entry(db: PgPool) {
    let st = state(&db, 0);
    let kp = Keypair::new();
    let identity = kp.pubkey().to_bytes().to_vec();
    sqlx::query("INSERT INTO epochs (epoch, total_stake) VALUES (5, 1000)")
        .execute(&db)
        .await
        .unwrap();
    sqlx::query("INSERT INTO epoch_stakes (epoch, identity, stake) VALUES (5, $1, 400)")
        .bind(&identity)
        .execute(&db)
        .await
        .unwrap();
    st.chain.set_current(5);

    let t = now() - 100;
    let (s, b) = post(&st, &signed(&kp, 1, t)).await;
    assert_eq!(s, StatusCode::OK);
    let first = ok(&b);
    let before = registry::load(&db, 5).await.unwrap();
    assert_eq!(before.len(), 1);
    assert_eq!(before[0].1, first.registration_id);
    assert_eq!(before[0].0.stake, 400);

    let (s, b) = post(&st, &signed(&kp, 2, t + 10)).await;
    assert_eq!(s, StatusCode::OK);
    let second = ok(&b);
    assert!(second.replaced);
    let after = registry::load(&db, 5).await.unwrap();
    assert_eq!(after.len(), 2);
    assert_eq!(after[0], before[0]);
    assert_eq!(after[1].1, second.registration_id);
    assert_eq!(after[1].0.index, 1);
    let h = |i: i32| {
        let db = db.clone();
        async move {
            sqlx::query_scalar::<_, Vec<u8>>(
                "SELECT hash_after FROM registry_entries WHERE epoch = 5 AND idx = $1",
            )
            .bind(i)
            .fetch_one(&db)
            .await
            .unwrap()
        }
    };
    assert_ne!(h(0).await, h(1).await);

    // Unstaked identity registers without a registry entry.
    let other = Keypair::new();
    let (s, _) = post(&st, &signed(&other, 3, t)).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(registry::load(&db, 5).await.unwrap().len(), 2);
}
