mod common;
use common::*;

use afterglow_aggregator::{http::router, upload, worker};
use afterglow_core::api::{
    BundleJson, ErrorBody, FinalizedPage, RegistryResponse, SlotStatusResponse, StakesResponse,
    ValidatorsResponse,
};
use afterglow_core::bundle::{Bundle, verify_bundle};
use axum::body::Body;
use axum::http::{HeaderMap, Request, StatusCode};
use http_body_util::BodyExt;
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use tower::ServiceExt;

async fn get_with(fx: &Fx, uri: &str, accept: Option<&str>) -> (StatusCode, HeaderMap, Vec<u8>) {
    let mut req = Request::get(uri);
    if let Some(a) = accept {
        req = req.header("accept", a);
    }
    let resp = router(fx.st.clone())
        .oneshot(req.body(Body::empty()).unwrap())
        .await
        .unwrap();
    let status = resp.status();
    let headers = resp.headers().clone();
    let body = resp
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes()
        .to_vec();
    (status, headers, body)
}

async fn get(fx: &Fx, uri: &str) -> (StatusCode, Vec<u8>) {
    let (s, _, b) = get_with(fx, uri, None).await;
    (s, b)
}

async fn get_json<T: serde::de::DeserializeOwned>(fx: &Fx, uri: &str) -> T {
    let (s, b) = get(fx, uri).await;
    assert_eq!(s, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
    serde_json::from_slice(&b).unwrap()
}

async fn expect_err(fx: &Fx, uri: &str, status: StatusCode, code: &str) -> ErrorBody {
    let (s, b) = get(fx, uri).await;
    assert_eq!(s, status, "{uri}: {}", String::from_utf8_lossy(&b));
    let e: ErrorBody = serde_json::from_slice(&b).unwrap();
    assert_eq!(e.error, code);
    e
}

async fn finalize(fx: &Fx, slot: u64) {
    for i in [0, 1, 3] {
        fx.sign(i, slot, MSG_A).await;
    }
    worker::run_once(&fx.st).await.unwrap();
}

#[sqlx::test(migrator = "afterglow_aggregator::db::MIGRATOR")]
async fn slot_status_finalized_includes_bundle_ref(db: PgPool) {
    let fx = fixture(&db).await;
    let slot = slot_in(10, 1);
    finalize(&fx, slot).await;
    // A 5% minority message does not block finalization but marks the slot disputed.
    fx.sign(4, slot, MSG_B).await;
    worker::run_once(&fx.st).await.unwrap();

    let r: SlotStatusResponse = get_json(&fx, &format!("/v1/slots/{slot}")).await;
    assert_eq!(r.slot, slot);
    assert_eq!(r.epoch, 10);
    assert_eq!(r.status, "finalized");
    assert_eq!(r.reason, None);
    assert_eq!(r.total_stake, Some(100));
    assert_eq!(r.threshold_bps, 6000);
    assert!(r.disputed);
    assert!(r.equivocators.is_empty());
    assert_eq!(r.messages.len(), 2);
    assert_eq!(
        (
            r.messages[0].block_id,
            r.messages[0].signed_stake,
            r.messages[0].signers
        ),
        (MSG_A.0, 60, 3)
    );
    assert_eq!(
        (r.messages[1].block_id, r.messages[1].signed_stake),
        (MSG_B.0, 5)
    );
    let bytes = fx.bundle_bytes(slot).await.unwrap();
    let b = r.bundle.expect("bundle ref");
    assert_eq!(b.sha256, hex::encode(Sha256::digest(&bytes)));
    assert_eq!(b.signed_stake, 60);
    assert_eq!(b.path, format!("/v1/slots/{slot}/bundle"));
}

#[sqlx::test(migrator = "afterglow_aggregator::db::MIGRATOR")]
async fn slot_status_undisputed_and_unknown(db: PgPool) {
    let fx = fixture(&db).await;
    let slot = slot_in(10, 1);
    finalize(&fx, slot).await;
    let r: SlotStatusResponse = get_json(&fx, &format!("/v1/slots/{slot}")).await;
    assert!(!r.disputed);
    expect_err(
        &fx,
        "/v1/slots/12345",
        StatusCode::NOT_FOUND,
        "unknown_slot",
    )
    .await;
    expect_err(&fx, "/v1/slots/abc", StatusCode::BAD_REQUEST, "bad_slot").await;
    expect_err(&fx, "/v1/slots/-1", StatusCode::BAD_REQUEST, "bad_slot").await;
    expect_err(
        &fx,
        "/v1/slots/18446744073709551615",
        StatusCode::NOT_FOUND,
        "unknown_slot",
    )
    .await;
}

#[sqlx::test(migrator = "afterglow_aggregator::db::MIGRATOR")]
async fn slot_status_conflicting_has_reason_and_no_bundle_ref(db: PgPool) {
    let fx = fixture(&db).await;
    let slot = slot_in(10, 5);
    finalize(&fx, slot).await;
    fx.sign(2, slot, MSG_B).await;
    fx.sign(4, slot, MSG_B).await;
    worker::run_once(&fx.st).await.unwrap();
    let r: SlotStatusResponse = get_json(&fx, &format!("/v1/slots/{slot}")).await;
    assert_eq!(r.status, "conflicting");
    assert_eq!(r.reason.as_deref(), Some("conflict_after_finalization"));
    assert!(r.bundle.is_none());
    assert!(!r.disputed);
    assert_eq!(r.messages.len(), 2);
}

#[sqlx::test(migrator = "afterglow_aggregator::db::MIGRATOR")]
async fn finalized_pagination(db: PgPool) {
    let fx = fixture(&db).await;
    let s = |o| slot_in(10, o);
    for o in [5, 7, 9] {
        finalize(&fx, s(o)).await;
    }
    fx.sign(0, s(8), MSG_A).await;
    worker::run_once(&fx.st).await.unwrap();

    let p: FinalizedPage = get_json(&fx, &format!("/v1/finalized?from={}&limit=1", s(6))).await;
    assert_eq!(
        p.slots.iter().map(|x| x.slot).collect::<Vec<_>>(),
        vec![s(7)]
    );
    assert_eq!(p.next, Some(s(8)));
    assert_eq!(p.slots[0].block_id, MSG_A.0);
    assert_eq!(p.slots[0].bank_hash, MSG_A.1);
    let bytes = fx.bundle_bytes(s(7)).await.unwrap();
    assert_eq!(
        p.slots[0].bundle_sha256,
        hex::encode(Sha256::digest(&bytes))
    );

    let p: FinalizedPage = get_json(&fx, &format!("/v1/finalized?from={}", s(8))).await;
    assert_eq!(
        p.slots.iter().map(|x| x.slot).collect::<Vec<_>>(),
        vec![s(9)]
    );
    assert_eq!(p.next, None);

    let p: FinalizedPage = get_json(&fx, "/v1/finalized").await;
    assert_eq!(p.slots.len(), 3);
    assert_eq!(p.next, None);
}

#[sqlx::test(migrator = "afterglow_aggregator::db::MIGRATOR")]
async fn bad_limit_400(db: PgPool) {
    let fx = fixture(&db).await;
    for q in ["limit=0", "limit=1001", "limit=abc", "limit=-1"] {
        expect_err(
            &fx,
            &format!("/v1/finalized?{q}"),
            StatusCode::BAD_REQUEST,
            "bad_limit",
        )
        .await;
    }
    let p: FinalizedPage = get_json(&fx, "/v1/finalized?limit=1000").await;
    assert!(p.slots.is_empty());
}

#[sqlx::test(migrator = "afterglow_aggregator::db::MIGRATOR")]
async fn bundle_binary_and_json(db: PgPool) {
    let fx = fixture(&db).await;
    let slot = slot_in(10, 1);
    finalize(&fx, slot).await;
    let uri = format!("/v1/slots/{slot}/bundle");
    let stored = fx.bundle_bytes(slot).await.unwrap();

    let (s, h, body) = get_with(&fx, &uri, None).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(body, stored);
    assert_eq!(h["content-type"], "application/octet-stream");
    assert_eq!(h["cache-control"], "no-cache");
    assert_eq!(h["vary"], "Accept");
    let sha: Vec<u8> = sqlx::query_scalar("SELECT bundle_sha256 FROM slots WHERE slot = $1")
        .bind(slot as i64)
        .fetch_one(&db)
        .await
        .unwrap();
    assert_eq!(h["etag"], format!("\"{}\"", hex::encode(&sha)));
    assert_eq!(sha, Sha256::digest(&stored).to_vec());

    let (s, h, body) = get_with(&fx, &uri, Some("application/json")).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(h["vary"], "Accept");
    assert_eq!(h["cache-control"], "no-cache");
    assert!(
        h["content-type"]
            .to_str()
            .unwrap()
            .starts_with("application/json")
    );
    let j: BundleJson = serde_json::from_slice(&body).unwrap();
    let b = Bundle::decode(&stored).unwrap();
    assert_eq!(j.signers.len(), 3);
    assert_eq!(j.signers.len(), b.signers.len());
    assert_eq!(j.slot, slot);
    assert_eq!(j.to_bundle(), b);
}

#[sqlx::test(migrator = "afterglow_aggregator::db::MIGRATOR")]
async fn bundle_conflicting_is_409(db: PgPool) {
    let fx = fixture(&db).await;
    let slot = slot_in(10, 5);
    finalize(&fx, slot).await;
    fx.sign(2, slot, MSG_B).await;
    fx.sign(4, slot, MSG_B).await;
    worker::run_once(&fx.st).await.unwrap();
    let e = expect_err(
        &fx,
        &format!("/v1/slots/{slot}/bundle"),
        StatusCode::CONFLICT,
        "conflicting",
    )
    .await;
    assert!(
        e.message.contains("conflict_after_finalization"),
        "{}",
        e.message
    );
}

#[sqlx::test(migrator = "afterglow_aggregator::db::MIGRATOR")]
async fn bundle_pending_is_404(db: PgPool) {
    let fx = fixture(&db).await;
    let slot = slot_in(10, 2);
    fx.sign(0, slot, MSG_A).await;
    worker::run_once(&fx.st).await.unwrap();
    expect_err(
        &fx,
        &format!("/v1/slots/{slot}/bundle"),
        StatusCode::NOT_FOUND,
        "not_finalized",
    )
    .await;
    expect_err(
        &fx,
        "/v1/slots/999/bundle",
        StatusCode::NOT_FOUND,
        "not_finalized",
    )
    .await;
}

#[sqlx::test(migrator = "afterglow_aggregator::db::MIGRATOR")]
async fn bundle_missing_object_is_500(db: PgPool) {
    let fx = fixture(&db).await;
    let slot = slot_in(10, 1);
    finalize(&fx, slot).await;
    // Uploaded: the outbox row is gone, so only the object can serve it.
    assert_eq!(upload::run_once(&fx.st).await.unwrap().created, 1);
    use object_store::ObjectStoreExt;
    let sha: Vec<u8> = sqlx::query_scalar("SELECT bundle_sha256 FROM slots WHERE slot = $1")
        .bind(slot as i64)
        .fetch_one(&db)
        .await
        .unwrap();
    fx.store
        .delete(&afterglow_aggregator::blobs::bundle_key(
            slot,
            &sha.try_into().unwrap(),
        ))
        .await
        .unwrap();
    expect_err(
        &fx,
        &format!("/v1/slots/{slot}/bundle"),
        StatusCode::INTERNAL_SERVER_ERROR,
        "internal",
    )
    .await;
}

#[sqlx::test(migrator = "afterglow_aggregator::db::MIGRATOR")]
async fn registry_json_verifies_bundle_offline(db: PgPool) {
    let fx = fixture(&db).await;
    let slot = slot_in(10, 1);
    finalize(&fx, slot).await;

    let reg: RegistryResponse = get_json(&fx, "/v1/epochs/10/registry").await;
    let stakes: StakesResponse = get_json(&fx, "/v1/epochs/10/stakes").await;
    assert_eq!(reg.epoch, 10);
    assert_eq!(reg.genesis_hash, GENESIS);
    assert_eq!(reg.entries.len(), 5);
    assert_eq!(stakes.total_stake, 100);
    assert_eq!(stakes.stakes.len(), 5);
    assert!(
        stakes
            .stakes
            .windows(2)
            .all(|w| w[0].identity < w[1].identity)
    );

    let (s, body) = get(&fx, &format!("/v1/slots/{slot}/bundle")).await;
    assert_eq!(s, StatusCode::OK);
    let bundle = Bundle::decode(&body).unwrap();
    assert_eq!(reg.hash, bundle.registry_hash);

    let entries: Vec<_> = reg.entries.iter().map(|e| e.to_entry()).collect();
    let map = stakes
        .stakes
        .iter()
        .map(|e| (e.identity, e.stake))
        .collect();
    assert_eq!(
        verify_bundle(&bundle, &entries, &map, stakes.total_stake, 6000),
        Ok(60)
    );
}

#[sqlx::test(migrator = "afterglow_aggregator::db::MIGRATOR")]
async fn validators_lists_current_keys_only(db: PgPool) {
    let fx = fixture(&db).await;
    let (new_reg, new_key) = register(&db, &fx.st, &fx.signers[0].kp, 50).await;
    sqlx::query("INSERT INTO validator_stats (identity, invalid_signatures) VALUES ($1, 4)")
        .bind(fx.signers[1].identity.to_vec())
        .execute(&db)
        .await
        .unwrap();

    let r: ValidatorsResponse = get_json(&fx, "/v1/validators").await;
    assert_eq!(r.validators.len(), 5);
    assert!(
        r.validators
            .windows(2)
            .all(|w| w[0].identity < w[1].identity)
    );
    let v0 = r
        .validators
        .iter()
        .find(|v| v.identity == fx.signers[0].identity)
        .unwrap();
    assert_eq!(v0.registration_id, new_reg);
    assert_eq!(v0.mldsa44_public_key, new_key.public_key());
    assert_eq!(v0.invalid_signatures, 0);
    let v1 = r
        .validators
        .iter()
        .find(|v| v.identity == fx.signers[1].identity)
        .unwrap();
    assert_eq!(v1.invalid_signatures, 4);
}

#[sqlx::test(migrator = "afterglow_aggregator::db::MIGRATOR")]
async fn unknown_epoch_404(db: PgPool) {
    let fx = fixture(&db).await;
    expect_err(
        &fx,
        "/v1/epochs/11/stakes",
        StatusCode::NOT_FOUND,
        "unknown_epoch",
    )
    .await;
    expect_err(
        &fx,
        "/v1/epochs/11/registry",
        StatusCode::NOT_FOUND,
        "unknown_epoch",
    )
    .await;
    expect_err(
        &fx,
        "/v1/epochs/x/registry",
        StatusCode::BAD_REQUEST,
        "bad_epoch",
    )
    .await;
}

#[sqlx::test(migrator = "afterglow_aggregator::db::MIGRATOR")]
async fn bundle_outbox_row_not_matching_sha_is_500(db: PgPool) {
    let fx = fixture(&db).await;
    let slot = slot_in(10, 1);
    finalize(&fx, slot).await;
    sqlx::query("UPDATE bundle_outbox SET bytes = 'junk' WHERE slot = $1")
        .bind(slot as i64)
        .execute(&db)
        .await
        .unwrap();
    expect_err(
        &fx,
        &format!("/v1/slots/{slot}/bundle"),
        StatusCode::INTERNAL_SERVER_ERROR,
        "internal",
    )
    .await;
}
