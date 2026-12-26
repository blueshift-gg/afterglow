//! Ingest and HTTP tests against [`FakeChain`].

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use afterglow::PREPARED_LEN;
use afterglow_client::registration::falcon_sign;
use afterglow_core::api::{AttestationPost, CheckpointState, CheckpointStatus, LatestResponse};
use afterglow_core::Attestation;
use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use pqcrypto_falcon::falcon512::{self, SecretKey};
use pqcrypto_traits::sign::PublicKey as _;
use solana_pubkey::Pubkey;
use tower::ServiceExt;

use crate::chain::{stake_set_data, FakeChain, LatestInfo};
use crate::http::{router, App};
use crate::ingest::{accept, Accepted, Reject};
use crate::state::{KeyEntry, State, StateConfig, MAX_AGE};

const GENESIS: [u8; 32] = [7; 32];
const SLOTS_PER_EPOCH: u64 = 10_000;
const TIP: u64 = 5_000;

struct Val {
    vote: Pubkey,
    sk: SecretKey,
    prepared: [u8; PREPARED_LEN],
}

fn val() -> Val {
    let (pk, sk) = falcon512::keypair();
    let prepared = solana_falcon512::Falcon512Pubkey::<false>::try_from_slice(pk.as_bytes())
        .unwrap()
        .try_prepare_pubkey()
        .unwrap();
    Val {
        vote: Pubkey::new_unique(),
        sk,
        prepared: *prepared.as_bytes(),
    }
}

fn test_config() -> StateConfig {
    StateConfig {
        tip_ttl: Duration::ZERO,
        missing_stake_set_ttl: Duration::ZERO,
        ..StateConfig::default()
    }
}

/// Validators with `stakes` (descending), all registered, in epoch 0's
/// stake set; the tip is at `TIP`.
struct Env {
    chain: FakeChain,
    state: State,
    vals: Vec<Val>,
}

impl Env {
    fn new(stakes: &[u64]) -> Self {
        let vals: Vec<Val> = stakes.iter().map(|_| val()).collect();
        let chain = FakeChain::new(GENESIS, SLOTS_PER_EPOCH);
        let entries: Vec<_> = vals.iter().zip(stakes).map(|(v, s)| (v.vote, *s)).collect();
        chain.with(|c| {
            c.slot = TIP;
            c.stake_sets.insert(0, stake_set_data(0, &entries));
            for v in &vals {
                c.falcon_keys.insert(v.vote, (v.prepared, 0));
            }
        });
        Env {
            chain,
            state: State::new(test_config()),
            vals,
        }
    }

    async fn accept(&self, p: AttestationPost) -> Result<Accepted, Reject> {
        accept(&self.state, &self.chain, p).await
    }
}

fn attestation(slot: u64, block: u8) -> Attestation {
    Attestation {
        slot,
        block_id: [block; 32],
        bank_hash: [block.wrapping_add(1); 32],
    }
}

fn post_with(v: &Val, a: &Attestation, genesis: &[u8; 32], sk: &SecretKey) -> AttestationPost {
    let m = a.message_bytes(genesis);
    AttestationPost {
        vote: v.vote.to_string(),
        slot: a.slot,
        message: hex::encode(m),
        signature: hex::encode(falcon_sign(sk, &m)),
    }
}

fn post(v: &Val, slot: u64, block: u8) -> AttestationPost {
    post_with(v, &attestation(slot, block), &GENESIS, &v.sk)
}

#[tokio::test]
async fn accepts_valid_attestation_and_accumulates_stake() {
    let e = Env::new(&[50, 30, 20]);
    let slot = TIP - 10;
    let a = e.accept(post(&e.vals[0], slot, 1)).await.unwrap();
    assert_eq!(
        a,
        Accepted {
            duplicate: false,
            signed_stake: 50,
            total_stake: 100
        }
    );
    let a = e.accept(post(&e.vals[2], slot, 1)).await.unwrap();
    assert_eq!((a.signed_stake, a.total_stake), (70, 100));

    let g = e.state.lock();
    assert_eq!(g.candidates.len(), 1);
    let c = g.candidates.values().next().unwrap();
    assert_eq!(c.epoch, 0);
    assert_eq!(c.message, attestation(slot, 1).message_bytes(&GENESIS));
    assert_eq!(c.signers.keys().copied().collect::<Vec<_>>(), vec![0, 2]);
    assert_eq!(c.signers[&2].vote, e.vals[2].vote);
    assert_eq!((c.signers[&2].stake, c.signers[&2].counter), (20, 0));
    assert_eq!(c.signed_stake, 70);
    assert_eq!(c.status, CheckpointState::Pending);
}

#[tokio::test]
async fn rejects_bad_encoding() {
    let e = Env::new(&[1]);
    let good = post(&e.vals[0], TIP, 1);
    let mut bad_vote = good.clone();
    bad_vote.vote = "not-base58!".into();
    let mut short_msg = good.clone();
    short_msg.message.truncate(250);
    let mut short_sig = good.clone();
    short_sig.signature.truncate(1000);
    let mut bad_prefix = good.clone();
    bad_prefix.message.replace_range(0..2, "00");
    for p in [bad_vote, short_msg, short_sig, bad_prefix] {
        assert_eq!(e.accept(p).await, Err(Reject::BadEncoding));
    }
}

#[tokio::test]
async fn rejects_wrong_genesis() {
    let e = Env::new(&[1]);
    let v = &e.vals[0];
    let p = post_with(v, &attestation(TIP, 1), &[8; 32], &v.sk);
    assert_eq!(e.accept(p).await, Err(Reject::WrongGenesis));
}

#[tokio::test]
async fn rejects_slot_mismatch() {
    let e = Env::new(&[1]);
    let mut p = post(&e.vals[0], TIP, 1);
    p.slot += 1;
    assert_eq!(e.accept(p).await, Err(Reject::SlotMismatch));
}

#[tokio::test]
async fn rejects_older_than_640() {
    let e = Env::new(&[1, 1]);
    assert_eq!(
        e.accept(post(&e.vals[0], TIP - MAX_AGE - 1, 1)).await,
        Err(Reject::TooOld)
    );
    e.accept(post(&e.vals[0], TIP - MAX_AGE, 1)).await.unwrap();
    // Far ahead of the tip is refused too.
    assert_eq!(
        e.accept(post(&e.vals[1], TIP + MAX_AGE + 1, 1)).await,
        Err(Reject::TooNew)
    );
}

#[tokio::test]
async fn rejects_not_newer_than_latest() {
    let e = Env::new(&[1]);
    e.chain.with(|c| {
        c.latest = Some(LatestInfo {
            slot: TIP - 100,
            quorum: Pubkey::new_unique(),
            message_hash: [0; 32],
        })
    });
    for slot in [TIP - 101, TIP - 100] {
        assert_eq!(
            e.accept(post(&e.vals[0], slot, 1)).await,
            Err(Reject::NotNewerThanLatest)
        );
    }
    e.accept(post(&e.vals[0], TIP - 99, 1)).await.unwrap();
}

#[tokio::test]
async fn rejects_epoch_without_stake_set() {
    let e = Env::new(&[1]);
    // The tip is early in epoch 1; epoch 0's set is published, epoch 1's is not.
    e.chain.with(|c| c.slot = SLOTS_PER_EPOCH + 100);
    let v = &e.vals[0];
    assert_eq!(
        e.accept(post(v, SLOTS_PER_EPOCH + 50, 1)).await,
        Err(Reject::NoStakeSet)
    );
    // A checkpoint from the end of epoch 0 still counts.
    e.accept(post(v, SLOTS_PER_EPOCH - 10, 1)).await.unwrap();
    // Once epoch 1's set appears, epoch 1 checkpoints are accepted.
    let entries = [(v.vote, 1)];
    e.chain
        .with(|c| c.stake_sets.insert(1, stake_set_data(1, &entries)));
    e.accept(post(v, SLOTS_PER_EPOCH + 50, 1)).await.unwrap();
}

#[tokio::test]
async fn stake_sets_are_cached() {
    let e = Env::new(&[1, 1]);
    e.accept(post(&e.vals[0], TIP, 1)).await.unwrap();
    e.accept(post(&e.vals[1], TIP, 1)).await.unwrap();
    assert_eq!(e.chain.with(|c| c.stake_set_fetches), 1);
}

#[tokio::test]
async fn rejects_unstaked_vote() {
    let e = Env::new(&[1]);
    let outsider = val();
    e.chain
        .with(|c| c.falcon_keys.insert(outsider.vote, (outsider.prepared, 0)));
    assert_eq!(
        e.accept(post(&outsider, TIP, 1)).await,
        Err(Reject::NotStaked)
    );
}

#[tokio::test]
async fn rejects_unregistered_vote() {
    let e = Env::new(&[1]);
    e.chain.with(|c| c.falcon_keys.clear());
    assert_eq!(
        e.accept(post(&e.vals[0], TIP, 1)).await,
        Err(Reject::NotRegistered)
    );
}

#[tokio::test]
async fn rejects_bad_signature() {
    let e = Env::new(&[1]);
    let v = &e.vals[0];
    let other = val();
    let p = post_with(v, &attestation(TIP, 1), &GENESIS, &other.sk);
    assert_eq!(e.accept(p).await, Err(Reject::BadSignature));
    assert!(e.state.lock().candidates.is_empty());
}

#[tokio::test]
async fn falcon_keys_are_cached_and_refetched_after_rotation() {
    let e = Env::new(&[1]);
    let v = &e.vals[0];
    e.accept(post(v, TIP - 64, 1)).await.unwrap();
    e.accept(post(v, TIP, 1)).await.unwrap();
    assert_eq!(e.chain.with(|c| c.falcon_key_fetches), 1);

    // The validator rotates; its next attestation is signed with the new key.
    let new = val();
    e.chain
        .with(|c| c.falcon_keys.insert(v.vote, (new.prepared, 1)));
    let p = post_with(v, &attestation(TIP + 1, 1), &GENESIS, &new.sk);
    e.accept(p).await.unwrap();
    assert_eq!(e.chain.with(|c| c.falcon_key_fetches), 2);
}

#[tokio::test]
async fn stale_key_is_refetched_and_old_key_signers_dropped() {
    let mut e = Env::new(&[3, 1]);
    e.state = State::new(StateConfig {
        falcon_key_ttl: Duration::ZERO,
        ..test_config()
    });
    let v = &e.vals[0];
    let a = attestation(TIP, 1);
    let with_a = post_with(v, &a, &GENESIS, &v.sk);
    assert_eq!(e.accept(with_a.clone()).await.unwrap().signed_stake, 3);
    e.accept(post(&e.vals[1], TIP - 64, 2)).await.unwrap();

    // Rotate onchain to key B (counter + 1).
    let b = val();
    e.chain
        .with(|c| c.falcon_keys.insert(v.vote, (b.prepared, 1)));
    // A fresh post with the old key no longer verifies, and the signer
    // stored under the old key is gone.
    let again_a = post_with(v, &a, &GENESIS, &v.sk);
    assert_eq!(e.accept(again_a).await, Err(Reject::BadSignature));
    {
        let g = e.state.lock();
        let c = &g.candidates[&(TIP, r_key(&a))];
        assert!(c.signers.is_empty());
        assert_eq!(c.signed_stake, 0);
        assert!(!g.vote_windows.contains_key(&(v.vote, TIP / 64)));
    }
    // The validator's real post (key B) for the same message is stored.
    let with_b = post_with(v, &a, &GENESIS, &b.sk);
    let r = e.accept(with_b).await.unwrap();
    assert_eq!((r.duplicate, r.signed_stake), (false, 3));
    assert_eq!(
        e.state.lock().candidates[&(TIP, r_key(&a))].signers[&0].counter,
        1
    );
}

fn r_key(a: &Attestation) -> [u8; 32] {
    use sha2::Digest;
    sha2::Sha256::digest(a.message_bytes(&GENESIS)).into()
}

#[tokio::test]
async fn failed_refetch_is_retryable_and_unchanged_key_is_bad_signature() {
    let e = Env::new(&[1]);
    let v = &e.vals[0];
    e.accept(post(v, TIP - 64, 1)).await.unwrap();
    let forged = post_with(v, &attestation(TIP, 1), &GENESIS, &val().sk);
    // Refetch succeeds and the key is unchanged: 422.
    assert_eq!(e.accept(forged.clone()).await, Err(Reject::BadSignature));
    // Refetch fails: 503.
    e.chain.with(|c| c.fail_falcon_key = true);
    assert_eq!(e.accept(forged).await, Err(Reject::ChainUnavailable));
    assert_eq!(
        Reject::ChainUnavailable.status(),
        StatusCode::SERVICE_UNAVAILABLE
    );
}

#[tokio::test]
async fn global_refetch_budget_limits_key_fetches() {
    let mut e = Env::new(&[1, 1, 1]);
    e.state = State::new(StateConfig {
        refetch_rate: (0, 2),
        ..test_config()
    });
    e.accept(post(&e.vals[0], TIP, 1)).await.unwrap();
    e.accept(post(&e.vals[1], TIP, 1)).await.unwrap();
    assert_eq!(
        e.accept(post(&e.vals[2], TIP, 1)).await,
        Err(Reject::RateLimited)
    );
    assert_eq!(e.chain.with(|c| c.falcon_key_fetches), 2);
}

fn key_entry(prepared: [u8; PREPARED_LEN], counter: u64) -> KeyEntry {
    KeyEntry {
        prepared,
        counter,
        refresh_at: std::time::Instant::now() + Duration::from_secs(3600),
        generation: 0,
    }
}

#[tokio::test]
async fn same_counter_new_bytes_between_verify_and_store_is_refused() {
    let e = Env::new(&[3, 1]);
    let v = &e.vals[0];
    e.accept(post(v, TIP - 64, 1)).await.unwrap(); // caches key A (counter 0)
    // finish_reregister installs key C without bumping the counter.
    let c = val();
    let (vote, c_prepared) = (v.vote, c.prepared);
    e.state.set_before_store(Box::new(move |st: &State| {
        st.apply_fetched(&vote, Some(key_entry(c_prepared, 0)));
    }));
    assert_eq!(e.accept(post(v, TIP, 1)).await, Err(Reject::KeyChanged));
    assert!(!e
        .state
        .lock()
        .candidates
        .contains_key(&(TIP, r_key(&attestation(TIP, 1)))));
    e.chain
        .with(|ch| ch.falcon_keys.insert(vote, (c_prepared, 0)));
    let r = e
        .accept(post_with(v, &attestation(TIP, 1), &GENESIS, &c.sk))
        .await
        .unwrap();
    assert_eq!((r.duplicate, r.signed_stake), (false, 3));
}

#[tokio::test]
async fn ignored_stale_fetch_pushes_back_the_refresh() {
    let e = Env::new(&[1]);
    let v = &e.vals[0];
    let past = std::time::Instant::now() - Duration::from_secs(1);
    e.state.lock().set_cached_key_raw(
        v.vote,
        KeyEntry {
            refresh_at: past,
            ..key_entry(v.prepared, 2)
        },
    );
    // A lagging node answers with counter 1: ignored, but not asked again
    // on every post.
    let got = e
        .state
        .apply_fetched(&v.vote, Some(key_entry(val().prepared, 1)));
    assert_eq!(got.map(|k| (k.prepared, k.counter)), Some((v.prepared, 2)));
    let cached = e.state.cached_falcon_key(&v.vote).unwrap();
    assert!(cached.refresh_at > std::time::Instant::now());
}

#[tokio::test]
async fn rotation_between_verify_and_store_refuses_the_old_key_signature() {
    let e = Env::new(&[3, 1]);
    let v = &e.vals[0];
    e.accept(post(v, TIP - 64, 1)).await.unwrap(); // caches key A (counter 0)
    let b = val();
    let (vote, b_prepared) = (v.vote, b.prepared);
    // Another task learns of the rotation to B right after this post was
    // verified against A, before it is stored.
    e.state.set_before_store(Box::new(move |st: &State| {
        st.apply_fetched(&vote, Some(key_entry(b_prepared, 1)));
    }));
    let a_post = post(v, TIP, 1);
    assert_eq!(e.accept(a_post).await, Err(Reject::KeyChanged));
    assert_eq!(Reject::KeyChanged.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert!(!e
        .state
        .lock()
        .candidates
        .contains_key(&(TIP, r_key(&attestation(TIP, 1)))));
    e.chain
        .with(|c| c.falcon_keys.insert(vote, (b_prepared, 1)));
    let b_post = post_with(v, &attestation(TIP, 1), &GENESIS, &b.sk);
    let r = e.accept(b_post).await.unwrap();
    assert_eq!((r.duplicate, r.signed_stake), (false, 3));
}

#[tokio::test]
async fn signer_under_an_older_counter_is_not_a_duplicate() {
    let e = Env::new(&[3, 1]);
    let v = &e.vals[0];
    let a = attestation(TIP, 1);
    e.accept(post(v, TIP, 1)).await.unwrap(); // stored under counter 0
    let b = val();
    // The cache moves to B without the old signer being dropped (a lost race).
    e.state
        .lock()
        .set_cached_key_raw(v.vote, key_entry(b.prepared, 1));
    let r = e.accept(post_with(v, &a, &GENESIS, &b.sk)).await.unwrap();
    assert_eq!((r.duplicate, r.signed_stake), (false, 3));
    let g = e.state.lock();
    let c = &g.candidates[&(TIP, r_key(&a))];
    assert_eq!((c.signers.len(), c.signers[&0].counter), (1, 1));
    assert_eq!(g.vote_windows[&(v.vote, TIP / 64)].len(), 1);
}

#[tokio::test]
async fn out_of_order_refetch_with_older_counter_is_ignored() {
    let e = Env::new(&[3, 1]);
    let v = &e.vals[0];
    let b = val();
    e.chain
        .with(|c| c.falcon_keys.insert(v.vote, (b.prepared, 1)));
    let r = e
        .accept(post_with(v, &attestation(TIP, 1), &GENESIS, &b.sk))
        .await
        .unwrap();
    assert_eq!(r.signed_stake, 3);
    // A slow RPC node answers with the pre-rotation key (counter 0).
    e.chain
        .with(|c| c.falcon_keys.insert(v.vote, (v.prepared, 0)));
    let got = e.state.fetch_falcon_key(&e.chain, &v.vote).await.unwrap();
    assert_eq!(got.map(|k| k.counter), Some(1));
    assert_eq!(
        e.state.cached_falcon_key(&v.vote).unwrap().prepared,
        b.prepared
    );
    assert_eq!(
        e.state.lock().candidates[&(TIP, r_key(&attestation(TIP, 1)))].signed_stake,
        3
    );
    // Same counter, different bytes counts as a change.
    let c = val();
    let changed = e
        .state
        .apply_fetched(&v.vote, Some(key_entry(c.prepared, 1)));
    assert_eq!(changed.unwrap().prepared, c.prepared);
    assert_eq!(
        e.state.lock().candidates[&(TIP, r_key(&attestation(TIP, 1)))].signed_stake,
        0
    );
}

#[tokio::test]
async fn failing_ttl_refetch_backs_off_per_vote() {
    let mut e = Env::new(&[1]);
    e.state = State::new(StateConfig {
        falcon_key_ttl: Duration::ZERO,
        refetch_backoff: Duration::from_secs(3600),
        ..test_config()
    });
    let v = &e.vals[0];
    e.accept(post(v, TIP - 64, 1)).await.unwrap();
    assert_eq!(e.chain.with(|c| c.falcon_key_fetches), 1);
    e.chain.with(|c| c.fail_falcon_key = true);
    for i in 2..7 {
        // The cached key keeps working.
        e.accept(post(v, TIP - 64 * i, 1)).await.unwrap();
    }
    // One failed attempt, then no more until the back-off ends.
    assert_eq!(e.chain.with(|c| c.falcon_key_fetches), 2);
}

#[test]
fn reject_all_is_indexed_by_discriminant() {
    for (i, r) in Reject::ALL.iter().enumerate() {
        assert_eq!(*r as usize, i, "{r:?}");
    }
}

#[tokio::test]
async fn spoofed_posts_do_not_block_the_honest_vote() {
    let e = Env::new(&[1]);
    let v = &e.vals[0];
    e.accept(post(v, TIP - 64, 1)).await.unwrap();
    let forger = val();
    for i in 0..20 {
        let p = post_with(v, &attestation(TIP, i), &GENESIS, &forger.sk);
        let r = e.accept(p).await;
        assert!(
            matches!(r, Err(Reject::BadSignature | Reject::RateLimited)),
            "{r:?}"
        );
    }
    // Refetches were rate limited...
    assert!(e.chain.with(|c| c.falcon_key_fetches) <= 6);
    // ...but the real key still verifies from the cache.
    e.accept(post(v, TIP, 1)).await.unwrap();
}

#[tokio::test]
async fn duplicate_post_is_idempotent() {
    let e = Env::new(&[3, 1]);
    let p = post(&e.vals[0], TIP, 1);
    e.accept(p.clone()).await.unwrap();
    let again = e.accept(p).await.unwrap();
    assert_eq!(
        again,
        Accepted {
            duplicate: true,
            signed_stake: 3,
            total_stake: 4
        }
    );
    // A restarted sidecar re-signs the same message (Falcon is randomized).
    let resigned = post(&e.vals[0], TIP, 1);
    assert!(e.accept(resigned).await.unwrap().duplicate);
    let g = e.state.lock();
    let c = g.candidates.values().next().unwrap();
    assert_eq!((c.signers.len(), c.signed_stake), (1, 3));
}

#[tokio::test]
async fn two_messages_same_slot_are_separate_candidates() {
    let e = Env::new(&[3, 2, 1]);
    e.accept(post(&e.vals[0], TIP, 1)).await.unwrap();
    let b = e.accept(post(&e.vals[1], TIP, 2)).await.unwrap();
    assert_eq!(b.signed_stake, 2);
    let c = e.accept(post(&e.vals[2], TIP, 1)).await.unwrap();
    assert_eq!(c.signed_stake, 4);
    assert_eq!(e.state.lock().candidates.len(), 2);
    let status = e.state.checkpoint(TIP).unwrap();
    assert_eq!(status.signed_stake, 4);
}

#[tokio::test]
async fn third_candidate_per_vote_per_window_rejected() {
    let e = Env::new(&[1]);
    let v = &e.vals[0];
    // The window is slot / 64, from the attestation's own slot: these are
    // all in window 77 (4928..=4991), an earlier window than the tip's (78).
    let w = 77 * 64;
    e.accept(post(v, w, 1)).await.unwrap();
    e.accept(post(v, w + 63, 2)).await.unwrap();
    assert_eq!(
        e.accept(post(v, w + 5, 3)).await,
        Err(Reject::TooManyCandidates)
    );
    // Same slot, different message is a third candidate too.
    assert_eq!(
        e.accept(post(v, w, 4)).await,
        Err(Reject::TooManyCandidates)
    );
    // Repeats of the two stored ones are still fine.
    assert!(e.accept(post(v, w, 1)).await.unwrap().duplicate);
    // The next window has its own allowance.
    e.accept(post(v, w + 64, 5)).await.unwrap();
}

// ---------------------------------------------------------------- HTTP

async fn call(app: &axum::Router, req: Request<Body>) -> (StatusCode, serde_json::Value) {
    let mut req = req;
    req.extensions_mut()
        .insert(ConnectInfo("10.0.0.1:1234".parse::<SocketAddr>().unwrap()));
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let json = serde_json::from_slice(&bytes)
        .unwrap_or_else(|_| serde_json::Value::String(String::from_utf8_lossy(&bytes).into()));
    (status, json)
}

fn post_req(body: impl Into<Body>) -> Request<Body> {
    Request::post("/v1/attestations")
        .header("content-type", "application/json")
        .body(body.into())
        .unwrap()
}

fn json_req(p: &AttestationPost) -> Request<Body> {
    post_req(serde_json::to_vec(p).unwrap())
}

fn get(path: &str) -> Request<Body> {
    Request::get(path).body(Body::empty()).unwrap()
}

#[tokio::test]
async fn http_returns_codes() {
    let Env { chain, state, vals } = Env::new(&[3, 1]);
    let app = Arc::new(App { state, chain });
    let r = router(app.clone());

    let ok = post(&vals[0], TIP, 1);
    let (s, body) = call(&r, json_req(&ok)).await;
    assert_eq!(s, StatusCode::ACCEPTED, "{body}");
    let (s, body) = call(&r, json_req(&ok)).await;
    assert_eq!(s, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["code"], "Duplicate");

    let (s, body) = call(&r, post_req("{not json")).await;
    assert_eq!(
        (s, &body["code"]),
        (StatusCode::BAD_REQUEST, &"BadEncoding".into())
    );
    let mut mismatch = post(&vals[1], TIP, 1);
    mismatch.slot += 1;
    let (s, body) = call(&r, json_req(&mismatch)).await;
    assert_eq!(
        (s, &body["code"]),
        (StatusCode::BAD_REQUEST, &"SlotMismatch".into())
    );

    let wrong = post_with(&vals[1], &attestation(TIP, 1), &[9; 32], &vals[1].sk);
    let (s, body) = call(&r, json_req(&wrong)).await;
    assert_eq!(
        (s, &body["code"]),
        (StatusCode::UNPROCESSABLE_ENTITY, &"WrongGenesis".into())
    );
    assert!(body["message"].is_string());

    let outsider = val();
    let (s, body) = call(&r, json_req(&post(&outsider, TIP, 1))).await;
    assert_eq!(
        (s, &body["code"]),
        (StatusCode::NOT_FOUND, &"NotStaked".into())
    );

    // Reads.
    let (s, body) = call(&r, get(&format!("/v1/checkpoints/{TIP}"))).await;
    assert_eq!(s, StatusCode::OK);
    let st: CheckpointStatus = serde_json::from_value(body).unwrap();
    assert_eq!(
        (st.signed_stake, st.total_stake, st.state),
        (3, 4, CheckpointState::Pending)
    );
    let (s, _) = call(&r, get("/v1/checkpoints/1")).await;
    assert_eq!(s, StatusCode::NOT_FOUND);

    let (s, _) = call(&r, get("/v1/latest")).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let quorum = Pubkey::new_unique();
    app.chain.with(|c| {
        c.latest = Some(LatestInfo {
            slot: 42,
            quorum,
            message_hash: [5; 32],
        })
    });
    let (s, body) = call(&r, get("/v1/latest")).await;
    assert_eq!(s, StatusCode::OK);
    let l: LatestResponse = serde_json::from_value(body).unwrap();
    assert_eq!(
        l,
        LatestResponse {
            slot: 42,
            quorum: quorum.to_string(),
            message_hash: hex::encode([5; 32])
        }
    );

    let (s, _) = call(&r, get("/health")).await;
    assert_eq!(s, StatusCode::OK);
    let (s, body) = call(&r, get("/metrics")).await;
    assert_eq!(s, StatusCode::OK);
    let text = body.as_str().unwrap();
    assert!(
        text.contains("afterglow_server_attestations_accepted_total 1"),
        "{text}"
    );
    assert!(text.contains("code=\"NotStaked\"} 1"), "{text}");
    assert!(text.contains("afterglow_server_candidates 1"), "{text}");

    // Epoch 1 has no stake set yet. (Moves the tip on, expiring the above.)
    app.chain.with(|c| c.slot = SLOTS_PER_EPOCH + 1);
    let (s, body) = call(&r, json_req(&post(&vals[1], SLOTS_PER_EPOCH, 1))).await;
    assert_eq!(
        (s, &body["code"]),
        (StatusCode::SERVICE_UNAVAILABLE, &"NoStakeSet".into())
    );
    let (_, body) = call(&r, get("/metrics")).await;
    assert!(body.as_str().unwrap().contains("code=\"NoStakeSet\"} 1"));
}

#[tokio::test]
async fn http_rate_limits_per_ip_and_caps_body() {
    let Env { chain, vals, .. } = Env::new(&[1]);
    let state = State::new(StateConfig {
        ip_rate: (0, 2),
        ..test_config()
    });
    let r = router(Arc::new(App { state, chain }));
    let p = post(&vals[0], TIP, 1);
    assert_eq!(call(&r, json_req(&p)).await.0, StatusCode::ACCEPTED);
    assert_eq!(call(&r, json_req(&p)).await.0, StatusCode::CONFLICT);
    let (s, body) = call(&r, json_req(&p)).await;
    assert_eq!(
        (s, &body["code"]),
        (StatusCode::TOO_MANY_REQUESTS, &"RateLimited".into())
    );

    let big = vec![b' '; 64 * 1024];
    let (s, _) = call(&r, post_req(big)).await;
    assert_eq!(s, StatusCode::PAYLOAD_TOO_LARGE);
}
