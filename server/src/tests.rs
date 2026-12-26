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
        paid_ip_rate: (1000, 1000),
        paid_rate: (1000, 1000),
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
    assert_eq!(c.signers[&2].stake, 20);
    assert_eq!(
        Some(c.signers[&2].generation),
        g.cached_generation(&e.vals[2].vote)
    );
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
    let g = e.state.lock();
    assert_eq!(
        Some(g.candidates[&(TIP, r_key(&a))].signers[&0].generation),
        g.cached_generation(&v.vote)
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
    assert_eq!(c.signers.len(), 1);
    assert_eq!(Some(c.signers[&0].generation), g.cached_generation(&v.vote));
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
    let app = Arc::new(App {
        state,
        chain,
        payer: None,
    });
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
    let r = router(Arc::new(App {
        state,
        chain,
        payer: None,
    }));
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

// ---------------------------------------------------------------- finalizer

use afterglow::{CLOSE, OPEN, REGISTER, ROTATE, SET_BLS_RECOVERY, VERIFY};
use afterglow_client::tx::{LIGHT_CU, REGISTER_CU, VERIFY_CU};
use afterglow_core::api::{KeyAction, KeyActionPost, SignedRegistration};
use std::sync::atomic::Ordering::Relaxed;

use crate::chain::SentTx;
use crate::finalizer;
use crate::purger;
use crate::submit::Payer;

fn payer() -> Payer {
    Payer {
        keypair: solana_keypair::Keypair::new(),
        priority_fee: 7,
        confirm_timeout: Duration::ZERO,
        confirm_poll: Duration::ZERO,
    }
}

fn init_latest(e: &Env) {
    e.chain.with(|c| {
        c.latest = Some(LatestInfo {
            slot: 0,
            quorum: Pubkey::default(),
            message_hash: [0; 32],
        })
    });
}

impl Env {
    async fn sign(&self, ranks: std::ops::Range<usize>, slot: u64, block: u8) {
        for v in &self.vals[ranks] {
            self.accept(post(v, slot, block)).await.unwrap();
        }
    }

    fn sent(&self) -> Vec<SentTx> {
        self.chain.with(|c| c.sent.clone())
    }
}

fn tags(sent: &[SentTx]) -> Vec<Vec<u8>> {
    sent.iter().map(SentTx::tags).collect()
}

#[tokio::test]
async fn finalizes_with_fewest_signers() {
    let e = Env::new(&[10; 10]);
    init_latest(&e);
    e.sign(0..10, TIP, 1).await;
    let p = payer();
    let f = finalizer::tick(&e.state, &e.chain, &p).await.unwrap();
    assert_eq!((f.slot, f.verify_txs, f.signers), (TIP, 2, 6));
    assert_eq!(f.message_hash, r_key(&attestation(TIP, 1)));

    let sent = e.sent();
    assert_eq!(tags(&sent), vec![vec![OPEN], vec![VERIFY], vec![VERIFY]]);
    assert!(sent
        .iter()
        .all(|t| t.ok && t.payer == p.pubkey() && t.priority_fee == Some(7)));
    assert_eq!(sent[0].cu_limit, Some(LIGHT_CU));
    assert_eq!(sent[1].cu_limit, Some(VERIFY_CU));
    assert_eq!(sent[1].ixs[0].verify_ranks(), vec![0, 1, 2, 3, 4]);
    assert_eq!(sent[2].ixs[0].verify_ranks(), vec![5]);

    let l = e.chain.with(|c| c.latest).unwrap();
    assert_eq!(
        (l.slot, l.quorum, l.message_hash),
        (TIP, f.quorum, f.message_hash)
    );
    assert_eq!(
        e.state.checkpoint(TIP).unwrap().state,
        CheckpointState::Finalized
    );
    assert_eq!(e.state.metrics.finalized.load(Relaxed), 1);
    assert_eq!(e.state.lock().opened.get(&f.quorum), Some(&TIP));
    // Nothing left to do.
    assert_eq!(finalizer::tick(&e.state, &e.chain, &p).await, None);
    assert_eq!(e.sent().len(), 3);
}

#[tokio::test]
async fn does_not_finalize_below_threshold() {
    let e = Env::new(&[10; 10]);
    init_latest(&e);
    e.sign(0..5, TIP, 1).await;
    let p = payer();
    assert_eq!(finalizer::tick(&e.state, &e.chain, &p).await, None);
    assert!(e.sent().is_empty());
    assert_eq!(
        e.state.checkpoint(TIP).unwrap().state,
        CheckpointState::Pending
    );
    e.sign(5..6, TIP, 1).await;
    let f = finalizer::tick(&e.state, &e.chain, &p).await.unwrap();
    assert_eq!(f.signers, 6);
}

#[tokio::test]
async fn skips_older_candidate_when_newer_reaches_threshold() {
    let e = Env::new(&[10; 10]);
    init_latest(&e);
    e.sign(0..10, TIP - 10, 1).await;
    e.sign(0..10, TIP, 2).await;
    let p = payer();
    let f = finalizer::tick(&e.state, &e.chain, &p).await.unwrap();
    assert_eq!(f.slot, TIP);
    let sent = e.sent();
    assert_eq!(sent.len(), 3);
    let open_msg: [u8; 126] = sent[0].ixs[0].data[1..].try_into().unwrap();
    assert_eq!(afterglow_client::ix::message_slot(&open_msg), TIP);
    assert_eq!(
        e.state.checkpoint(TIP - 10).unwrap().state,
        CheckpointState::Expired
    );
    // The older one is never attempted.
    assert_eq!(finalizer::tick(&e.state, &e.chain, &p).await, None);
    assert_eq!(e.sent().len(), 3);
}

#[tokio::test]
async fn bad_signature_batch_is_replanned_without_offender() {
    let e = Env::new(&[10; 10]);
    init_latest(&e);
    e.sign(0..10, TIP, 1).await;
    // Rank 2 rotates onchain after signing: its stored signature now fails
    // the program, and with it the whole first batch.
    let new = val();
    e.chain
        .with(|c| c.falcon_keys.insert(e.vals[2].vote, (new.prepared, 1)));
    let p = payer();
    let f = finalizer::tick(&e.state, &e.chain, &p).await.unwrap();
    assert_eq!((f.verify_txs, f.signers), (2, 6));
    let sent = e.sent();
    assert_eq!(
        tags(&sent),
        vec![vec![OPEN], vec![VERIFY], vec![VERIFY], vec![VERIFY]]
    );
    assert!(!sent[1].ok);
    assert_eq!(sent[1].ixs[0].verify_ranks(), vec![0, 1, 2, 3, 4]);
    assert_eq!(sent[2].ixs[0].verify_ranks(), vec![0, 1, 3, 4, 5]);
    assert_eq!(sent[3].ixs[0].verify_ranks(), vec![6]);
    assert_eq!(e.state.metrics.tx_failures.load(Relaxed), 1);
    let g = e.state.lock();
    let c = &g.candidates[&(TIP, r_key(&attestation(TIP, 1)))];
    assert!(!c.signers.contains_key(&2));
    assert_eq!(c.signed_stake, 90);
}

#[tokio::test]
async fn unblamed_verify_failures_keep_signers_and_retry_later() {
    let e = Env::new(&[10; 10]);
    init_latest(&e);
    e.sign(0..10, TIP, 1).await;
    e.chain.with(|c| {
        c.fail_tags.insert(VERIFY);
    });
    let p = payer();
    // The batch fails with every key still valid: it is left out for this
    // run, and the other half is short of 60%.
    assert_eq!(finalizer::tick(&e.state, &e.chain, &p).await, None);
    assert_eq!(tags(&e.sent()), vec![vec![OPEN], vec![VERIFY]]);
    assert_eq!(
        e.state.checkpoint(TIP).unwrap(),
        CheckpointStatus {
            slot: TIP,
            message_hash: hex::encode(r_key(&attestation(TIP, 1))),
            signed_stake: 100,
            total_stake: 100,
            state: CheckpointState::Pending,
        }
    );
    // Once verify works again, the open quorum is reused.
    e.chain.with(|c| c.fail_tags.clear());
    let f = finalizer::tick(&e.state, &e.chain, &p).await.unwrap();
    assert_eq!((f.verify_txs, f.signers), (2, 6));
    assert_eq!(e.sent().iter().filter(|t| t.tags() == [OPEN]).count(), 1);
}

#[tokio::test]
async fn purger_expires_and_closes_superseded() {
    let e = Env::new(&[10; 10]);
    init_latest(&e);
    e.chain.with(|c| c.balance = 123);
    let p = payer();
    e.sign(0..10, TIP - 100, 1).await;
    let a = finalizer::tick(&e.state, &e.chain, &p).await.unwrap();
    e.sign(0..10, TIP, 2).await;
    let b = finalizer::tick(&e.state, &e.chain, &p).await.unwrap();
    assert_eq!((a.slot, b.slot), (TIP - 100, TIP));
    // Each keeps its own state once the next one finalizes.
    let state_of = |slot| {
        e.state
            .lock()
            .candidates
            .range((slot, [0; 32])..=(slot, [0xff; 32]))
            .next()
            .unwrap()
            .1
            .status
    };
    assert_eq!(state_of(TIP - 100), CheckpointState::Finalized);
    assert_eq!(state_of(TIP), CheckpointState::Finalized);

    assert_eq!(purger::tick(&e.state, &e.chain, Some(&p)).await.unwrap(), 1);
    let last = e.sent().pop().unwrap();
    assert_eq!(last.tags(), vec![CLOSE]);
    assert!(last.ok);
    assert_eq!(last.ixs[0].accounts[0], a.quorum);
    assert_eq!(last.ixs[0].accounts[1], p.pubkey());
    e.chain.with(|c| {
        assert!(!c.accounts.contains_key(&a.quorum));
        assert!(c.accounts.contains_key(&b.quorum));
    });
    assert_eq!(
        e.state.lock().opened.keys().copied().collect::<Vec<_>>(),
        vec![b.quorum]
    );
    assert_eq!(e.state.metrics.payer_balance.load(Relaxed), 123);
    // The current Latest's quorum stays.
    assert_eq!(purger::tick(&e.state, &e.chain, Some(&p)).await.unwrap(), 0);

    // 640 slots on, the older candidate is dropped.
    e.chain.with(|c| c.slot = TIP - 100 + MAX_AGE + 1);
    purger::tick(&e.state, &e.chain, Some(&p)).await.unwrap();
    let slots: Vec<u64> = e.state.lock().candidates.keys().map(|k| k.0).collect();
    assert_eq!(slots, vec![TIP]);
}

// ---------------------------------------------------------------- paid

fn paid_app(e: Env, p: Option<Payer>) -> (axum::Router, Arc<App<FakeChain>>, Vec<Val>) {
    let Env { chain, state, vals } = e;
    let app = Arc::new(App {
        state,
        chain,
        payer: p,
    });
    (router(app.clone()), app, vals)
}

fn registration(vote: Pubkey) -> SignedRegistration {
    SignedRegistration {
        vote,
        falcon_pubkey: vec![1; 897],
        bls_signature: [2; 96],
        hints: [3; 576],
    }
}

fn paid_req(path: &str, body: &impl serde::Serialize) -> Request<Body> {
    Request::post(path)
        .header("content-type", "application/json")
        .body(Body::from(serde_json::to_vec(body).unwrap()))
        .unwrap()
}

#[tokio::test]
async fn registration_endpoint_rejects_unstaked_and_second_per_epoch() {
    let e = Env::new(&[3, 1]);
    e.chain.with(|c| c.falcon_keys.remove(&e.vals[0].vote));
    let p = payer();
    let payer_key = p.pubkey();
    let (r, app, vals) = paid_app(e, Some(p));
    let path = "/v1/registrations";

    let (s, body) = call(&r, paid_req(path, &registration(Pubkey::new_unique()))).await;
    assert_eq!(
        (s, &body["code"]),
        (StatusCode::NOT_FOUND, &"NotStaked".into())
    );
    let (s, body) = call(&r, paid_req(path, &registration(vals[1].vote))).await;
    assert_eq!(
        (s, &body["code"]),
        (StatusCode::CONFLICT, &"AlreadyRegistered".into())
    );
    let bad = Request::post(path)
        .header("content-type", "application/json")
        .body(Body::from("{\"vote\": 1}"))
        .unwrap();
    let (s, body) = call(&r, bad).await;
    assert_eq!(
        (s, &body["code"]),
        (StatusCode::BAD_REQUEST, &"BadEncoding".into())
    );
    assert!(app.chain.with(|c| c.sent.is_empty()));

    let (s, body) = call(&r, paid_req(path, &registration(vals[0].vote))).await;
    assert_eq!(s, StatusCode::ACCEPTED, "{body}");
    assert_eq!(body["confirmed"], true);
    let sent = app.chain.with(|c| c.sent.clone());
    assert_eq!(tags(&sent), vec![vec![REGISTER]]);
    assert_eq!(sent[0].cu_limit, Some(REGISTER_CU));
    assert_eq!(sent[0].payer, payer_key);
    assert_eq!(sent[0].ixs[0].accounts[1], vals[0].vote);
    let sig: solana_signature::Signature = body["signature"].as_str().unwrap().parse().unwrap();
    assert_eq!(
        app.chain.with(|c| c.statuses.get(&sig).copied()),
        Some(crate::chain::TxStatus::Ok)
    );

    let (s, body) = call(&r, paid_req(path, &registration(vals[0].vote))).await;
    assert_eq!(
        (s, &body["code"]),
        (StatusCode::TOO_MANY_REQUESTS, &"EpochLimit".into())
    );
    // A new epoch gives a new allowance.
    let entries = [(vals[0].vote, 3), (vals[1].vote, 1)];
    app.chain.with(|c| {
        c.slot = SLOTS_PER_EPOCH + 1;
        c.stake_sets.insert(1, stake_set_data(1, &entries));
    });
    let (s, body) = call(&r, paid_req(path, &registration(vals[0].vote))).await;
    assert_eq!(s, StatusCode::ACCEPTED, "{body}");
}

fn falcon_pubkey() -> (Vec<u8>, SecretKey) {
    let (pk, sk) = falcon512::keypair();
    (pk.as_bytes().to_vec(), sk)
}

#[tokio::test]
async fn key_action_endpoint_checks_signatures_and_releases_failed_allowance() {
    use afterglow_client::registration::{sign_recovery, sign_rotate};
    let e = Env::new(&[3, 1, 1]);
    e.chain.with(|c| c.falcon_keys.remove(&e.vals[2].vote));
    let (r, app, vals) = paid_app(e, Some(payer()));
    let path = "/v1/key-actions";
    let (new_pk, _) = falcon_pubkey();
    let rotate = |v: &Val, sk: &SecretKey| KeyActionPost {
        vote: v.vote.to_string(),
        action: KeyAction::Rotate {
            new_falcon_pubkey: hex::encode(&new_pk),
            signature: hex::encode(sign_rotate(sk, &v.vote, &new_pk, 0)),
        },
    };

    // Forged: refused before sending, allowance intact.
    let (s, body) = call(&r, paid_req(path, &rotate(&vals[0], &vals[1].sk))).await;
    assert_eq!(
        (s, &body["code"]),
        (StatusCode::UNPROCESSABLE_ENTITY, &"BadSignature".into())
    );
    let (s, body) = call(&r, paid_req(path, &rotate(&vals[2], &vals[2].sk))).await;
    assert_eq!(
        (s, &body["code"]),
        (StatusCode::NOT_FOUND, &"NotRegistered".into())
    );
    assert!(app.chain.with(|c| c.sent.is_empty()));

    let (s, body) = call(&r, paid_req(path, &rotate(&vals[0], &vals[0].sk))).await;
    assert_eq!(s, StatusCode::ACCEPTED, "{body}");
    assert_eq!(
        tags(&app.chain.with(|c| c.sent.clone())),
        vec![vec![ROTATE]]
    );
    let (s, body) = call(&r, paid_req(path, &rotate(&vals[0], &vals[0].sk))).await;
    assert_eq!(
        (s, &body["code"]),
        (StatusCode::TOO_MANY_REQUESTS, &"EpochLimit".into())
    );

    // A transaction the program rejects does not use up the allowance.
    let recovery = KeyActionPost {
        vote: vals[1].vote.to_string(),
        action: KeyAction::SetBlsRecovery {
            enabled: false,
            signature: hex::encode(sign_recovery(&vals[1].sk, &vals[1].vote, false, 0)),
        },
    };
    app.chain.with(|c| {
        c.fail_tags.insert(SET_BLS_RECOVERY);
    });
    let (s, body) = call(&r, paid_req(path, &recovery)).await;
    assert_eq!(
        (s, &body["code"]),
        (
            StatusCode::UNPROCESSABLE_ENTITY,
            &"TransactionFailed".into()
        )
    );
    app.chain.with(|c| c.fail_tags.clear());
    let (s, body) = call(&r, paid_req(path, &recovery)).await;
    assert_eq!(s, StatusCode::ACCEPTED, "{body}");

    // Malformed fields.
    let mut short = rotate(&vals[1], &vals[1].sk);
    if let KeyAction::Rotate { signature, .. } = &mut short.action {
        signature.truncate(10);
    }
    let (s, _) = call(&r, paid_req(path, &short)).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn paid_endpoints_limit_per_ip_and_need_a_payer() {
    let mut e = Env::new(&[1]);
    e.state = State::new(StateConfig {
        paid_ip_rate: (0, 1),
        ..test_config()
    });
    let (r, _, vals) = paid_app(e, None);
    let req = || paid_req("/v1/registrations", &registration(vals[0].vote));
    let (s, body) = call(&r, req()).await;
    assert_eq!(
        (s, &body["code"]),
        (StatusCode::SERVICE_UNAVAILABLE, &"NoPayer".into())
    );
    let (s, body) = call(&r, req()).await;
    assert_eq!(
        (s, &body["code"]),
        (StatusCode::TOO_MANY_REQUESTS, &"RateLimited".into())
    );
}

#[tokio::test]
async fn ensure_latest_initializes_once() {
    let e = Env::new(&[1]);
    let p = payer();
    finalizer::ensure_latest(&e.state, &e.chain, &p)
        .await
        .unwrap();
    assert_eq!(tags(&e.sent()), vec![vec![afterglow::INIT_LATEST]]);
    assert_eq!(e.chain.with(|c| c.latest.map(|l| l.slot)), Some(0));
    finalizer::ensure_latest(&e.state, &e.chain, &p)
        .await
        .unwrap();
    assert_eq!(e.sent().len(), 1);
}
