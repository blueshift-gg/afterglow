//! Ingest and HTTP tests against [`FakeChain`].

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use afterglow::PREPARED_LEN;
use afterglow_client::registration::falcon_sign;
use afterglow_core::api::{
    AttestationAccepted, AttestationPost, CheckpointEvent, CheckpointState, CheckpointStatus,
    LatestResponse,
};
use afterglow_core::{Attestation, Cadence, CANDIDATE_LIFETIME};
use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use pqcrypto_falcon::falcon512::{self, SecretKey};
use pqcrypto_traits::sign::PublicKey as _;
use solana_pubkey::Pubkey;
use tower::ServiceExt;

use crate::chain::LatestInfo;
use crate::fake::{stake_set_data, FakeChain, KeyMeta};
use crate::http::{router, serve_until, App};
use crate::ingest::{accept, Accepted, Reject};
use crate::state::{Auth, KeyEntry, State, StateConfig, CLOSE_DELAY};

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
        balance_ttl: Duration::ZERO,
        paid_ip_rate: (1000, 1000),
        paid_rate: (1000, 1000),
        // These tests post arbitrary slots on a chain with no blocks
        // modelled; `checked` turns the check on.
        check_checkpoints: false,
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
        bank_hash: [block; 32],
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
            total_stake: 100,
            lock_recommended: false,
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
    assert_eq!(c.status, CheckpointState::FinalOffchain);
}

#[tokio::test]
async fn rejects_bad_encoding() {
    let e = Env::new(&[1]);
    let good = post(&e.vals[0], TIP, 1);
    let mut bad_vote = good.clone();
    bad_vote.vote = "not-base58!".into();
    let mut short_msg = good.clone();
    short_msg.message.truncate(good.message.len() - 2);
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
async fn rejects_older_than_candidate_lifetime() {
    let e = Env::new(&[1, 1]);
    assert_eq!(
        e.accept(post(&e.vals[0], TIP - CANDIDATE_LIFETIME - 1, 1))
            .await,
        Err(Reject::TooOld)
    );
    e.accept(post(&e.vals[0], TIP - CANDIDATE_LIFETIME, 1))
        .await
        .unwrap();
    // Far ahead of the tip is refused too.
    assert_eq!(
        e.accept(post(&e.vals[1], TIP + crate::ingest::MAX_LEAD_SLOTS + 1, 1))
            .await,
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

/// Keys due for a refresh soon are read in one call; a key the node says
/// is gone (a lagging node: keys are never closed) stays cached.
#[tokio::test]
async fn refresh_keys_reads_due_keys_together() {
    use std::time::Instant;
    let e = Env::new(&[1, 1, 1]);
    let soon = Instant::now() + Duration::from_secs(30);
    let later = Instant::now() + Duration::from_secs(3600);
    let lagging = Pubkey::new_unique();
    {
        let mut g = e.state.lock();
        for v in &e.vals[..2] {
            g.set_cached_key_raw(
                v.vote,
                KeyEntry {
                    refresh_at: soon,
                    ..key_entry(v.prepared, 0)
                },
            );
        }
        let v = &e.vals[2];
        g.set_cached_key_raw(
            v.vote,
            KeyEntry {
                refresh_at: later,
                ..key_entry(v.prepared, 0)
            },
        );
        g.set_cached_key_raw(
            lagging,
            KeyEntry {
                refresh_at: soon,
                ..key_entry([1; PREPARED_LEN], 0)
            },
        );
    }
    let before = e.chain.with(|c| c.falcon_key_fetches);
    assert_eq!(e.state.refresh_keys(&e.chain).await.unwrap(), 3);
    assert_eq!(e.chain.with(|c| c.falcon_key_fetches), before + 1);
    let refresh_at = |v: &Pubkey| e.state.cached_falcon_key(v).unwrap().refresh_at;
    assert!(refresh_at(&e.vals[0].vote) > soon);
    assert!(refresh_at(&e.vals[1].vote) > soon);
    assert_eq!(refresh_at(&e.vals[2].vote), later);
    assert!(e.state.cached_falcon_key(&lagging).is_some());
    // Nothing due: no call.
    assert_eq!(e.state.refresh_keys(&e.chain).await.unwrap(), 0);
    assert_eq!(e.chain.with(|c| c.falcon_key_fetches), before + 1);
}

/// Warming reads the given votes' keys in one call and caches the
/// registered ones.
#[tokio::test]
async fn warm_keys_caches_registered_votes() {
    let e = Env::new(&[1, 1]);
    let unregistered = Pubkey::new_unique();
    let votes = [e.vals[0].vote, unregistered, e.vals[1].vote];
    assert_eq!(e.state.warm_keys(&e.chain, &votes).await.unwrap(), 2);
    assert_eq!(e.chain.with(|c| c.falcon_key_fetches), 1);
    assert!(e.state.cached_falcon_key(&e.vals[0].vote).is_some());
    assert!(e.state.cached_falcon_key(&e.vals[1].vote).is_some());
    assert!(e.state.cached_falcon_key(&unregistered).is_none());
    // A first post needs no fetch now.
    e.accept(post(&e.vals[0], TIP, 1)).await.unwrap();
    assert_eq!(e.chain.with(|c| c.falcon_key_fetches), 1);
    // At startup: every vote of the tip's epoch's stake set.
    let e = Env::new(&[1, 1, 1]);
    assert_eq!(e.state.warm_epoch_keys(&e.chain, TIP).await.unwrap(), 3);
    assert_eq!(e.chain.with(|c| c.falcon_key_fetches), 1);
    assert_eq!(
        e.state
            .warm_epoch_keys(&e.chain, SLOTS_PER_EPOCH)
            .await
            .unwrap(),
        0
    );
}

/// After a failed `verify`, its signers' keys are read in one call per
/// batch, not one each.
#[tokio::test]
async fn failed_verify_reads_its_signers_keys_together() {
    let e = Env::new(&[10; 10]);
    init_latest(&e);
    let p = payer();
    e.sign(0..10, TIP, 1).await;
    e.chain.with(|c| {
        c.fail_tags.insert(VERIFY);
    });
    let before = e.chain.with(|c| c.falcon_key_fetches);
    finalizer::tick(&e.state, &e.chain, &p).await;
    // Two batches of five failed.
    assert_eq!(e.chain.with(|c| c.falcon_key_fetches), before + 2);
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
async fn rejects_vote_not_registered_by_the_checkpoint() {
    let e = Env::new(&[1]);
    let v = &e.vals[0];
    e.chain.with(|c| c.falcon_keys.clear());
    assert_eq!(e.accept(post(v, TIP, 1)).await, Err(Reject::NotRegistered));
    // Registered at the tip: nothing it signs from before counts.
    e.chain.with(|c| {
        c.falcon_keys.insert(v.vote, (v.prepared, 1));
        c.key_meta.entry(v.vote).or_default().registered_slot = TIP;
    });
    assert_eq!(
        e.accept(post(v, TIP - 1, 1)).await,
        Err(Reject::NotRegistered)
    );
    e.accept(post(v, TIP, 1)).await.unwrap();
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
        // It was the candidate's only signer, so the candidate went too.
        assert!(!g.candidates.contains_key(&(TIP, r_key(&a))));
        let window = Cadence::DEFAULT.window_start(TIP);
        assert!(!g.vote_windows.contains_key(&(v.vote, window)));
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

#[tokio::test]
async fn key_action_that_keeps_the_key_keeps_its_signatures() {
    let mut e = Env::new(&[3, 1]);
    e.state = State::new(StateConfig {
        falcon_key_ttl: Duration::ZERO,
        ..test_config()
    });
    let v = &e.vals[0];
    e.accept(post(v, TIP, 1)).await.unwrap();
    // `set_bls_recovery` onchain: the counter moves, the key does not.
    e.chain
        .with(|c| c.falcon_keys.insert(v.vote, (v.prepared, 1)));
    let r = e.accept(post(v, TIP, 1)).await.unwrap();
    assert_eq!((r.duplicate, r.signed_stake), (true, 3));
}

#[tokio::test]
async fn checkpoint_status_prefers_the_onchain_winner() {
    let e = Env::new(&[3, 1]);
    e.accept(post(&e.vals[0], TIP, 1)).await.unwrap();
    e.accept(post(&e.vals[1], TIP, 2)).await.unwrap();
    // The chain finalized the candidate with less stake stored here.
    let winner = r_key(&attestation(TIP, 2));
    e.chain.with(|c| {
        c.latest = Some(LatestInfo {
            slot: TIP,
            quorum: Pubkey::new_unique(),
            message_hash: winner,
        })
    });
    e.state.tip(&e.chain).await.unwrap();
    let st = e.state.checkpoint(TIP).unwrap();
    assert_eq!(
        (st.message_hash, st.state),
        (hex::encode(winner), CheckpointState::Finalized)
    );

    // Still finalized once `Latest` has moved on.
    e.chain.with(|c| c.latest.as_mut().unwrap().slot = TIP + 64);
    e.state.tip(&e.chain).await.unwrap();
    let st = e.state.checkpoint(TIP).unwrap();
    assert_eq!(
        (st.message_hash, st.state),
        (hex::encode(winner), CheckpointState::Finalized)
    );
}

fn key_entry(prepared: [u8; PREPARED_LEN], counter: u64) -> KeyEntry {
    KeyEntry {
        prepared,
        counter,
        refresh_at: std::time::Instant::now() + Duration::from_secs(3600),
        registered_slot: 0,
        generation: 0,
        bls_recovery: true,
        pending: false,
    }
}

#[tokio::test]
async fn same_counter_new_bytes_between_verify_and_store_is_refused() {
    let e = Env::new(&[3, 1]);
    let v = &e.vals[0];
    e.accept(post(v, TIP - 64, 1)).await.unwrap(); // caches key A (counter 0)
                                                   // Key C with the same counter (an old finish_reregister).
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
    assert_eq!(
        g.vote_windows[&(v.vote, Cadence::DEFAULT.window_start(TIP))].len(),
        1
    );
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
    assert!(e.state.lock().candidates.is_empty());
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
            total_stake: 4,
            lock_recommended: false,
        }
    );
    // A restarted sidecar re-signs the same message (Falcon is randomized).
    let resigned = post(&e.vals[0], TIP, 1);
    assert!(e.accept(resigned).await.unwrap().duplicate);
    let g = e.state.lock();
    let c = g.candidates.values().next().unwrap();
    assert_eq!((c.signers.len(), c.signed_stake), (1, 3));
}

/// A vote that rotated its key and signs a checkpoint again is checked,
/// not answered "Duplicate" from the cache, however fresh the cached key.
#[tokio::test]
async fn repost_under_a_rotated_key_replaces_the_old_signature() {
    let mut e = Env::new(&[3, 1]);
    e.state = State::new(StateConfig {
        falcon_key_ttl: Duration::from_secs(3600),
        ..test_config()
    });
    let v = &e.vals[0];
    let a = attestation(TIP, 1);
    e.accept(post_with(v, &a, &GENESIS, &v.sk)).await.unwrap();
    let b = val();
    e.chain
        .with(|c| c.falcon_keys.insert(v.vote, (b.prepared, 1)));
    let with_b = post_with(v, &a, &GENESIS, &b.sk);
    let r = e.accept(with_b.clone()).await.unwrap();
    assert_eq!((r.duplicate, r.signed_stake), (false, 3));
    assert!(e.accept(with_b).await.unwrap().duplicate);
}

/// A FalconKey account is never closed: a node that says the key is gone
/// is behind, and must not cost the vote its key and signatures.
#[tokio::test]
async fn absent_answer_for_a_cached_key_is_ignored() {
    let e = Env::new(&[3, 1]);
    let v = &e.vals[0];
    e.accept(post(v, TIP, 1)).await.unwrap();
    e.chain.with(|c| c.falcon_keys.remove(&v.vote));
    let got = e.state.fetch_falcon_key(&e.chain, &v.vote).await.unwrap();
    assert_eq!(got.map(|k| k.prepared), Some(v.prepared));
    let g = e.state.lock();
    assert_eq!(g.candidates.values().next().unwrap().signed_stake, 3);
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
    // The window (of the default cadence, 64 slots from 0) is the
    // attestation's own slot's, not the tip's: these are
    // all in window 77 (4928..=4991), an earlier window than the tip's (78).
    let w = 77 * 64;
    e.accept(post(v, w, 1)).await.unwrap();
    e.accept(post(v, w + 63, 2)).await.unwrap();
    assert_eq!(
        e.accept(post(v, w + 5, 3)).await,
        Err(Reject::TooManyCandidates)
    );
    // Two messages for one slot are stored, and counted as equivocation.
    assert_eq!(e.state.metrics.equivocations.load(Relaxed), 0);
    e.accept(post(v, w - 64, 1)).await.unwrap();
    e.accept(post(v, w - 64, 2)).await.unwrap();
    assert_eq!(e.state.metrics.equivocations.load(Relaxed), 1);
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

/// A vote's two-candidate allowance is per window of the coordinator's
/// cadence (the modulo slots from a checkpoint): 4991, 4950 and 4900 are one
/// 128-slot window (4864..4992), though under 64 they would be two.
#[tokio::test]
async fn candidate_cap_counts_windows_of_the_cadence() {
    let mut e = Env::new(&[3, 1]);
    e.state = State::new(StateConfig {
        cadence: Cadence { modulo: 128 },
        ..test_config()
    });
    let v = &e.vals[0];
    e.accept(post(v, 4991, 1)).await.unwrap();
    e.accept(post(v, 4950, 2)).await.unwrap();
    assert_eq!(
        e.accept(post(v, 4900, 3)).await,
        Err(Reject::TooManyCandidates)
    );
}

// ---------------------------------------------------------------- HTTP

/// `GET /v1/cadence` is the configured cadence.
#[tokio::test]
async fn cadence_endpoint_serves_the_configured_schedule() {
    let Env { chain, .. } = Env::new(&[1]);
    let state = State::new(StateConfig {
        cadence: Cadence { modulo: 128 },
        ..test_config()
    });
    let app = Arc::new(App {
        state,
        chain,
        payer: None,
    });
    let r = router(app);
    assert_eq!(
        call(&r, get("/v1/cadence")).await,
        (StatusCode::OK, serde_json::json!({"modulo": 128}))
    );
}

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
    assert_eq!(body["signed_stake"], 3);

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
        (3, 4, CheckpointState::FinalOffchain)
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
        text.contains("afterglow_coordinator_attestations_accepted_total 1"),
        "{text}"
    );
    assert!(text.contains("code=\"NotStaked\"} 1"), "{text}");
    assert!(
        text.contains("afterglow_coordinator_candidates 1"),
        "{text}"
    );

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

fn xff_req(p: &AttestationPost, xff: &str) -> Request<Body> {
    let mut req = json_req(p);
    req.headers_mut()
        .insert("x-forwarded-for", xff.parse().unwrap());
    req
}

/// The test peer is 10.0.0.1 (see `call`). With one post per IP allowed, a
/// fresh client IP is a fresh bucket.
fn one_post_per_ip(chain: FakeChain, trusted_proxies: &str) -> axum::Router {
    let state = State::new(StateConfig {
        ip_rate: (0, 1),
        trusted_proxies: trusted_proxies.parse().unwrap(),
        ..test_config()
    });
    router(Arc::new(App {
        state,
        chain,
        payer: None,
    }))
}

#[tokio::test]
async fn http_takes_client_ip_from_xff_only_behind_a_trusted_proxy() {
    let Env { chain, vals, .. } = Env::new(&[1]);
    let r = one_post_per_ip(chain, "10.0.0.0/8, 192.168.1.1");
    let p = post(&vals[0], TIP, 1);
    // Client 1.2.3.4 behind two trusted hops: its own bucket.
    assert_eq!(
        call(&r, xff_req(&p, "1.2.3.4, 192.168.1.1")).await.0,
        StatusCode::ACCEPTED
    );
    assert_eq!(
        call(&r, xff_req(&p, "1.2.3.4")).await.0,
        StatusCode::TOO_MANY_REQUESTS
    );
    // A spoofed left-most entry does not pick the bucket: 5.6.7.8 is the
    // right-most untrusted address.
    assert_eq!(
        call(&r, xff_req(&p, "1.2.3.4, 5.6.7.8")).await.0,
        StatusCode::CONFLICT
    );
    assert_eq!(
        call(&r, xff_req(&p, "1.2.3.4, 5.6.7.8")).await.0,
        StatusCode::TOO_MANY_REQUESTS
    );
}

#[tokio::test]
async fn http_ignores_xff_from_an_untrusted_peer() {
    let Env { chain, vals, .. } = Env::new(&[1]);
    // The peer 10.0.0.1 is not trusted: the header is ignored.
    let r = one_post_per_ip(chain, "192.168.0.0/16");
    let p = post(&vals[0], TIP, 1);
    assert_eq!(
        call(&r, xff_req(&p, "1.2.3.4")).await.0,
        StatusCode::ACCEPTED
    );
    assert_eq!(
        call(&r, xff_req(&p, "5.6.7.8")).await.0,
        StatusCode::TOO_MANY_REQUESTS
    );
}

// ---------------------------------------------------------------- finalizer

use afterglow::{CLOSE, OPEN, REGISTER, REQUEST_REREGISTER, ROTATE, SET_BLS_RECOVERY, VERIFY};
use afterglow_client::tx::{verify_cu, LIGHT_CU, REGISTER_CU};
use afterglow_core::api::{KeyAction, KeyActionPost, SignedRegistration};

use std::sync::atomic::Ordering::Relaxed;

use crate::fake::SentTx;
use crate::finalizer;
use crate::purger;
use crate::tx::Payer;

fn payer() -> Payer {
    Payer {
        keypair: solana_keypair::Keypair::new(),
        priority_fee: 7,
        confirm_timeout: Duration::from_secs(60),
        confirm_poll: Duration::ZERO,
        resend_every: Duration::ZERO,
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
    assert_eq!(sent[1].cu_limit, Some(verify_cu(5)));
    assert_eq!(sent[2].cu_limit, Some(verify_cu(1)));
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
    assert_eq!(
        e.state.lock().opened.get(&f.quorum).map(|o| o.slot),
        Some(TIP)
    );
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

/// Below 60% of stake the finalizer has nothing to do, and must not ask the
/// RPC every tick for it.
#[tokio::test]
async fn idle_finalizer_leaves_the_rpc_alone() {
    let e = Env::new(&[10; 10]);
    init_latest(&e);
    e.sign(0..1, TIP, 1).await;
    // Older than `tip_ttl`, younger than the idle limit.
    let age = |by: Duration| {
        let mut g = e.state.lock();
        let tip = g.tip.as_mut().unwrap();
        tip.at = tip.at.checked_sub(by).unwrap();
    };
    let p = payer();
    let before = e.chain.with(|c| c.latest_fetches);
    age(Duration::from_secs(1));
    assert_eq!(finalizer::tick(&e.state, &e.chain, &p).await, None);
    assert_eq!(e.chain.with(|c| c.latest_fetches), before);
    // It still looks now and then.
    age(Duration::from_secs(5));
    assert_eq!(finalizer::tick(&e.state, &e.chain, &p).await, None);
    assert_eq!(e.chain.with(|c| c.latest_fetches), before + 1);
    // And finalizes at once when there is something to finalize.
    e.sign(1..6, TIP, 1).await;
    assert!(finalizer::tick(&e.state, &e.chain, &p).await.is_some());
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
    let open_msg: [u8; afterglow::MESSAGE_LEN] = sent[0].ixs[0].data[1..].try_into().unwrap();
    assert_eq!(afterglow_client::ix::message_slot(&open_msg), TIP);
    assert_eq!(
        e.state.checkpoint(TIP - 10).unwrap().state,
        CheckpointState::Superseded
    );
    // The older one is never attempted.
    assert_eq!(finalizer::tick(&e.state, &e.chain, &p).await, None);
    assert_eq!(e.sent().len(), 3);
}

/// A quorum whose transactions were not confirmed in time is finished before
/// a newer candidate is started: otherwise each attempt would be abandoned
/// for the next window's, and nothing would ever finalize.
#[tokio::test]
async fn unconfirmed_attempt_is_resumed_before_a_newer_candidate() {
    let e = Env::new(&[10; 10]);
    init_latest(&e);
    e.sign(0..10, TIP - 10, 1).await;
    let mut p = payer();
    p.confirm_timeout = Duration::from_millis(20);
    e.chain.with(|c| c.drop_sends = usize::MAX);
    assert_eq!(finalizer::tick(&e.state, &e.chain, &p).await, None);
    e.sign(0..10, TIP, 2).await;
    e.chain.with(|c| c.drop_sends = 0);
    let f = finalizer::tick(&e.state, &e.chain, &p).await.unwrap();
    assert_eq!(f.slot, TIP - 10);
    // Then the newer one.
    let f = finalizer::tick(&e.state, &e.chain, &p).await.unwrap();
    assert_eq!(f.slot, TIP);
}

/// But not for ever: a quorum that never confirms gives way.
#[tokio::test]
async fn resuming_an_attempt_is_bounded() {
    let e = Env::new(&[10; 10]);
    init_latest(&e);
    e.sign(0..10, TIP - 10, 1).await;
    let mut p = payer();
    p.confirm_timeout = Duration::from_millis(20);
    e.chain.with(|c| c.drop_sends = usize::MAX);
    assert_eq!(finalizer::tick(&e.state, &e.chain, &p).await, None);
    e.sign(0..10, TIP, 2).await;
    for _ in 0..4 {
        assert_eq!(finalizer::tick(&e.state, &e.chain, &p).await, None);
    }
    e.chain.with(|c| c.drop_sends = 0);
    let f = finalizer::tick(&e.state, &e.chain, &p).await.unwrap();
    assert_eq!(f.slot, TIP);
}

/// The last `verify` lands after its confirm timeout: the next tick only sees
/// `Latest` there already, and it still counts, once.
#[tokio::test]
async fn late_landing_finalization_is_counted_once() {
    let e = Env::new(&[10; 10]);
    init_latest(&e);
    e.sign(0..10, TIP, 1).await;
    let mut p = payer();
    p.confirm_timeout = Duration::from_millis(20);
    e.chain.with(|c| c.hide_verifies = true);
    assert_eq!(finalizer::tick(&e.state, &e.chain, &p).await, None);
    assert_eq!(e.chain.with(|c| c.latest.unwrap().slot), TIP);
    for _ in 0..2 {
        assert_eq!(finalizer::tick(&e.state, &e.chain, &p).await, None);
    }
    assert_eq!(e.state.metrics.finalized.load(Relaxed), 1);
}

#[tokio::test]
async fn failed_batch_is_replanned_without_offenders() {
    let e = Env::new(&[10; 10]);
    init_latest(&e);
    e.sign(0..10, TIP, 1).await;
    // Rank 2 rotates onchain after signing, and rank 3's registration lands
    // again after the checkpoint (a fork): the program refuses both, and with
    // them the whole first batch. The second batch, sent with it, lands; the
    // rest is re-planned without ranks 2 and 3.
    let new = val();
    e.chain.with(|c| {
        c.falcon_keys.insert(e.vals[2].vote, (new.prepared, 1));
        let meta = c.key_meta.entry(e.vals[3].vote).or_default();
        meta.registered_slot = TIP + 1;
    });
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
    assert_eq!(sent[2].ixs[0].verify_ranks(), vec![5]);
    assert_eq!(sent[3].ixs[0].verify_ranks(), vec![0, 1, 4, 6, 7]);
    assert_eq!(e.state.metrics.tx_failures.load(Relaxed), 1);
    let g = e.state.lock();
    let c = &g.candidates[&(TIP, r_key(&attestation(TIP, 1)))];
    assert!(!c.signers.contains_key(&2) && !c.signers.contains_key(&3));
    assert_eq!(c.signed_stake, 80);
}

fn env_with(stakes: &[u64], cfg: StateConfig) -> Env {
    let mut e = Env::new(stakes);
    e.state = State::new(cfg);
    e
}

fn no_backoff() -> StateConfig {
    StateConfig {
        retry_backoff: (Duration::ZERO, Duration::ZERO),
        ..test_config()
    }
}

#[tokio::test]
async fn unblamed_verify_failures_keep_signers_and_retry_later() {
    let e = env_with(&[10; 10], no_backoff());
    init_latest(&e);
    e.sign(0..10, TIP, 1).await;
    e.chain.with(|c| {
        c.fail_tags.insert(VERIFY);
    });
    let p = payer();
    // Both batches fail with every key still valid: they are left out for
    // this run, and the other signers are short of 60%.
    assert_eq!(finalizer::tick(&e.state, &e.chain, &p).await, None);
    assert_eq!(
        tags(&e.sent()),
        vec![vec![OPEN], vec![VERIFY], vec![VERIFY]]
    );
    assert_eq!(
        e.state.checkpoint(TIP).unwrap(),
        CheckpointStatus {
            slot: TIP,
            message_hash: hex::encode(r_key(&attestation(TIP, 1))),
            bank_hash: hex::encode([1u8; 32]),
            signed_stake: 100,
            locked_stake: 0,
            signers: 10,
            total_stake: 100,
            // Final offchain; the attempt failing does not change that.
            state: CheckpointState::FinalOffchain,
        }
    );
    // Once verify works again, the open quorum is reused.
    e.chain.with(|c| c.fail_tags.clear());
    let f = finalizer::tick(&e.state, &e.chain, &p).await.unwrap();
    assert_eq!((f.verify_txs, f.signers), (2, 6));
    assert_eq!(e.sent().iter().filter(|t| t.tags() == [OPEN]).count(), 1);
    assert!(e.state.lock().finalize_failures.is_empty());
}

#[tokio::test]
async fn persistent_unblamed_failure_gives_up_after_bounded_sends() {
    let e = env_with(&[10; 10], no_backoff());
    init_latest(&e);
    e.sign(0..10, TIP, 1).await;
    e.chain.with(|c| {
        c.fail_tags.insert(VERIFY);
    });
    let p = payer();
    for _ in 0..50 {
        assert_eq!(finalizer::tick(&e.state, &e.chain, &p).await, None);
    }
    // One open, then both batches failing per attempt, five attempts.
    assert_eq!(e.sent().len(), 1 + 2 * 5);
    assert_eq!(e.state.metrics.finalize_giveups.load(Relaxed), 1);
    assert_eq!(
        e.state.checkpoint(TIP).unwrap().state,
        CheckpointState::Expired
    );
}

/// The slot is not in the cluster's SlotHashes (another fork's bank hash, or
/// aged out): the candidate can never be opened, so it expires at once.
#[tokio::test]
async fn open_unknown_slot_hash_marks_expired() {
    let e = env_with(&[10; 10], no_backoff());
    init_latest(&e);
    e.sign(0..10, TIP, 1).await;
    e.chain.with(|c| {
        c.unknown_slot_hashes.insert(TIP);
    });
    let p = payer();
    for _ in 0..5 {
        assert_eq!(finalizer::tick(&e.state, &e.chain, &p).await, None);
    }
    let sent = e.sent();
    assert_eq!(tags(&sent), vec![vec![OPEN]]);
    assert_eq!(sent[0].error, Some("UnknownSlotHash"));
    assert_eq!(
        e.state.checkpoint(TIP).unwrap().state,
        CheckpointState::Expired
    );
    assert!(e.state.lock().finalize_failures.is_empty());
}

/// A candidate past `CANDIDATE_LIFETIME` behind the tip is not opened: the
/// slot would be about to leave SlotHashes. (The tip refresh drops it before
/// the finalizer picks; the finalizer also refuses to open it.)
#[tokio::test]
async fn candidate_past_lifetime_is_not_opened() {
    let e = env_with(&[10; 10], no_backoff());
    init_latest(&e);
    e.sign(0..10, TIP, 1).await;
    e.chain.with(|c| c.slot = TIP + CANDIDATE_LIFETIME + 1);
    let p = payer();
    assert_eq!(finalizer::tick(&e.state, &e.chain, &p).await, None);
    assert!(e.sent().is_empty());
    assert_eq!(e.state.checkpoint(TIP), None);
    // At exactly CANDIDATE_LIFETIME behind, a new candidate still opens.
    let s = TIP + 1;
    e.sign(0..10, s, 1).await;
    e.chain.with(|c| c.slot = s + CANDIDATE_LIFETIME);
    let f = finalizer::tick(&e.state, &e.chain, &p).await.unwrap();
    assert_eq!(f.slot, s);
}

#[tokio::test]
async fn failed_attempts_back_off() {
    let e = Env::new(&[10; 10]); // default back-off: 2 s, doubling
    init_latest(&e);
    e.sign(0..10, TIP, 1).await;
    e.chain.with(|c| {
        c.fail_tags.insert(OPEN);
    });
    let p = payer();
    for _ in 0..5 {
        assert_eq!(finalizer::tick(&e.state, &e.chain, &p).await, None);
    }
    assert_eq!(tags(&e.sent()), vec![vec![OPEN]]);
    let key = (TIP, r_key(&attestation(TIP, 1)));
    let f = e.state.lock().finalize_failures[&key];
    assert_eq!(f.count, 1);
    let wait = f.retry_at.unwrap() - std::time::Instant::now();
    assert!(
        wait > Duration::from_secs(1) && wait <= Duration::from_secs(2),
        "{wait:?}"
    );
    // Doubling, capped.
    let mut f2 = f;
    for _ in 0..10 {
        e.state.record_failure(&mut f2, std::time::Instant::now());
    }
    let wait = f2.retry_at.unwrap() - std::time::Instant::now();
    assert!(
        wait > Duration::from_secs(59) && wait <= Duration::from_secs(60),
        "{wait:?}"
    );
}

#[tokio::test]
async fn latest_reaching_the_slot_abandons_the_candidate() {
    // The coordinator's view of Latest is stale (long tip TTL).
    let e = env_with(
        &[10; 10],
        StateConfig {
            tip_ttl: Duration::from_secs(3600),
            ..test_config()
        },
    );
    init_latest(&e);
    e.sign(0..10, TIP, 1).await;
    e.chain.with(|c| {
        c.latest = Some(LatestInfo {
            slot: TIP,
            quorum: Pubkey::new_unique(),
            message_hash: [9; 32],
        })
    });
    let p = payer();
    assert_eq!(finalizer::tick(&e.state, &e.chain, &p).await, None);
    assert!(e.sent().is_empty());
    assert_eq!(
        e.state.checkpoint(TIP).unwrap().state,
        CheckpointState::Superseded
    );
}

#[tokio::test]
async fn tick_initializes_missing_latest_with_back_off() {
    let e = Env::new(&[10; 10]);
    let p = payer();
    e.chain.with(|c| {
        c.fail_tags.insert(afterglow::INIT_LATEST);
    });
    finalizer::tick(&e.state, &e.chain, &p).await;
    finalizer::tick(&e.state, &e.chain, &p).await;
    assert_eq!(tags(&e.sent()), vec![vec![afterglow::INIT_LATEST]]);
    // Once the back-off has passed, it is tried again.
    e.chain.with(|c| c.fail_tags.clear());
    e.state.lock().init_latest_after = None;
    finalizer::tick(&e.state, &e.chain, &p).await;
    assert_eq!(e.chain.with(|c| c.latest.map(|l| l.slot)), Some(0));
}

fn decoded_sig(p: &AttestationPost) -> [u8; 666] {
    hex::decode(&p.signature).unwrap().try_into().unwrap()
}

#[tokio::test]
async fn plan_credits_stake_already_onchain() {
    let e = Env::new(&[10; 10]);
    init_latest(&e);
    e.sign(0..10, TIP, 1).await;
    // Someone else already verified ranks 6..10 (40%).
    let other = payer();
    let a = attestation(TIP, 1);
    let msg = a.message_bytes(&GENESIS);
    let quorum = afterglow_client::ix::quorum_address(TIP, &msg);
    let table = Pubkey::new_from_array(afterglow::stakes::STAKES_CURRENT);
    let items: Vec<_> = (6..10)
        .map(|r| {
            (
                r as u16,
                e.vals[r].vote,
                decoded_sig(&post(&e.vals[r], TIP, 1)),
            )
        })
        .collect();
    for ix in [
        afterglow_client::ix::open(&other.pubkey(), &table, &msg),
        afterglow_client::ix::verify(&quorum, &table, &items),
    ] {
        let r = crate::tx::send(&e.state, &e.chain, &other, &[ix], verify_cu(5)).await;
        assert!(matches!(r, Ok(crate::tx::Sent::Ok(_))), "{r:?}");
    }
    let p = payer();
    let f = finalizer::tick(&e.state, &e.chain, &p).await.unwrap();
    // Only the 20% still missing: ranks 0 and 1, one transaction.
    assert_eq!((f.verify_txs, f.signers), (1, 6));
    assert_eq!(e.sent().last().unwrap().ixs[0].verify_ranks(), vec![0, 1]);
}

/// Opens the quorum for `(TIP, block)` from another payer.
async fn open_as_someone_else(e: &Env, block: u8) {
    let msg = attestation(TIP, block).message_bytes(&GENESIS);
    let table = Pubkey::new_from_array(afterglow::stakes::STAKES_CURRENT);
    let other = payer();
    let ix = afterglow_client::ix::open(&other.pubkey(), &table, &msg);
    let r = crate::tx::send(&e.state, &e.chain, &other, &[ix], LIGHT_CU).await;
    assert!(matches!(r, Ok(crate::tx::Sent::Ok(_))), "{r:?}");
}

#[tokio::test]
async fn verify_batches_are_in_flight_together() {
    let e = Env::new(&[10; 10]);
    init_latest(&e);
    e.sign(0..10, TIP, 1).await;
    open_as_someone_else(&e, 1).await;
    // Nothing confirms until both verify transactions have been sent.
    e.chain.with(|c| c.confirm_after_sent = c.sent.len() + 2);
    let p = Payer {
        confirm_timeout: Duration::from_millis(200),
        ..payer()
    };
    let f = finalizer::tick(&e.state, &e.chain, &p).await.unwrap();
    assert_eq!((f.verify_txs, f.signers), (2, 6));
}

#[tokio::test]
async fn open_that_loses_a_race_is_not_a_failure() {
    let e = Env::new(&[10; 10]);
    init_latest(&e);
    e.sign(0..10, TIP, 1).await;
    open_as_someone_else(&e, 1).await;
    // The finalizer looks before the other open is visible, and sends its own.
    e.chain.with(|c| c.miss_quorum_reads = 1);
    let f = finalizer::tick(&e.state, &e.chain, &payer()).await.unwrap();
    assert_eq!(f.signers, 6);
    let opens: Vec<bool> = e
        .sent()
        .iter()
        .filter(|t| t.tags() == [OPEN])
        .map(|t| t.ok)
        .collect();
    assert_eq!(opens, vec![true, false]);
    assert!(e.state.lock().finalize_failures.is_empty());
}

#[tokio::test]
async fn finalizes_against_previous_after_stake_rotation() {
    let e = Env::new(&[10; 10]);
    init_latest(&e);
    e.sign(0..10, TIP, 1).await;
    // The stakes program publishes epoch 1: epoch 0 moves to `previous`.
    let entries: Vec<_> = e.vals.iter().map(|v| (v.vote, 10)).collect();
    e.chain
        .with(|c| c.stake_sets.insert(1, stake_set_data(1, &entries)));
    let p = payer();
    let f = finalizer::tick(&e.state, &e.chain, &p).await.unwrap();
    assert_eq!(f.signers, 6);
    let previous = Pubkey::new_from_array(afterglow::stakes::STAKES_PREVIOUS);
    let sent = e.sent();
    assert_eq!(sent[0].ixs[0].accounts[2], previous); // open
    assert!(sent[1..].iter().all(|t| t.ixs[0].accounts[1] == previous)); // verify
                                                                         // The model refuses the wrong table, as the program does.
    let other = payer();
    let a = attestation(TIP + 1, 1).message_bytes(&GENESIS);
    let current = Pubkey::new_from_array(afterglow::stakes::STAKES_CURRENT);
    let r = crate::tx::send(
        &e.state,
        &e.chain,
        &other,
        &[afterglow_client::ix::open(&other.pubkey(), &current, &a)],
        LIGHT_CU,
    )
    .await
    .unwrap();
    assert!(matches!(r, crate::tx::Sent::Failed(..)));
    assert_eq!(e.sent().last().unwrap().error, Some("WrongEpoch"));
}

#[tokio::test]
async fn send_resends_until_confirmed_and_gives_up_at_expiry() {
    use crate::tx::{send, Sent};
    let e = Env::new(&[1]);
    let p = payer();
    // The first send is lost; the resend lands.
    e.chain.with(|c| c.drop_sends = 1);
    let ix = afterglow_client::ix::init_latest(&p.pubkey());
    let r = send(&e.state, &e.chain, &p, std::slice::from_ref(&ix), LIGHT_CU)
        .await
        .unwrap();
    assert!(matches!(r, Sent::Ok(_)), "{r:?}");
    assert_eq!(e.chain.with(|c| (c.sends, c.sent.len())), (2, 1));

    // Every send is lost: resent until the blockhash expires.
    e.chain.with(|c| {
        c.drop_sends = usize::MAX;
        c.blocks_per_call = 1;
        c.blockhash_valid_for = 3;
        c.latest = None;
    });
    let before = e.chain.with(|c| c.sends);
    let r = send(&e.state, &e.chain, &p, &[ix], LIGHT_CU).await.unwrap();
    assert!(matches!(r, Sent::Unconfirmed(_)), "{r:?}");
    let sends = e.chain.with(|c| c.sends) - before;
    assert!((2..=4).contains(&sends), "{sends}");
}

/// Sends waiting at once share one blockhash and one status and height poll
/// per tick, instead of each asking for its own.
#[tokio::test]
async fn concurrent_sends_share_polls() {
    use crate::tx::{send, Sent};
    let e = Env::new(&[1]);
    let p = payer();
    e.chain.with(|c| c.pending_polls = 3);
    // Eight different transactions (each `close` fails: nothing to close).
    let ixs: Vec<_> = (0..8)
        .map(|_| afterglow_client::ix::close(&Pubkey::new_unique(), &p.pubkey()))
        .collect();
    let sends = ixs
        .iter()
        .map(|ix| send(&e.state, &e.chain, &p, std::slice::from_ref(ix), LIGHT_CU));
    for r in futures_util::future::join_all(sends).await {
        assert!(matches!(r.unwrap(), Sent::Failed(..)));
    }
    let (blockhashes, statuses, heights) = e
        .chain
        .with(|c| (c.blockhashes, c.status_calls, c.height_calls));
    assert_eq!(blockhashes, 1);
    // Three pending ticks and the one that answers; the first tick may take
    // one more, for the sends that arrived while its poll was out.
    assert!((4..=5).contains(&statuses), "{statuses} status calls");
    assert!((2..=4).contains(&heights), "{heights} height calls");
}

/// A status poll that fails (or hangs until its timeout) fails every send
/// that was waiting for it: they try again next tick instead of each
/// running its own poll, one after another, behind the lock.
#[tokio::test]
async fn failed_status_poll_is_shared() {
    use crate::tx::{send, Sent};
    let e = Env::new(&[1]);
    let p = Payer {
        confirm_timeout: Duration::ZERO,
        ..payer()
    };
    e.chain.with(|c| c.confirm_down = true);
    let ixs: Vec<_> = (0..8)
        .map(|_| afterglow_client::ix::close(&Pubkey::new_unique(), &p.pubkey()))
        .collect();
    let sends = ixs
        .iter()
        .map(|ix| send(&e.state, &e.chain, &p, std::slice::from_ref(ix), LIGHT_CU));
    for r in futures_util::future::join_all(sends).await {
        assert!(matches!(r.unwrap(), Sent::Unconfirmed(_)));
    }
    assert_eq!(e.chain.with(|c| c.status_calls), 1);
    // So is a failed blockhash fetch.
    e.chain.with(|c| c.blockhash_down = true);
    e.state.txs.forget_blockhash();
    let sends = ixs
        .iter()
        .map(|ix| send(&e.state, &e.chain, &p, std::slice::from_ref(ix), LIGHT_CU));
    for r in futures_util::future::join_all(sends).await {
        assert!(r.is_err());
    }
    assert_eq!(e.chain.with(|c| c.blockhash_fetches), 2);
}

/// A shared blockhash must not make a retry byte-identical to an earlier
/// transaction: the cluster would answer with that one's status.
#[tokio::test]
async fn identical_rebuild_gets_a_fresh_blockhash() {
    use crate::tx::{send, Sent};
    let e = Env::new(&[1]);
    let p = payer();
    let ix = afterglow_client::ix::init_latest(&p.pubkey());
    let first = send(&e.state, &e.chain, &p, std::slice::from_ref(&ix), LIGHT_CU);
    assert!(matches!(first.await.unwrap(), Sent::Ok(_)));
    // Runs again: `Latest` exists now, so this one fails. The node hands
    // out the same blockhash once more before a new one.
    e.chain.with(|c| c.repeat_blockhash = 1);
    let again = send(&e.state, &e.chain, &p, &[ix], LIGHT_CU).await.unwrap();
    assert!(matches!(again, Sent::Failed(..)), "{again:?}");
    assert_eq!(e.chain.with(|c| (c.sent.len(), c.blockhashes)), (2, 2));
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

    // A superseded quorum stays readable for CLOSE_DELAY slots, then is closed.
    // A tick reads Latest, the payer's balance and the quorums in one call.
    let reads = || {
        e.chain
            .with(|c| (c.snapshot_calls, c.balance_reads, c.latest_fetches))
    };
    let before = reads();
    assert_eq!(purger::tick(&e.state, &e.chain, Some(&p)).await.unwrap(), 0);
    assert_eq!(reads(), (before.0 + 1, before.1 + 1, before.2));
    e.chain
        .with(|c| c.latest.as_mut().unwrap().slot = TIP - 100 + CLOSE_DELAY + 1);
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

    // CANDIDATE_LIFETIME slots on, the older candidate is dropped.
    e.chain
        .with(|c| c.slot = TIP - 100 + CANDIDATE_LIFETIME + 1);
    purger::tick(&e.state, &e.chain, Some(&p)).await.unwrap();
    let slots: Vec<u64> = e.state.lock().candidates.keys().map(|k| k.0).collect();
    assert_eq!(slots, vec![TIP]);
}

/// Without a payer there is nothing to close: a tick reads no accounts.
#[tokio::test]
async fn purger_without_payer_reads_no_accounts() {
    let e = Env::new(&[10; 10]);
    init_latest(&e);
    purger::tick(&e.state, &e.chain, None).await.unwrap();
    assert_eq!(
        e.chain.with(|c| (c.snapshot_calls, c.balance_reads)),
        (0, 0)
    );
}

/// The finalizer takes the stake set from the cache: no full read of it per
/// attempt, only its header.
#[tokio::test]
async fn finalize_reads_the_stake_set_from_the_cache() {
    let e = Env::new(&[10; 10]);
    init_latest(&e);
    let p = payer();
    e.sign(0..10, TIP - 64, 1).await;
    assert!(finalizer::tick(&e.state, &e.chain, &p).await.is_some());
    e.sign(0..10, TIP, 1).await;
    assert!(finalizer::tick(&e.state, &e.chain, &p).await.is_some());
    // The one read is ingest's first.
    assert_eq!(e.chain.with(|c| c.stake_set_fetches), 1);
}

/// After `current` rotated into `previous`, the finalizer opens and
/// verifies against `previous`, with the cached contents.
#[tokio::test]
async fn finalize_follows_a_rotated_stake_set() {
    let e = Env::new(&[10; 10]);
    init_latest(&e);
    let p = payer();
    e.sign(0..10, TIP, 1).await;
    let entries: Vec<_> = e.vals.iter().map(|v| (v.vote, 10)).collect();
    e.chain
        .with(|c| c.stake_sets.insert(1, stake_set_data(1, &entries)));
    let f = finalizer::tick(&e.state, &e.chain, &p).await.unwrap();
    assert_eq!(f.slot, TIP);
    let previous = Pubkey::new_from_array(afterglow::stakes::STAKES_PREVIOUS);
    assert!(e
        .sent()
        .iter()
        .all(|t| t.ixs[0].accounts.contains(&previous)));
    assert_eq!(e.chain.with(|c| c.stake_set_fetches), 1);
}

#[tokio::test]
async fn purger_keeps_quorum_newer_than_latest_and_backs_off_failed_closes() {
    let e = Env::new(&[10; 10]);
    init_latest(&e);
    let p = payer();
    // Opened at TIP, never finalized (verify keeps failing).
    e.sign(0..10, TIP, 1).await;
    e.chain.with(|c| {
        c.fail_tags.insert(VERIFY);
    });
    finalizer::tick(&e.state, &e.chain, &p).await;
    assert_eq!(purger::tick(&e.state, &e.chain, Some(&p)).await.unwrap(), 0);
    assert_eq!(e.state.lock().opened.len(), 1);
    assert!(!e.sent().iter().any(|t| t.tags() == [CLOSE]));

    // Latest moves past it, but closes fail: one attempt, then back-off.
    e.chain.with(|c| {
        c.latest.as_mut().unwrap().slot = TIP + CLOSE_DELAY + 1;
        c.fail_tags.insert(CLOSE);
    });
    for _ in 0..3 {
        assert_eq!(purger::tick(&e.state, &e.chain, Some(&p)).await.unwrap(), 0);
    }
    assert_eq!(e.sent().iter().filter(|t| t.tags() == [CLOSE]).count(), 1);
    let o = *e.state.lock().opened.values().next().unwrap();
    assert_eq!(o.failures.count, 1);
}

#[tokio::test]
async fn restart_recovers_quorums_the_payer_opened() {
    let e = Env::new(&[10; 10]);
    init_latest(&e);
    let p = payer();
    e.sign(0..10, TIP - 100, 1).await;
    let a = finalizer::tick(&e.state, &e.chain, &p).await.unwrap();
    // Another payer's quorum is not ours to close.
    let other = payer();
    let msg = attestation(TIP, 2).message_bytes(&GENESIS);
    let table = Pubkey::new_from_array(afterglow::stakes::STAKES_CURRENT);
    crate::tx::send(
        &e.state,
        &e.chain,
        &other,
        &[afterglow_client::ix::open(&other.pubkey(), &table, &msg)],
        LIGHT_CU,
    )
    .await
    .unwrap();

    let restarted = State::new(test_config());
    assert_eq!(
        purger::recover_opened(&restarted, &e.chain, &p)
            .await
            .unwrap(),
        1
    );
    assert_eq!(
        restarted.lock().opened.get(&a.quorum).map(|o| o.slot),
        Some(TIP - 100)
    );
    e.chain
        .with(|c| c.latest.as_mut().unwrap().slot = TIP + CLOSE_DELAY);
    assert_eq!(
        purger::tick(&restarted, &e.chain, Some(&p)).await.unwrap(),
        1
    );
}

// ---------------------------------------------------------------- paid

use afterglow_client::registration::{
    bls_keypair, sign_cancel, sign_recovery, sign_register, sign_reregister, sign_rotate,
};

fn paid_app(e: Env, p: Option<Payer>) -> (axum::Router, Arc<App<FakeChain>>, Vec<Val>) {
    let Env { chain, state, vals } = e;
    let app = Arc::new(App {
        state,
        chain,
        payer: p,
    });
    (router(app.clone()), app, vals)
}

fn paid_req(path: &str, body: &impl serde::Serialize) -> Request<Body> {
    Request::post(path)
        .header("content-type", "application/json")
        .body(Body::from(serde_json::to_vec(body).unwrap()))
        .unwrap()
}

fn falcon_pubkey() -> (Vec<u8>, SecretKey) {
    let (pk, sk) = falcon512::keypair();
    (pk.as_bytes().to_vec(), sk)
}

/// A voter whose Alpenglow BLS key the vote account `vote` carries.
fn voter_for(chain: &FakeChain, vote: Pubkey) -> solana_keypair::Keypair {
    let voter = solana_keypair::Keypair::new();
    let pk = solana_bls_signatures::PubkeyCompressed::from(*bls_keypair(&voter).public).0;
    chain.with(|c| c.bls_keys.insert(vote, pk));
    voter
}

fn move_to_epoch(app: &App<FakeChain>, vals: &[Val], epoch: u64) {
    let entries: Vec<_> = vals.iter().map(|v| (v.vote, 1)).collect();
    app.chain.with(|c| {
        c.slot = epoch * SLOTS_PER_EPOCH + 1;
        c.stake_sets.insert(epoch, stake_set_data(epoch, &entries));
    });
}

async fn expect(r: &axum::Router, req: Request<Body>, status: StatusCode, code: &str) {
    let (s, body) = call(r, req).await;
    assert_eq!(
        (s, body["code"].as_str().unwrap_or("")),
        (status, code),
        "{body}"
    );
}

#[tokio::test]
async fn registration_endpoint_rejects_unstaked_and_second_per_epoch() {
    // Two global tokens: refused requests must not spend them.
    let e = env_with(
        &[1, 1, 1],
        StateConfig {
            paid_rate: (0, 2),
            ..test_config()
        },
    );
    e.chain.with(|c| {
        c.falcon_keys.remove(&e.vals[0].vote);
        c.falcon_keys.remove(&e.vals[2].vote);
    });
    let voter = voter_for(&e.chain, e.vals[0].vote);
    let p = payer();
    let payer_key = p.pubkey();
    let (r, app, vals) = paid_app(e, Some(p));
    let path = "/v1/registrations";
    let (pk, sk) = falcon_pubkey();
    let vote = vals[0].vote;
    let unprocessable = StatusCode::UNPROCESSABLE_ENTITY;

    let outsider = Pubkey::new_unique();
    let req = |reg: &SignedRegistration| paid_req(path, reg);
    expect(
        &r,
        req(&sign_register(&voter, outsider, &pk)),
        StatusCode::NOT_FOUND,
        "NotStaked",
    )
    .await;
    expect(
        &r,
        req(&sign_register(&voter, vals[1].vote, &pk)),
        StatusCode::CONFLICT,
        "AlreadyRegistered",
    )
    .await;
    let bad = Request::post(path)
        .header("content-type", "application/json")
        .body(Body::from("{\"vote\": 1}"))
        .unwrap();
    expect(&r, bad, StatusCode::BAD_REQUEST, "BadEncoding").await;
    expect(
        &r,
        req(&sign_register(&voter, vote, &[1; 897])),
        unprocessable,
        "BadFalconKey",
    )
    .await;
    // Signed by another voter, or with tampered hints.
    let forged = sign_register(&solana_keypair::Keypair::new(), vote, &pk);
    expect(&r, req(&forged), unprocessable, "BadSignature").await;
    let mut hints = sign_register(&voter, vote, &pk);
    hints.hints[0] ^= 1;
    expect(&r, req(&hints), unprocessable, "BadSignature").await;
    // A vote account without a BLS key.
    expect(
        &r,
        req(&sign_register(&voter, vals[2].vote, &pk)),
        unprocessable,
        "NoBlsKey",
    )
    .await;
    assert!(app.chain.with(|c| c.sends == 0));

    let (s, body) = call(&r, req(&sign_register(&voter, vote, &pk))).await;
    assert_eq!(s, StatusCode::ACCEPTED, "{body}");
    assert_eq!(body["confirmed"], true);
    let sent = app.chain.with(|c| c.sent.clone());
    assert_eq!(tags(&sent), vec![vec![REGISTER]]);
    assert!(sent[0].ok);
    assert_eq!(sent[0].cu_limit, Some(REGISTER_CU));
    assert_eq!(sent[0].payer, payer_key);
    assert_eq!(app.chain.with(|c| c.falcon_keys[&vote].1), 1);
    let sig: solana_signature::Signature = body["signature"].as_str().unwrap().parse().unwrap();
    assert_eq!(
        app.chain.with(|c| c.statuses.get(&sig).copied()),
        Some(crate::chain::TxStatus::Ok)
    );

    // Only the program limits rotations: registering uses no allowance of
    // theirs.
    let (new_pk, new_sk) = falcon_pubkey();
    let rotate = |sk: &SecretKey, counter| KeyActionPost {
        vote: vote.to_string(),
        action: KeyAction::Rotate {
            new_falcon_pubkey: hex::encode(&new_pk),
            signature: hex::encode(sign_rotate(sk, &vote, &new_pk, counter)),
        },
    };
    let ka = "/v1/key-actions";
    // The program refuses to rotate a key this new: found by simulating, so
    // nothing is sent and the request works later.
    let rotation = rotate(&sk, 1);
    expect(&r, paid_req(ka, &rotation), unprocessable, "TooEarly").await;
    move_to_epoch(&app, &vals, 2);
    let (s, body) = call(&r, paid_req(ka, &rotation)).await;
    assert_eq!(s, StatusCode::ACCEPTED, "{body}");
    let again = paid_req(ka, &rotate(&new_sk, 2));
    expect(&r, again, unprocessable, "TooEarly").await;
    assert_eq!(app.chain.with(|c| c.sends), 2);
    // That spent the second global token: the next valid one is refused,
    // and keeps its allowance.
    move_to_epoch(&app, &vals, 4);
    expect(
        &r,
        paid_req(ka, &rotate(&new_sk, 2)),
        StatusCode::TOO_MANY_REQUESTS,
        "RateLimited",
    )
    .await;
    let paid = app.state.lock().paid.clone();
    assert!(!paid.contains_key(&(vote, Auth::Falcon)), "{paid:?}");
}

#[tokio::test]
async fn key_action_endpoint_checks_what_it_pays_for() {
    let e = Env::new(&[3, 1, 1, 1]);
    e.chain.with(|c| c.falcon_keys.remove(&e.vals[2].vote));
    let (r, app, vals) = paid_app(e, Some(payer()));
    move_to_epoch(&app, &vals, 1); // the keys are old enough to rotate
    let path = "/v1/key-actions";
    let (new_pk, new_sk) = falcon_pubkey();
    let rotate = |v: &Val, sk: &SecretKey, counter| KeyActionPost {
        vote: v.vote.to_string(),
        action: KeyAction::Rotate {
            new_falcon_pubkey: hex::encode(&new_pk),
            signature: hex::encode(sign_rotate(sk, &v.vote, &new_pk, counter)),
        },
    };
    let unprocessable = StatusCode::UNPROCESSABLE_ENTITY;

    // Forged: refused before sending, allowance intact.
    expect(
        &r,
        paid_req(path, &rotate(&vals[0], &vals[1].sk, 0)),
        unprocessable,
        "BadSignature",
    )
    .await;
    expect(
        &r,
        paid_req(path, &rotate(&vals[2], &vals[2].sk, 0)),
        StatusCode::NOT_FOUND,
        "NotRegistered",
    )
    .await;
    assert!(app.chain.with(|c| c.sent.is_empty()));

    let (s, body) = call(&r, paid_req(path, &rotate(&vals[0], &vals[0].sk, 0))).await;
    assert_eq!(s, StatusCode::ACCEPTED, "{body}");
    assert_eq!(
        tags(&app.chain.with(|c| c.sent.clone())),
        vec![vec![ROTATE]]
    );
    assert_eq!(app.chain.with(|c| c.falcon_keys[&vals[0].vote].1), 1);
    // Not again until the program allows it, which costs no fee to learn; the
    // key's other actions have their own allowance.
    expect(
        &r,
        paid_req(path, &rotate(&vals[0], &new_sk, 1)),
        unprocessable,
        "TooEarly",
    )
    .await;
    assert_eq!(app.chain.with(|c| c.sends), 1);
    // While one is being submitted, a copy is not paid for too.
    let busy = (vals[3].vote, Auth::Falcon);
    app.state.lock().paid.insert(busy, 1);
    expect(
        &r,
        paid_req(path, &rotate(&vals[3], &vals[3].sk, 0)),
        StatusCode::TOO_MANY_REQUESTS,
        "RateLimited",
    )
    .await;
    app.state.lock().paid.remove(&busy);

    // BLS recovery is only turned off, once.
    let recovery = |v: &Val, enabled, counter| KeyActionPost {
        vote: v.vote.to_string(),
        action: KeyAction::SetBlsRecovery {
            enabled,
            signature: hex::encode(sign_recovery(&v.sk, &v.vote, enabled, counter)),
        },
    };
    let v = &vals[1];
    let on = paid_req(path, &recovery(v, true, 0));
    expect(&r, on, unprocessable, "OneWay").await;
    // One that fails onchain all the same can be tried again.
    app.chain.with(|c| {
        c.fail_tags.insert(SET_BLS_RECOVERY);
    });
    let off = || paid_req(path, &recovery(v, false, 0));
    expect(&r, off(), unprocessable, "TransactionFailed").await;
    app.chain.with(|c| c.fail_tags.clear());
    let (s, body) = call(&r, off()).await;
    assert_eq!(s, StatusCode::ACCEPTED, "{body}");
    let off_again = paid_req(path, &recovery(v, false, 1));
    expect(&r, off_again, unprocessable, "RecoveryDisabled").await;

    // One that is never confirmed can be retried too.
    let recovery = KeyActionPost {
        vote: vals[3].vote.to_string(),
        action: KeyAction::SetBlsRecovery {
            enabled: false,
            signature: hex::encode(sign_recovery(&vals[3].sk, &vals[3].vote, false, 0)),
        },
    };
    app.chain.with(|c| {
        c.drop_sends = usize::MAX;
        c.blocks_per_call = 1;
        c.blockhash_valid_for = 3;
    });
    let (s, body) = call(&r, paid_req(path, &recovery)).await;
    assert_eq!(
        (s, &body["confirmed"]),
        (StatusCode::ACCEPTED, &false.into()),
        "{body}"
    );
    app.chain.with(|c| c.drop_sends = 0);
    let (s, body) = call(&r, paid_req(path, &recovery)).await;
    assert_eq!(
        (s, &body["confirmed"]),
        (StatusCode::ACCEPTED, &true.into()),
        "{body}"
    );

    // Malformed fields.
    let mut short = rotate(&vals[1], &vals[1].sk, 0);
    if let KeyAction::Rotate { signature, .. } = &mut short.action {
        signature.truncate(10);
    }
    expect(
        &r,
        paid_req(path, &short),
        StatusCode::BAD_REQUEST,
        "BadEncoding",
    )
    .await;
}

#[tokio::test]
async fn reregistration_actions_are_checked_offchain() {
    let e = Env::new(&[1]);
    let vote = e.vals[0].vote;
    let voter = voter_for(&e.chain, vote);
    let (r, app, vals) = paid_app(e, Some(payer()));
    let v = &vals[0];
    let path = "/v1/key-actions";
    let unprocessable = StatusCode::UNPROCESSABLE_ENTITY;
    let (new_pk, _) = falcon_pubkey();
    let request = |counter| KeyActionPost {
        vote: vote.to_string(),
        action: KeyAction::RequestReregister(Box::new(sign_reregister(
            &voter, vote, &new_pk, counter,
        ))),
    };
    let finish = |pk: &[u8]| KeyActionPost {
        vote: vote.to_string(),
        action: KeyAction::FinishReregister {
            new_falcon_pubkey: hex::encode(pk),
        },
    };
    let pending_hash: [u8; 32] = {
        use sha2::Digest;
        sha2::Sha256::digest(&new_pk).into()
    };
    let cancel = |sk: &SecretKey, counter| KeyActionPost {
        vote: vote.to_string(),
        action: KeyAction::CancelReregister {
            signature: hex::encode(sign_cancel(sk, &vote, &pending_hash, counter)),
        },
    };

    // Epoch 0: requests are checked against BLS, counter and the flag.
    expect(
        &r,
        paid_req(path, &request(1)),
        unprocessable,
        "BadSignature",
    )
    .await;
    expect(
        &r,
        paid_req(path, &cancel(&v.sk, 0)),
        unprocessable,
        "NoPending",
    )
    .await;
    app.chain
        .with(|c| c.key_meta.entry(vote).or_default().bls_recovery = false);
    expect(
        &r,
        paid_req(path, &request(0)),
        unprocessable,
        "RecoveryDisabled",
    )
    .await;
    app.chain
        .with(|c| c.key_meta.entry(vote).or_default().bls_recovery = true);
    assert!(app.chain.with(|c| c.sent.is_empty()));
    // A BLS-authorized one that fails onchain cost the payer its fee and uses
    // the epoch's allowance up, or a vote could make it pay every second.
    app.chain.with(|c| c.fail_tags.insert(REQUEST_REREGISTER));
    let fails = paid_req(path, &request(0));
    expect(&r, fails, unprocessable, "TransactionFailed").await;
    app.chain.with(|c| c.fail_tags.clear());
    let again = paid_req(path, &request(0));
    expect(&r, again, StatusCode::TOO_MANY_REQUESTS, "EpochLimit").await;
    app.state.lock().paid.clear();
    app.chain.with(|c| c.sent.clear());
    let (s, body) = call(&r, paid_req(path, &request(0))).await;
    assert_eq!(s, StatusCode::ACCEPTED, "{body}");
    assert_eq!(
        app.chain.with(|c| c.key_meta[&vote].pending),
        Some((pending_hash, 0))
    );
    // Epoch 1: too early to finish; a cancel needs the current key's
    // signature over the pending hash and counter.
    move_to_epoch(&app, &vals, 1);
    expect(
        &r,
        paid_req(path, &finish(&new_pk)),
        unprocessable,
        "TooEarly",
    )
    .await;
    expect(
        &r,
        paid_req(path, &cancel(&v.sk, 0)),
        unprocessable,
        "BadSignature",
    )
    .await;
    expect(
        &r,
        paid_req(path, &cancel(&val().sk, 1)),
        unprocessable,
        "BadSignature",
    )
    .await;

    // Epoch 3, two full epochs later: only the pending key finishes.
    move_to_epoch(&app, &vals, 2);
    expect(
        &r,
        paid_req(path, &finish(&new_pk)),
        unprocessable,
        "TooEarly",
    )
    .await;
    move_to_epoch(&app, &vals, 3);
    let (other_pk, _) = falcon_pubkey();
    expect(
        &r,
        paid_req(path, &finish(&other_pk)),
        unprocessable,
        "PendingMismatch",
    )
    .await;
    let (s, body) = call(&r, paid_req(path, &finish(&new_pk))).await;
    assert_eq!(s, StatusCode::ACCEPTED, "{body}");
    let (prepared, counter) = app.chain.with(|c| c.falcon_keys[&vote]);
    assert_eq!(prepared, crate::verify::prepare_falcon(&new_pk).unwrap());
    assert_eq!(counter, 2);
    assert!(app.chain.with(|c| c.sent.iter().all(|t| t.ok)));
}

#[tokio::test]
async fn paid_endpoints_limit_per_ip_and_need_a_payer() {
    let e = env_with(
        &[1],
        StateConfig {
            paid_ip_rate: (0, 1),
            ..test_config()
        },
    );
    let (r, _, vals) = paid_app(e, None);
    let voter = solana_keypair::Keypair::new();
    let req = || {
        paid_req(
            "/v1/registrations",
            &sign_register(&voter, vals[0].vote, &[0; 897]),
        )
    };
    expect(&r, req(), StatusCode::SERVICE_UNAVAILABLE, "NoPayer").await;
    expect(&r, req(), StatusCode::TOO_MANY_REQUESTS, "RateLimited").await;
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

// ------------------------------------------- offchain finality, locked stake

#[tokio::test]
async fn candidate_is_final_offchain_at_threshold() {
    let e = Env::new(&[3, 1, 1]);
    init_latest(&e);
    e.sign(1..2, TIP, 1).await;
    assert_eq!(
        e.state.checkpoint(TIP).unwrap().state,
        CheckpointState::Pending
    );
    e.sign(0..1, TIP, 1).await;
    let st = e.state.checkpoint(TIP).unwrap();
    assert_eq!(
        (st.state, st.signed_stake, st.signers),
        (CheckpointState::FinalOffchain, 4, 2)
    );
    assert_eq!(st.bank_hash, hex::encode([1u8; 32]));
    assert!(e.sent().is_empty());
}

#[tokio::test]
async fn candidate_superseded_when_other_hash_wins() {
    let e = Env::new(&[3, 1, 1]);
    e.sign(0..1, TIP, 1).await;
    e.sign(1..2, TIP, 2).await;
    e.sign(2..3, TIP - 64, 3).await;
    let a = r_key(&attestation(TIP, 1));
    let b = r_key(&attestation(TIP, 2));
    e.chain.with(|c| {
        c.latest = Some(LatestInfo {
            slot: TIP,
            quorum: Pubkey::new_unique(),
            message_hash: a,
        })
    });
    e.state.tip(&e.chain).await.unwrap();
    {
        let g = e.state.lock();
        assert_eq!(g.candidates[&(TIP, a)].status, CheckpointState::Finalized);
        assert_eq!(g.candidates[&(TIP, b)].status, CheckpointState::Superseded);
    }
    assert_eq!(
        e.state.checkpoint(TIP - 64).unwrap().state,
        CheckpointState::Superseded
    );
    let st = e.state.checkpoint(TIP).unwrap();
    assert_eq!(
        (st.message_hash, st.state),
        (hex::encode(a), CheckpointState::Finalized)
    );
}

#[tokio::test]
async fn locked_stake_counts_only_locked_keys() {
    let e = Env::new(&[3, 2, 1]);
    e.chain.with(|c| {
        c.key_meta.entry(e.vals[0].vote).or_default().bls_recovery = false;
        c.key_meta.entry(e.vals[1].vote).or_default().bls_recovery = true;
    });
    e.sign(0..2, TIP, 1).await;
    let st = e.state.checkpoint(TIP).unwrap();
    assert_eq!((st.signed_stake, st.locked_stake, st.signers), (5, 3, 2));
}

#[tokio::test]
async fn pending_reregister_is_not_locked() {
    let e = Env::new(&[3, 2, 1]);
    e.chain.with(|c| {
        let m = c.key_meta.entry(e.vals[0].vote).or_default();
        m.bls_recovery = false;
        m.pending = Some(([5; 32], 0));
        c.key_meta.entry(e.vals[1].vote).or_default().bls_recovery = false;
    });
    e.sign(0..2, TIP, 1).await;
    let st = e.state.checkpoint(TIP).unwrap();
    assert_eq!((st.signed_stake, st.locked_stake), (5, 2));
}

#[tokio::test]
async fn purger_closes_superseded_quorum_at_once() {
    let e = Env::new(&[10; 10]);
    init_latest(&e);
    let p = payer();
    // Opened at TIP, never finalized here (verify keeps failing).
    e.sign(0..10, TIP, 1).await;
    e.chain.with(|c| {
        c.fail_tags.insert(VERIFY);
    });
    finalizer::tick(&e.state, &e.chain, &p).await;
    let mine = *e.state.lock().opened.keys().next().unwrap();
    // Another bank hash wins the slot: closed at once, no CLOSE_DELAY wait.
    e.chain.with(|c| {
        c.fail_tags.clear();
        c.latest = Some(LatestInfo {
            slot: TIP,
            quorum: Pubkey::new_unique(),
            message_hash: [9; 32],
        })
    });
    assert_eq!(purger::tick(&e.state, &e.chain, Some(&p)).await.unwrap(), 1);
    let last = e.sent().pop().unwrap();
    assert_eq!((last.tags(), last.ok), (vec![CLOSE], true));
    assert_eq!(last.ixs[0].accounts[0], mine);
    assert!(e.state.lock().opened.is_empty());
}

#[tokio::test]
async fn open_superseded_marks_candidate_superseded() {
    let e = Env::new(&[10; 10]);
    init_latest(&e);
    e.sign(0..10, TIP, 1).await;
    // Latest reaches the slot after the finalizer's check, before its open.
    e.chain.with(|c| {
        c.latest_before_next_send = Some(LatestInfo {
            slot: TIP,
            quorum: Pubkey::new_unique(),
            message_hash: [9; 32],
        })
    });
    let p = payer();
    assert_eq!(finalizer::tick(&e.state, &e.chain, &p).await, None);
    assert_eq!(tags(&e.sent()), vec![vec![OPEN]]);
    assert!(!e.sent()[0].ok);
    assert_eq!(
        e.state.checkpoint(TIP).unwrap().state,
        CheckpointState::Superseded
    );
    assert!(e.state.lock().finalize_failures.is_empty());
    // Not retried.
    assert_eq!(finalizer::tick(&e.state, &e.chain, &p).await, None);
    assert_eq!(e.sent().len(), 1);
}

#[tokio::test]
async fn finalized_candidate_is_never_marked_superseded() {
    let e = Env::new(&[10; 10]);
    init_latest(&e);
    let st = Arc::new(State::new(test_config()));
    for v in &e.vals {
        accept(&st, &e.chain, post(v, TIP, 1)).await.unwrap();
    }
    let key = (TIP, r_key(&attestation(TIP, 1)));
    // Mid-attempt: a tip refresh sees another coordinator finalize this
    // candidate, then `Latest` moves on to a newer slot.
    let seen = st.clone();
    e.chain.with(|c| {
        c.on_next_send = Some(Box::new(move || {
            seen.lock().candidates.get_mut(&key).unwrap().status = CheckpointState::Finalized;
        }));
        c.latest_before_next_send = Some(LatestInfo {
            slot: TIP + 64,
            quorum: Pubkey::new_unique(),
            message_hash: [9; 32],
        });
    });
    assert_eq!(finalizer::tick(&st, &e.chain, &payer()).await, None);
    assert_eq!(tags(&e.sent()), vec![vec![OPEN]]);
    assert_eq!(
        st.lock().candidates[&key].status,
        CheckpointState::Finalized
    );
    assert_eq!(
        st.checkpoint(TIP).unwrap().state,
        CheckpointState::Finalized
    );
}

// ---------------------------------------------------------------- stream

/// A `GET /v1/stream` response, read one `checkpoint` event at a time.
struct Sse {
    body: axum::body::BodyDataStream,
    buf: String,
}

async fn open_stream(r: &axum::Router) -> Sse {
    let mut req = Request::get("/v1/stream").body(Body::empty()).unwrap();
    req.extensions_mut()
        .insert(ConnectInfo("10.0.0.1:1234".parse::<SocketAddr>().unwrap()));
    let resp = r.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.headers()["content-type"], "text/event-stream");
    Sse {
        body: resp.into_body().into_data_stream(),
        buf: String::new(),
    }
}

impl Sse {
    /// The next event, `None` if none comes within `wait` (virtual time).
    async fn next(&mut self, wait: Duration) -> Option<CheckpointEvent> {
        use futures_util::StreamExt;
        loop {
            while let Some(end) = self.buf.find("\n\n") {
                let frame: String = self.buf.drain(..end + 2).collect();
                let mut name = None;
                let mut data = String::new();
                for line in frame.lines() {
                    if let Some(n) = line.strip_prefix("event:") {
                        name = Some(n.trim().to_string());
                    } else if let Some(d) = line.strip_prefix("data:") {
                        data.push_str(d.trim_start());
                    }
                }
                if name.as_deref() == Some("checkpoint") {
                    return Some(serde_json::from_str(&data).unwrap());
                }
            }
            let chunk = tokio::time::timeout(wait, self.body.next())
                .await
                .ok()??
                .unwrap();
            self.buf.push_str(std::str::from_utf8(&chunk).unwrap());
        }
    }
}

fn stream_app(e: Env) -> (Arc<App<FakeChain>>, axum::Router, Vec<Val>) {
    let Env { chain, state, vals } = e;
    let app = Arc::new(App {
        state,
        chain,
        payer: None,
    });
    let r = router(app.clone());
    (app, r, vals)
}

#[tokio::test(start_paused = true)]
async fn stream_emits_state_changes_in_order() {
    let e = Env::new(&[10; 10]);
    init_latest(&e);
    let (app, r, vals) = stream_app(e);
    let mut s = open_stream(&r).await;
    let post_all = |range: std::ops::Range<usize>| {
        let app = app.clone();
        let posts: Vec<_> = vals[range].iter().map(|v| post(v, TIP, 1)).collect();
        async move {
            for p in posts {
                accept(&app.state, &app.chain, p).await.unwrap();
            }
        }
    };
    post_all(0..5).await;
    post_all(5..6).await;
    let p = payer();
    let f = finalizer::tick(&app.state, &app.chain, &p).await.unwrap();
    assert_eq!(f.slot, TIP);

    let mut events = Vec::new();
    while let Some(ev) = s.next(Duration::from_secs(5)).await {
        events.push(ev);
    }
    let mut states: Vec<_> = events.iter().map(|e| e.state).collect();
    states.dedup();
    assert_eq!(
        states,
        vec![
            CheckpointState::Pending,
            CheckpointState::FinalOffchain,
            CheckpointState::Finalized
        ]
    );
    let first = &events[0];
    assert_eq!(first.slot, TIP);
    assert_eq!(first.message_hash, hex::encode(r_key(&attestation(TIP, 1))));
    assert_eq!(first.bank_hash, hex::encode([1u8; 32]));
    assert_eq!(first.total_stake, 100);
    assert_eq!(first.tx, None);
    let last = events.last().unwrap();
    assert_eq!(last.state, CheckpointState::Finalized);
    assert_eq!((last.signed_stake, last.signers), (60, 6));
    assert!(last.tx.is_some());
    // The first event to say final_offchain carries the stake that made it so.
    let off = events
        .iter()
        .find(|e| e.state == CheckpointState::FinalOffchain)
        .unwrap();
    assert_eq!(off.signed_stake, 60);
}

#[tokio::test(start_paused = true)]
async fn stream_coalesces_stake_updates() {
    let e = Env::new(&[1; 100]);
    let (app, r, vals) = stream_app(e);
    let mut s = open_stream(&r).await;
    for v in &vals[..10] {
        accept(&app.state, &app.chain, post(v, TIP, 1))
            .await
            .unwrap();
        tokio::time::advance(Duration::from_millis(5)).await;
    }
    let mut events = Vec::new();
    while let Some(ev) = s.next(Duration::from_secs(2)).await {
        events.push(ev);
    }
    assert!(
        (1..=2).contains(&events.len()),
        "{} stake events",
        events.len()
    );
    let last = events.last().unwrap();
    assert_eq!((last.signed_stake, last.signers), (10, 10));
    assert_eq!(last.state, CheckpointState::Pending);
}

#[tokio::test(start_paused = true)]
async fn slow_subscriber_does_not_block_others() {
    let e = Env::new(&[1]);
    let (app, r, _) = stream_app(e);
    let mut slow = open_stream(&r).await;
    let mut fast = open_stream(&r).await;
    let tx = app.state.lock().events_sender();
    let ev = |slot| CheckpointEvent {
        slot,
        message_hash: String::new(),
        bank_hash: String::new(),
        state: CheckpointState::Pending,
        signed_stake: 0,
        locked_stake: 0,
        total_stake: 1,
        signers: 0,
        tx: None,
    };
    // Far more than the channel holds; only `fast` reads meanwhile.
    for batch in 0..4u64 {
        for i in 0..500 {
            let _ = tx.send(ev(batch * 500 + i));
        }
        for i in 0..500 {
            assert_eq!(
                fast.next(Duration::from_secs(1)).await.unwrap().slot,
                batch * 500 + i
            );
        }
    }
    // `slow` lost the oldest, no error: it resumes with what is still held.
    let first = slow.next(Duration::from_secs(1)).await.unwrap().slot;
    assert!(first > 0, "the missed events are dropped");
    let mut n = 1;
    let mut last = first;
    while let Some(e) = slow.next(Duration::from_secs(1)).await {
        assert!(e.slot > last);
        last = e.slot;
        n += 1;
    }
    assert_eq!(last, 1999);
    assert!(n <= 1024);
}

// ------------------------------------------- boot id, lock hint, health

#[tokio::test]
async fn accepted_body_has_stable_boot_id() {
    let Env { chain, state, vals } = Env::new(&[3, 1]);
    let app = Arc::new(App {
        state,
        chain,
        payer: None,
    });
    let r = router(app.clone());
    let (s, a) = call(&r, json_req(&post(&vals[0], TIP, 1))).await;
    assert_eq!(s, StatusCode::ACCEPTED, "{a}");
    let (s, b) = call(&r, json_req(&post(&vals[1], TIP, 1))).await;
    assert_eq!(s, StatusCode::ACCEPTED, "{b}");
    let (s, dup) = call(&r, json_req(&post(&vals[0], TIP, 1))).await;
    assert_eq!(s, StatusCode::CONFLICT, "{dup}");

    let a: AttestationAccepted = serde_json::from_value(a).unwrap();
    let b: AttestationAccepted = serde_json::from_value(b).unwrap();
    let dup: AttestationAccepted = serde_json::from_value(dup).unwrap();
    assert_eq!(a.boot_id.len(), 32);
    assert!(hex::decode(&a.boot_id).is_ok());
    assert_eq!(a.boot_id, app.state.boot_id());
    assert_eq!(
        (b.boot_id.as_str(), dup.boot_id.as_str()),
        (a.boot_id.as_str(), a.boot_id.as_str())
    );
    assert_eq!(
        (
            a.signed_stake,
            b.signed_stake,
            dup.signed_stake,
            dup.total_stake
        ),
        (3, 4, 4, 4)
    );
    assert!(!a.lock_recommended && !dup.lock_recommended);
    // Another process, another boot id.
    assert_ne!(State::new(test_config()).boot_id(), a.boot_id);
}

#[tokio::test]
async fn lock_recommended_after_signature_finalizes() {
    let e = Env::new(&[3, 1]);
    let (v, w) = (&e.vals[0], &e.vals[1]);
    let first = TIP - 64;
    assert!(!e.accept(post(v, first, 1)).await.unwrap().lock_recommended);
    assert!(!e.accept(post(v, TIP, 1)).await.unwrap().lock_recommended);

    // `Latest` reaches the candidate `v` signed (and `w` did not).
    e.chain.with(|c| {
        c.latest = Some(LatestInfo {
            slot: first,
            quorum: Pubkey::new_unique(),
            message_hash: r_key(&attestation(first, 1)),
        })
    });
    e.state.tip(&e.chain).await.unwrap();
    // Its next answers recommend locking, a repeat (409) included.
    let a = e.accept(post(v, TIP, 1)).await.unwrap();
    assert!(a.duplicate && a.lock_recommended);
    assert!(
        e.accept(post(v, TIP + 64, 1))
            .await
            .unwrap()
            .lock_recommended
    );
    assert!(!e.accept(post(w, TIP, 1)).await.unwrap().lock_recommended);

    // Locked onchain (`set_bls_recovery(false)` bumps the counter only).
    e.chain.with(|c| {
        c.falcon_keys.insert(v.vote, (v.prepared, 1));
        c.key_meta.insert(
            v.vote,
            KeyMeta {
                bls_recovery: false,
                ..KeyMeta::default()
            },
        );
    });
    e.state.fetch_falcon_key(&e.chain, &v.vote).await.unwrap();
    let a = e.accept(post(v, TIP + 64, 1)).await.unwrap();
    assert!(a.duplicate && !a.lock_recommended);
}

#[tokio::test]
async fn lock_recommended_follows_finalizer() {
    // The finalizer's own `finished` also proves the signers' keys.
    let e = Env::new(&[3, 1]);
    let v = &e.vals[0];
    e.accept(post(v, TIP, 1)).await.unwrap();
    let key = (TIP, r_key(&attestation(TIP, 1)));
    e.state.lock().finished(&key, None);
    assert!(
        e.accept(post(v, TIP + 64, 1))
            .await
            .unwrap()
            .lock_recommended
    );
}

#[tokio::test]
async fn health_red_on_stale_slot_and_low_balance() {
    let Env { chain, .. } = Env::new(&[1]);
    let state = State::new(StateConfig {
        slot_stale_after: Duration::from_millis(300),
        low_balance_lamports: 100,
        ..test_config()
    });
    let app = Arc::new(App {
        state,
        chain,
        payer: None,
    });
    let r = router(app.clone());
    let (s, body) = call(&r, get("/health")).await;
    assert_eq!(s, StatusCode::OK, "{body}");
    tokio::time::sleep(Duration::from_millis(400)).await;
    let (s, body) = call(&r, get("/health")).await;
    assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert!(
        body.as_str().unwrap().contains("no new slot from RPC for"),
        "{body}"
    );
    app.chain.with(|c| c.slot += 1);
    let (s, body) = call(&r, get("/health")).await;
    assert_eq!(s, StatusCode::OK, "{body}");

    // With a payer: red while its balance is under the threshold.
    let Env { chain, .. } = Env::new(&[1]);
    chain.with(|c| c.balance = 99);
    let app = Arc::new(App {
        state: State::new(StateConfig {
            low_balance_lamports: 100,
            ..test_config()
        }),
        chain,
        payer: Some(payer()),
    });
    let r = router(app.clone());
    let (s, body) = call(&r, get("/health")).await;
    assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert!(
        body.as_str().unwrap().contains("payer balance 99"),
        "{body}"
    );
    app.chain.with(|c| c.balance = 100);
    let (s, body) = call(&r, get("/health")).await;
    assert_eq!(s, StatusCode::OK, "{body}");
}

/// `/health` is public: a loop on it must not become a loop on the RPC.
/// A rate-limited RPC at startup must not make an unfunded payer look fine.
#[tokio::test]
async fn health_red_until_the_balance_is_read() {
    let Env { chain, .. } = Env::new(&[1]);
    chain.with(|c| {
        c.balance = 100;
        c.balance_down = true;
    });
    let app = Arc::new(App {
        state: State::new(StateConfig {
            low_balance_lamports: 100,
            ..test_config()
        }),
        chain,
        payer: Some(payer()),
    });
    let r = router(app.clone());
    let (s, body) = call(&r, get("/health")).await;
    assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE);
    assert!(body.as_str().unwrap().contains("not read"), "{body}");
    app.chain.with(|c| c.balance_down = false);
    assert_eq!(call(&r, get("/health")).await.0, StatusCode::OK);
    // Later failures keep the last balance: the slot check covers them.
    app.chain.with(|c| c.balance_down = true);
    assert_eq!(call(&r, get("/health")).await.0, StatusCode::OK);
}

#[tokio::test]
async fn health_does_not_read_the_balance_per_request() {
    let Env { chain, .. } = Env::new(&[1]);
    chain.with(|c| c.balance = 100);
    let app = Arc::new(App {
        state: State::new(StateConfig {
            low_balance_lamports: 100,
            balance_ttl: Duration::from_secs(3600),
            ..test_config()
        }),
        chain,
        payer: Some(payer()),
    });
    let r = router(app.clone());
    for _ in 0..50 {
        let (s, body) = call(&r, get("/health")).await;
        assert_eq!(s, StatusCode::OK, "{body}");
    }
    assert_eq!(app.chain.with(|c| c.balance_reads), 1);
}

/// The TOML error quotes the offending line, which may hold an API key.
#[test]
fn config_errors_do_not_quote_the_file() {
    let e =
        crate::config::Config::parse("\nrpc_url = \"https://x/?api-key=SECRET\"\n").unwrap_err();
    let e = format!("{e:#}");
    assert!(!e.contains("SECRET"), "{e}");
    assert!(e.contains("line 2") && e.contains("rpc_url"), "{e}");
}

// ---------------------------------------------------------------- boot id, shutdown

#[tokio::test]
async fn boot_endpoint_returns_the_boot_id() {
    let (app, r, _) = stream_app(Env::new(&[10; 4]));
    let mut req = Request::get("/v1/boot").body(Body::empty()).unwrap();
    req.extensions_mut()
        .insert(ConnectInfo("10.0.0.1:1234".parse::<SocketAddr>().unwrap()));
    let resp = r.oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    let b: afterglow_core::api::BootId = serde_json::from_slice(&body).unwrap();
    assert_eq!(b.boot_id, app.state.boot_id());
    assert_eq!(b.boot_id.len(), 32);
}

#[tokio::test]
async fn shutdown_completes_with_stream_client_connected() {
    let (_app, r, _) = stream_app(Env::new(&[10; 4]));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let server = tokio::spawn(serve_until(
        listener,
        r,
        async {
            let _ = stopped.await;
        },
        Duration::from_secs(5),
    ));
    // A subscriber that stays connected.
    let resp = reqwest::get(format!("http://{addr}/v1/stream"))
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let started = std::time::Instant::now();
    stop.send(()).unwrap();
    tokio::time::timeout(Duration::from_secs(6), server)
        .await
        .expect("server still running 6 s after shutdown")
        .unwrap()
        .unwrap();
    assert!(
        started.elapsed() >= Duration::from_secs(4),
        "{:?}",
        started.elapsed()
    );
    drop(resp);
}

// ---------------------------------------------------------------- OpenAPI

async fn get_text(r: &axum::Router, uri: &str) -> (StatusCode, String) {
    let mut req = Request::get(uri).body(Body::empty()).unwrap();
    req.extensions_mut()
        .insert(ConnectInfo("10.0.0.1:1234".parse::<SocketAddr>().unwrap()));
    let resp = r.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    (status, String::from_utf8_lossy(&bytes).into())
}

#[tokio::test]
async fn openapi_documents_every_route() {
    let (_app, r, _) = stream_app(Env::new(&[10; 4]));
    let (s, body) = get_text(&r, "/openapi.json").await;
    assert_eq!(s, StatusCode::OK);
    let doc: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert!(doc["openapi"].as_str().unwrap().starts_with("3.1"));
    let mut documented = std::collections::BTreeSet::new();
    for (path, item) in doc["paths"].as_object().unwrap() {
        for method in item.as_object().unwrap().keys() {
            documented.insert((method.clone(), path.clone()));
            let op = &item[method];
            assert!(
                op["description"].as_str().is_some_and(|d| d.len() > 80),
                "{method} {path} needs a description of what happens inside"
            );
        }
    }
    let routes: std::collections::BTreeSet<_> = crate::http::ROUTES
        .iter()
        .map(|(m, p)| (m.to_string(), p.to_string()))
        .collect();
    assert_eq!(documented, routes);
    assert_eq!(routes.len(), 10);
    let info = doc["info"]["description"].as_str().unwrap();
    assert!(info.contains("60%") && info.contains("sidecar"));
}

#[tokio::test]
async fn openapi_schemas_match_wire_json() {
    let (_app, r, _) = stream_app(Env::new(&[10; 4]));
    let (_, body) = get_text(&r, "/openapi.json").await;
    let doc: serde_json::Value = serde_json::from_str(&body).unwrap();
    let schemas = &doc["components"]["schemas"];
    let keys = |name: &str| -> std::collections::BTreeSet<String> {
        schemas[name]["properties"]
            .as_object()
            .unwrap_or_else(|| panic!("no schema {name}"))
            .keys()
            .cloned()
            .collect()
    };
    let wire = |v: serde_json::Value| -> std::collections::BTreeSet<String> {
        v.as_object().unwrap().keys().cloned().collect()
    };
    let status = CheckpointStatus {
        slot: 1,
        message_hash: "aa".into(),
        bank_hash: "bb".into(),
        signed_stake: 1,
        locked_stake: 0,
        signers: 1,
        total_stake: 2,
        state: CheckpointState::Pending,
    };
    assert_eq!(
        keys("CheckpointStatus"),
        wire(serde_json::to_value(&status).unwrap())
    );
    let accepted = AttestationAccepted {
        signed_stake: 1,
        total_stake: 2,
        boot_id: "ab".into(),
        lock_recommended: false,
    };
    assert_eq!(
        keys("AttestationAccepted"),
        wire(serde_json::to_value(&accepted).unwrap())
    );
    // `tx` is skipped when unknown, so compare with it set.
    let event = CheckpointEvent {
        slot: 1,
        message_hash: "aa".into(),
        bank_hash: "bb".into(),
        state: CheckpointState::Finalized,
        signed_stake: 1,
        locked_stake: 0,
        total_stake: 2,
        signers: 1,
        tx: Some("sig".into()),
    };
    assert_eq!(
        keys("CheckpointEvent"),
        wire(serde_json::to_value(&event).unwrap())
    );
    // The state enum values are the serde names.
    let states: Vec<String> = schemas["CheckpointState"]["enum"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_owned())
        .collect();
    assert_eq!(
        states,
        [
            "pending",
            "final_offchain",
            "finalized",
            "expired",
            "superseded"
        ]
    );
    // Every example in the document deserializes into the real type.
    for (name, ex) in [
        ("AttestationPost", &schemas["AttestationPost"]),
        ("AttestationAccepted", &schemas["AttestationAccepted"]),
        ("CheckpointStatus", &schemas["CheckpointStatus"]),
        ("CheckpointEvent", &schemas["CheckpointEvent"]),
        ("LatestResponse", &schemas["LatestResponse"]),
        ("BootId", &schemas["BootId"]),
    ] {
        let ex = ex["examples"][0].clone();
        assert!(ex.is_object(), "{name} has no example");
        match name {
            "AttestationPost" => drop(serde_json::from_value::<AttestationPost>(ex).unwrap()),
            "AttestationAccepted" => {
                drop(serde_json::from_value::<AttestationAccepted>(ex).unwrap())
            }
            "CheckpointStatus" => drop(serde_json::from_value::<CheckpointStatus>(ex).unwrap()),
            "CheckpointEvent" => drop(serde_json::from_value::<CheckpointEvent>(ex).unwrap()),
            "LatestResponse" => {
                drop(serde_json::from_value::<afterglow_core::api::LatestResponse>(ex).unwrap())
            }
            _ => drop(serde_json::from_value::<afterglow_core::api::BootId>(ex).unwrap()),
        }
    }
}

#[tokio::test]
async fn docs_page_is_served_offline() {
    let (_app, r, _) = stream_app(Env::new(&[10; 4]));
    let (s, html) = get_text(&r, "/docs/").await;
    assert_eq!(s, StatusCode::OK);
    assert!(html.contains("<html") && html.contains("swagger"));
    assert!(
        !html.contains("src=\"http://") && !html.contains("src=\"https://"),
        "the page must not load scripts from elsewhere"
    );
    // The page's initializer points the UI at our document.
    let (s, init) = get_text(&r, "/docs/swagger-initializer.js").await;
    assert_eq!(s, StatusCode::OK);
    assert!(init.contains("/openapi.json"), "{init}");
    // The bundled script is served from this origin too.
    let (s, js) = get_text(&r, "/docs/swagger-ui-bundle.js").await;
    assert_eq!(s, StatusCode::OK);
    assert!(js.len() > 100_000);
    // `/docs` itself leads there.
    let mut req = Request::get("/docs").body(Body::empty()).unwrap();
    req.extensions_mut()
        .insert(ConnectInfo("10.0.0.1:1234".parse::<SocketAddr>().unwrap()));
    let resp = r.clone().oneshot(req).await.unwrap();
    assert!(
        resp.status() == StatusCode::OK || resp.status().is_redirection(),
        "{}",
        resp.status()
    );
}

// ---------------------------------------------------------------- checkpoints

#[test]
fn state_config_checks_checkpoints() {
    assert!(StateConfig::default().check_checkpoints);
    let env = |k: &str| (k == "RPC_URL").then(|| "http://x".to_string());
    let cfg = crate::config::Config::from_sources(None, env).unwrap();
    assert!(cfg.state_config().check_checkpoints);
}

/// `e` with the checkpoint check on and `cadence`.
fn checked(e: &mut Env, cadence: Cadence) {
    e.state = State::new(StateConfig {
        check_checkpoints: true,
        cadence,
        ..test_config()
    });
}

/// Only exact multiples of the modulo are checkpoints; anything else is
/// refused before the signature is looked at.
#[tokio::test]
async fn non_checkpoint_slots_are_refused_before_verifying() {
    let mut e = Env::new(&[3, 1]);
    checked(&mut e, Cadence::DEFAULT);
    e.accept(post(&e.vals[0], 4992, 1)).await.unwrap();
    for slot in [4991, 4993, 4999] {
        // A garbage signature is never looked at.
        let mut bad = post(&e.vals[0], slot, 1);
        bad.signature = "00".repeat(afterglow::FALCON_SIG_LEN);
        assert_eq!(e.accept(bad).await, Err(Reject::NotACheckpoint), "{slot}");
    }
    assert_eq!(
        e.state.metrics.rejected[Reject::BadSignature as usize].load(Relaxed),
        0
    );
}

#[tokio::test]
async fn finalizes_on_a_128_slot_cadence() {
    let mut e = Env::new(&[10; 10]);
    checked(&mut e, Cadence { modulo: 128 });
    init_latest(&e);
    let p = payer();
    e.chain.with(|c| c.slot = 5130);
    e.sign(0..10, 5120, 1).await;
    let f = finalizer::tick(&e.state, &e.chain, &p).await.unwrap();
    assert_eq!(f.slot, 5120);
    e.chain.with(|c| c.slot = 5260);
    // A multiple of 64, not of 128.
    assert_eq!(
        e.accept(post(&e.vals[0], 5184, 1)).await,
        Err(Reject::NotACheckpoint)
    );
    e.sign(0..10, 5248, 1).await;
    let f = finalizer::tick(&e.state, &e.chain, &p).await.unwrap();
    assert_eq!(f.slot, 5248);
    assert_eq!(e.chain.with(|c| c.latest).unwrap().slot, 5248);
}

#[test]
fn checkpoint_rejects_have_their_statuses() {
    assert_eq!(
        Reject::NotACheckpoint.status(),
        StatusCode::UNPROCESSABLE_ENTITY
    );
}
