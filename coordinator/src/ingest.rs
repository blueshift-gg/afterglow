//! `POST /v1/attestations`: checks one attestation and adds it to its
//! candidate.

use std::collections::BTreeMap;
use std::str::FromStr;
use std::sync::atomic::Ordering::Relaxed;
use std::time::Instant;

use afterglow::{FALCON_SIG_LEN, MESSAGE_LEN};
use afterglow_client::quorum::signature_valid;
use afterglow_core::api::{AttestationPost, CheckpointState};
use afterglow_core::{Attestation, Cadence, CANDIDATE_LIFETIME, MESSAGE_HEADER};
use sha2::{Digest, Sha256};
use solana_pubkey::Pubkey;

use crate::chain::Chain;
use crate::state::{
    Candidate, CandidateKey, Inner, KeyEntry, Signer, State, MAX_CANDIDATES_PER_VOTE_WINDOW,
};

/// Why an attestation was not stored. `code()` is the wire code.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reject {
    /// Not an Afterglow v2 message, a 666-byte signature or a
    /// base58 vote account.
    BadEncoding,
    /// The message is for another cluster.
    WrongGenesis,
    /// The message's slot is not the posted `slot`.
    SlotMismatch,
    /// More than `CANDIDATE_LIFETIME` slots behind the tip.
    TooOld,
    /// More than `MAX_LEAD_SLOTS` slots ahead of the tip.
    TooNew,
    /// Not after the onchain `Latest` slot.
    NotNewerThanLatest,
    /// No stake set published for the slot's epoch yet (retry later).
    NoStakeSet,
    /// The vote account is not in the epoch's stake set.
    NotStaked,
    /// The vote account has no Falcon key registered by the checkpoint slot.
    NotRegistered,
    BadSignature,
    /// This vote already signed `MAX_CANDIDATES_PER_VOTE_WINDOW` other
    /// candidates in this window of the coordinator's cadence.
    TooManyCandidates,
    RateLimited,
    /// RPC failed (retry later).
    ChainUnavailable,
    /// The vote's key changed while the post was being checked (retry).
    KeyChanged,
    /// The slot is not the last block of its window on this coordinator's
    /// cadence, or not a block of this chain.
    NotACheckpoint,
    /// The block closing the slot's window is not in this coordinator's
    /// finalized `SlotHashes` yet (retry).
    NotYetClosed,
}

impl Reject {
    pub const ALL: [Reject; 16] = [
        Reject::BadEncoding,
        Reject::WrongGenesis,
        Reject::SlotMismatch,
        Reject::TooOld,
        Reject::TooNew,
        Reject::NotNewerThanLatest,
        Reject::NoStakeSet,
        Reject::NotStaked,
        Reject::NotRegistered,
        Reject::BadSignature,
        Reject::TooManyCandidates,
        Reject::RateLimited,
        Reject::ChainUnavailable,
        Reject::KeyChanged,
        Reject::NotACheckpoint,
        Reject::NotYetClosed,
    ];

    pub fn code(self) -> &'static str {
        match self {
            Reject::BadEncoding => "BadEncoding",
            Reject::WrongGenesis => "WrongGenesis",
            Reject::SlotMismatch => "SlotMismatch",
            Reject::TooOld => "TooOld",
            Reject::TooNew => "TooNew",
            Reject::NotNewerThanLatest => "NotNewerThanLatest",
            Reject::NoStakeSet => "NoStakeSet",
            Reject::NotStaked => "NotStaked",
            Reject::NotRegistered => "NotRegistered",
            Reject::BadSignature => "BadSignature",
            Reject::TooManyCandidates => "TooManyCandidates",
            Reject::RateLimited => "RateLimited",
            Reject::ChainUnavailable => "ChainUnavailable",
            Reject::KeyChanged => "KeyChanged",
            Reject::NotACheckpoint => "NotACheckpoint",
            Reject::NotYetClosed => "NotYetClosed",
        }
    }
}

/// A stored (or already stored) attestation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Accepted {
    /// The vote had already signed this `(slot, message)`; nothing changed.
    pub duplicate: bool,
    pub signed_stake: u64,
    pub total_stake: u64,
    /// The vote's key is proven and BLS recovery is on (design 2.3).
    pub lock_recommended: bool,
}

/// Checks `post` and adds it to its `(slot, sha256(message))` candidate.
pub async fn accept(
    state: &State,
    chain: &impl Chain,
    post: AttestationPost,
) -> Result<Accepted, Reject> {
    let r = check_and_store(state, chain, post).await;
    match r {
        Ok(a) if !a.duplicate => {
            state.metrics.attestations_accepted.fetch_add(1, Relaxed);
        }
        Ok(_) => {}
        Err(e) => state.metrics.reject(e),
    }
    r
}

/// Whether a slot is its window's checkpoint, judged from `SlotHashes`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Checkpointness {
    /// The last block of its window: the next block is in a later window.
    Checkpoint,
    /// A block followed by another in the same window, or (not newer than
    /// the newest entry, yet absent) not a block of this chain.
    NotACheckpoint,
    /// The newest entry, or newer: the block closing its window is not
    /// visible yet.
    NotYetClosed,
    /// Older than the oldest entry: beyond what this coordinator can judge.
    /// (Its tip and its `SlotHashes` may come from different RPC nodes.)
    BeforeHorizon,
}

/// `entries` are `SlotHashes`, newest first, so each entry's child is the
/// one before it.
pub fn classify(entries: &[(u64, [u8; 32])], slot: u64, cadence: &Cadence) -> Checkpointness {
    let Some(&(newest, _)) = entries.first() else {
        return Checkpointness::NotYetClosed;
    };
    if slot >= newest {
        return Checkpointness::NotYetClosed;
    }
    if entries.last().is_some_and(|&(oldest, _)| slot < oldest) {
        return Checkpointness::BeforeHorizon;
    }
    // Newest first: descending slots.
    match entries.binary_search_by(|(s, _)| slot.cmp(s)) {
        Ok(i) => {
            let child = entries[i - 1].0;
            if cadence.closes_window(slot, child) {
                Checkpointness::Checkpoint
            } else {
                Checkpointness::NotACheckpoint
            }
        }
        Err(_) => Checkpointness::NotACheckpoint,
    }
}

/// A checkpoint is a finalized slot, so a post can be ahead of the
/// coordinator's processed tip only by RPC lag: up to this many slots. Not a
/// cadence.
pub const MAX_LEAD_SLOTS: u64 = 64;

fn unavailable(e: anyhow::Error) -> Reject {
    tracing::warn!("rpc: {e:#}");
    Reject::ChainUnavailable
}

async fn check_and_store(
    state: &State,
    chain: &impl Chain,
    post: AttestationPost,
) -> Result<Accepted, Reject> {
    // 1. Encoding and the message itself.
    let vote = Pubkey::from_str(&post.vote).map_err(|_| Reject::BadEncoding)?;
    let message: [u8; MESSAGE_LEN] = decode_hex(&post.message)?;
    let sig: [u8; FALCON_SIG_LEN] = decode_hex(&post.signature)?;
    if message[..MESSAGE_HEADER.len()] != MESSAGE_HEADER {
        return Err(Reject::BadEncoding);
    }
    let genesis = chain.genesis().await.map_err(unavailable)?;
    let att = Attestation::parse(&message, &genesis).ok_or(Reject::WrongGenesis)?;
    if att.slot != post.slot {
        return Err(Reject::SlotMismatch);
    }
    let slot = att.slot;

    // 2. Freshness against the tip and the onchain Latest.
    let tip = state.tip(chain).await.map_err(unavailable)?;
    if slot.saturating_add(CANDIDATE_LIFETIME) < tip.slot {
        return Err(Reject::TooOld);
    }
    // A checkpoint is a finalized slot: ahead of our tip only by RPC lag.
    if slot > tip.slot.saturating_add(MAX_LEAD_SLOTS) {
        return Err(Reject::TooNew);
    }
    if tip.latest.is_some_and(|l| slot <= l.slot) {
        return Err(Reject::NotNewerThanLatest);
    }
    // Only the cadence's checkpoints are verified: the debounce. From a
    // cached `SlotHashes`, before any signature work.
    if state.checks_checkpoints() {
        let hashes = state.slot_hashes(chain).await.map_err(unavailable)?;
        match classify(&hashes, slot, &state.cadence()) {
            Checkpointness::Checkpoint => {}
            Checkpointness::NotACheckpoint => return Err(Reject::NotACheckpoint),
            Checkpointness::NotYetClosed => return Err(Reject::NotYetClosed),
            Checkpointness::BeforeHorizon => return Err(Reject::TooOld),
        }
    }

    // 3. Stake.
    let epoch = chain.epoch_of(slot).await.map_err(unavailable)?;
    let set = state
        .stake_set(chain, epoch)
        .await
        .map_err(unavailable)?
        .ok_or(Reject::NoStakeSet)?;
    let (rank, stake) = set.rank_of(&vote).ok_or(Reject::NotStaked)?;

    // 4. The registered key: cached, refetched when older than the TTL
    // (falling back to the cached key if the refetch is refused or fails).
    // Refetching first matters: a changed key drops this vote's signatures
    // made under the old one, so they can't block its new post as a repeat.
    let (key_entry, fresh) = match state.cached_falcon_key(&vote) {
        Some(k) if Instant::now() < k.refresh_at => (Some(k), false),
        Some(k) => match refetch(state, chain, &vote, false).await {
            Ok(f) => (f, true),
            Err(_) => {
                state.back_off_refetch(&vote);
                (Some(k), false)
            }
        },
        None => (refetch(state, chain, &vote, true).await?, true),
    };
    let key_entry = key_entry.ok_or(Reject::NotRegistered)?;

    // Cheap checks before verifying: a repeat, or one candidate too many.
    let key: CandidateKey = (slot, Sha256::digest(message).into());
    let window = state.cadence().window_start(slot);
    if let Some(done) = state.lock().admit(&key, rank, vote, window, Some(&sig)) {
        return done;
    }

    // 5. The signature. A cached key that fails is refetched once in case
    // the key was just rotated; an RPC failure there is retryable (503).
    let key_used = if signature_valid(&key_entry.prepared, &message, &sig) {
        key_entry
    } else if fresh {
        return Err(Reject::BadSignature);
    } else {
        state.metrics.falcon_key_refetches.fetch_add(1, Relaxed);
        let k = refetch(state, chain, &vote, true)
            .await?
            .ok_or(Reject::NotRegistered)?;
        if k.prepared == key_entry.prepared || !signature_valid(&k.prepared, &message, &sig) {
            return Err(Reject::BadSignature);
        }
        k
    };
    if key_used.registered_slot > slot {
        return Err(Reject::NotRegistered);
    }

    // 6. Store (re-checking under the lock: another post may have raced us,
    // or the key may have changed since we verified: a new generation, even
    // with the same counter, means it may no longer be the onchain key).
    state.run_before_store();
    let mut g = state.lock();
    if g.cached_generation(&vote) != Some(key_used.generation) {
        return Err(Reject::KeyChanged);
    }
    if let Some(done) = g.admit(&key, rank, vote, window, None) {
        return done;
    }
    let ks = g.vote_windows.entry((vote, window)).or_default();
    if !ks.contains(&key) {
        if ks.iter().any(|k| k.0 == slot) {
            state.metrics.equivocations.fetch_add(1, Relaxed);
            tracing::error!(%vote, slot, "equivocation: two messages signed for one slot");
        }
        ks.push(key);
    }
    let c = g.candidates.entry(key).or_insert_with(|| Candidate {
        message,
        epoch,
        total_stake: set.total_stake(),
        signers: BTreeMap::new(),
        signed_stake: 0,
        status: CheckpointState::Pending,
    });
    // Replacing a signature made under an older key (see `admit`).
    if let Some(old) = c.signers.remove(&rank) {
        c.signed_stake = c.signed_stake.saturating_sub(old.stake);
    }
    c.signers.insert(
        rank,
        Signer {
            vote,
            signature: sig,
            generation: key_used.generation,
            stake,
        },
    );
    c.signed_stake = c.signed_stake.saturating_add(stake);
    c.update_offchain();
    let (signed_stake, total_stake) = (c.signed_stake, c.total_stake);
    let accepted = Accepted {
        duplicate: false,
        signed_stake,
        total_stake,
        lock_recommended: g.lock_recommended(&vote),
    };
    g.publish(&key, None);
    let n = g.candidates.len();
    state.metrics.candidates.store(n as u64, Relaxed);
    Ok(accepted)
}

/// Fetches `vote`'s FalconKey within the global budget (and, if
/// `per_vote`, the vote's own).
async fn refetch(
    state: &State,
    chain: &impl Chain,
    vote: &Pubkey,
    per_vote: bool,
) -> Result<Option<KeyEntry>, Reject> {
    let now = Instant::now();
    if per_vote && !state.vote_limiter.try_take(vote, now) {
        return Err(Reject::RateLimited);
    }
    if !state.refetch_limiter.try_take(&(), now) {
        return Err(Reject::RateLimited);
    }
    state
        .fetch_falcon_key(chain, vote)
        .await
        .map_err(unavailable)
}

fn decode_hex<const N: usize>(s: &str) -> Result<[u8; N], Reject> {
    if s.len() != 2 * N {
        return Err(Reject::BadEncoding);
    }
    let mut out = [0u8; N];
    hex::decode_to_slice(s, &mut out).map_err(|_| Reject::BadEncoding)?;
    Ok(out)
}

impl Inner {
    /// `Some(outcome)` when the post is settled without verifying it:
    /// `vote` (at `rank`) already signed `key` under its current key (a
    /// duplicate; one under an older key will be replaced), or it already
    /// has `MAX_CANDIDATES_PER_VOTE_WINDOW` other candidates in `window`.
    ///
    /// `unverified` is the posted signature while it has not been checked:
    /// then only the very bytes stored are a duplicate. Other bytes may be
    /// from a key rotated to since, which the cache learns of when they
    /// fail to verify, so they must not be answered "duplicate" unchecked.
    fn admit(
        &self,
        key: &CandidateKey,
        rank: u16,
        vote: Pubkey,
        window: u64,
        unverified: Option<&[u8; FALCON_SIG_LEN]>,
    ) -> Option<Result<Accepted, Reject>> {
        if let Some(c) = self.candidates.get(key) {
            let current = self.cached_generation(&vote);
            if c.signers.get(&rank).is_some_and(|s| {
                Some(s.generation) == current && unverified.is_none_or(|u| s.signature == *u)
            }) {
                return Some(Ok(Accepted {
                    duplicate: true,
                    signed_stake: c.signed_stake,
                    total_stake: c.total_stake,
                    lock_recommended: self.lock_recommended(&vote),
                }));
            }
        }
        let signed = self.vote_windows.get(&(vote, window));
        if signed.is_some_and(|ks| !ks.contains(key) && ks.len() >= MAX_CANDIDATES_PER_VOTE_WINDOW)
        {
            return Some(Err(Reject::TooManyCandidates));
        }
        None
    }
}
