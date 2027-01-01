//! Finalizer: once a candidate newer than `Latest` holds 60% of its epoch's
//! stake, submits the onchain quorum with the fewest signers (highest stake
//! first): `open` if the quorum account is missing, then every `verify`
//! batch of up to five at once (the program skips ranks already set, so
//! their order does not matter).
//!
//! One finalization runs at a time, for the newest eligible candidate; older
//! ones are abandoned once a newer one finalizes. The exception: an attempt
//! that opened its quorum and ended with transactions unconfirmed is resumed
//! first, up to [`MAX_RESUMES`] times. A window can be shorter than the
//! confirm timeout, so under congestion always moving on to the newest would
//! pay for quorums and finish none. A failed
//! `verify` (one bad signature fails the whole transaction) refetches the
//! batch's keys: signers whose key changed or was registered after the
//! checkpoint, or whose signature no longer verifies, are dropped from the
//! candidate, and the quorum is re-planned without them (without the whole
//! batch, for this run, if none can be blamed). Attempts that fail without
//! blame back off exponentially and the candidate is given up after
//! `finalize_max_failures` of them. `Latest` is re-read before each round of
//! batches: a candidate it has reached is abandoned.
//!
//! `open` needs the slot in the cluster's SlotHashes (the newest 512 slots):
//! a candidate more than `CANDIDATE_LIFETIME` slots behind the tip is not
//! opened, and one whose `open` fails `UnknownSlotHash` is not retried. Both
//! become `Expired`. A quorum already open is still verified.

use std::collections::HashSet;
use std::sync::atomic::Ordering::Relaxed;
use std::time::{Duration, Instant};

use afterglow::{
    Quorum, ERR_UNKNOWN_SLOT_HASH, FALCON_SIG_LEN, ID, MAX_VERIFY, MESSAGE_LEN, THRESHOLD_BPS,
};
use afterglow_client::ix;
use afterglow_client::quorum::signature_valid;
use afterglow_client::tx::{verify_cu, LIGHT_CU};
use afterglow_core::api::CheckpointState;
use afterglow_core::CANDIDATE_LIFETIME;
use anyhow::{anyhow, bail, Result};
use futures_util::future::join_all;
use solana_pubkey::Pubkey;
use solana_signature::Signature;

use crate::chain::{Chain, LatestInfo, OwnedStakeSet};
use crate::state::{meets, Candidate, CandidateKey, Inner, Opened, State};
use crate::tx::{send, Payer, Sent};

/// A quorum the finalizer made final.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Finalized {
    pub slot: u64,
    pub message_hash: [u8; 32],
    pub quorum: Pubkey,
    /// `verify` transactions that landed in this run.
    pub verify_txs: usize,
    /// Signers onchain.
    pub signers: u32,
    /// The last `verify` transaction this run landed (`None` if the quorum
    /// was already final).
    pub tx: Option<Signature>,
}

type Item = (u16, Pubkey, [u8; FALCON_SIG_LEN]);

/// Creates `Latest` if it is missing (at startup, and from `tick` while
/// it is still missing).
pub async fn ensure_latest(state: &State, chain: &impl Chain, payer: &Payer) -> Result<()> {
    if chain.latest().await?.1.is_some() {
        return Ok(());
    }
    tracing::info!("Latest is missing; sending init_latest");
    match send(
        state,
        chain,
        payer,
        &[ix::init_latest(&payer.pubkey())],
        LIGHT_CU,
    )
    .await?
    {
        Sent::Ok(_) => Ok(()),
        other => bail!("init_latest: {other:?}"),
    }
}

/// How often in a row an unfinished quorum is resumed before a newer
/// candidate gets its turn.
const MAX_RESUMES: u32 = 3;

/// How old the tip may get while there is nothing to finalize. Asking every
/// tick would be millions of RPC calls a month for nothing. Posts refresh it
/// too, so this only delays noticing another coordinator's finalization.
const IDLE_TIP: Duration = Duration::from_secs(5);

/// How one finalization attempt ended.
enum Outcome {
    Done(Finalized),
    /// Not finished, through no fault of the candidate (RPC, a transaction
    /// still pending, fewer than 60% left, no stake set): retry next tick.
    Retry,
    /// `open` failed, or a `verify` failed that no signer could be blamed
    /// for: retry with back-off, and give up after repeated failures.
    Failed,
    /// `Latest` reached the candidate's slot: abandon it.
    Superseded,
    /// The quorum is not open and can no longer be: the slot is more than
    /// `CANDIDATE_LIFETIME` behind the tip, or `open` failed
    /// `UnknownSlotHash`. Abandon it.
    Expired,
}

/// Finalizes the newest eligible candidate, if any. `None` when there is
/// none, another finalization is in flight, or this attempt did not finish.
pub async fn tick(state: &State, chain: &impl Chain, payer: &Payer) -> Option<Finalized> {
    let _in_flight = state.finalizing.try_lock().ok()?;
    if state.lock().idle(Instant::now()) {
        return None;
    }
    let tip = match state.tip(chain).await {
        Ok(t) => t,
        Err(e) => {
            tracing::warn!("rpc: {e:#}");
            return None;
        }
    };
    let Some(latest) = tip.latest else {
        retry_init_latest(state, chain, payer).await;
        return None;
    };
    // Already `FinalOffchain` (it meets the threshold): it stays so while
    // the finalizer works on it, whatever the attempt's outcome.
    let (key, message, epoch) = state.lock().pick(latest.slot, Instant::now())?;
    let outcome = match finalize(state, chain, payer, key, &message, epoch, tip.slot).await {
        Ok(o) => o,
        Err(e) => {
            tracing::warn!(slot = key.0, "finalize: {e:#}");
            Outcome::Retry
        }
    };
    match outcome {
        Outcome::Done(f) => {
            let counted = {
                let mut g = state.lock();
                // `State::tip` may have seen it in `Latest` and counted it.
                let counted = g
                    .candidates
                    .get(&key)
                    .is_some_and(|c| c.status == CheckpointState::Finalized);
                g.finished(&key, f.tx.map(|t| t.to_string()));
                g.finalize_failures.remove(&key);
                if let Some(o) = g.opened.get_mut(&f.quorum) {
                    o.final_seen = true;
                }
                counted
            };
            if !counted {
                let now = state.tip(chain).await.map_or(tip.slot, |t| t.slot);
                state.count_finalized(f.slot, now);
            }
            tracing::info!(slot = f.slot, quorum = %f.quorum, verify_txs = f.verify_txs, "finalized");
            Some(f)
        }
        Outcome::Retry => {
            let mut g = state.lock();
            if g.opened.contains_key(&ix::quorum_address(key.0, &message)) {
                let before = g.resume.filter(|(k, _)| *k == key).map_or(0, |(_, n)| n);
                g.resume = Some((key, before + 1));
            }
            None
        }
        Outcome::Superseded => {
            let mut g = state.lock();
            g.finalize_failures.remove(&key);
            // A tip refresh may have seen it finalized (by another
            // coordinator) mid-attempt, before `Latest` moved on: keep that.
            if let Some(c) = g.candidates.get_mut(&key) {
                if c.status != CheckpointState::Finalized {
                    c.status = CheckpointState::Superseded;
                    g.publish(&key, None);
                }
            }
            None
        }
        Outcome::Expired => {
            let mut g = state.lock();
            g.finalize_failures.remove(&key);
            if let Some(c) = g.candidates.get_mut(&key) {
                if c.status != CheckpointState::Finalized {
                    c.status = CheckpointState::Expired;
                    g.publish(&key, None);
                }
            }
            tracing::warn!(slot = key.0, "candidate expired: its slot is not openable");
            None
        }
        Outcome::Failed => {
            let mut g = state.lock();
            let mut f = g.finalize_failures.get(&key).copied().unwrap_or_default();
            state.record_failure(&mut f, Instant::now());
            let give_up = f.count >= state.cfg().finalize_max_failures;
            g.finalize_failures.insert(key, f);
            if give_up {
                if let Some(c) = g.candidates.get_mut(&key) {
                    if c.status != CheckpointState::Finalized {
                        c.status = CheckpointState::Expired;
                        g.publish(&key, None);
                    }
                }
                state.metrics.finalize_giveups.fetch_add(1, Relaxed);
                tracing::warn!(slot = key.0, failures = f.count, "giving up on candidate");
            }
            None
        }
    }
}

/// `ensure_latest`, at most once per back-off cap.
async fn retry_init_latest(state: &State, chain: &impl Chain, payer: &Payer) {
    let now = Instant::now();
    {
        let mut g = state.lock();
        if g.init_latest_after.is_some_and(|t| now < t) {
            return;
        }
        g.init_latest_after = Some(now + state.cfg().retry_backoff.1);
    }
    if let Err(e) = ensure_latest(state, chain, payer).await {
        tracing::warn!("init_latest: {e:#}");
    }
}

impl Inner {
    /// Whether, by a tip younger than [`IDLE_TIP`], no candidate is ready to
    /// finalize, or `Latest` is missing and `init_latest` is backing off.
    fn idle(&self, now: Instant) -> bool {
        self.tip
            .filter(|t| now.saturating_duration_since(t.at) < IDLE_TIP)
            .is_some_and(|t| match t.latest {
                Some(l) => self.pick(l.slot, now).is_none(),
                None => self.init_latest_after.is_some_and(|after| now < after),
            })
    }

    /// The candidate to work on: the one to resume, else the newest
    /// final-offchain one after `latest_slot`, unless it is backing off:
    /// `(key, message, epoch)`.
    fn pick(
        &self,
        latest_slot: u64,
        now: Instant,
    ) -> Option<(CandidateKey, [u8; MESSAGE_LEN], u64)> {
        let eligible = |k: &CandidateKey, c: &Candidate| {
            k.0 > latest_slot
                && c.status == CheckpointState::FinalOffchain
                && meets(c.signed_stake, c.total_stake)
                && self.finalize_failures.get(k).is_none_or(|f| f.ready(now))
        };
        let resumed = self
            .resume
            .filter(|(_, n)| *n <= MAX_RESUMES)
            .and_then(|(k, _)| self.candidates.get_key_value(&k))
            .filter(|(k, c)| eligible(k, c));
        resumed
            .or_else(|| {
                self.candidates
                    .range((latest_slot.saturating_add(1), [0; 32])..)
                    .rev()
                    .find(|(k, c)| eligible(k, c))
            })
            .map(|(k, c)| (*k, c.message, c.epoch))
    }

    /// Marks `key` finalized and every older candidate not finalized (and
    /// any other message at its slot) superseded.
    pub(crate) fn finished(&mut self, key: &CandidateKey, tx: Option<String>) {
        self.prove_signers(key);
        let mut changed = Vec::new();
        for (k, c) in self.candidates.range_mut(..=(key.0, [0xff; 32])) {
            let before = c.status;
            if k == key {
                c.status = CheckpointState::Finalized;
            } else if c.status != CheckpointState::Finalized {
                c.status = CheckpointState::Superseded;
            }
            if c.status != before {
                changed.push(*k);
            }
        }
        for k in changed {
            self.publish(&k, (k == *key).then(|| tx.clone()).flatten());
        }
        // Already `Finalized` (seen from `Latest` first): the transaction is
        // still news.
        if tx.is_some() {
            self.publish(key, tx);
        }
    }

    /// The candidate's signers as `(vote, signature)`, minus `excluded` ranks.
    fn signatures(
        &self,
        key: &CandidateKey,
        excluded: &HashSet<u16>,
    ) -> Option<Vec<(Pubkey, [u8; FALCON_SIG_LEN])>> {
        let c = self.candidates.get(key)?;
        Some(
            c.signers
                .iter()
                .filter(|(r, _)| !excluded.contains(r))
                .map(|(_, s)| (s.vote, s.signature))
                .collect(),
        )
    }
}

/// Whether `Latest` has reached `slot` with another quorum than `quorum`.
async fn superseded(chain: &impl Chain, slot: u64, quorum: &Pubkey) -> Result<bool> {
    Ok(superseded_by(chain.latest().await?.1, slot, quorum))
}

/// `Latest` reached `slot` with another quorum than `quorum`.
fn superseded_by(latest: Option<LatestInfo>, slot: u64, quorum: &Pubkey) -> bool {
    latest.is_some_and(|l| l.slot >= slot && l.quorum != *quorum)
}

async fn finalize(
    state: &State,
    chain: &impl Chain,
    payer: &Payer,
    key: CandidateKey,
    message: &[u8; MESSAGE_LEN],
    epoch: u64,
    tip_slot: u64,
) -> Result<Outcome> {
    let slot = key.0;
    let quorum = ix::quorum_address(slot, message);
    // `Latest` and the quorum in one read.
    let snap = chain.snapshot(None, &[quorum]).await?;
    if superseded_by(snap.latest, slot, &quorum) {
        return Ok(Outcome::Superseded);
    }
    // For the account that holds the epoch now (`current` may have rotated
    // into `previous`).
    let Some(mut set) = state.stake_set_now(chain, epoch).await? else {
        return Ok(Outcome::Retry);
    };
    let done = |signers, verify_txs, tx| {
        Outcome::Done(Finalized {
            tx,
            slot,
            message_hash: key.1,
            quorum,
            verify_txs,
            signers,
        })
    };

    // Ranks already onchain.
    let mut onchain = HashSet::new();
    match snap.quorums.into_iter().next().flatten() {
        Some(data) => {
            let q = parse_quorum(&data)?;
            if q.is_final() {
                return Ok(done(q.signers(), 0, None));
            }
            onchain.extend(
                (0..q.bitmap_len())
                    .filter(|r| q.has_signed(*r))
                    .map(|r| r as u16),
            );
        }
        None => {
            // About to leave SlotHashes: `open` would fail (or land too late).
            if slot.saturating_add(CANDIDATE_LIFETIME) < tip_slot {
                return Ok(Outcome::Expired);
            }
            let open = ix::open(&payer.pubkey(), &set.table, message);
            // Recorded before sending: however the send ends, it may land,
            // and the purger closes what did (and forgets what did not).
            state.lock().opened.insert(quorum, Opened::new(slot));
            match send(state, chain, payer, &[open], LIGHT_CU).await? {
                Sent::Ok(_) => {}
                Sent::Unconfirmed(_) => return Ok(Outcome::Retry),
                Sent::Failed(_, code) => {
                    let snap = chain.snapshot(None, &[quorum]).await?;
                    // Someone else may have opened it first: then it is there.
                    if snap.quorums[0].is_none() {
                        // Latest reached the slot meanwhile: the program
                        // refuses to open at or below it.
                        if superseded_by(snap.latest, slot, &quorum) {
                            return Ok(Outcome::Superseded);
                        }
                        // Not this cluster's bank hash at the slot, or aged
                        // out: retrying cannot help.
                        if code == Some(ERR_UNKNOWN_SLOT_HASH) {
                            return Ok(Outcome::Expired);
                        }
                        return Ok(Outcome::Failed);
                    }
                }
            }
        }
    }

    // A batch failed and no signer in it could be blamed.
    let mut unblamed = false;
    let fallback = |unblamed| {
        if unblamed {
            Outcome::Failed
        } else {
            Outcome::Retry
        }
    };
    let mut excluded = HashSet::new();
    let mut verify_txs = 0;
    let mut last_tx = None;
    loop {
        let Some(sigs) = state.lock().signatures(&key, &excluded) else {
            return Ok(Outcome::Retry); // purged
        };
        let Some(todo) = plan(&set, &sigs, &onchain) else {
            return Ok(fallback(unblamed)); // below 60% now
        };
        if todo.is_empty() {
            break;
        }
        if superseded(chain, slot, &quorum).await? {
            return Ok(Outcome::Superseded);
        }
        let table = set.table;
        let sends = todo
            .chunks(MAX_VERIFY)
            .take(VERIFY_IN_FLIGHT)
            .map(|batch| async move {
                let verify = ix::verify(&quorum, &table, batch);
                let cu = verify_cu(batch.len());
                (batch, send(state, chain, payer, &[verify], cu).await)
            });
        let mut pending = false;
        let mut failed = Vec::new();
        for (batch, sent) in join_all(sends).await {
            match sent {
                Ok(Sent::Ok(sig)) => {
                    onchain.extend(batch.iter().map(|b| b.0));
                    verify_txs += 1;
                    last_tx = Some(sig);
                }
                Ok(Sent::Failed(..)) => failed.push(batch),
                Ok(Sent::Unconfirmed(_)) => pending = true,
                Err(e) => {
                    tracing::warn!(slot, "verify: {e:#}");
                    pending = true;
                }
            }
        }
        if !failed.is_empty() {
            // Before blaming signers: the quorum may be gone (superseded
            // and closed), or the epoch's stake set may have moved from
            // `current` to `previous` under the batches in flight.
            if superseded(chain, slot, &quorum).await? {
                return Ok(Outcome::Superseded);
            }
            let Some(fresh) = state.stake_set_now(chain, epoch).await? else {
                return Ok(Outcome::Retry);
            };
            if fresh.table != set.table {
                set = fresh;
                continue;
            }
        }
        for batch in failed {
            if drop_offenders(state, chain, &key, message, batch).await == 0 {
                excluded.extend(batch.iter().map(|b| b.0));
                unblamed = true;
            }
        }
        if pending {
            return Ok(Outcome::Retry);
        }
    }

    let data = chain
        .snapshot(None, &[quorum])
        .await?
        .quorums
        .swap_remove(0)
        .ok_or_else(|| anyhow!("quorum {quorum} vanished"))?;
    let q = parse_quorum(&data)?;
    Ok(if q.is_final() {
        done(q.signers(), verify_txs, last_tx)
    } else {
        fallback(unblamed)
    })
}

/// Verify transactions sent at once. Each write-locks the quorum and
/// `Latest`, and a block takes 12M CU per writable account: ten of five
/// signatures. More than fit would only wait and be resent.
const VERIFY_IN_FLIGHT: usize = 8;

fn parse_quorum(data: &[u8]) -> Result<Quorum<'_>> {
    Quorum::parse(&ID, data).map_err(|e| anyhow!("bad quorum account: {e:?}"))
}

/// The signers still to verify: the fewest highest-stake cached signers
/// (lowest ranks first, as `plan_batches` orders them) that, with the stake
/// already onchain, reach 60%. `None` if they cannot.
fn plan(
    set: &OwnedStakeSet,
    sigs: &[(Pubkey, [u8; FALCON_SIG_LEN])],
    onchain: &HashSet<u16>,
) -> Option<Vec<Item>> {
    let view = set.view();
    let mut signed: u64 = onchain.iter().filter_map(|r| view.stake(*r as usize)).sum();
    let mut todo: Vec<Item> = sigs
        .iter()
        .filter_map(|(vote, sig)| {
            let (rank, _) = set.rank_of(vote)?;
            (!onchain.contains(&rank)).then_some((rank, *vote, *sig))
        })
        .collect();
    todo.sort_by_key(|t| t.0);
    todo.dedup_by_key(|t| t.0);
    let mut n = 0;
    while !view.meets(signed, THRESHOLD_BPS) {
        let (rank, _, _) = todo.get(n)?;
        signed = signed.saturating_add(view.stake(*rank as usize).unwrap_or(0));
        n += 1;
    }
    todo.truncate(n);
    Some(todo)
}

/// After a failed `verify`: refetches each signer's key and drops those
/// whose key changed (the cache update does that) or was registered after the
/// checkpoint, or whose signature does not verify under the onchain key.
/// Returns how many were dropped.
async fn drop_offenders(
    state: &State,
    chain: &impl Chain,
    key: &CandidateKey,
    message: &[u8; MESSAGE_LEN],
    batch: &[Item],
) -> usize {
    let votes: Vec<Pubkey> = batch.iter().map(|(_, vote, _)| *vote).collect();
    let keys = match state.fetch_falcon_keys(chain, &votes).await {
        Ok(k) => k,
        Err(e) => {
            tracing::warn!("rpc: {e:#}");
            return 0;
        }
    };
    let mut dropped = 0;
    for ((rank, vote, sig), k) in batch.iter().zip(keys) {
        let valid = match k {
            Some(k) => k.registered_slot <= key.0 && signature_valid(&k.prepared, message, sig),
            None => false,
        };
        let mut g = state.lock();
        if !valid {
            g.remove_signer(key, *rank, sig);
        }
        let still_there = g
            .candidates
            .get(key)
            .and_then(|c| c.signers.get(rank))
            .is_some_and(|s| s.signature == *sig);
        if !still_there {
            tracing::warn!(%vote, rank, "dropped a signature the program rejects");
            dropped += 1;
        }
    }
    dropped
}
