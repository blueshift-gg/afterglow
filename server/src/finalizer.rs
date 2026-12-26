//! Finalizer: once a candidate newer than `Latest` holds 60% of its epoch's
//! stake, submits the onchain quorum with the fewest signers (highest stake
//! first): `open` if the quorum account is missing, then `verify` batches of
//! up to five.
//!
//! One finalization runs at a time, always for the newest eligible
//! candidate; older ones are abandoned once a newer one finalizes. A failed
//! `verify` (one bad signature fails the whole transaction) refetches the
//! batch's keys: signers whose key changed or whose signature no longer
//! verifies are dropped from the candidate, and the quorum is re-planned
//! without them (without the whole batch, for this run, if none can be
//! blamed).

use std::collections::HashSet;
use std::sync::atomic::Ordering::Relaxed;

use afterglow::{Quorum, FALCON_SIG_LEN, ID, MAX_VERIFY, MESSAGE_LEN, THRESHOLD_BPS};
use afterglow_client::ix;
use afterglow_client::quorum::{plan_batches, signature_valid};
use afterglow_client::tx::{LIGHT_CU, VERIFY_CU};
use afterglow_core::api::CheckpointState;
use anyhow::{anyhow, bail, Result};
use solana_pubkey::Pubkey;

use crate::chain::{Chain, OwnedStakeSet};
use crate::state::{CandidateKey, Inner, State};
use crate::submit::{send, Payer, Sent};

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
}

type Item = (u16, Pubkey, [u8; FALCON_SIG_LEN]);

/// Creates `Latest` if it is missing (once, at startup).
pub async fn ensure_latest(state: &State, chain: &impl Chain, payer: &Payer) -> Result<()> {
    if chain.latest().await?.is_some() {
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

/// Finalizes the newest eligible candidate, if any. `None` when there is
/// none, another finalization is in flight, or this attempt did not finish
/// (it is retried on a later tick).
pub async fn tick(state: &State, chain: &impl Chain, payer: &Payer) -> Option<Finalized> {
    let _in_flight = state.finalizing.try_lock().ok()?;
    let tip = match state.tip(chain).await {
        Ok(t) => t,
        Err(e) => {
            tracing::warn!("rpc: {e:#}");
            return None;
        }
    };
    let latest = tip.latest?;
    let (key, message, epoch) = state.lock().pick(latest.slot)?;
    set_status(state, &key, CheckpointState::Finalizing);
    let r = finalize(state, chain, payer, key, &message, epoch).await;
    match r {
        Ok(Some(f)) => {
            state.lock().finished(&key);
            state.metrics.finalized.fetch_add(1, Relaxed);
            if let Ok(now) = chain.slot().await {
                state
                    .metrics
                    .finalize_latency_slots
                    .store(now.saturating_sub(f.slot), Relaxed);
            }
            tracing::info!(slot = f.slot, quorum = %f.quorum, verify_txs = f.verify_txs, "finalized");
            Some(f)
        }
        Ok(None) => {
            set_status(state, &key, CheckpointState::Pending);
            None
        }
        Err(e) => {
            tracing::warn!(slot = key.0, "finalize: {e:#}");
            set_status(state, &key, CheckpointState::Pending);
            None
        }
    }
}

fn set_status(state: &State, key: &CandidateKey, status: CheckpointState) {
    if let Some(c) = state.lock().candidates.get_mut(key) {
        c.status = status;
    }
}

fn meets(signed: u64, total: u64) -> bool {
    signed as u128 * 10_000 >= total as u128 * THRESHOLD_BPS as u128
}

impl Inner {
    /// The newest candidate after `latest_slot` with 60% signed that is not
    /// finalized or abandoned: `(key, message, epoch)`.
    fn pick(&self, latest_slot: u64) -> Option<(CandidateKey, [u8; MESSAGE_LEN], u64)> {
        self.candidates
            .range((latest_slot.saturating_add(1), [0; 32])..)
            .rev()
            .find(|(_, c)| {
                matches!(
                    c.status,
                    CheckpointState::Pending | CheckpointState::Finalizing
                ) && meets(c.signed_stake, c.total_stake)
            })
            .map(|(k, c)| (*k, c.message, c.epoch))
    }

    /// Marks `key` finalized and every older candidate not finalized (and
    /// any other message at its slot) abandoned.
    fn finished(&mut self, key: &CandidateKey) {
        for (k, c) in self.candidates.range_mut(..=(key.0, [0xff; 32])) {
            if k == key {
                c.status = CheckpointState::Finalized;
            } else if c.status != CheckpointState::Finalized {
                c.status = CheckpointState::Expired;
            }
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

async fn finalize(
    state: &State,
    chain: &impl Chain,
    payer: &Payer,
    key: CandidateKey,
    message: &[u8; MESSAGE_LEN],
    epoch: u64,
) -> Result<Option<Finalized>> {
    let slot = key.0;
    // Fresh, for the account that holds the epoch now (`current` may have
    // rotated into `previous`).
    let Some(set) = chain.stake_set(epoch).await? else {
        return Ok(None);
    };
    let quorum = ix::quorum_address(slot, message);
    let done = |signers, verify_txs| Finalized {
        slot,
        message_hash: key.1,
        quorum,
        verify_txs,
        signers,
    };

    // Ranks already onchain.
    let mut onchain = HashSet::new();
    match chain.quorum_account(&quorum).await? {
        Some(data) => {
            let q = parse_quorum(&data)?;
            if q.is_final() {
                return Ok(Some(done(q.signers(), 0)));
            }
            onchain.extend(
                (0..q.bitmap_len())
                    .filter(|r| q.has_signed(*r))
                    .map(|r| r as u16),
            );
        }
        None => {
            let open = ix::open(&payer.pubkey(), &set.table, message);
            match send(state, chain, payer, &[open], LIGHT_CU).await? {
                Sent::Ok(_) => {
                    state.lock().opened.insert(quorum, slot);
                }
                Sent::Unconfirmed(_) => {
                    // It may land: let the purger close it.
                    state.lock().opened.insert(quorum, slot);
                    return Ok(None);
                }
                Sent::Failed(_) => return Ok(None),
            }
        }
    }

    let mut excluded = HashSet::new();
    let mut verify_txs = 0;
    loop {
        let Some(sigs) = state.lock().signatures(&key, &excluded) else {
            return Ok(None); // purged
        };
        let Some(todo) = plan(&set, &sigs, &onchain) else {
            return Ok(None); // below 60% now
        };
        if todo.is_empty() {
            break;
        }
        let batch = &todo[..todo.len().min(MAX_VERIFY)];
        let verify = ix::verify(&quorum, &set.table, batch);
        match send(state, chain, payer, &[verify], VERIFY_CU).await? {
            Sent::Ok(_) => {
                onchain.extend(batch.iter().map(|b| b.0));
                verify_txs += 1;
            }
            Sent::Failed(_) => {
                if drop_offenders(state, chain, &key, message, batch).await == 0 {
                    excluded.extend(batch.iter().map(|b| b.0));
                }
            }
            Sent::Unconfirmed(_) => return Ok(None),
        }
    }

    let data = chain
        .quorum_account(&quorum)
        .await?
        .ok_or_else(|| anyhow!("quorum {quorum} vanished"))?;
    let q = parse_quorum(&data)?;
    Ok(q.is_final().then(|| done(q.signers(), verify_txs)))
}

fn parse_quorum(data: &[u8]) -> Result<Quorum<'_>> {
    Quorum::parse(&ID, data).map_err(|e| anyhow!("bad quorum account: {e:?}"))
}

/// The signers still to verify: `plan_batches`' fewest-signers set, minus
/// ranks already onchain. `None` if the planned set does not reach 60%.
fn plan(
    set: &OwnedStakeSet,
    sigs: &[(Pubkey, [u8; FALCON_SIG_LEN])],
    onchain: &HashSet<u16>,
) -> Option<Vec<Item>> {
    let view = set.view();
    let planned: Vec<Item> = plan_batches(&view, &|_, _| true, sigs)
        .into_iter()
        .flatten()
        .collect();
    let stake: u64 = planned
        .iter()
        .filter_map(|(r, _, _)| view.stake(*r as usize))
        .sum();
    if !view.meets(stake, THRESHOLD_BPS) {
        return None;
    }
    Some(
        planned
            .into_iter()
            .filter(|(r, _, _)| !onchain.contains(r))
            .collect(),
    )
}

/// After a failed `verify`: refetches each signer's key and drops those
/// whose key changed (the cache update does that) or whose signature does
/// not verify under the onchain key. Returns how many were dropped.
async fn drop_offenders(
    state: &State,
    chain: &impl Chain,
    key: &CandidateKey,
    message: &[u8; MESSAGE_LEN],
    batch: &[Item],
) -> usize {
    let mut dropped = 0;
    for (rank, vote, sig) in batch {
        let valid = match state.fetch_falcon_key(chain, vote).await {
            Ok(Some(k)) => signature_valid(&k.prepared, message, sig),
            Ok(None) => false,
            Err(e) => {
                tracing::warn!("rpc: {e:#}");
                continue;
            }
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
