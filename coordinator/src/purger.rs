//! Purger: drops candidates older than `CANDIDATE_LIFETIME` slots and closes the quorum
//! accounts this coordinator opened, returning their rent to the payer:
//! a superseded one (not final, and `Latest` has reached its slot) at once,
//! a final one once `Latest` is `CLOSE_DELAY` slots past it. (The program allows
//! `close` as soon as `Latest` is newer; waiting keeps a canonical quorum
//! readable for anyone who read `Latest` just before it moved on.)
//! Failed closes back off exponentially. At startup, [`recover_opened`]
//! finds the quorums the payer opened before a restart.

use std::sync::atomic::Ordering::Relaxed;
use std::time::Instant;

use afterglow::{Quorum, ID};
use afterglow_client::ix;
use afterglow_client::tx::LIGHT_CU;
use anyhow::Result;
use solana_pubkey::Pubkey;

use crate::chain::Chain;
use crate::state::{Opened, State, CLOSE_DELAY};
use crate::tx::{send, Payer, Sent};

/// Rebuilds the list of quorums the payer opened from the chain; returns
/// how many were found.
pub async fn recover_opened(state: &State, chain: &impl Chain, payer: &Payer) -> Result<usize> {
    let found = chain.quorums_opened_by(&payer.pubkey()).await?;
    let mut g = state.lock();
    let mut n = 0;
    for (addr, data) in found {
        if let Ok(q) = Quorum::parse(&ID, &data) {
            g.opened.entry(addr).or_insert_with(|| Opened {
                final_seen: q.is_final(),
                ..Opened::new(q.slot())
            });
            n += 1;
        }
    }
    Ok(n)
}

/// One purge pass; returns how many quorum accounts were closed.
pub async fn tick(state: &State, chain: &impl Chain, payer: Option<&Payer>) -> Result<usize> {
    let purge = |slot| {
        let mut g = state.lock();
        g.purge(slot);
        let n = g.candidates.len() as u64;
        state.metrics.candidates.store(n, Relaxed);
    };
    let Some(payer) = payer else {
        purge(state.tip(chain).await?.slot);
        return Ok(0);
    };
    let me = payer.pubkey();
    // The slot, `Latest`, the payer's balance and the quorums that may be
    // due, in one read.
    let now = Instant::now();
    let ready: Vec<(Pubkey, u64)> = state
        .lock()
        .opened
        .iter()
        .filter(|(_, o)| o.failures.ready(now))
        .map(|(a, o)| (*a, o.slot))
        .collect();
    let addrs: Vec<Pubkey> = ready.iter().map(|(a, _)| *a).collect();
    let snap = chain.snapshot(Some(&me), &addrs).await?;
    purge(snap.slot);
    state.record_balance(snap.balance).await;
    let Some(latest) = snap.latest else {
        return Ok(0);
    };
    let due: Vec<_> = {
        let g = state.lock();
        ready
            .into_iter()
            .zip(snap.quorums)
            .filter(|((a, qslot), _)| {
                let final_seen = g.opened.get(a).is_some_and(|o| o.final_seen);
                let aged = qslot.saturating_add(CLOSE_DELAY) < latest.slot;
                let reached = *qslot <= latest.slot && *a != latest.quorum;
                aged || (reached && !final_seen)
            })
            .collect()
    };
    let mut closed = 0;
    for ((addr, qslot), account) in due {
        let ours = account.as_deref().and_then(|data| {
            Quorum::parse(&ID, data)
                .ok()
                .filter(|q| q.opener() == &me.to_bytes() && q.slot() == qslot)
                .map(|q| q.is_final())
        });
        let Some(is_final) = ours else {
            // Already closed (or never landed): nothing to reclaim.
            state.lock().opened.remove(&addr);
            continue;
        };
        if is_final && qslot.saturating_add(CLOSE_DELAY) >= latest.slot {
            // Canonical: kept readable for now.
            if let Some(o) = state.lock().opened.get_mut(&addr) {
                o.final_seen = true;
            }
            continue;
        }
        match send(state, chain, payer, &[ix::close(&addr, &me)], LIGHT_CU).await {
            Ok(Sent::Ok(_)) => {
                state.lock().opened.remove(&addr);
                closed += 1;
            }
            other => {
                if let Err(e) = other {
                    tracing::warn!(quorum = %addr, "close: {e:#}");
                }
                let mut g = state.lock();
                if let Some(o) = g.opened.get_mut(&addr) {
                    let mut f = o.failures;
                    state.record_failure(&mut f, Instant::now());
                    o.failures = f;
                }
            }
        }
    }
    Ok(closed)
}
