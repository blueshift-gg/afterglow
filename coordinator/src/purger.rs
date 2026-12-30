//! Purger: drops candidates older than `MAX_AGE` slots and closes the quorum
//! accounts this coordinator opened once `Latest` is `MAX_AGE` slots past them,
//! returning their rent to the payer. (The program allows `close` as soon
//! as `Latest` is newer; waiting keeps a quorum readable for anyone who
//! read `Latest` just before it moved on.)
//! Failed closes back off exponentially. At startup, [`recover_opened`]
//! finds the quorums the payer opened before a restart.

use std::sync::atomic::Ordering::Relaxed;
use std::time::Instant;

use afterglow::{Quorum, ID};
use afterglow_client::ix;
use afterglow_client::tx::LIGHT_CU;
use anyhow::Result;

use crate::chain::Chain;
use crate::state::{Opened, State, MAX_AGE};
use crate::tx::{send, Payer, Sent};

/// Rebuilds the list of quorums the payer opened from the chain; returns
/// how many were found.
pub async fn recover_opened(state: &State, chain: &impl Chain, payer: &Payer) -> Result<usize> {
    let found = chain.quorums_opened_by(&payer.pubkey()).await?;
    let mut g = state.lock();
    let mut n = 0;
    for (addr, data) in found {
        if let Ok(q) = Quorum::parse(&ID, &data) {
            g.opened
                .entry(addr)
                .or_insert_with(|| Opened::new(q.slot()));
            n += 1;
        }
    }
    Ok(n)
}

/// One purge pass; returns how many quorum accounts were closed.
pub async fn tick(state: &State, chain: &impl Chain, payer: Option<&Payer>) -> Result<usize> {
    let slot = chain.slot().await?;
    {
        let mut g = state.lock();
        g.purge(slot);
        let n = g.candidates.len() as u64;
        state.metrics.candidates.store(n, Relaxed);
    }
    let Some(payer) = payer else { return Ok(0) };
    match chain.balance(&payer.pubkey()).await {
        Ok(b) => state.metrics.payer_balance.store(b, Relaxed),
        Err(e) => tracing::warn!("rpc: {e:#}"),
    }
    let Some(latest) = chain.latest().await? else {
        return Ok(0);
    };
    let now = Instant::now();
    let due: Vec<_> = state
        .lock()
        .opened
        .iter()
        .filter(|(_, o)| o.slot.saturating_add(MAX_AGE) < latest.slot && o.failures.ready(now))
        .map(|(a, o)| (*a, o.slot))
        .collect();
    let me = payer.pubkey();
    let mut closed = 0;
    for (addr, qslot) in due {
        // An RPC failure on one quorum must not keep the rest open.
        let account = match chain.quorum_account(&addr).await {
            Ok(a) => a,
            Err(e) => {
                tracing::warn!(quorum = %addr, "rpc: {e:#}");
                continue;
            }
        };
        let ours = account.is_some_and(|data| {
            Quorum::parse(&ID, &data)
                .is_ok_and(|q| q.opener() == &me.to_bytes() && q.slot() == qslot)
        });
        if !ours {
            // Already closed (or never landed): nothing to reclaim.
            state.lock().opened.remove(&addr);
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
