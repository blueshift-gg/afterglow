//! Purger: drops candidates older than `MAX_AGE` slots and closes the quorum
//! accounts this server opened once a newer checkpoint is `Latest` (the
//! program's condition for `close`), returning their rent to the payer.

use std::sync::atomic::Ordering::Relaxed;

use afterglow::{Quorum, ID};
use afterglow_client::ix;
use afterglow_client::tx::LIGHT_CU;
use anyhow::Result;

use crate::chain::Chain;
use crate::state::State;
use crate::submit::{send, Payer, Sent};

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
    let superseded: Vec<_> = state
        .lock()
        .opened
        .iter()
        .filter(|(_, s)| **s < latest.slot)
        .map(|(a, s)| (*a, *s))
        .collect();
    let me = payer.pubkey();
    let mut closed = 0;
    for (addr, qslot) in superseded {
        let ours = match chain.quorum_account(&addr).await? {
            Some(data) => Quorum::parse(&ID, &data)
                .is_ok_and(|q| q.opener() == &me.to_bytes() && q.slot() == qslot),
            None => false,
        };
        if !ours {
            // Already closed (or never landed): nothing to reclaim.
            state.lock().opened.remove(&addr);
            continue;
        }
        match send(state, chain, payer, &[ix::close(&addr, &me)], LIGHT_CU).await? {
            Sent::Ok(_) => {
                state.lock().opened.remove(&addr);
                closed += 1;
            }
            // Retried on the next pass.
            Sent::Failed(_) | Sent::Unconfirmed(_) => {}
        }
    }
    Ok(closed)
}
