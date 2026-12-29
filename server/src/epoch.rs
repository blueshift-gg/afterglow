//! Keeps the epoch-stakes `current` table on the network's epoch: publishes
//! the new set as soon as the chain rolls over, then reads it back into the
//! ingest cache. The confirmed slot decides, not a timer: epochs differ in
//! length.

use std::sync::atomic::Ordering::Relaxed;
use std::time::{Duration, Instant};

use epoch_stakes_sdk::client::EpochStakesClient;
use tokio::time::sleep;

use crate::chain::{Chain, RpcChain};
use crate::state::State;

// Polling tightens towards the boundary. Tuned against 200 ms slots (the
// README's figure): a sleep in one band is shorter than the band after it
// (30 s is 150 slots, 3 s is 15), so none can run past the boundary.
const NEAR_SLOTS: u64 = 128;
const NEAR_POLL: Duration = Duration::from_millis(200);
const MID_SLOTS: u64 = 1_024;
const MID_POLL: Duration = Duration::from_secs(3);
/// The longest poll.
pub const FAR_POLL: Duration = Duration::from_secs(30);
// After a failure: doubling, but never long enough to miss the boundary by
// more than the mid band's poll, however long the RPC has been failing.
const FIRST_RETRY: Duration = Duration::from_millis(250);
const MAX_RETRY: Duration = MID_POLL;

fn poll_interval(slots_left: u64) -> Duration {
    if slots_left <= NEAR_SLOTS {
        NEAR_POLL
    } else if slots_left <= MID_SLOTS {
        MID_POLL
    } else {
        FAR_POLL
    }
}

/// `text` without URLs. The SDK's transport errors embed the RPC URL, which
/// may carry an API key.
fn redact_urls(text: &str) -> String {
    let words = text.split(' ');
    let words = words.map(|w| if w.contains("://") { "<url>" } else { w });
    words.collect::<Vec<_>>().join(" ")
}

/// Runs forever; every failure is logged and retried with a short back-off.
pub async fn run(state: &State, chain: &RpcChain, client: &EpochStakesClient) {
    let metrics = &state.metrics;
    // The first crank also reclaims what an interrupted publish left behind.
    let mut cranked = false;
    let mut last_slot = 0;
    let mut cached = None;
    let mut retry = FIRST_RETRY;
    loop {
        let step = async {
            let schedule = chain.schedule().await?;
            let (slot, published) = chain.stake_header(last_slot).await?;
            let advanced = slot > last_slot;
            last_slot = slot;
            let (epoch, index) = schedule.get_epoch_and_slot_index(slot);
            metrics.network_epoch.store(epoch, Relaxed);
            metrics
                .published_epoch
                .store(published.unwrap_or(0), Relaxed);
            if epoch == 0 {
                // Reserved by the program: nothing can be published for it.
            } else if !cranked || published != Some(epoch) {
                state.lock().stakes_seen = None;
                let start = Instant::now();
                // Not under a timeout: cancelling a slow publish would start
                // it over, forever. Each RPC request has its own.
                let outcome = client.crank().await.inspect_err(|_| {
                    metrics.epoch_crank_failures.fetch_add(1, Relaxed);
                })?;
                cranked = true;
                tracing::info!(epoch, index, elapsed = ?start.elapsed(), ?outcome, "cranked");
                return Ok(NEAR_POLL);
            } else {
                if cached != Some(epoch) {
                    let Some(set) = chain.stake_set(epoch).await? else {
                        // Another node behind the same RPC URL is lagging.
                        return Ok(NEAR_POLL);
                    };
                    state.cache_stakes(set);
                    if cached.is_some() {
                        metrics.epoch_rollover_latency_slots.store(index, Relaxed);
                    }
                    cached = Some(epoch);
                    tracing::info!(epoch, index, "stake set readable");
                }
                // A node stuck on one slot says nothing about the network.
                if advanced {
                    state.lock().stakes_seen = Some(Instant::now());
                }
            }
            anyhow::Ok(poll_interval(schedule.get_slots_in_epoch(epoch) - index))
        };
        let wait = match step.await {
            Ok(wait) => {
                retry = FIRST_RETRY;
                wait
            }
            Err(e) => {
                tracing::warn!("epoch stakes: {}", redact_urls(&format!("{e:#}")));
                let wait = retry;
                retry = (retry * 2).min(MAX_RETRY);
                wait
            }
        };
        sleep(wait).await;
    }
}
