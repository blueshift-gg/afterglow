//! The coordinator's checkpoint stream, held and passed through.
//!
//! [`Hub`] keeps the coordinator's live candidates (one row per
//! `(slot, message_hash)`, so competing bank hashes at a slot are separate
//! rows) and the newest slot that reached `final_offchain`, and re-broadcasts
//! every event to the API's own `/v1/stream` subscribers.

use std::collections::BTreeMap;
use std::sync::Mutex;

use afterglow_core::api::{CheckpointEvent, CheckpointState};
use tokio::sync::broadcast;

/// Events buffered per subscriber.
pub const CAPACITY: usize = 1024;
/// Slots a row is kept behind the newest slot seen: the coordinator's
/// `CANDIDATE_LIFETIME`. A coordinator restart drops its candidates without
/// an event, so rows age out by slot rather than waiting for a terminal
/// state. (Finalized history is the store's, from chain.)
pub const ROW_LIFETIME: u64 = afterglow_core::CANDIDATE_LIFETIME;

#[derive(Default)]
struct Rows {
    rows: BTreeMap<(u64, String), CheckpointEvent>,
    newest_slot: u64,
    latest_final_offchain: Option<u64>,
}

pub struct Hub {
    tx: broadcast::Sender<CheckpointEvent>,
    rows: Mutex<Rows>,
}

impl Default for Hub {
    fn default() -> Self {
        Self {
            tx: broadcast::channel(CAPACITY).0,
            rows: Mutex::default(),
        }
    }
}

impl Hub {
    pub fn new() -> Self {
        Self::default()
    }

    /// Takes one event from the coordinator: upserts its row, tracks the
    /// newest final-offchain slot, ages out old rows, and broadcasts it.
    pub fn publish(&self, mut ev: CheckpointEvent) {
        {
            let mut r = self.rows.lock().unwrap();
            let key = (ev.slot, ev.message_hash.clone());
            // A duplicate `finalized` event may come without `tx` after one
            // with it: keep what is known.
            if let Some(old) = r.rows.get(&key) {
                if ev.tx.is_none() {
                    ev.tx = old.tx.clone();
                }
            }
            if matches!(
                ev.state,
                CheckpointState::FinalOffchain | CheckpointState::Finalized
            ) {
                r.latest_final_offchain = Some(r.latest_final_offchain.unwrap_or(0).max(ev.slot));
            }
            r.newest_slot = r.newest_slot.max(ev.slot);
            r.rows.insert(key, ev.clone());
            let floor = r.newest_slot.saturating_sub(ROW_LIFETIME);
            r.rows.retain(|(slot, _), _| *slot >= floor);
        }
        let _ = self.tx.send(ev);
    }

    /// The newest slot whose candidate reached 60% of stake offchain
    /// (`final_offchain`, or `finalized`), since this process started.
    pub fn latest_final_offchain(&self) -> Option<u64> {
        self.rows.lock().unwrap().latest_final_offchain
    }

    /// The live rows, oldest slot first, and a receiver for what follows:
    /// taken under one lock, so nothing falls between them.
    pub fn subscribe(&self) -> (Vec<CheckpointEvent>, broadcast::Receiver<CheckpointEvent>) {
        let r = self.rows.lock().unwrap();
        (r.rows.values().cloned().collect(), self.tx.subscribe())
    }
}
