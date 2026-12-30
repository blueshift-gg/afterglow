//! `GET /v1/stream`: Server-Sent Events, one `checkpoint` event whenever a
//! candidate's state changes (at once) or its stake changes (at most every
//! [`COALESCE`] per candidate; the last value is always delivered).
//!
//! Events go through a `tokio::sync::broadcast` channel held by
//! [`Inner`], so every place that changes a candidate publishes under the
//! state lock, in order. A subscriber that falls more than [`CAPACITY`]
//! events behind skips what it missed and carries on; the others are never
//! held up by it.

use std::collections::HashMap;
use std::convert::Infallible;
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use afterglow::MESSAGE_BANK_HASH;
use afterglow_core::api::CheckpointEvent;
use axum::extract::State as AxState;
use axum::response::sse::{Event, KeepAlive, Sse};
use futures_util::Stream;
use tokio::sync::broadcast::{self, error::RecvError};
use tokio::time::Instant;

use crate::chain::Chain;
use crate::http::App;
use crate::state::{CandidateKey, Inner};

/// Events buffered per subscriber.
pub const CAPACITY: usize = 1024;
/// Minimum spacing of stake-only events of one candidate.
pub const COALESCE: Duration = Duration::from_millis(200);
const KEEP_ALIVE: Duration = Duration::from_secs(15);

/// What a candidate's subscribers last heard.
struct Sent {
    at: Instant,
    event: CheckpointEvent,
    /// A task will send the latest values when [`COALESCE`] is over.
    timer: bool,
}

pub struct Events {
    tx: broadcast::Sender<CheckpointEvent>,
    sent: HashMap<CandidateKey, Sent>,
    /// The state's own cell, for the timers. Empty for a bare `Inner`.
    me: Weak<Mutex<Inner>>,
}

impl Default for Events {
    fn default() -> Self {
        Self {
            tx: broadcast::channel(CAPACITY).0,
            sent: HashMap::new(),
            me: Weak::new(),
        }
    }
}

impl Events {
    pub fn set_cell(&mut self, me: Weak<Mutex<Inner>>) {
        self.me = me;
    }

    pub fn sender(&self) -> broadcast::Sender<CheckpointEvent> {
        self.tx.clone()
    }

    pub fn subscribe(&self) -> broadcast::Receiver<CheckpointEvent> {
        self.tx.subscribe()
    }

    /// Forgets candidates that no longer exist.
    pub fn retain(&mut self, mut keep: impl FnMut(&CandidateKey) -> bool) {
        self.sent.retain(|k, _| keep(k));
    }
}

impl Inner {
    pub fn events_sender(&self) -> broadcast::Sender<CheckpointEvent> {
        self.events.sender()
    }

    fn event_for(&self, key: &CandidateKey) -> Option<CheckpointEvent> {
        let c = self.candidates.get(key)?;
        Some(CheckpointEvent {
            slot: key.0,
            message_hash: hex::encode(key.1),
            bank_hash: hex::encode(&c.message[MESSAGE_BANK_HASH..]),
            state: c.status,
            signed_stake: c.signed_stake,
            locked_stake: self.locked_stake(c),
            total_stake: c.total_stake,
            signers: c.signers.len() as u32,
            tx: None,
        })
    }

    /// Tells subscribers about candidate `key` as it is now: at once if its
    /// state changed (or `tx`, the finalizing transaction, is new), else
    /// when its stake changed, at most every [`COALESCE`]. Call after every
    /// change to a candidate's state, signers or stake.
    pub fn publish(&mut self, key: &CandidateKey, tx: Option<String>) {
        let Some(mut ev) = self.event_for(key) else {
            return;
        };
        let now = Instant::now();
        let Some(sent) = self.events.sent.get_mut(key) else {
            ev.tx = tx;
            let _ = self.events.tx.send(ev.clone());
            self.events.sent.insert(
                *key,
                Sent {
                    at: now,
                    event: ev,
                    timer: false,
                },
            );
            return;
        };
        // The transaction stays known once it is.
        ev.tx = tx.or_else(|| sent.event.tx.clone());
        if ev == sent.event {
            return;
        }
        let urgent = ev.state != sent.event.state || ev.tx != sent.event.tx;
        if urgent || (!sent.timer && now >= sent.at + COALESCE) {
            let _ = self.events.tx.send(ev.clone());
            sent.at = now;
            sent.event = ev;
        } else if !sent.timer && self.events.me.upgrade().is_some() {
            if let Ok(rt) = tokio::runtime::Handle::try_current() {
                sent.timer = true;
                rt.spawn(flush(self.events.me.clone(), *key));
            }
        }
        // else: a timer is pending and will read the latest values.
    }

    /// The timer's turn: sends the current values if they differ from what
    /// was last sent. `Some(when)` to wait again, `None` when done.
    fn flush(&mut self, key: &CandidateKey) -> Option<Instant> {
        let now = Instant::now();
        let event = self.event_for(key);
        let sent = self.events.sent.get_mut(key)?;
        let Some(mut ev) = event else {
            sent.timer = false;
            return None;
        };
        ev.tx = sent.event.tx.clone();
        if ev == sent.event {
            sent.timer = false;
            return None;
        }
        let due = sent.at + COALESCE;
        if now < due {
            return Some(due);
        }
        let _ = self.events.tx.send(ev.clone());
        sent.at = now;
        sent.event = ev;
        sent.timer = false;
        None
    }
}

/// Sends a candidate's last stake values once its [`COALESCE`] interval is
/// over.
async fn flush(me: Weak<Mutex<Inner>>, key: CandidateKey) {
    let mut at = {
        let Some(cell) = me.upgrade() else { return };
        let g = cell.lock().unwrap();
        match g.events.sent.get(&key) {
            Some(s) => s.at + COALESCE,
            None => return,
        }
    };
    loop {
        tokio::time::sleep_until(at).await;
        let Some(cell) = me.upgrade() else { return };
        let next = cell.lock().unwrap().flush(&key);
        match next {
            Some(t) => at = t,
            None => return,
        }
    }
}

/// `GET /v1/stream`.
pub async fn stream<C: Chain>(
    AxState(app): AxState<Arc<App<C>>>,
) -> Sse<impl Stream<Item = Result<Event, Infallible>>> {
    let rx = app.state.lock().events.subscribe();
    let events = futures_util::stream::unfold(rx, |mut rx| async move {
        loop {
            match rx.recv().await {
                Ok(ev) => {
                    let event = Event::default()
                        .event("checkpoint")
                        .json_data(&ev)
                        .expect("serializable");
                    return Some((Ok(event), rx));
                }
                // Missed some: resume from the oldest still held.
                Err(RecvError::Lagged(_)) => continue,
                Err(RecvError::Closed) => return None,
            }
        }
    });
    Sse::new(events).keep_alive(KeepAlive::new().interval(KEEP_ALIVE))
}
