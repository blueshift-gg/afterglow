//! Falcon key state over time, replayed from key events.
//!
//! Every registry instruction that succeeds is a key event (see
//! [`crate::decode`]); replaying a key's events up to a slot gives its state
//! at that slot, which is what "locked at the time" means (spec 2.3, 5.2).
//! The replay follows `program/src/registry.rs`: `register` starts a key
//! with BLS recovery on and counter 1; `rotate` and `finish_reregister`
//! install a new key at that slot and clear pending; `request_reregister`
//! sets pending; `cancel_reregister` clears it; `set_bls_recovery(false)`
//! turns recovery off and clears pending. Each bumps the counter.
//!
//! A key registered before the indexed history starts has no `register`
//! event, so its state is unknown until a [`KeyChange::Baseline`] (its
//! onchain account, read by the indexer) says what it is.

use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};

use serde::{Deserialize, Serialize};
use solana_pubkey::Pubkey;

use crate::decode::KeyChange;

/// A `FalconKey`'s state at some slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyState {
    pub registered_slot: u64,
    pub bls_recovery: bool,
    /// Epoch a pending re-registration was requested in.
    pub pending_epoch: Option<u64>,
    pub counter: u64,
}

impl KeyState {
    /// Locked (spec 2.3): BLS recovery off and no re-registration pending,
    /// so BLS alone cannot replace the key.
    pub fn locked(&self) -> bool {
        !self.bls_recovery && self.pending_epoch.is_none()
    }

    /// First epoch the pending re-registration can be finished in
    /// (`afterglow::reregister_ready`: requested in `E`, ready from
    /// `E + REREGISTER_DELAY_EPOCHS + 1`).
    pub fn pending_ready_epoch(&self) -> Option<u64> {
        self.pending_epoch
            .map(|e| e.saturating_add(afterglow::REREGISTER_DELAY_EPOCHS + 1))
    }
}

/// The state after `change` at `slot`, from the state before it (`None`:
/// unknown, or not registered yet).
pub fn step(state: Option<KeyState>, slot: u64, change: KeyChange) -> Option<KeyState> {
    let bump = |mut s: KeyState| {
        s.counter += 1;
        s
    };
    match change {
        KeyChange::Registered => Some(KeyState {
            registered_slot: slot,
            bls_recovery: true,
            pending_epoch: None,
            counter: 1,
        }),
        KeyChange::Baseline(s) => Some(s),
        KeyChange::Rotated | KeyChange::ReregisterFinished => state.map(|s| {
            bump(KeyState {
                registered_slot: slot,
                pending_epoch: None,
                ..s
            })
        }),
        KeyChange::ReregisterRequested { epoch } => state.map(|s| {
            bump(KeyState {
                pending_epoch: Some(epoch),
                ..s
            })
        }),
        KeyChange::ReregisterCancelled => state.map(|s| {
            bump(KeyState {
                pending_epoch: None,
                ..s
            })
        }),
        KeyChange::RecoverySet { enabled } => state.map(|s| {
            bump(KeyState {
                bls_recovery: enabled,
                pending_epoch: if enabled { s.pending_epoch } else { None },
                ..s
            })
        }),
    }
}

/// Every key's events, oldest first: `(slot, change)` per `FalconKey` PDA.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct KeyHistory {
    pub events: HashMap<Pubkey, Vec<(u64, KeyChange)>>,
}

impl KeyHistory {
    /// The state of the key at PDA `key` after every event at or before
    /// `slot`. `None` if it was not registered by then, or its history
    /// starts before the indexed range and no baseline covers `slot`.
    pub fn state_at(&self, key: &Pubkey, slot: u64) -> Option<KeyState> {
        self.events
            .get(key)?
            .iter()
            .take_while(|(s, _)| *s <= slot)
            .fold(None, |st, (s, c)| step(st, *s, *c))
    }

    /// The state of `vote`'s key at `slot`.
    pub fn vote_state_at(&self, vote: &Pubkey, slot: u64) -> Option<KeyState> {
        self.state_at(&falcon_key_address(vote), slot)
    }

    /// The slot of the newest event at or before `slot`, if any.
    pub fn last_event_at_or_before(&self, key: &Pubkey, slot: u64) -> Option<u64> {
        self.events
            .get(key)?
            .iter()
            .take_while(|(s, _)| *s <= slot)
            .last()
            .map(|(s, _)| *s)
    }
}

/// `["falcon", vote]` under the Afterglow program, cached (deriving it
/// costs a few hashes and curve checks, and a checkpoint has hundreds of
/// signers).
pub fn falcon_key_address(vote: &Pubkey) -> Pubkey {
    static CACHE: OnceLock<Mutex<HashMap<Pubkey, Pubkey>>> = OnceLock::new();
    let cache = CACHE.get_or_init(Default::default);
    if let Some(k) = cache.lock().unwrap().get(vote) {
        return *k;
    }
    let program = Pubkey::new_from_array(afterglow::ID);
    let (k, _) = Pubkey::find_program_address(&[afterglow::FALCON_SEED, vote.as_ref()], &program);
    cache.lock().unwrap().insert(*vote, k);
    k
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pda_matches_the_client() {
        let v = Pubkey::new_from_array([3; 32]);
        assert_eq!(
            falcon_key_address(&v),
            afterglow_client::ix::falcon_key_address(&v)
        );
        assert_eq!(
            falcon_key_address(&v),
            afterglow_client::ix::falcon_key_address(&v)
        );
    }

    #[test]
    fn replay_follows_the_program() {
        let s = step(None, 10, KeyChange::Registered).unwrap();
        assert_eq!(
            (
                s.registered_slot,
                s.bls_recovery,
                s.pending_epoch,
                s.counter
            ),
            (10, true, None, 1)
        );
        assert!(!s.locked());
        let s = step(Some(s), 11, KeyChange::ReregisterRequested { epoch: 4 }).unwrap();
        assert_eq!(
            (s.pending_epoch, s.pending_ready_epoch(), s.counter),
            (Some(4), Some(7), 2)
        );
        // Turning recovery off clears pending: locked.
        let off = step(Some(s), 12, KeyChange::RecoverySet { enabled: false }).unwrap();
        assert!(off.locked());
        assert_eq!(off.counter, 3);
        // Turning it on keeps pending.
        let on = step(Some(s), 12, KeyChange::RecoverySet { enabled: true }).unwrap();
        assert_eq!(on.pending_epoch, Some(4));
        let fin = step(Some(s), 20, KeyChange::ReregisterFinished).unwrap();
        assert_eq!((fin.registered_slot, fin.pending_epoch), (20, None));
        // Unknown stays unknown until a baseline.
        assert_eq!(step(None, 5, KeyChange::Rotated), None);
        assert_eq!(step(None, 5, KeyChange::Baseline(off)), Some(off));
    }
}
