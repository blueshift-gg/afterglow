//! Falcon key state over time, replayed from key events.

use serde::{Deserialize, Serialize};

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
}
