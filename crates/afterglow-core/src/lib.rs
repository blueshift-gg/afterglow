//! Types shared by the Afterglow sidecar and coordinator: the signed
//! attestation message, the per-window checkpoint rule and the HTTP wire
//! types.

pub mod api;
pub mod checkpoint;
pub mod message;

pub use checkpoint::{
    closes_window, Cadence, CadenceError, Change, MAX_WINDOW, MIN_NOTICE_SLOTS, MIN_WINDOW, WINDOW,
};

/// Slots a checkpoint candidate stays usable behind the tip: the coordinator
/// stops accepting and opening it once `slot + CANDIDATE_LIFETIME < tip`,
/// with `tip` its processed slot. A sidecar sees only its node's finalized
/// slot, which trails processed by about 32 slots, so it gives up at
/// `CANDIDATE_LIFETIME - 32` behind that (`SIDECAR_EXPIRY_SLOTS`), no later
/// than the coordinator. `open` requires the slot to be in the cluster's
/// SlotHashes sysvar (the newest 512 slots); 448 leaves 64 slots after the
/// coordinator's last check for the `open` transaction to land.
pub const CANDIDATE_LIFETIME: u64 = 448;
pub use message::{Attestation, MESSAGE_HEADER, MESSAGE_LEN};
