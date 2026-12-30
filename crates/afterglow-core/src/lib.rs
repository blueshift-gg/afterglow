//! Types shared by the Afterglow sidecar and coordinator: the signed
//! attestation message, the per-window checkpoint rule and the HTTP wire
//! types.

pub mod api;
pub mod checkpoint;
pub mod message;

pub use checkpoint::{closes_window, WINDOW};

/// Slots a checkpoint candidate stays usable behind the tip: sidecars stop
/// posting it, and the coordinator stops accepting and opening it, once
/// `slot + CANDIDATE_LIFETIME < tip`. The coordinator measures against the
/// processed slot, the sidecar against its node's finalized slot (which
/// trails processed by about 32 slots, so the sidecar gives up no later
/// than the coordinator). `open` requires the slot to be in the cluster's
/// SlotHashes sysvar (the newest 512 slots); 448 leaves 64 slots after the
/// coordinator's last check for the `open` transaction to land.
pub const CANDIDATE_LIFETIME: u64 = 448;
pub use message::{Attestation, MESSAGE_HEADER, MESSAGE_LEN};
