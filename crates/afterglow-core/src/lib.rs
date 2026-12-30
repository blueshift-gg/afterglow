//! Types shared by the Afterglow sidecar and coordinator: the signed
//! attestation message, the per-window checkpoint rule and the HTTP wire
//! types.

pub mod api;
pub mod checkpoint;
pub mod message;

pub use checkpoint::{closes_window, WINDOW};

/// Slots a checkpoint candidate stays usable behind the tip: sidecars stop
/// posting it, and the coordinator stops accepting and opening it, once
/// `slot + CANDIDATE_LIFETIME < tip`. `open` requires the slot to be in the
/// cluster's SlotHashes sysvar (the newest 512 slots); measured against the
/// finalized tip, which trails the processed one by about 32 slots, 448
/// leaves that margin and 32 more for the `open` transaction to land.
pub const CANDIDATE_LIFETIME: u64 = 448;
pub use message::{Attestation, MESSAGE_HEADER, MESSAGE_LEN};
