//! Types shared by the Afterglow plugin, sidecar and server: the signed
//! attestation message, the per-window checkpoint rule and the HTTP wire
//! types.

pub mod api;
pub mod checkpoint;
pub mod message;

pub use checkpoint::{CheckpointTracker, FinalizedFooter, WINDOW};
pub use message::{Attestation, ATTESTATION_DOMAIN, ATTESTATION_VERSION, MESSAGE_LEN};
