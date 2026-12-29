//! Types shared by the Afterglow sidecar and server: the signed
//! attestation message, the per-window checkpoint rule and the HTTP wire
//! types.

pub mod api;
pub mod checkpoint;
pub mod message;

pub use checkpoint::{closes_window, WINDOW};
pub use message::{Attestation, MESSAGE_HEADER, MESSAGE_LEN};
