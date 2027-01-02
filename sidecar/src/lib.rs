//! The Afterglow validator sidecar, shared by its two binaries:
//! `afterglow-agave` (checkpoints from the node's JSON-RPC) and
//! `afterglow-firedancer` (checkpoints from `afterglow-fd-tap`). Each signs
//! the finalized checkpoint of every window of the coordinator's cadence
//! (`GET /v1/cadence`, 64 slots by default) with the validator's
//! Falcon-512 key and posts it to the Afterglow coordinator.
//!
//! Everything that keeps a signature safe lives here, the same for both:
//! the session baseline and cursor, the rooted check, the slot record
//! (`<vote>.slot`), kept posts and the boot probe, health and metrics, and
//! the key commands. A binary adds only its config and its checkpoint
//! source, which the `agave` and `firedancer` features turn on.

pub mod cadence;
pub mod check;
pub mod cli;
pub mod commands;
pub mod config;
pub mod init;
pub mod keyfile;
pub mod poster;
pub mod run;
pub mod signer;
pub mod source;
#[cfg(any(test, feature = "testutil"))]
pub mod testutil;

/// `<version> (<commit> <date>)`, or `(... , modified)` if it was built from
/// uncommitted changes (`build.rs`).
pub const VERSION: &str = env!("AFTERGLOW_VERSION");
