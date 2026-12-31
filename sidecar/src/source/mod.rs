//! Where checkpoints come from. Each validator client has an adapter that
//! yields the windows its node replayed and rooted; every safety rule
//! (session baseline, cursor, window closure, expiry, the genesis check and
//! the slot mark) stays in `run.rs`, shared by both.
//!
//! - `agave`: the node's JSON-RPC (`SlotHashes` at `finalized`, `getBlocks`
//!   at `finalized` for the rooted check, `getGenesisHash`).
//! - `firedancer`: Firedancer's RPC has no `getBlocks`, so `afterglow-fd-tap`
//!   reads the replay tile's `replay_out` link from shared memory, read-only,
//!   and the adapter builds rooted links from its `slot_completed` and
//!   `root_advanced` records.

use std::future::Future;

use afterglow_core::{Attestation, Cadence};
use anyhow::Result;

#[cfg(feature = "agave")]
pub mod agave;
#[cfg(feature = "firedancer")]
pub mod firedancer;
#[cfg(feature = "firedancer")]
pub mod tap;

/// Where `afterglow-firedancer` runs the tap from. Not configurable: the
/// sidecar signs what the tap reports, so the tap is wherever the installer
/// put it, root-owned (`scripts/install.sh`).
pub const FD_TAP_PATH: &str = "/usr/local/libexec/afterglow/afterglow-fd-tap";

/// An error a source has already logged, once, for a wait it is in (the
/// tap's restart backoff): the loop ends the session as for any error but
/// does not log it again on every poll.
#[derive(Debug)]
pub struct Waiting(pub String);

impl std::fmt::Display for Waiting {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Waiting {}

/// True if `e` is a [`Waiting`]: logged by the source already.
pub fn is_waiting(e: &anyhow::Error) -> bool {
    e.downcast_ref::<Waiting>().is_some()
}

/// A window's checkpoint, and the slot of the block that closed the window.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Checkpoint {
    pub attestation: Attestation,
    pub child: u64,
}

/// A source of rooted checkpoints for one node.
pub trait CheckpointSource {
    /// The newest rooted slot, and the checkpoint of every window of
    /// `cadence` closed by a block after `cursor` (when given) whose
    /// checkpoint block is after `baseline`, oldest first. An error ends the
    /// session: the next success sets a new baseline.
    fn finalized(
        &mut self,
        cursor: Option<u64>,
        baseline: u64,
        cadence: &Cadence,
    ) -> impl Future<Output = Result<(u64, Vec<Checkpoint>)>> + Send;

    /// True only if the node rooted every one of `slots`. `Ok(false)` holds the
    /// batch back without ending the session.
    fn rooted(&mut self, slots: &[u64]) -> impl Future<Output = Result<bool>> + Send;

    /// The genesis hash of the node's cluster.
    fn genesis_hash(&mut self) -> impl Future<Output = Result<[u8; 32]>> + Send;
}
