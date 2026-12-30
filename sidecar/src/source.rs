//! Finalized checkpoints, read from the operator's own node over standard
//! JSON-RPC.

use afterglow_core::{closes_window, Attestation};
use anyhow::{bail, ensure, Context, Result};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use serde_json::json;
use solana_slot_hashes::SlotHashes;

use crate::commands::rpc_call;

/// The newest slot in the finalized `SlotHashes`, and the checkpoint of every
/// window closed by a block after `after`, oldest first. Without `after`
/// there are none: a fresh install signs no history.
///
/// `SlotHashes` lists a bank's ancestors newest first, so each entry is the
/// parent of the one before it. Only those pairs are used, never the
/// response's context slot: nothing makes a node read both from one bank.
pub async fn finalized(rpc: &str, after: Option<u64>) -> Result<(u64, Vec<Attestation>)> {
    let r = rpc_call(
        rpc,
        "getAccountInfo",
        json!([
            "SysvarS1otHashes111111111111111111111111111",
            {"commitment": "finalized", "encoding": "base64"}
        ]),
    )
    .await?;
    let data = r["value"]["data"][0].as_str().context("no SlotHashes")?;
    let hashes: SlotHashes = wincode::deserialize(&B64.decode(data)?)?;
    let (Some(newest), Some(oldest)) = (hashes.first(), hashes.last()) else {
        bail!("SlotHashes is empty");
    };
    let after = after.unwrap_or(newest.slot);
    if oldest.slot > after {
        tracing::warn!(
            after,
            oldest = oldest.slot,
            "SlotHashes does not reach back far enough; windows closed in between are not signed"
        );
    }
    let mut checkpoints = Vec::new();
    for pair in hashes.windows(2) {
        let (child, parent) = (&pair[0], &pair[1]);
        ensure!(parent.slot < child.slot, "SlotHashes is not newest first");
        if child.slot <= after {
            break;
        }
        if closes_window(parent.slot, child.slot) {
            checkpoints.push(Attestation {
                slot: parent.slot,
                bank_hash: parent.hash.to_bytes(),
            });
        }
    }
    checkpoints.reverse();
    Ok((newest.slot, checkpoints))
}
