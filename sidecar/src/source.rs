//! Finalized checkpoints, read from the operator's own node over standard
//! JSON-RPC.

use afterglow_core::{closes_window, Attestation};
use anyhow::{bail, ensure, Context, Result};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use serde_json::json;
use solana_slot_hashes::SlotHashes;

use crate::commands::rpc_call;

/// A window's checkpoint, and the slot of the block that closed the window.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Checkpoint {
    pub attestation: Attestation,
    pub child: u64,
}

/// The newest slot in the finalized `SlotHashes`, and the checkpoint of every
/// window closed by a block after `cursor` (when given) whose checkpoint
/// block is after `baseline`, oldest first.
///
/// `baseline` keeps a session from signing anything it did not watch the
/// node replay: a node booted from a snapshot holds up to 512 `SlotHashes`
/// entries it never computed, and nothing over RPC says where they end
/// (spec 2.4). So windows that closed before the session began are never
/// signed, nor is there any catch-up of windows closed while the sidecar was
/// down: a restart costs a few checkpoints, never a signature over a hash the
/// node did not compute.
///
/// `SlotHashes` lists a bank's ancestors newest first, so each entry is the
/// parent of the one before it. Only those pairs are used, never the
/// response's context slot: nothing makes a node read both from one bank.
pub async fn finalized(
    rpc: &str,
    cursor: Option<u64>,
    baseline: u64,
) -> Result<(u64, Vec<Checkpoint>)> {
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
    let Some(newest) = hashes.first() else {
        bail!("SlotHashes is empty");
    };
    let mut checkpoints = Vec::new();
    for pair in hashes.windows(2) {
        let (child, parent) = (&pair[0], &pair[1]);
        ensure!(parent.slot < child.slot, "SlotHashes is not newest first");
        if cursor.is_some_and(|c| child.slot <= c) || parent.slot <= baseline {
            break;
        }
        if closes_window(parent.slot, child.slot) {
            checkpoints.push(Checkpoint {
                attestation: Attestation {
                    slot: parent.slot,
                    bank_hash: parent.hash.to_bytes(),
                },
                child: child.slot,
            });
        }
    }
    checkpoints.reverse();
    Ok((newest.slot, checkpoints))
}

/// True only if the node rooted every one of `slots`: each is listed by
/// `getBlocks` at `finalized` commitment, which serves the blockstore's
/// roots, not whatever bank RPC calls finalized (spec 6.1). One call covers
/// the lowest to the highest slot.
pub async fn rooted(rpc: &str, slots: &[u64]) -> Result<bool> {
    let (Some(&lo), Some(&hi)) = (slots.iter().min(), slots.iter().max()) else {
        return Ok(true);
    };
    let r = rpc_call(
        rpc,
        "getBlocks",
        json!([lo, hi, {"commitment": "finalized"}]),
    )
    .await?;
    let blocks: Vec<u64> = serde_json::from_value(r).context("getBlocks: not a list of slots")?;
    Ok(slots.iter().all(|s| blocks.contains(s)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::Node;
    use std::sync::atomic::Ordering::Relaxed;

    #[tokio::test]
    async fn finalized_filters_by_cursor_and_baseline() {
        let node = Node::new([1; 32], 300, |s| [s as u8; 32]);
        let rpc = node.serve().await;
        let slots = |c: &[Checkpoint]| {
            c.iter()
                .map(|c| (c.attestation.slot, c.child))
                .collect::<Vec<_>>()
        };
        let (newest, c) = finalized(&rpc, None, 0).await.unwrap();
        assert_eq!(newest, 300);
        assert_eq!(slots(&c), [(62, 65), (127, 128), (191, 192), (255, 256)]);
        // The checkpoint block must be after the baseline...
        let (_, c) = finalized(&rpc, None, 127).await.unwrap();
        assert_eq!(slots(&c), [(191, 192), (255, 256)]);
        // ...and the closing block after the cursor.
        let (_, c) = finalized(&rpc, Some(192), 0).await.unwrap();
        assert_eq!(slots(&c), [(255, 256)]);
        assert_eq!(c[0].attestation.bank_hash, [255; 32]);
        let (_, c) = finalized(&rpc, Some(300), 0).await.unwrap();
        assert!(c.is_empty());
    }

    #[tokio::test]
    async fn rooted_needs_every_slot() {
        let node = Node::new([1; 32], 300, |s| [s as u8; 32]);
        let rpc = node.serve().await;
        assert!(rooted(&rpc, &[127, 128, 191, 192]).await.unwrap());
        assert_eq!(node.block_calls.load(Relaxed), 1, "one call per batch");
        assert!(!rooted(&rpc, &[62, 64]).await.unwrap(), "64 has no block");
        node.rooted.store(191, Relaxed);
        assert!(!rooted(&rpc, &[191, 192]).await.unwrap());
        node.blocks.store(2, Relaxed);
        assert!(!rooted(&rpc, &[127]).await.unwrap());
        node.blocks.store(1, Relaxed);
        assert!(rooted(&rpc, &[127]).await.is_err());
        assert!(rooted(&rpc, &[]).await.unwrap());
    }
}
