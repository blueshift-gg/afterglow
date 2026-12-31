//! The `agave` adapter: finalized checkpoints read from the operator's own
//! node over standard JSON-RPC (spec 6.1).

use afterglow_core::{Attestation, Cadence};
use anyhow::{bail, ensure, Context, Result};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use serde_json::json;
use solana_slot_hashes::SlotHashes;

use super::{Checkpoint, CheckpointSource};
use crate::commands::{fetch_genesis_hash, rpc_call};

/// Today's RPC path, unchanged: `SlotHashes` at `finalized`, the `getBlocks`
/// rooted check and `getGenesisHash`, all from the node's own RPC.
pub struct Agave {
    pub rpc: String,
}

impl CheckpointSource for Agave {
    async fn finalized(
        &mut self,
        cursor: Option<u64>,
        baseline: u64,
        cadence: &Cadence,
    ) -> Result<(u64, Vec<Checkpoint>)> {
        finalized(&self.rpc, cursor, baseline, cadence).await
    }

    async fn rooted(&mut self, slots: &[u64]) -> Result<bool> {
        rooted(&self.rpc, slots).await
    }

    async fn genesis_hash(&mut self) -> Result<[u8; 32]> {
        fetch_genesis_hash(&self.rpc).await
    }
}

/// The newest slot in the finalized `SlotHashes`, and every checkpoint of
/// `cadence` (a multiple of its modulo) followed by a block after `cursor`
/// (when given) and itself after `baseline`, oldest first.
///
/// `baseline` keeps a session from signing anything it did not watch the
/// node replay: a node booted from a snapshot holds up to 512 `SlotHashes`
/// entries it never computed, and nothing over RPC says where they end
/// (spec 2.4). So checkpoints final before the session began are never
/// signed, nor is there any catch-up of checkpoints final while the sidecar was
/// down: a restart costs a few checkpoints, never a signature over a hash the
/// node did not compute.
///
/// A bank's `SlotHashes` ends at its parent, so the bank the session's first
/// poll read is the block *after* its newest entry, `baseline`: on a node
/// that has just booted, that is the snapshot's own block, whose hash the
/// node did not compute either. It is the oldest entry above `baseline`, and
/// is never signed.
///
/// `SlotHashes` lists a bank's ancestors newest first, so each entry is the
/// parent of the one before it. Only those pairs are used, never the
/// response's context slot: nothing makes a node read both from one bank.
pub async fn finalized(
    rpc: &str,
    cursor: Option<u64>,
    baseline: u64,
    cadence: &Cadence,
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
    let first_after = hashes
        .iter()
        .map(|h| h.slot)
        .take_while(|&s| s > baseline)
        .last();
    let mut checkpoints = Vec::new();
    for pair in hashes.windows(2) {
        let (child, parent) = (&pair[0], &pair[1]);
        ensure!(parent.slot < child.slot, "SlotHashes is not newest first");
        if cursor.is_some_and(|c| child.slot <= c)
            || parent.slot <= baseline
            || Some(parent.slot) == first_after
        {
            break;
        }
        if cadence.is_checkpoint(parent.slot) {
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
    use crate::testutil::{Node, CADENCE_128, CHECKPOINTS_128};
    use std::sync::atomic::Ordering::Relaxed;

    /// Every 128th slot, over a chain with a gap (5180..=5190).
    #[tokio::test]
    async fn finalized_follows_the_cadence() {
        let node = Node::new([1; 32], 5400, |s| [s as u8; 32]);
        *node.missing.lock().unwrap() = (5180..=5190).collect();
        let rpc = node.serve().await;
        let c = CADENCE_128;
        let (_, got) = finalized(&rpc, None, 4999, &c).await.unwrap();
        let slots: Vec<_> = got.iter().map(|c| c.attestation.slot).collect();
        assert_eq!(slots, CHECKPOINTS_128);
    }

    #[tokio::test]
    async fn finalized_filters_by_cursor_and_baseline() {
        let node = Node::new([1; 32], 300, |s| [s as u8; 32]);
        let rpc = node.serve().await;
        let slots = |c: &[Checkpoint]| {
            c.iter()
                .map(|c| (c.attestation.slot, c.child))
                .collect::<Vec<_>>()
        };
        let (newest, c) = finalized(&rpc, None, 0, &Cadence::DEFAULT).await.unwrap();
        assert_eq!(newest, 300);
        // Multiples of 64 only: 64 has no block, so its window has no
        // checkpoint (and 0 is not after the baseline).
        assert_eq!(slots(&c), [(128, 129), (192, 193), (256, 257)]);
        // The checkpoint block must be after the baseline, and not the
        // oldest block above it (the session's first bank)...
        let (_, c) = finalized(&rpc, None, 127, &Cadence::DEFAULT).await.unwrap();
        assert_eq!(slots(&c), [(192, 193), (256, 257)]);
        // ...and the block after it after the cursor.
        let (_, c) = finalized(&rpc, Some(193), 0, &Cadence::DEFAULT)
            .await
            .unwrap();
        assert_eq!(slots(&c), [(256, 257)]);
        assert_eq!(c[0].attestation.bank_hash, [256u64 as u8; 32]);
        let (_, c) = finalized(&rpc, Some(300), 0, &Cadence::DEFAULT)
            .await
            .unwrap();
        assert!(c.is_empty());
    }

    /// `finalized`, `rooted` and the genesis check on answers recorded
    /// from a Firedancer node. `SlotHashes` parses like Agave's (the context
    /// slot, 282, is one past the newest entry and is not used). `getBlocks`
    /// is HTTP 501, so the rooted check is an error: nothing gets signed.
    #[tokio::test]
    async fn firedancer_fixtures_parse() {
        use crate::commands::fetch_genesis_hash;
        use crate::testutil::{firedancer as fd, Recorded};
        let blocks = fd::status(fd::GET_BLOCKS_STATUS);
        assert_eq!(blocks, 501);
        assert_eq!(fd::status(fd::GET_BLOCKS_FROM_ZERO_STATUS), 501);
        let node = Recorded::new(&[
            ("getAccountInfo", 200, fd::SLOT_HASHES),
            ("getGenesisHash", 200, fd::GENESIS),
            ("getBlocks", blocks, fd::GET_BLOCKS),
            ("getBlocks", blocks, fd::GET_BLOCKS_FROM_ZERO),
        ]);
        let rpc = node.serve().await;

        // Decode the recording by hand: u64 count, then (u64 slot, hash).
        let v: serde_json::Value = serde_json::from_slice(fd::SLOT_HASHES).unwrap();
        assert_eq!(v["result"]["context"]["slot"], 282);
        assert_eq!(v["result"]["value"]["data"][1], "base64");
        let raw = B64
            .decode(v["result"]["value"]["data"][0].as_str().unwrap())
            .unwrap();
        let n = u64::from_le_bytes(raw[..8].try_into().unwrap()) as usize;
        let entry = |i: usize| {
            let e = &raw[8 + 40 * i..8 + 40 * (i + 1)];
            (u64::from_le_bytes(e[..8].try_into().unwrap()), &e[8..])
        };
        assert_eq!((n, entry(0).0, entry(n - 1).0), (282, 281, 0));

        let (newest, c) = finalized(&rpc, None, 0, &Cadence::DEFAULT).await.unwrap();
        assert_eq!(newest, 281);
        let got: Vec<_> = c.iter().map(|c| (c.attestation.slot, c.child)).collect();
        assert_eq!(got, [(64, 65), (128, 129), (192, 193), (256, 257)]);
        for c in &c {
            let (slot, hash) = entry((281 - c.attestation.slot) as usize);
            assert_eq!(
                (slot, &c.attestation.bank_hash[..]),
                (c.attestation.slot, hash)
            );
        }
        let (_, c) = finalized(&rpc, None, 200, &Cadence::DEFAULT).await.unwrap();
        assert_eq!(c.len(), 1, "baseline 200 leaves only 255");

        let genesis = fetch_genesis_hash(&rpc).await.unwrap();
        assert_eq!(bs58::encode(genesis).into_string(), fd::GENESIS_HASH);

        // A recent window, then a range from slot 0: both fail.
        for slots in [[255, 256], [0, 256]] {
            let e = rooted(&rpc, &slots).await.unwrap_err();
            assert!(format!("{e:#}").contains("501"), "{e:#}");
        }
        assert_eq!(node.calls("getBlocks"), 2);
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
