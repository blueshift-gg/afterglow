//! Planning of `verify` batches.

use std::collections::{HashMap, HashSet};

use epoch_stakes::Table;
use pq_quorum::{FALCON_SIG_LEN, MAX_VERIFY, THRESHOLD_BPS};
use solana_pubkey::Pubkey;

/// Turns collected signatures into `verify` batches of at most `MAX_VERIFY`.
///
/// Signers missing from `table` or for which `registered` is false are
/// dropped, as are repeat signers (the first signature wins). The rest are
/// ordered by rank and taken until their cumulative stake reaches the quorum
/// threshold; later signers are not needed and are left out.
pub fn plan_batches(
    table: &Table,
    registered: &impl Fn(&Pubkey) -> bool,
    sigs: &[(Pubkey, [u8; FALCON_SIG_LEN])],
) -> Vec<Vec<(u16, Pubkey, [u8; FALCON_SIG_LEN])>> {
    let ranks: HashMap<[u8; 32], usize> = (0..table.len())
        .filter_map(|r| table.entry(r).map(|(v, _)| (*v, r)))
        .collect();

    let mut seen = HashSet::new();
    let mut picked: Vec<(usize, Pubkey, [u8; FALCON_SIG_LEN])> = sigs
        .iter()
        .filter_map(|(vote, sig)| {
            let rank = *ranks.get(&vote.to_bytes())?;
            if rank > u16::MAX as usize || !registered(vote) || !seen.insert(*vote) {
                return None;
            }
            Some((rank, *vote, *sig))
        })
        .collect();
    picked.sort_by_key(|p| p.0);

    let mut signed = 0u64;
    let mut out = Vec::new();
    for (rank, vote, sig) in picked {
        let stake = table.entry(rank).map_or(0, |e| e.1);
        out.push((rank as u16, vote, sig));
        signed = signed.saturating_add(stake);
        if table.meets(signed, THRESHOLD_BPS) {
            break;
        }
    }
    out.chunks(MAX_VERIFY).map(<[_]>::to_vec).collect()
}
