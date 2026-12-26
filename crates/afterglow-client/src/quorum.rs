//! Planning of `verify` batches.

use std::collections::{HashMap, HashSet};

use afterglow::stakes::StakeSet;
use afterglow::{FALCON_SIG_LEN, MAX_VERIFY, MESSAGE_LEN, PREPARED_LEN, THRESHOLD_BPS};
use solana_falcon512::{Falcon512PreparedPubkey, Falcon512Signature};
use solana_pubkey::Pubkey;

/// Turns collected signatures into `verify` batches of at most `MAX_VERIFY`.
///
/// `table` is the epoch-stakes `current` / `previous` set the quorum is
/// weighed against (ranks are its indices). Signers missing from it or for which `accept(vote, sig)` is false are
/// dropped (use it to screen unregistered signers and, via
/// [`signature_valid`], bad signatures: one invalid signature fails a whole
/// `verify` transaction), as are repeat signers (the first signature wins). The rest are
/// ordered by rank and taken until their cumulative stake reaches the quorum
/// threshold; later signers are not needed and are left out.
pub fn plan_batches(
    table: &StakeSet,
    accept: &impl Fn(&Pubkey, &[u8; FALCON_SIG_LEN]) -> bool,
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
            if rank > u16::MAX as usize || !accept(vote, sig) || !seen.insert(*vote) {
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

/// Checks a Falcon-512 signature over `message` against a signer's stored
/// prepared key (`FalconKey::prepared_key`), exactly as the program does.
/// Malformed keys or signatures count as invalid.
pub fn signature_valid(
    prepared_key: &[u8; PREPARED_LEN],
    message: &[u8; MESSAGE_LEN],
    sig: &[u8; FALCON_SIG_LEN],
) -> bool {
    let Ok(sig) = Falcon512Signature::try_from_slice(sig) else {
        return false;
    };
    // Copy into an aligned key: `try_from_slice` borrows as `[u16; 512]` and
    // rejects keys at odd addresses, which `[u8; 1024]` on the host may be.
    let prepared = Falcon512PreparedPubkey::<false>::from_bytes(*prepared_key);
    if !prepared.validate() {
        return false;
    }
    sig.verify_with_prepared(message, &prepared)
}
