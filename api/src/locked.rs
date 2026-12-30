//! Locked stake and PQ-finality of one checkpoint (spec 2.3).
//!
//! A signer's key is locked at the checkpoint's slot when, replayed from
//! the key history, BLS recovery was off and no re-registration pending.
//! When a signer's state then is unknown (its history starts before the
//! indexed range and no baseline covers the slot yet), its stake is
//! *unknown*, not unlocked: the checkpoint's `locked_stake` is then not
//! claimed, and `pq_final` only when the known part already decides it.

use serde::{Deserialize, Serialize};
use solana_pubkey::Pubkey;

use crate::keys::KeyHistory;
use crate::store::StakeSetRow;

/// Whether `part` is at least 60% of `total`: the program's threshold
/// (`afterglow::THRESHOLD_BPS`), `part * 10000 >= total * 6000`.
pub fn meets_threshold(part: u64, total: u64) -> bool {
    part as u128 * 10_000 >= total as u128 * afterglow::THRESHOLD_BPS as u128
}

/// What the API derives for a checkpoint. All `None` when its epoch's
/// stake set is unknown to the API (or it was not derived yet).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Derived {
    /// Stake of signers whose keys were locked at the slot; `None` also
    /// while any signer's state is unknown (`unknown_stake > 0`).
    pub locked_stake: Option<u64>,
    /// Stake of signers whose key state at the slot is unknown.
    pub unknown_stake: Option<u64>,
    /// `locked_stake` meets 60%: `Some(true)` as soon as the known locked
    /// stake does, `Some(false)` when even counting the unknown stake as
    /// locked it would not, else `None`.
    pub pq_final: Option<bool>,
}

/// One signer as resolved through the epoch's stake set.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignerState {
    pub rank: u16,
    pub vote: Option<Pubkey>,
    pub stake: Option<u64>,
    /// Locked at the checkpoint's slot; `None` when unknown.
    pub locked: Option<bool>,
}

/// Resolves the signer `ranks` of the checkpoint at `slot` (total stake
/// `total`) and derives its locked stake.
pub fn derive(
    slot: u64,
    ranks: &[u16],
    total: u64,
    set: Option<&StakeSetRow>,
    history: &KeyHistory,
) -> (Vec<SignerState>, Derived) {
    let Some(set) = set else {
        let signers = ranks
            .iter()
            .map(|r| SignerState {
                rank: *r,
                vote: None,
                stake: None,
                locked: None,
            })
            .collect();
        return (signers, Derived::default());
    };
    let (mut locked, mut unknown) = (0u64, 0u64);
    let signers = ranks
        .iter()
        .map(|r| {
            let entry = set.entries.get(*r as usize);
            let state = entry
                .and_then(|(v, _)| history.vote_state_at(v, slot))
                .map(|s| s.locked());
            let stake = entry.map(|(_, s)| *s).unwrap_or(0);
            match state {
                Some(true) => locked += stake,
                Some(false) => {}
                None => unknown += stake,
            }
            SignerState {
                rank: *r,
                vote: entry.map(|(v, _)| *v),
                stake: entry.map(|(_, s)| *s),
                locked: state,
            }
        })
        .collect();
    let pq_final = if meets_threshold(locked, total) {
        Some(true)
    } else if !meets_threshold(locked + unknown, total) {
        Some(false)
    } else {
        None
    };
    let derived = Derived {
        locked_stake: (unknown == 0).then_some(locked),
        unknown_stake: Some(unknown),
        pq_final,
    };
    (signers, derived)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::decode::KeyChange;
    use crate::keys::falcon_key_address;

    #[test]
    fn unknown_state_is_not_unlocked() {
        let (a, b, c) = (
            Pubkey::new_from_array([1; 32]),
            Pubkey::new_from_array([2; 32]),
            Pubkey::new_from_array([3; 32]),
        );
        let set = StakeSetRow {
            epoch: 1,
            entries: vec![(a, 50), (b, 30), (c, 20)],
        };
        let mut h = KeyHistory::default();
        h.events.insert(
            falcon_key_address(&a),
            vec![
                (1, KeyChange::Registered),
                (2, KeyChange::RecoverySet { enabled: false }),
            ],
        );
        h.events
            .insert(falcon_key_address(&b), vec![(1, KeyChange::Registered)]);
        // c: no history at all (registered before the index).
        let (signers, d) = derive(10, &[0, 1, 2], 100, Some(&set), &h);
        assert_eq!(signers[2].locked, None);
        assert_eq!(
            d,
            Derived {
                locked_stake: None,
                unknown_stake: Some(20),
                pq_final: None // 50 locked, 70 if c were
            }
        );
        // Without c, the known part decides.
        let (_, d) = derive(10, &[0, 1], 100, Some(&set), &h);
        assert_eq!(
            (d.locked_stake, d.unknown_stake, d.pq_final),
            (Some(50), Some(0), Some(false))
        );
        // a and c with a 70-stake a: final whatever c is.
        let set2 = StakeSetRow {
            epoch: 1,
            entries: vec![(a, 70), (b, 10), (c, 20)],
        };
        let (_, d) = derive(10, &[0, 2], 100, Some(&set2), &h);
        assert_eq!((d.locked_stake, d.pq_final), (None, Some(true)));
        // No stake set: nothing claimed.
        let (s, d) = derive(10, &[0], 100, None, &h);
        assert_eq!((s[0].vote, d), (None, Derived::default()));
    }
}
