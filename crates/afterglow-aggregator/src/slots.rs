//! Pure slot tally and decision logic. No I/O.

use std::collections::{BTreeMap, BTreeSet};

pub type Message = ([u8; 32], [u8; 32]);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(i16)]
pub enum SlotStatus {
    Pending = 0,
    Finalized = 1,
    Conflicting = 2,
    NoStakeSnapshot = 3,
}

impl SlotStatus {
    pub fn from_i16(v: i16) -> Option<Self> {
        match v {
            0 => Some(Self::Pending),
            1 => Some(Self::Finalized),
            2 => Some(Self::Conflicting),
            3 => Some(Self::NoStakeSnapshot),
            _ => None,
        }
    }

    pub fn as_i16(self) -> i16 {
        self as i16
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Finalized => "finalized",
            Self::Conflicting => "conflicting",
            Self::NoStakeSnapshot => "no_stake_snapshot",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Vote {
    pub identity: [u8; 32],
    /// (block_id, bank_hash)
    pub message: Message,
    /// 0 when the signer is not in the epoch registry.
    pub stake: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tally {
    pub message: Message,
    pub signed_stake: u64,
    pub signers: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decision {
    Stay,
    /// Build a fresh bundle for `message` from its current non-equivocating
    /// signers and mark the slot finalized.
    Freeze {
        message: Message,
    },
    Conflict {
        reason: &'static str,
    },
    /// Back to pending, clearing any frozen message and bundle metadata.
    Unfreeze,
}

pub const MULTIPLE_MESSAGES: &str = "multiple_messages";
pub const CONFLICT_AFTER_FINALIZATION: &str = "conflict_after_finalization";
pub const EQUIVOCATION_AFTER_FINALIZATION: &str = "equivocation_after_finalization";

/// What is stored for a slot before this pass.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Current<'a> {
    pub status: SlotStatus,
    pub reason: Option<&'a str>,
    /// The (block_id, bank_hash) the slot was last frozen with, if ever.
    pub frozen: Option<Message>,
    /// Some signer flagged `in_bundle` is now an equivocator.
    pub bundle_tainted: bool,
}

/// Tally votes per message. Returns tallies sorted by `signed_stake`
/// descending (ties by message bytes ascending) and the sorted, deduplicated
/// list of equivocating identities: those with two messages among `votes`
/// plus `known_equivocators` (already recorded for the slot, whose other
/// message may no longer be among the votes). Equivocators count nowhere.
pub fn tally(votes: &[Vote], known_equivocators: &[[u8; 32]]) -> (Vec<Tally>, Vec<[u8; 32]>) {
    let mut msgs_by_id: BTreeMap<[u8; 32], BTreeSet<Message>> = BTreeMap::new();
    for v in votes {
        msgs_by_id.entry(v.identity).or_default().insert(v.message);
    }
    let equivocators: Vec<[u8; 32]> = msgs_by_id
        .iter()
        .filter(|(_, m)| m.len() >= 2)
        .map(|(id, _)| *id)
        .chain(known_equivocators.iter().copied())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    // message -> identity -> max stake
    let mut per: BTreeMap<Message, BTreeMap<[u8; 32], u64>> = BTreeMap::new();
    for v in votes {
        if v.stake == 0 || equivocators.binary_search(&v.identity).is_ok() {
            continue;
        }
        let e = per
            .entry(v.message)
            .or_default()
            .entry(v.identity)
            .or_insert(0);
        *e = (*e).max(v.stake);
    }

    let mut tallies: Vec<Tally> = per
        .into_iter()
        .map(|(message, ids)| {
            let sum: u128 = ids.values().map(|s| u128::from(*s)).sum();
            Tally {
                message,
                signed_stake: u64::try_from(sum).unwrap_or(u64::MAX),
                signers: u32::try_from(ids.len()).unwrap_or(u32::MAX),
            }
        })
        .collect();
    tallies.sort_by(|a, b| {
        b.signed_stake
            .cmp(&a.signed_stake)
            .then_with(|| a.message.cmp(&b.message))
    });
    (tallies, equivocators)
}

fn meets(stake: u64, total: u64, bps: u16) -> bool {
    u128::from(stake) * 10_000 >= u128::from(total) * u128::from(bps)
}

/// Decide what to do with a slot. `tallies` must be ordered as `tally` returns
/// (equivocators already excluded).
///
/// A slot is finalized only with a bundle of non-equivocating signers meeting
/// `threshold_bps`, and only while no other message has
/// `conflict_threshold_bps` of non-equivocating stake. Conflicting slots are
/// re-evaluated, since an equivocator found later can remove the stake that
/// caused the conflict; a slot that was once finalized only ever returns to
/// the message it was frozen with.
pub fn decide(
    cur: &Current,
    tallies: &[Tally],
    total_stake: u64,
    threshold_bps: u16,
    conflict_threshold_bps: u16,
) -> Decision {
    if cur.status == SlotStatus::NoStakeSnapshot || total_stake == 0 {
        return Decision::Stay;
    }
    let conflict = tallies
        .iter()
        .skip(1)
        .any(|t| meets(t.signed_stake, total_stake, conflict_threshold_bps));
    let top = tallies
        .first()
        .filter(|t| meets(t.signed_stake, total_stake, threshold_bps))
        .map(|t| t.message);
    let freeze = |message| Decision::Freeze { message };
    match cur.status {
        SlotStatus::NoStakeSnapshot => Decision::Stay,
        SlotStatus::Pending => match (conflict, top) {
            (true, _) => Decision::Conflict {
                reason: MULTIPLE_MESSAGES,
            },
            (false, Some(m)) => freeze(m),
            (false, None) => Decision::Stay,
        },
        SlotStatus::Finalized => {
            if conflict {
                Decision::Conflict {
                    reason: CONFLICT_AFTER_FINALIZATION,
                }
            } else if !cur.bundle_tainted {
                Decision::Stay
            } else {
                match top {
                    Some(m) if cur.frozen == Some(m) => freeze(m),
                    _ => Decision::Conflict {
                        reason: EQUIVOCATION_AFTER_FINALIZATION,
                    },
                }
            }
        }
        SlotStatus::Conflicting => match cur.reason {
            Some(MULTIPLE_MESSAGES) => match (conflict, top) {
                (true, _) => Decision::Stay,
                (false, Some(m)) => freeze(m),
                (false, None) => Decision::Unfreeze,
            },
            Some(CONFLICT_AFTER_FINALIZATION | EQUIVOCATION_AFTER_FINALIZATION) => {
                match (conflict, top) {
                    (false, Some(m)) if cur.frozen == Some(m) => freeze(m),
                    _ => Decision::Stay,
                }
            }
            _ => Decision::Stay,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn m(n: u8) -> Message {
        ([n; 32], [n; 32])
    }
    fn t(n: u8, stake: u64) -> Tally {
        Tally {
            message: m(n),
            signed_stake: stake,
            signers: 1,
        }
    }
    fn vote(id: u8, msg: u8, stake: u64) -> Vote {
        Vote {
            identity: [id; 32],
            message: m(msg),
            stake,
        }
    }

    fn cur(status: SlotStatus) -> Current<'static> {
        Current {
            status,
            reason: None,
            frozen: None,
            bundle_tainted: false,
        }
    }
    fn pending() -> Current<'static> {
        cur(SlotStatus::Pending)
    }
    fn finalized(frozen: u8, tainted: bool) -> Current<'static> {
        Current {
            status: SlotStatus::Finalized,
            reason: None,
            frozen: Some(m(frozen)),
            bundle_tainted: tainted,
        }
    }
    fn conflicting(reason: Option<&'static str>, frozen: Option<u8>) -> Current<'static> {
        Current {
            status: SlotStatus::Conflicting,
            reason,
            frozen: frozen.map(m),
            bundle_tainted: false,
        }
    }
    fn d(c: &Current, tallies: &[Tally]) -> Decision {
        decide(c, tallies, 100, 6000, 2000)
    }
    fn freeze(n: u8) -> Decision {
        Decision::Freeze { message: m(n) }
    }
    fn conflict(reason: &'static str) -> Decision {
        Decision::Conflict { reason }
    }

    // NoStakeSnapshot, or total stake 0

    #[test]
    fn no_stake_snapshot_stays() {
        let c = cur(SlotStatus::NoStakeSnapshot);
        assert_eq!(d(&c, &[t(1, 90)]), Decision::Stay);
        assert_eq!(d(&c, &[t(1, 70), t(2, 30)]), Decision::Stay);
    }

    #[test]
    fn zero_total_stays() {
        for c in [
            pending(),
            finalized(1, true),
            conflicting(Some(MULTIPLE_MESSAGES), None),
        ] {
            assert_eq!(decide(&c, &[t(1, 10)], 0, 6000, 2000), Decision::Stay);
        }
    }

    // Pending

    #[test]
    fn freezes_at_exactly_threshold() {
        assert_eq!(d(&pending(), &[t(1, 60)]), freeze(1));
        assert_eq!(d(&pending(), &[t(1, 59)]), Decision::Stay);
        assert_eq!(d(&pending(), &[]), Decision::Stay);
    }

    #[test]
    fn small_minority_does_not_block() {
        assert_eq!(d(&pending(), &[t(1, 65), t(2, 5)]), freeze(1));
    }

    #[test]
    fn large_minority_conflicts() {
        assert_eq!(
            d(&pending(), &[t(1, 55), t(2, 20)]),
            conflict(MULTIPLE_MESSAGES)
        );
        // Conflict wins even when the leader meets the threshold.
        assert_eq!(
            d(&pending(), &[t(1, 60), t(2, 20)]),
            conflict(MULTIPLE_MESSAGES)
        );
    }

    // Finalized

    #[test]
    fn conflict_after_finalization() {
        for tainted in [false, true] {
            assert_eq!(
                d(&finalized(1, tainted), &[t(1, 65), t(2, 20)]),
                conflict(CONFLICT_AFTER_FINALIZATION)
            );
        }
    }

    #[test]
    fn finalized_untainted_stays() {
        assert_eq!(d(&finalized(1, false), &[t(1, 70)]), Decision::Stay);
        // Even below threshold: only a tainted bundle is re-evaluated.
        assert_eq!(d(&finalized(1, false), &[t(1, 10)]), Decision::Stay);
    }

    #[test]
    fn finalized_tainted_rebuilds_when_frozen_message_meets() {
        assert_eq!(d(&finalized(1, true), &[t(1, 60)]), freeze(1));
        assert_eq!(d(&finalized(1, true), &[t(1, 62), t(2, 19)]), freeze(1));
    }

    #[test]
    fn finalized_tainted_below_threshold_conflicts() {
        assert_eq!(
            d(&finalized(1, true), &[t(1, 59)]),
            conflict(EQUIVOCATION_AFTER_FINALIZATION)
        );
        assert_eq!(
            d(&finalized(1, true), &[]),
            conflict(EQUIVOCATION_AFTER_FINALIZATION)
        );
    }

    #[test]
    fn finalized_tainted_other_message_conflicts() {
        assert_eq!(
            d(&finalized(1, true), &[t(2, 70), t(1, 10)]),
            conflict(EQUIVOCATION_AFTER_FINALIZATION)
        );
    }

    // Conflicting

    #[test]
    fn conflicting_with_conflict_stays() {
        for c in [
            conflicting(Some(MULTIPLE_MESSAGES), None),
            conflicting(Some(CONFLICT_AFTER_FINALIZATION), Some(1)),
            conflicting(Some(EQUIVOCATION_AFTER_FINALIZATION), Some(1)),
        ] {
            assert_eq!(d(&c, &[t(1, 60), t(2, 20)]), Decision::Stay);
        }
    }

    #[test]
    fn multiple_messages_refreezes_any_leader() {
        let c = conflicting(Some(MULTIPLE_MESSAGES), None);
        assert_eq!(d(&c, &[t(1, 60), t(2, 19)]), freeze(1));
        assert_eq!(d(&c, &[t(2, 60)]), freeze(2));
    }

    #[test]
    fn after_finalization_refreezes_only_frozen_message() {
        for reason in [CONFLICT_AFTER_FINALIZATION, EQUIVOCATION_AFTER_FINALIZATION] {
            let c = conflicting(Some(reason), Some(1));
            assert_eq!(d(&c, &[t(1, 60), t(2, 5)]), freeze(1));
            assert_eq!(d(&c, &[t(2, 60), t(1, 5)]), Decision::Stay);
        }
    }

    #[test]
    fn multiple_messages_below_threshold_unfreezes() {
        let c = conflicting(Some(MULTIPLE_MESSAGES), None);
        assert_eq!(d(&c, &[t(1, 59), t(2, 19)]), Decision::Unfreeze);
        assert_eq!(d(&c, &[]), Decision::Unfreeze);
    }

    #[test]
    fn after_finalization_below_threshold_stays() {
        for reason in [CONFLICT_AFTER_FINALIZATION, EQUIVOCATION_AFTER_FINALIZATION] {
            let c = conflicting(Some(reason), Some(1));
            assert_eq!(d(&c, &[t(1, 59)]), Decision::Stay);
            assert_eq!(d(&c, &[]), Decision::Stay);
        }
    }

    #[test]
    fn conflicting_unknown_reason_stays() {
        for c in [
            conflicting(None, None),
            conflicting(Some("something_else"), Some(1)),
        ] {
            assert_eq!(d(&c, &[t(1, 90)]), Decision::Stay);
            assert_eq!(d(&c, &[]), Decision::Stay);
        }
    }

    #[test]
    fn equivocator_excluded_everywhere() {
        let votes = [vote(0xA, 1, 50), vote(0xA, 2, 50), vote(0xB, 1, 30)];
        let (tallies, eq) = tally(&votes, &[]);
        assert_eq!(tallies, vec![t(1, 30)]);
        assert_eq!(eq, vec![[0xA; 32]]);
    }

    #[test]
    fn known_equivocator_excluded_without_second_message() {
        // 0xA's other message is no longer among the votes (e.g. pruned), but
        // it is recorded as an equivocator for the slot.
        let votes = [vote(0xA, 1, 50), vote(0xB, 1, 30), vote(0xC, 2, 5)];
        let (tallies, eq) = tally(&votes, &[[0xA; 32]]);
        assert_eq!(tallies, vec![t(1, 30), t(2, 5)]);
        assert_eq!(eq, vec![[0xA; 32]]);
        // Known and newly detected equivocators are merged, sorted, deduplicated.
        let votes = [vote(0xB, 1, 30), vote(0xB, 2, 30), vote(0xA, 1, 50)];
        let (tallies, eq) = tally(&votes, &[[0xC; 32], [0xB; 32]]);
        assert_eq!(tallies, vec![t(1, 50)]);
        assert_eq!(eq, vec![[0xB; 32], [0xC; 32]]);
    }

    #[test]
    fn zero_stake_equivocator_still_detected() {
        let votes = [vote(0xA, 1, 0), vote(0xA, 2, 0), vote(0xA, 2, 0)];
        let (tallies, eq) = tally(&votes, &[]);
        assert!(tallies.is_empty());
        assert_eq!(eq, vec![[0xA; 32]]);
    }

    #[test]
    fn zero_stake_messages_dropped() {
        let votes = [vote(1, 1, 50), vote(2, 2, 0), vote(3, 2, 0)];
        let (tallies, eq) = tally(&votes, &[]);
        assert_eq!(tallies, vec![t(1, 50)]);
        assert!(eq.is_empty());
    }

    #[test]
    fn rotation_counts_identity_once() {
        let votes = [vote(1, 1, 40), vote(1, 1, 40)];
        let (tallies, _) = tally(&votes, &[]);
        assert_eq!(tallies, vec![t(1, 40)]);
        let votes = [vote(1, 1, 10), vote(1, 1, 40)];
        assert_eq!(tally(&votes, &[]).0, vec![t(1, 40)]);
    }

    #[test]
    fn sorted_by_stake_then_message_and_equivocators_sorted() {
        let votes = [
            vote(9, 3, 10),
            vote(8, 2, 10),
            vote(7, 1, 20),
            vote(6, 5, 1),
            vote(6, 4, 1),
            vote(2, 5, 1),
            vote(2, 4, 1),
        ];
        let (tallies, eq) = tally(&votes, &[]);
        let order: Vec<u8> = tallies.iter().map(|x| x.message.0[0]).collect();
        assert_eq!(order, vec![1, 2, 3]);
        assert_eq!(eq, vec![[2; 32], [6; 32]]);
    }

    #[test]
    fn signers_counts_distinct_identities() {
        let votes = [vote(1, 1, 5), vote(1, 1, 5), vote(2, 1, 5)];
        let (tallies, _) = tally(&votes, &[]);
        assert_eq!(tallies[0].signers, 2);
        assert_eq!(tallies[0].signed_stake, 10);
    }

    #[test]
    fn u128_no_overflow() {
        let big = u64::MAX / 2;
        let votes = [vote(1, 1, big), vote(2, 1, big), vote(3, 1, big)];
        let (tallies, _) = tally(&votes, &[]);
        assert_eq!(tallies[0].signed_stake, u64::MAX);
        assert_eq!(
            decide(&pending(), &tallies, u64::MAX, 6000, 2000),
            freeze(1)
        );
        let two = [t(1, big), t(2, big)];
        assert_eq!(
            decide(&pending(), &two, u64::MAX, 6000, 2000),
            conflict(MULTIPLE_MESSAGES)
        );
    }

    #[test]
    fn status_roundtrip() {
        for s in [
            SlotStatus::Pending,
            SlotStatus::Finalized,
            SlotStatus::Conflicting,
            SlotStatus::NoStakeSnapshot,
        ] {
            assert_eq!(SlotStatus::from_i16(s.as_i16()), Some(s));
        }
        assert_eq!(SlotStatus::from_i16(9), None);
        assert_eq!(SlotStatus::NoStakeSnapshot.as_str(), "no_stake_snapshot");
    }
}
