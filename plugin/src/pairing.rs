//! Pure footer/root pairing engine. No I/O, no clock reads.
//!
//! The validator reports two things separately: a block footer when it
//! replays a bank (`notify_block_footer`, keyed by `bank_id`) and, later, that
//! the bank was rooted (`update_bank_status(.., Rooted, bank_id)`). The
//! [`Pairer`] joins them on `bank_id` (so a duplicate block at the same slot
//! cannot be confused with the rooted one) and emits one
//! [`FinalizedFooter`] per rooted bank, strictly in increasing slot order.
//!
//! `parent_slot` is the `parent` geyser passes with the `Rooted` status. Agave
//! builds the rooted chain from `root_bank.parents()` plus the previous root,
//! sorts it and reports each root with the chain element before it, i.e. the
//! bank's parent slot. On the finalized chain a bank's parent is the
//! previously finalized block, so this is exactly the field the sidecar uses
//! to detect gaps. It comes from the validator, not from what this plugin
//! saw, so a root lost on the way here (dropped event, skipped pairing) still
//! shows up as a gap rather than being papered over.

use std::collections::{BTreeMap, HashMap};
use std::ops::Bound::{Excluded, Unbounded};
use std::time::{Duration, Instant};

use afterglow_core::checkpoint::FinalizedFooter;

/// `parent_slot` sent when geyser gave no parent. It never equals a real
/// slot, so the sidecar treats the footer as following a gap.
pub const UNKNOWN_PARENT: u64 = u64::MAX;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    Footer {
        slot: u64,
        bank_id: u64,
        bank_hash: [u8; 32],
        /// `(certified_slot, certified_block_id)` of the block-final cert.
        cert: Option<(u64, [u8; 32])>,
    },
    Rooted {
        slot: u64,
        /// Bank parent slot as reported by geyser.
        parent: Option<u64>,
        bank_id: u64,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SkipReason {
    /// A later rooted bank's footer arrived first. Replay emits an ancestor's
    /// footer before any descendant's, so this footer is never coming (it
    /// was dropped, or emitted before the plugin loaded).
    FooterMissing,
    /// No footer within `pair_timeout` of the root notification, or too many
    /// roots waiting.
    Timeout,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    Ready(FinalizedFooter),
    Skipped { slot: u64, reason: SkipReason },
}

#[derive(Clone, Debug)]
pub struct PairingConfig {
    pub pair_timeout: Duration,
    /// Cap on remembered footers and on waiting roots, each.
    pub max_tracked_slots: usize,
}

impl Default for PairingConfig {
    fn default() -> Self {
        Self {
            pair_timeout: Duration::from_secs(30),
            max_tracked_slots: 4096,
        }
    }
}

#[derive(Clone, Copy, Debug)]
struct Footer {
    slot: u64,
    bank_hash: [u8; 32],
    cert: Option<(u64, [u8; 32])>,
}

#[derive(Clone, Copy, Debug)]
struct Root {
    bank_id: u64,
    parent: Option<u64>,
    first_seen: Instant,
}

pub struct Pairer {
    cfg: PairingConfig,
    /// bank_id -> footer
    footers: HashMap<u64, Footer>,
    /// Rooted banks not yet emitted or skipped, by slot.
    roots: BTreeMap<u64, Root>,
    /// Highest slot already emitted or skipped. Anything at or below it is
    /// ignored: output is strictly increasing and each slot appears once.
    done: Option<u64>,
}

impl Pairer {
    pub fn new(cfg: PairingConfig) -> Self {
        Self {
            cfg,
            footers: HashMap::new(),
            roots: BTreeMap::new(),
            done: None,
        }
    }

    fn is_done(&self, slot: u64) -> bool {
        self.done.is_some_and(|d| slot <= d)
    }

    pub fn on_event(&mut self, ev: Event, now: Instant) -> Vec<Outcome> {
        match ev {
            Event::Footer {
                slot,
                bank_id,
                bank_hash,
                cert,
            } => {
                if !self.is_done(slot) {
                    self.footers.insert(
                        bank_id,
                        Footer {
                            slot,
                            bank_hash,
                            cert,
                        },
                    );
                    self.evict_footers();
                }
            }
            Event::Rooted {
                slot,
                parent,
                bank_id,
            } => {
                if !self.is_done(slot) {
                    self.roots.entry(slot).or_insert(Root {
                        bank_id,
                        parent,
                        first_seen: now,
                    });
                }
            }
        }
        self.resolve(now)
    }

    pub fn on_tick(&mut self, now: Instant) -> Vec<Outcome> {
        self.resolve(now)
    }

    /// Emit or skip waiting roots from the lowest slot up, stopping at the
    /// first one that may still get its footer.
    fn resolve(&mut self, now: Instant) -> Vec<Outcome> {
        let mut out = Vec::new();
        while let Some((&slot, &root)) = self.roots.first_key_value() {
            let footer = self
                .footers
                .get(&root.bank_id)
                .filter(|f| f.slot == slot)
                .copied();
            let outcome = if let Some(f) = footer {
                Outcome::Ready(FinalizedFooter {
                    slot,
                    parent_slot: root.parent.unwrap_or(UNKNOWN_PARENT),
                    bank_hash: f.bank_hash,
                    cert: f.cert,
                })
            } else if self.later_root_has_footer(slot) {
                Outcome::Skipped {
                    slot,
                    reason: SkipReason::FooterMissing,
                }
            } else if now.saturating_duration_since(root.first_seen) > self.cfg.pair_timeout
                || self.roots.len() > self.cfg.max_tracked_slots
            {
                Outcome::Skipped {
                    slot,
                    reason: SkipReason::Timeout,
                }
            } else {
                break;
            };
            self.roots.pop_first();
            self.done = Some(slot);
            // Footers at or below a finalized slot are now useless: either
            // emitted, or on a fork that can no longer be rooted.
            self.footers.retain(|_, f| f.slot > slot);
            out.push(outcome);
        }
        out
    }

    fn later_root_has_footer(&self, slot: u64) -> bool {
        self.roots
            .range((Excluded(slot), Unbounded))
            .any(|(&s, r)| self.footers.get(&r.bank_id).is_some_and(|f| f.slot == s))
    }

    /// Drop the lowest-slot footers beyond `max_tracked_slots`.
    fn evict_footers(&mut self) {
        let max = self.cfg.max_tracked_slots;
        if self.footers.len() <= max {
            return;
        }
        let mut slots: Vec<u64> = self.footers.values().map(|f| f.slot).collect();
        slots.sort_unstable();
        let cutoff = slots[slots.len() - max];
        self.footers.retain(|_, f| f.slot >= cutoff);
    }

    #[cfg(test)]
    fn tracked(&self) -> (usize, usize) {
        (self.footers.len(), self.roots.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const H1: [u8; 32] = [0x11; 32];
    const H2: [u8; 32] = [0x22; 32];
    const C: Option<(u64, [u8; 32])> = Some((7, [0xC; 32]));

    fn footer(slot: u64, bank_id: u64, h: [u8; 32], cert: Option<(u64, [u8; 32])>) -> Event {
        Event::Footer {
            slot,
            bank_id,
            bank_hash: h,
            cert,
        }
    }

    fn rooted(slot: u64, parent: u64, bank_id: u64) -> Event {
        Event::Rooted {
            slot,
            parent: Some(parent),
            bank_id,
        }
    }

    fn ready(slot: u64, parent_slot: u64, h: [u8; 32], cert: Option<(u64, [u8; 32])>) -> Outcome {
        Outcome::Ready(FinalizedFooter {
            slot,
            parent_slot,
            bank_hash: h,
            cert,
        })
    }

    fn pairer() -> Pairer {
        Pairer::new(PairingConfig::default())
    }

    fn feed(p: &mut Pairer, evs: impl IntoIterator<Item = Event>, t: Instant) -> Vec<Outcome> {
        evs.into_iter().flat_map(|e| p.on_event(e, t)).collect()
    }

    #[test]
    fn pairs_footer_with_rooted_bank() {
        let (mut p, t) = (pairer(), Instant::now());
        assert!(p.on_event(footer(10, 1, H1, C), t).is_empty());
        assert_eq!(p.on_event(rooted(10, 8, 1), t), vec![ready(10, 8, H1, C)]);
    }

    #[test]
    fn root_before_footer_resolves_on_footer() {
        let (mut p, t) = (pairer(), Instant::now());
        assert!(p.on_event(rooted(10, 9, 1), t).is_empty());
        assert_eq!(
            p.on_event(footer(10, 1, H1, None), t),
            vec![ready(10, 9, H1, None)]
        );
    }

    #[test]
    fn duplicate_block_uses_rooted_bank() {
        let (mut p, t) = (pairer(), Instant::now());
        p.on_event(footer(10, 1, H1, None), t);
        p.on_event(footer(10, 2, H2, C), t);
        assert_eq!(p.on_event(rooted(10, 9, 2), t), vec![ready(10, 9, H2, C)]);
    }

    #[test]
    fn emits_in_slot_order() {
        let (mut p, t) = (pairer(), Instant::now());
        // Roots arrive before their footers (a lagging footer path): nothing
        // is emitted out of order, each slot comes out once its footer lands.
        let out = feed(
            &mut p,
            [
                rooted(10, 9, 10),
                rooted(11, 10, 11),
                rooted(13, 11, 13),
                footer(10, 10, H1, None),
                footer(11, 11, H2, C),
                footer(13, 13, H1, None),
            ],
            t,
        );
        assert_eq!(
            out,
            vec![
                ready(10, 9, H1, None),
                ready(11, 10, H2, C),
                ready(13, 11, H1, None),
            ]
        );
        // Footers first, then a batch of roots: same order.
        let out = feed(
            &mut p,
            [
                footer(14, 14, H1, None),
                footer(15, 15, H2, None),
                rooted(14, 13, 14),
                rooted(15, 14, 15),
            ],
            t,
        );
        assert_eq!(out, vec![ready(14, 13, H1, None), ready(15, 14, H2, None)]);
    }

    #[test]
    fn stale_and_duplicate_roots_are_ignored() {
        let (mut p, t) = (pairer(), Instant::now());
        let out = feed(
            &mut p,
            [
                footer(10, 10, H1, None),
                rooted(10, 9, 10),
                rooted(10, 9, 10),
                footer(9, 9, H1, None),
                rooted(9, 8, 9),
            ],
            t,
        );
        assert_eq!(out, vec![ready(10, 9, H1, None)]);
        assert_eq!(p.tracked(), (0, 0));
    }

    #[test]
    fn missing_footer_is_skipped_once_a_later_root_pairs() {
        let (mut p, t) = (pairer(), Instant::now());
        assert!(p.on_event(rooted(10, 9, 10), t).is_empty());
        let out = feed(&mut p, [footer(11, 11, H1, None), rooted(11, 10, 11)], t);
        assert_eq!(
            out,
            vec![
                Outcome::Skipped {
                    slot: 10,
                    reason: SkipReason::FooterMissing
                },
                // parent_slot still names 10, so the sidecar sees the gap.
                ready(11, 10, H1, None),
            ]
        );
    }

    #[test]
    fn parent_slot_comes_from_geyser_not_from_last_emitted() {
        let (mut p, t) = (pairer(), Instant::now());
        // Root 11 was dropped before reaching the pairer: 12 still reports
        // its real parent 11, not the last emitted slot 10.
        let out = feed(
            &mut p,
            [
                footer(10, 10, H1, None),
                rooted(10, 9, 10),
                footer(12, 12, H2, None),
                rooted(12, 11, 12),
            ],
            t,
        );
        assert_eq!(out, vec![ready(10, 9, H1, None), ready(12, 11, H2, None)]);
        // No parent from geyser: a value that can never look contiguous.
        p.on_event(footer(13, 13, H1, None), t);
        let out = p.on_event(
            Event::Rooted {
                slot: 13,
                parent: None,
                bank_id: 13,
            },
            t,
        );
        assert_eq!(out, vec![ready(13, UNKNOWN_PARENT, H1, None)]);
    }

    #[test]
    fn root_without_footer_times_out() {
        let (mut p, t) = (pairer(), Instant::now());
        p.on_event(rooted(10, 9, 10), t);
        assert!(p.on_tick(t + Duration::from_secs(30)).is_empty());
        assert_eq!(
            p.on_tick(t + Duration::from_secs(31)),
            vec![Outcome::Skipped {
                slot: 10,
                reason: SkipReason::Timeout
            }]
        );
        // A footer arriving later does not resurrect it.
        assert!(p
            .on_event(footer(10, 10, H1, None), t + Duration::from_secs(32))
            .is_empty());
        assert_eq!(p.tracked(), (0, 0));
    }

    #[test]
    fn footers_on_dead_forks_are_pruned_by_finality() {
        let (mut p, t) = (pairer(), Instant::now());
        let out = feed(
            &mut p,
            [
                footer(10, 10, H1, None),
                footer(11, 111, H2, None), // fork, never rooted
                footer(12, 12, H1, None),
                rooted(10, 9, 10),
                rooted(12, 10, 12),
            ],
            t,
        );
        assert_eq!(out, vec![ready(10, 9, H1, None), ready(12, 10, H1, None)]);
        assert_eq!(p.tracked(), (0, 0));
    }

    #[test]
    fn memory_is_bounded() {
        let mut p = Pairer::new(PairingConfig {
            max_tracked_slots: 100,
            ..PairingConfig::default()
        });
        let t = Instant::now();
        for i in 0..10_000u64 {
            p.on_event(footer(i, i, H1, None), t);
            let (f, r) = p.tracked();
            assert!(f <= 100 && r <= 100);
        }
        // Roots whose footers are gone: the queue never exceeds the cap.
        for i in 20_000..21_000u64 {
            p.on_event(rooted(i, i - 1, i), t);
            let (f, r) = p.tracked();
            assert!(f <= 100 && r <= 100, "{f} {r}");
        }
    }
}
