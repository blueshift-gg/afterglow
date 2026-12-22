//! Pure certificate/root pairing engine. No I/O, no clock reads.

use afterglow_core::message::Attestation;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::time::{Duration, Instant};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    Footer {
        slot: u64,
        bank_id: u64,
        bank_hash: [u8; 32],
        cert: Option<(u64, [u8; 32])>,
    },
    Rooted {
        slot: u64,
        bank_id: u64,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SkipReason {
    NoRootInTime,
    RootedBankHasNoFooter,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    Ready(Attestation),
    Skipped {
        slot: u64,
        block_id: [u8; 32],
        reason: SkipReason,
    },
}

#[derive(Clone, Debug)]
pub struct PairingConfig {
    pub pair_timeout: Duration,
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

pub struct Pairer {
    cfg: PairingConfig,
    /// bank_id -> (slot, bank_hash)
    footers: HashMap<u64, (u64, [u8; 32])>,
    /// slot -> rooted bank_id
    rooted: HashMap<u64, u64>,
    /// (slot, block_id) -> first seen
    pending: HashMap<(u64, [u8; 32]), Instant>,
    signed: HashSet<(u64, [u8; 32])>,
    /// Certificates already reported as skipped; never re-queued.
    skipped: HashSet<(u64, [u8; 32])>,
    /// Monotonic eviction floor: events for slots below it are ignored, so an
    /// evicted (slot, block_id) can never be signed or skipped a second time.
    floor: u64,
}

impl Pairer {
    pub fn new(cfg: PairingConfig) -> Self {
        Self {
            cfg,
            footers: HashMap::new(),
            rooted: HashMap::new(),
            pending: HashMap::new(),
            signed: HashSet::new(),
            skipped: HashSet::new(),
            floor: 0,
        }
    }

    pub fn on_event(&mut self, ev: Event, now: Instant) -> Vec<Outcome> {
        match ev {
            Event::Footer {
                slot,
                bank_id,
                bank_hash,
                cert,
            } => {
                if slot >= self.floor {
                    self.footers.insert(bank_id, (slot, bank_hash));
                }
                if let Some(key) = cert
                    && key.0 >= self.floor
                    && !self.signed.contains(&key)
                    && !self.skipped.contains(&key)
                {
                    self.pending.entry(key).or_insert(now);
                }
            }
            Event::Rooted { slot, bank_id } => {
                if slot >= self.floor {
                    self.rooted.insert(slot, bank_id);
                }
            }
        }
        let out = self.resolve(now);
        self.evict();
        out
    }

    pub fn on_tick(&mut self, now: Instant) -> Vec<Outcome> {
        self.resolve(now)
    }

    /// Resolve every pending certificate that can be, and expire stale ones.
    fn resolve(&mut self, now: Instant) -> Vec<Outcome> {
        let mut keys: Vec<(u64, [u8; 32])> = self.pending.keys().copied().collect();
        keys.sort();
        let mut out = Vec::new();
        for key in keys {
            let (slot, block_id) = key;
            let first_seen = self.pending[&key];
            let rooted_bank = self.rooted.get(&slot).copied();
            let footer = rooted_bank.and_then(|b| self.footers.get(&b)).copied();
            if let Some((_, bank_hash)) = footer {
                self.pending.remove(&key);
                self.signed.insert(key);
                out.push(Outcome::Ready(Attestation {
                    slot,
                    block_id,
                    bank_hash,
                }));
            } else if now.saturating_duration_since(first_seen) > self.cfg.pair_timeout {
                self.pending.remove(&key);
                self.skipped.insert(key);
                let reason = if rooted_bank.is_some() {
                    SkipReason::RootedBankHasNoFooter
                } else {
                    SkipReason::NoRootInTime
                };
                out.push(Outcome::Skipped {
                    slot,
                    block_id,
                    reason,
                });
            }
        }
        out
    }

    fn tracked_slot_set(&self) -> BTreeSet<u64> {
        let mut s: BTreeSet<u64> = self.footers.values().map(|(slot, _)| *slot).collect();
        s.extend(self.rooted.keys().copied());
        s.extend(self.pending.keys().map(|(slot, _)| *slot));
        s
    }

    #[cfg(test)]
    fn tracked_slots(&self) -> usize {
        self.tracked_slot_set().len()
    }

    /// Drop the lowest slots once more than `max_tracked_slots` are tracked.
    /// `signed`/`skipped` entries at or above the lowest remaining slot are kept.
    fn evict(&mut self) {
        let slots = self.tracked_slot_set();
        if slots.len() <= self.cfg.max_tracked_slots {
            return;
        }
        let excess = slots.len() - self.cfg.max_tracked_slots;
        let Some(&min_keep) = slots.iter().nth(excess) else {
            return;
        };
        self.floor = self.floor.max(min_keep);
        self.footers.retain(|_, (slot, _)| *slot >= min_keep);
        self.rooted.retain(|slot, _| *slot >= min_keep);
        self.pending.retain(|(slot, _), _| *slot >= min_keep);
        self.signed.retain(|(slot, _)| *slot >= min_keep);
        self.skipped.retain(|(slot, _)| *slot >= min_keep);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const B: [u8; 32] = [0xB; 32];
    const H1: [u8; 32] = [0x11; 32];
    const H2: [u8; 32] = [0x22; 32];

    fn footer(slot: u64, bank_id: u64, h: [u8; 32], cert: Option<(u64, [u8; 32])>) -> Event {
        Event::Footer {
            slot,
            bank_id,
            bank_hash: h,
            cert,
        }
    }
    fn ready(slot: u64, h: [u8; 32]) -> Outcome {
        Outcome::Ready(Attestation {
            slot,
            block_id: B,
            bank_hash: h,
        })
    }
    fn pairer() -> Pairer {
        Pairer::new(PairingConfig::default())
    }

    #[test]
    fn root_then_cert_resolves_immediately() {
        let (mut p, t) = (pairer(), Instant::now());
        assert!(p.on_event(footer(10, 1, H1, None), t).is_empty());
        assert!(
            p.on_event(
                Event::Rooted {
                    slot: 10,
                    bank_id: 1
                },
                t
            )
            .is_empty()
        );
        let out = p.on_event(footer(12, 3, H2, Some((10, B))), t);
        assert_eq!(out, vec![ready(10, H1)]);
    }

    #[test]
    fn cert_then_root_resolves_on_root() {
        let (mut p, t) = (pairer(), Instant::now());
        p.on_event(footer(10, 1, H1, None), t);
        assert!(p.on_event(footer(12, 3, H2, Some((10, B))), t).is_empty());
        let out = p.on_event(
            Event::Rooted {
                slot: 10,
                bank_id: 1,
            },
            t,
        );
        assert_eq!(out, vec![ready(10, H1)]);
    }

    #[test]
    fn footer_after_root_resolves() {
        let (mut p, t) = (pairer(), Instant::now());
        assert!(
            p.on_event(
                Event::Rooted {
                    slot: 10,
                    bank_id: 1
                },
                t
            )
            .is_empty()
        );
        assert!(p.on_event(footer(12, 3, H2, Some((10, B))), t).is_empty());
        let out = p.on_event(footer(10, 1, H1, None), t);
        assert_eq!(out, vec![ready(10, H1)]);
    }

    #[test]
    fn duplicate_cert_signed_once() {
        let (mut p, t) = (pairer(), Instant::now());
        p.on_event(footer(10, 1, H1, None), t);
        p.on_event(
            Event::Rooted {
                slot: 10,
                bank_id: 1,
            },
            t,
        );
        let a = p.on_event(footer(12, 3, H2, Some((10, B))), t);
        let b = p.on_event(footer(13, 4, H2, Some((10, B))), t);
        assert_eq!(a, vec![ready(10, H1)]);
        assert!(b.is_empty());
    }

    #[test]
    fn duplicate_block_uses_rooted_bank() {
        let (mut p, t) = (pairer(), Instant::now());
        p.on_event(footer(10, 1, H1, None), t);
        p.on_event(footer(10, 2, H2, None), t);
        p.on_event(
            Event::Rooted {
                slot: 10,
                bank_id: 2,
            },
            t,
        );
        let out = p.on_event(footer(12, 3, H1, Some((10, B))), t);
        assert_eq!(out, vec![ready(10, H2)]);
    }

    #[test]
    fn no_root_times_out() {
        let (mut p, t) = (pairer(), Instant::now());
        p.on_event(footer(12, 3, H2, Some((10, B))), t);
        let out = p.on_tick(t + Duration::from_secs(31));
        assert_eq!(
            out,
            vec![Outcome::Skipped {
                slot: 10,
                block_id: B,
                reason: SkipReason::NoRootInTime
            }]
        );
        p.on_event(footer(10, 1, H1, None), t + Duration::from_secs(32));
        let later = p.on_event(
            Event::Rooted {
                slot: 10,
                bank_id: 1,
            },
            t + Duration::from_secs(32),
        );
        assert!(later.is_empty());
    }

    #[test]
    fn rooted_without_footer_times_out() {
        let (mut p, t) = (pairer(), Instant::now());
        p.on_event(
            Event::Rooted {
                slot: 10,
                bank_id: 1,
            },
            t,
        );
        assert!(p.on_event(footer(12, 3, H2, Some((10, B))), t).is_empty());
        let out = p.on_tick(t + Duration::from_secs(31));
        assert_eq!(
            out,
            vec![Outcome::Skipped {
                slot: 10,
                block_id: B,
                reason: SkipReason::RootedBankHasNoFooter
            }]
        );
    }

    #[test]
    fn eviction_bounds_memory() {
        let mut p = Pairer::new(PairingConfig {
            max_tracked_slots: 100,
            ..PairingConfig::default()
        });
        let t = Instant::now();
        for i in 0..10_000u64 {
            p.on_event(footer(i, i, H1, Some((i.saturating_sub(2), B))), t);
            assert!(p.tracked_slots() <= 100);
        }
        assert!(p.footers.len() <= 100);
        assert!(p.rooted.len() <= 100);
        assert!(p.pending.len() <= 100);
    }

    #[test]
    fn evicted_slot_is_never_resigned() {
        let mut p = Pairer::new(PairingConfig {
            max_tracked_slots: 6,
            ..PairingConfig::default()
        });
        let t = Instant::now();
        p.on_event(footer(10, 10, H1, None), t);
        p.on_event(
            Event::Rooted {
                slot: 10,
                bank_id: 10,
            },
            t,
        );
        let out = p.on_event(footer(11, 11, H1, Some((10, B))), t);
        assert_eq!(out, vec![ready(10, H1)]);
        for s in 12..=16 {
            p.on_event(footer(s, s, H1, None), t);
        }
        // Evicts slot 10; a pending cert for an untracked slot then expires,
        // dropping the tracked count below the cap.
        p.on_event(footer(16, 16, H1, Some((20, [0xC; 32]))), t);
        p.on_tick(t + Duration::from_secs(31));
        assert!(p.tracked_slots() < 6);
        let t2 = t + Duration::from_secs(32);
        let mut all = Vec::new();
        all.extend(p.on_event(
            Event::Rooted {
                slot: 10,
                bank_id: 100,
            },
            t2,
        ));
        all.extend(p.on_event(footer(10, 100, H2, None), t2));
        all.extend(p.on_event(footer(17, 17, H1, Some((10, B))), t2));
        assert!(all.is_empty(), "{all:?}");
    }
}
