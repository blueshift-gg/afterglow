//! Deterministic simulated cluster: identities, ML-DSA seeds, stakes, the
//! genesis hash, per-slot messages and per-(validator, slot) participation.
//! Everything is a pure function of `--seed`, so re-runs against the same
//! database see the same keys.

use sha2::{Digest, Sha256};
use solana_keypair::Keypair;
use solana_signer::Signer;

pub const LAMPORTS_PER_SOL: u64 = 1_000_000_000;
pub const SLOTS_PER_EPOCH: u64 = 432_000;
/// Offset of the first produced slot within `--epoch`.
pub const START_OFFSET: u64 = 1_000;

/// SHA-256(domain ‖ parts...), each part as given (integers little-endian).
fn h(domain: &str, parts: &[u64]) -> [u8; 32] {
    let mut d = Sha256::new();
    d.update(domain.as_bytes());
    for p in parts {
        d.update(p.to_le_bytes());
    }
    d.finalize().into()
}

fn u64_at(b: &[u8; 32], at: usize) -> u64 {
    u64::from_le_bytes(b[at..at + 8].try_into().expect("8 bytes"))
}

/// A uniform draw in [0, 1) from 64 bits.
fn unit(x: u64) -> f64 {
    (x >> 11) as f64 / (1u64 << 53) as f64
}

pub fn genesis_hash(seed: u64) -> [u8; 32] {
    h("afterglow-loadgen-genesis", &[seed])
}

pub fn identity_secret(seed: u64, i: u32) -> [u8; 32] {
    h("afterglow-loadgen-ed25519", &[seed, u64::from(i)])
}

pub fn mldsa_seed(seed: u64, i: u32) -> [u8; 32] {
    h("afterglow-loadgen-mldsa44", &[seed, u64::from(i)])
}

pub fn vote_pubkey(seed: u64, i: u32) -> [u8; 32] {
    h("afterglow-loadgen-vote", &[seed, u64::from(i)])
}

/// Stake in lamports: `1000 SOL · e^(6u)`, u uniform per validator, rounded to
/// whole SOL. Between 1,000 and ~403,000 SOL; the top 20% hold about 70%.
pub fn stake(seed: u64, i: u32) -> u64 {
    let u = unit(u64_at(
        &h("afterglow-loadgen-stake", &[seed, u64::from(i)]),
        0,
    ));
    let sol = (1000.0 * (6.0 * u).exp()).round() as u64;
    sol * LAMPORTS_PER_SOL
}

/// The `(block_id, bank_hash)` every validator signs for `slot`.
pub fn slot_message(seed: u64, slot: u64) -> ([u8; 32], [u8; 32]) {
    (
        h("afterglow-loadgen-block-id", &[seed, slot]),
        h("afterglow-loadgen-bank-hash", &[seed, slot]),
    )
}

/// Whether validator `i` signs `slot`, and after how many milliseconds
/// (uniform in `0..=max_delay_ms`).
pub fn draw(seed: u64, i: u32, slot: u64, participation: f64, max_delay_ms: u64) -> Option<u64> {
    let b = h("afterglow-loadgen-draw", &[seed, u64::from(i), slot]);
    if unit(u64_at(&b, 0)) >= participation {
        return None;
    }
    Some(u64_at(&b, 8) % max_delay_ms.saturating_add(1))
}

pub fn first_slot(epoch: u64) -> u64 {
    epoch * SLOTS_PER_EPOCH + START_OFFSET
}

pub struct Validator {
    pub index: u32,
    pub keypair: Keypair,
    pub identity: [u8; 32],
    pub mldsa_seed: [u8; 32],
    pub stake: u64,
}

/// The simulated cluster.
pub struct World {
    pub seed: u64,
    pub genesis: [u8; 32],
    pub validators: Vec<Validator>,
    pub total_stake: u64,
}

impl World {
    pub fn new(seed: u64, n: u32) -> World {
        let validators: Vec<Validator> = (0..n)
            .map(|i| {
                let keypair = Keypair::new_from_array(identity_secret(seed, i));
                Validator {
                    index: i,
                    identity: keypair.pubkey().to_bytes(),
                    keypair,
                    mldsa_seed: mldsa_seed(seed, i),
                    stake: stake(seed, i),
                }
            })
            .collect();
        let total_stake = validators.iter().map(|v| v.stake).sum();
        World {
            seed,
            genesis: genesis_hash(seed),
            validators,
            total_stake,
        }
    }

    pub fn summary(&self) -> StakeSummary {
        StakeSummary::of(&self.validators.iter().map(|v| v.stake).collect::<Vec<_>>())
    }

    /// Participants of `slot` as (validator index, delay ms).
    pub fn participants(
        &self,
        slot: u64,
        participation: f64,
        max_delay_ms: u64,
    ) -> Vec<(u32, u64)> {
        self.validators
            .iter()
            .filter_map(|v| {
                draw(self.seed, v.index, slot, participation, max_delay_ms).map(|d| (v.index, d))
            })
            .collect()
    }

    /// Whether the participants of a slot hold at least `threshold_bps` of the
    /// total stake (the aggregator's rule: `signed · 10000 ≥ total · bps`).
    pub fn meets_threshold(&self, participants: &[(u32, u64)], threshold_bps: u16) -> bool {
        let signed: u64 = participants
            .iter()
            .map(|(i, _)| self.validators[*i as usize].stake)
            .sum();
        u128::from(signed) * 10_000 >= u128::from(self.total_stake) * u128::from(threshold_bps)
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct StakeSummary {
    pub validators: usize,
    pub total_stake: u64,
    /// Fewest validators holding at least a third of the stake.
    pub nakamoto_33: usize,
    /// Fewest validators holding at least 60% of the stake (the finalization threshold).
    pub nakamoto_60: usize,
    /// Share of stake held by the top 20% of validators.
    pub top20_share: f64,
}

impl StakeSummary {
    pub fn of(stakes: &[u64]) -> StakeSummary {
        let mut s = stakes.to_vec();
        s.sort_unstable_by(|a, b| b.cmp(a));
        let total: u64 = s.iter().sum();
        let fewest = |bps: u128| {
            let mut acc: u128 = 0;
            for (k, v) in s.iter().enumerate() {
                acc += u128::from(*v);
                if acc * 10_000 >= u128::from(total) * bps {
                    return k + 1;
                }
            }
            s.len()
        };
        let top = s.len().div_ceil(5);
        let top_sum: u64 = s.iter().take(top).sum();
        StakeSummary {
            validators: s.len(),
            total_stake: total,
            nakamoto_33: fewest(3_334),
            nakamoto_60: fewest(6_000),
            top20_share: if total == 0 {
                0.0
            } else {
                top_sum as f64 / total as f64
            },
        }
    }
}

impl std::fmt::Display for StakeSummary {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{} validators, total stake {} SOL; {} hold 33.4%, {} hold 60%; top 20% hold {:.1}%",
            self.validators,
            self.total_stake / LAMPORTS_PER_SOL,
            self.nakamoto_33,
            self.nakamoto_60,
            self.top20_share * 100.0
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn same_seed_same_world() {
        let a = World::new(1, 50);
        let b = World::new(1, 50);
        assert_eq!(a.genesis, b.genesis);
        assert_eq!(a.total_stake, b.total_stake);
        for (x, y) in a.validators.iter().zip(&b.validators) {
            assert_eq!(x.identity, y.identity);
            assert_eq!(x.mldsa_seed, y.mldsa_seed);
            assert_eq!(x.stake, y.stake);
            assert_eq!(x.keypair.to_bytes(), y.keypair.to_bytes());
        }
        let c = World::new(2, 50);
        assert_ne!(a.genesis, c.genesis);
        assert_ne!(a.validators[0].identity, c.validators[0].identity);
        assert_ne!(a.validators[0].mldsa_seed, c.validators[0].mldsa_seed);
        // A larger world extends a smaller one.
        let big = World::new(1, 60);
        assert_eq!(big.validators[49].identity, a.validators[49].identity);
    }

    #[test]
    fn derivation_is_pinned() {
        let mut d = Sha256::new();
        d.update(b"afterglow-loadgen-genesis");
        d.update(1u64.to_le_bytes());
        assert_eq!(genesis_hash(1), <[u8; 32]>::from(d.finalize()));
        // The identity is the Ed25519 key of the derived 32-byte secret.
        let kp = Keypair::new_from_array(identity_secret(1, 3));
        assert_eq!(
            World::new(1, 4).validators[3].identity,
            kp.pubkey().to_bytes()
        );
        assert_ne!(identity_secret(1, 3), mldsa_seed(1, 3));
    }

    #[test]
    fn stakes_are_bounded_and_skewed() {
        let w = World::new(1, 1000);
        for v in &w.validators {
            assert!(v.stake >= 1000 * LAMPORTS_PER_SOL, "{}", v.stake);
            assert!(v.stake <= 404_000 * LAMPORTS_PER_SOL, "{}", v.stake);
        }
        let s = w.summary();
        assert_eq!(s.validators, 1000);
        assert_eq!(s.total_stake, w.total_stake);
        assert!(s.top20_share > 0.6, "{s}");
        assert!(s.nakamoto_60 < 250, "{s}");
        assert!(s.nakamoto_33 < s.nakamoto_60, "{s}");
        // Mainnet-sized total, far below i64::MAX.
        assert!(w.total_stake < i64::MAX as u64 / 100);
    }

    #[test]
    fn summary_counts() {
        let s = StakeSummary::of(&[10, 50, 20, 20]);
        assert_eq!(s.total_stake, 100);
        assert_eq!(s.nakamoto_33, 1); // 50
        assert_eq!(s.nakamoto_60, 2); // 50 + 20 = 70
        assert!((s.top20_share - 0.5).abs() < 1e-9); // top ceil(4/5) = 1
        let e = StakeSummary::of(&[]);
        assert_eq!(e.top20_share, 0.0);
    }

    #[test]
    fn participation_is_deterministic_and_calibrated() {
        let w = World::new(7, 1000);
        let slot = first_slot(100);
        let p1 = w.participants(slot, 0.97, 300);
        assert_eq!(p1, w.participants(slot, 0.97, 300));
        assert_ne!(p1, w.participants(slot + 1, 0.97, 300));
        assert!((940..=995).contains(&p1.len()), "{}", p1.len());
        assert!(p1.iter().all(|(_, d)| *d <= 300));
        assert!(p1.iter().any(|(_, d)| *d > 150));
        assert_eq!(w.participants(slot, 1.0, 0).len(), 1000);
        assert!(w.participants(slot, 1.0, 0).iter().all(|(_, d)| *d == 0));
        assert!(w.participants(slot, 0.0, 300).is_empty());
        // A participant at a lower rate also participates at a higher one.
        let low: Vec<u32> = w.participants(slot, 0.5, 0).iter().map(|p| p.0).collect();
        let high: Vec<u32> = w.participants(slot, 0.9, 0).iter().map(|p| p.0).collect();
        assert!(low.iter().all(|i| high.contains(i)));
    }

    #[test]
    fn threshold_matches_aggregator_rule() {
        let w = World::new(1, 10);
        let all = w.participants(0, 1.0, 0);
        assert!(w.meets_threshold(&all, 10_000));
        assert!(!w.meets_threshold(&[], 1));
        // Exactly at the threshold: the stake of the participants equals bps of total.
        let some: Vec<(u32, u64)> = all[..5].to_vec();
        let signed: u64 = some
            .iter()
            .map(|(i, _)| w.validators[*i as usize].stake)
            .sum();
        let bps = (u128::from(signed) * 10_000 / u128::from(w.total_stake)) as u16;
        assert!(w.meets_threshold(&some, bps));
        assert!(!w.meets_threshold(&some, bps + 1));
        assert_ne!(slot_message(1, 5), slot_message(1, 6));
        assert_eq!(slot_message(1, 5), slot_message(1, 5));
        assert_eq!(first_slot(100), 43_201_000);
    }
}
