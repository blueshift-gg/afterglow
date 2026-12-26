//! Read the stake sets written by the epoch-stakes program
//! (`Stakes3chUwJJn6hX3Ts5oBP9nJCjd6HRRLyFa1mzYH`, devnet and mainnet;
//! <https://github.com/blueshift-gg/epoch-stakes-program>).
//!
//! The program keeps two accounts at fixed PDAs: `current`
//! (`["stake", "current"]`) and `previous` (`["stake", "previous"]`). An
//! update only ever writes a complete, canonical stake set (every staked vote
//! account exactly once, ordered by stake desc then address asc, summing to
//! the cluster total) and rotates `current` into `previous`. If an epoch was
//! skipped, `previous` is zeroed instead (`count == 0`).
//!
//! ```text
//! offset   size  field
//! 0        8     epoch                u64 LE
//! 8        8     total_stake          u64 LE
//! 16       2     count                u16 LE (n)
//! 18       2     supermajority_index  u16 LE (first i with cumulative >  2/3)
//! 20       2     ag_slow_index        u16 LE (first i with cumulative >= 60%)
//! 22       2     ag_fast_index        u16 LE (first i with cumulative >= 80%)
//! 24       8n    stakes               [u64 LE; n], descending
//! 24 + 8n  32n   addresses            [[u8; 32]; n], same order
//! ```
//!
//! The data may be longer than `24 + 40n` (zero padding).
//!
//! This is a dependency-free reader for that layout. The upstream crate
//! (`epoch-stakes-program` with `no-entrypoint`) cannot be used as a
//! dependency: it is a `cdylib` + `lib` `no_std` crate, so Cargo links its
//! `cdylib` without an allocator or panic handler and the build fails on host
//! and SBF alike.

/// `Stakes3chUwJJn6hX3Ts5oBP9nJCjd6HRRLyFa1mzYH`
pub const STAKES_PROGRAM_ID: [u8; 32] = [
    6, 161, 216, 23, 229, 27, 144, 180, 227, 49, 48, 227, 150, 125, 7, 209, 214, 123, 145, 255,
    139, 133, 63, 38, 141, 159, 19, 167, 69, 5, 83, 26,
];
/// `current`: `9rWmn3hLqDRk1o336UPsqCi7hsBys2mAdRcDtMPWDQVa`
/// (PDA `["stake", "current"]`).
pub const STAKES_CURRENT: [u8; 32] = [
    131, 140, 158, 77, 230, 54, 186, 67, 49, 102, 0, 13, 51, 167, 25, 160, 245, 207, 188, 222, 162,
    165, 121, 62, 237, 175, 246, 78, 44, 115, 163, 165,
];
/// `previous`: `526DWBGBhZJDnsXDNJGHsroXbtQ9TN82WCNLZN4efk7Y`
/// (PDA `["stake", "previous"]`).
pub const STAKES_PREVIOUS: [u8; 32] = [
    59, 182, 57, 204, 151, 237, 229, 133, 57, 8, 194, 225, 159, 53, 161, 253, 125, 60, 193, 102,
    189, 234, 138, 70, 102, 116, 233, 133, 202, 164, 168, 231,
];

pub const STAKES_SEED_PREFIX: &[u8] = b"stake";
pub const STAKES_SEED_CURRENT: &[u8] = b"current";
pub const STAKES_SEED_PREVIOUS: &[u8] = b"previous";

pub const SE_EPOCH: usize = 0;
pub const SE_TOTAL_STAKE: usize = 8;
pub const SE_COUNT: usize = 16;
pub const SE_SUPERMAJORITY_INDEX: usize = 18;
pub const SE_AG_SLOW_INDEX: usize = 20;
pub const SE_AG_FAST_INDEX: usize = 22;
pub const STAKES_HEADER_LEN: usize = 24;
/// Bytes per entry: an 8-byte stake and a 32-byte address.
pub const STAKES_ENTRY_LEN: usize = 8 + 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StakesError {
    /// Not the `current` or `previous` account.
    WrongAddress,
    /// Not owned by the epoch-stakes program.
    WrongOwner,
    /// Shorter than the header or than `count` entries.
    BadLength,
}

/// A zero-copy view of a `current` / `previous` stake account.
#[derive(Clone, Copy)]
pub struct StakeSet<'a> {
    data: &'a [u8],
    count: usize,
}

fn u64_at(d: &[u8], off: usize) -> u64 {
    let mut b = [0u8; 8];
    b.copy_from_slice(&d[off..off + 8]);
    u64::from_le_bytes(b)
}

fn u16_at(d: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([d[off], d[off + 1]])
}

impl<'a> StakeSet<'a> {
    /// Parses the account at `address` owned by `owner`: it must be
    /// `current` or `previous` and owned by the epoch-stakes program. An
    /// empty set (`count == 0`) parses; check [`Self::is_empty`] and
    /// [`Self::epoch`] before relying on it.
    pub fn parse(
        address: &[u8; 32],
        owner: &[u8; 32],
        data: &'a [u8],
    ) -> Result<Self, StakesError> {
        if address != &STAKES_CURRENT && address != &STAKES_PREVIOUS {
            return Err(StakesError::WrongAddress);
        }
        if owner != &STAKES_PROGRAM_ID {
            return Err(StakesError::WrongOwner);
        }
        Self::parse_data(data)
    }

    /// Parses the layout only (no address or owner checks), for data
    /// already fetched from `current` / `previous`.
    pub fn parse_data(data: &'a [u8]) -> Result<Self, StakesError> {
        if data.len() < STAKES_HEADER_LEN {
            return Err(StakesError::BadLength);
        }
        let count = u16_at(data, SE_COUNT) as usize;
        if data.len() < STAKES_HEADER_LEN + count * STAKES_ENTRY_LEN {
            return Err(StakesError::BadLength);
        }
        Ok(StakeSet { data, count })
    }

    pub fn epoch(&self) -> u64 {
        u64_at(self.data, SE_EPOCH)
    }

    /// Cluster total stake for [`Self::epoch`]; the sum of all entries.
    pub fn total_stake(&self) -> u64 {
        u64_at(self.data, SE_TOTAL_STAKE)
    }

    /// Number of entries (`count`).
    pub fn len(&self) -> usize {
        self.count
    }

    pub fn is_empty(&self) -> bool {
        self.count == 0
    }

    pub fn supermajority_index(&self) -> u16 {
        u16_at(self.data, SE_SUPERMAJORITY_INDEX)
    }

    pub fn ag_slow_index(&self) -> u16 {
        u16_at(self.data, SE_AG_SLOW_INDEX)
    }

    pub fn ag_fast_index(&self) -> u16 {
        u16_at(self.data, SE_AG_FAST_INDEX)
    }

    /// Stake at `rank`; `None` if `rank >= count`.
    pub fn stake(&self, rank: usize) -> Option<u64> {
        (rank < self.count).then(|| u64_at(self.data, STAKES_HEADER_LEN + rank * 8))
    }

    /// Vote account at `rank`; `None` if `rank >= count`.
    pub fn address(&self, rank: usize) -> Option<&'a [u8; 32]> {
        if rank >= self.count {
            return None;
        }
        let off = STAKES_HEADER_LEN + self.count * 8 + rank * 32;
        Some(self.data[off..off + 32].try_into().unwrap())
    }

    /// `(vote, stake)` at `rank`; `None` if `rank >= count`.
    pub fn entry(&self, rank: usize) -> Option<(&'a [u8; 32], u64)> {
        Some((self.address(rank)?, self.stake(rank)?))
    }

    /// Whether `signed` is at least `bps` basis points of the total stake.
    pub fn meets(&self, signed: u64, bps: u64) -> bool {
        signed as u128 * 10_000 >= self.total_stake() as u128 * bps as u128
    }
}
