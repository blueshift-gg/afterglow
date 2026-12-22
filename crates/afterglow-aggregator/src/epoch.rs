use std::sync::atomic::{AtomicU64, Ordering};

use solana_epoch_schedule::EpochSchedule;

const UNKNOWN: u64 = u64::MAX;

pub struct EpochClock {
    pub schedule: EpochSchedule,
}

impl EpochClock {
    pub fn new(schedule: EpochSchedule) -> Self {
        Self { schedule }
    }

    pub fn epoch_of(&self, slot: u64) -> u64 {
        self.schedule.get_epoch(slot)
    }
}

pub struct ChainView {
    pub clock: EpochClock,
    /// `u64::MAX` means unknown.
    pub current_epoch: AtomicU64,
}

impl ChainView {
    pub fn new(clock: EpochClock) -> Self {
        Self {
            clock,
            current_epoch: AtomicU64::new(UNKNOWN),
        }
    }

    pub fn current(&self) -> Option<u64> {
        match self.current_epoch.load(Ordering::Acquire) {
            UNKNOWN => None,
            e => Some(e),
        }
    }

    pub fn set_current(&self, epoch: u64) {
        self.current_epoch.store(epoch, Ordering::Release);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn epoch_of_mainnet_and_warmup() {
        let c = EpochClock::new(EpochSchedule::without_warmup());
        assert_eq!(c.epoch_of(431_999), 0);
        assert_eq!(c.epoch_of(432_000), 1);
        let w = EpochClock::new(EpochSchedule::custom(8192, 8192, true));
        assert_eq!(w.epoch_of(31), 0);
        assert_eq!(w.epoch_of(32), 1);
    }

    #[test]
    fn chain_view_unknown_then_set() {
        let v = ChainView::new(EpochClock::new(EpochSchedule::without_warmup()));
        assert_eq!(v.current(), None);
        v.set_current(7);
        assert_eq!(v.current(), Some(7));
    }
}
