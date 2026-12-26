//! Per-key token bucket (ported from the old aggregator, simplified to
//! one-token charges).

use std::collections::HashMap;
use std::hash::Hash;
use std::sync::Mutex;
use std::time::Instant;

struct Bucket {
    tokens: f64,
    last: Instant,
}

/// Above this many buckets, full (idle) ones are dropped on the next charge.
const PRUNE_AT: usize = 100_000;

pub struct RateLimiter<K> {
    per_sec: f64,
    burst: f64,
    buckets: Mutex<HashMap<K, Bucket>>,
}

impl<K: Hash + Eq + Clone> RateLimiter<K> {
    pub fn new(per_sec: u32, burst: u32) -> Self {
        Self {
            per_sec: f64::from(per_sec),
            burst: f64::from(burst.max(1)),
            buckets: Mutex::new(HashMap::new()),
        }
    }

    /// Takes one token from `key`'s bucket (refilled up to `now`); false if
    /// it holds less than one.
    pub fn try_take(&self, key: &K, now: Instant) -> bool {
        let mut buckets = self.buckets.lock().unwrap();
        if buckets.len() >= PRUNE_AT {
            let (per_sec, burst) = (self.per_sec, self.burst);
            buckets.retain(|_, b| {
                b.tokens + now.saturating_duration_since(b.last).as_secs_f64() * per_sec < burst
            });
        }
        let b = buckets.entry(key.clone()).or_insert(Bucket {
            tokens: self.burst,
            last: now,
        });
        let elapsed = now.saturating_duration_since(b.last).as_secs_f64();
        b.tokens = (b.tokens + elapsed * self.per_sec).min(self.burst);
        b.last = b.last.max(now);
        if b.tokens < 1.0 {
            return false;
        }
        b.tokens -= 1.0;
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn bucket_refills_and_caps() {
        let rl = RateLimiter::new(10, 20);
        let id = 1u8;
        let t0 = Instant::now();
        for _ in 0..20 {
            assert!(rl.try_take(&id, t0));
        }
        assert!(!rl.try_take(&id, t0));
        // 0.5 s refills 5 tokens.
        let t1 = t0 + Duration::from_millis(500);
        for _ in 0..5 {
            assert!(rl.try_take(&id, t1));
        }
        assert!(!rl.try_take(&id, t1));
        // A long idle caps at burst.
        let t2 = t1 + Duration::from_secs(3600);
        for _ in 0..20 {
            assert!(rl.try_take(&id, t2));
        }
        assert!(!rl.try_take(&id, t2));
        // Other keys are independent.
        assert!(rl.try_take(&2u8, t2));
    }
}
