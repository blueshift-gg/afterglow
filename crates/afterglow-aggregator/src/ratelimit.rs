//! Per-identity token bucket.
//!
//! Ingest asks [`RateLimiter::has_tokens`] before doing any work for a batch and
//! [`RateLimiter::charge`]s only for the rows it actually stored, so a batch may
//! drive the bucket negative (down to `-burst`). That debt must be repaid by the
//! refill before the identity is served again.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::Instant;

struct Bucket {
    tokens: f64,
    last: Instant,
}

pub struct RateLimiter {
    per_sec: f64,
    burst: f64,
    buckets: Mutex<HashMap<[u8; 32], Bucket>>,
}

impl RateLimiter {
    pub fn new(per_sec: u32, burst: u32) -> Self {
        Self {
            per_sec: f64::from(per_sec),
            burst: f64::from(burst),
            buckets: Mutex::new(HashMap::new()),
        }
    }

    /// Run `f` on `identity`'s bucket after refilling it up to `now`.
    fn with_bucket<R>(
        &self,
        identity: &[u8; 32],
        now: Instant,
        f: impl FnOnce(&mut f64) -> R,
    ) -> R {
        let mut buckets = self.buckets.lock().unwrap();
        let b = buckets.entry(*identity).or_insert(Bucket {
            tokens: self.burst,
            last: now,
        });
        let elapsed = now.saturating_duration_since(b.last).as_secs_f64();
        b.tokens = (b.tokens + elapsed * self.per_sec).min(self.burst);
        b.last = b.last.max(now);
        f(&mut b.tokens)
    }

    /// Whether `identity` holds at least one token.
    pub fn has_tokens(&self, identity: &[u8; 32], now: Instant) -> bool {
        self.with_bucket(identity, now, |t| *t >= 1.0)
    }

    /// Subtract `n` tokens from `identity`. The balance may go negative but never
    /// below `-burst`.
    pub fn charge(&self, identity: &[u8; 32], n: u64, now: Instant) {
        // u64 -> f64 may round for huge n; the floor makes that irrelevant.
        let floor = -self.burst;
        self.with_bucket(identity, now, |t| *t = (*t - n as f64).max(floor));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn bucket_refills_and_caps() {
        let rl = RateLimiter::new(10, 20);
        let id = [1u8; 32];
        let t0 = Instant::now();
        assert!(rl.has_tokens(&id, t0));
        rl.charge(&id, 20, t0);
        assert!(!rl.has_tokens(&id, t0));
        // 0.5s refills 5 tokens
        let t1 = t0 + Duration::from_millis(500);
        assert!(rl.has_tokens(&id, t1));
        rl.charge(&id, 5, t1);
        assert!(!rl.has_tokens(&id, t1));
        // long idle caps at burst
        let t2 = t1 + Duration::from_secs(3600);
        rl.charge(&id, 20, t2);
        assert!(!rl.has_tokens(&id, t2));
        // other identities are independent
        assert!(rl.has_tokens(&[2u8; 32], t2));
    }

    #[test]
    fn charge_goes_negative_and_saturates_at_minus_burst() {
        let rl = RateLimiter::new(10, 5);
        let id = [1u8; 32];
        let t0 = Instant::now();
        // 5 - 8 = -3: 0.3s refills to 0, still below one token.
        rl.charge(&id, 8, t0);
        assert!(!rl.has_tokens(&id, t0 + Duration::from_millis(300)));
        // 0.5s after t0: -3 + 5 = 2.
        assert!(rl.has_tokens(&id, t0 + Duration::from_millis(500)));

        // A huge charge saturates at -burst (-5): 0.5s of refill reaches 0, 0.7s reaches 2.
        let other = [2u8; 32];
        rl.charge(&other, u64::MAX, t0);
        assert!(!rl.has_tokens(&other, t0 + Duration::from_millis(500)));
        assert!(rl.has_tokens(&other, t0 + Duration::from_millis(700)));
    }

    #[test]
    fn zero_charge_is_free() {
        let rl = RateLimiter::new(1, 1);
        let id = [1u8; 32];
        let t0 = Instant::now();
        for _ in 0..100 {
            rl.charge(&id, 0, t0);
            assert!(rl.has_tokens(&id, t0));
        }
    }
}
