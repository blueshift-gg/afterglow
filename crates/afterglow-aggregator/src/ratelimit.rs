//! Per-identity token bucket.
//!
//! Ingest asks [`RateLimiter::has_tokens`] before doing any work for a batch,
//! then [`RateLimiter::try_charge`]s for the items it is about to verify before
//! verifying them. A batch only needs one token to be admitted, so it may drive
//! the bucket negative (down to `-burst`). That debt must be repaid by the refill
//! before the identity is served again. A charge for work that never ran (the
//! verifier was busy) is given back with [`RateLimiter::refund`].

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

    /// Atomically: if `identity` holds at least one token, subtract `n` and
    /// return true; otherwise charge nothing and return false. The balance may go
    /// negative but never below `-burst`.
    pub fn try_charge(&self, identity: &[u8; 32], n: u64, now: Instant) -> bool {
        // u64 -> f64 may round for huge n; the floor makes that irrelevant.
        let floor = -self.burst;
        self.with_bucket(identity, now, |t| {
            if *t < 1.0 {
                return false;
            }
            *t = (*t - n as f64).max(floor);
            true
        })
    }

    /// Give back `n` tokens charged for work that did not run, capped at `burst`.
    pub fn refund(&self, identity: &[u8; 32], n: u64, now: Instant) {
        let cap = self.burst;
        self.with_bucket(identity, now, |t| *t = (*t + n as f64).min(cap));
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
        assert!(rl.try_charge(&id, 20, t0));
        assert!(!rl.has_tokens(&id, t0));
        // 0.5s refills 5 tokens
        let t1 = t0 + Duration::from_millis(500);
        assert!(rl.has_tokens(&id, t1));
        assert!(rl.try_charge(&id, 5, t1));
        assert!(!rl.has_tokens(&id, t1));
        // long idle caps at burst
        let t2 = t1 + Duration::from_secs(3600);
        assert!(rl.try_charge(&id, 20, t2));
        assert!(!rl.has_tokens(&id, t2));
        // other identities are independent
        assert!(rl.has_tokens(&[2u8; 32], t2));
    }

    #[test]
    fn try_charge_goes_negative_and_saturates_at_minus_burst() {
        let rl = RateLimiter::new(10, 5);
        let id = [1u8; 32];
        let t0 = Instant::now();
        // 5 - 8 = -3: 0.3s refills to 0, still below one token.
        assert!(rl.try_charge(&id, 8, t0));
        assert!(!rl.has_tokens(&id, t0 + Duration::from_millis(300)));
        // 0.5s after t0: -3 + 5 = 2.
        assert!(rl.has_tokens(&id, t0 + Duration::from_millis(500)));

        // A huge charge saturates at -burst (-5): 0.5s of refill reaches 0, 0.7s reaches 2.
        let other = [2u8; 32];
        assert!(rl.try_charge(&other, u64::MAX, t0));
        assert!(!rl.has_tokens(&other, t0 + Duration::from_millis(500)));
        assert!(rl.has_tokens(&other, t0 + Duration::from_millis(700)));
    }

    #[test]
    fn zero_charge_is_free() {
        let rl = RateLimiter::new(1, 1);
        let id = [1u8; 32];
        let t0 = Instant::now();
        for _ in 0..100 {
            assert!(rl.try_charge(&id, 0, t0));
            assert!(rl.has_tokens(&id, t0));
        }
    }

    #[test]
    fn try_charge_needs_one_token_and_may_go_into_debt() {
        let rl = RateLimiter::new(10, 5);
        let id = [1u8; 32];
        let t0 = Instant::now();
        // 5 >= 1: charged 8, down to -3.
        assert!(rl.try_charge(&id, 8, t0));
        assert!(!rl.has_tokens(&id, t0));
        // Below one token: refused and not charged.
        assert!(!rl.try_charge(&id, 1, t0));
        // 0.5s later: -3 + 5 = 2, so a refused try_charge above did not charge.
        assert!(rl.has_tokens(&id, t0 + Duration::from_millis(500)));
    }

    #[test]
    fn refund_restores_and_caps_at_burst() {
        let rl = RateLimiter::new(1, 5);
        let id = [1u8; 32];
        let t0 = Instant::now();
        assert!(rl.try_charge(&id, 5, t0));
        assert!(!rl.has_tokens(&id, t0));
        rl.refund(&id, 5, t0);
        // Back to 5: five single charges succeed, the sixth does not.
        for _ in 0..5 {
            assert!(rl.try_charge(&id, 1, t0));
        }
        assert!(!rl.try_charge(&id, 1, t0));
        // Refunds never exceed burst.
        rl.refund(&id, u64::MAX, t0);
        assert!(rl.try_charge(&id, 5, t0));
        assert!(!rl.has_tokens(&id, t0));
    }
}
