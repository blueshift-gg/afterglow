//! Per-identity token bucket.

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

    /// Take `n` tokens for `identity`. A request larger than `burst` is always refused.
    pub fn try_take(&self, identity: &[u8; 32], n: u32, now: Instant) -> bool {
        let need = f64::from(n);
        if need > self.burst {
            return false;
        }
        let mut buckets = self.buckets.lock().unwrap();
        let b = buckets.entry(*identity).or_insert(Bucket {
            tokens: self.burst,
            last: now,
        });
        let elapsed = now.saturating_duration_since(b.last).as_secs_f64();
        b.tokens = (b.tokens + elapsed * self.per_sec).min(self.burst);
        b.last = b.last.max(now);
        if b.tokens >= need {
            b.tokens -= need;
            true
        } else {
            false
        }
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
        assert!(rl.try_take(&id, 20, t0));
        assert!(!rl.try_take(&id, 1, t0));
        // 0.5s refills 5 tokens
        let t1 = t0 + Duration::from_millis(500);
        assert!(rl.try_take(&id, 5, t1));
        assert!(!rl.try_take(&id, 1, t1));
        // long idle caps at burst
        let t2 = t1 + Duration::from_secs(3600);
        assert!(rl.try_take(&id, 20, t2));
        assert!(!rl.try_take(&id, 1, t2));
        // other identities are independent
        assert!(rl.try_take(&[2u8; 32], 20, t2));
    }

    #[test]
    fn oversized_request_refused() {
        let rl = RateLimiter::new(10, 5);
        let id = [1u8; 32];
        let t0 = Instant::now();
        assert!(!rl.try_take(&id, 6, t0));
        assert!(!rl.try_take(&id, 6, t0 + Duration::from_secs(100)));
        // refusal does not consume tokens
        assert!(rl.try_take(&id, 5, t0));
    }
}
