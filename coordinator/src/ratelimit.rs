//! Per-key token bucket (ported from the old aggregator, simplified to
//! one-token charges).

use std::collections::HashMap;
use std::hash::Hash;
use std::net::{IpAddr, Ipv6Addr};
use std::sync::Mutex;
use std::time::{Duration, Instant};

struct Bucket {
    tokens: f64,
    last: Instant,
}

/// Idle (refilled) buckets are dropped at most this often.
pub const PRUNE_EVERY: Duration = Duration::from_secs(60);

/// Buckets kept per limiter (a few MB of addresses).
const MAX_BUCKETS: usize = 100_000;

struct Buckets<K> {
    map: HashMap<K, Bucket>,
    last_prune: Option<Instant>,
}

pub struct RateLimiter<K> {
    per_sec: f64,
    burst: f64,
    buckets: Mutex<Buckets<K>>,
}

impl<K: Hash + Eq + Clone> RateLimiter<K> {
    pub fn new(per_sec: u32, burst: u32) -> Self {
        Self {
            per_sec: f64::from(per_sec),
            burst: f64::from(burst.max(1)),
            buckets: Mutex::new(Buckets {
                map: HashMap::new(),
                last_prune: None,
            }),
        }
    }

    /// Takes one token from `key`'s bucket (refilled up to `now`); false if
    /// it holds less than one.
    pub fn try_take(&self, key: &K, now: Instant) -> bool {
        let mut b = self.buckets.lock().unwrap();
        let last_prune = *b.last_prune.get_or_insert(now);
        let idle = now.saturating_duration_since(last_prune);
        // When full, look for room sooner, but not on every call.
        if idle >= PRUNE_EVERY || (b.map.len() >= MAX_BUCKETS && idle >= Duration::from_secs(1)) {
            // A full bucket behaves exactly like a missing one.
            let (per_sec, burst) = (self.per_sec, self.burst);
            b.map.retain(|_, x| {
                x.tokens + now.saturating_duration_since(x.last).as_secs_f64() * per_sec < burst
            });
            b.last_prune = Some(now);
        }
        // Full of buckets that are all in use: a new key has to wait, so
        // a flood of addresses cannot grow the map without bound.
        if b.map.len() >= MAX_BUCKETS && !b.map.contains_key(key) {
            return false;
        }
        let bucket = b.map.entry(key.clone()).or_insert(Bucket {
            tokens: self.burst,
            last: now,
        });
        let elapsed = now.saturating_duration_since(bucket.last).as_secs_f64();
        bucket.tokens = (bucket.tokens + elapsed * self.per_sec).min(self.burst);
        bucket.last = bucket.last.max(now);
        if bucket.tokens < 1.0 {
            return false;
        }
        bucket.tokens -= 1.0;
        true
    }

    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.buckets.lock().unwrap().map.len()
    }

    #[cfg(test)]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// The rate-limit key for a client address: IPv4 as is (also when
/// IPv4-mapped), IPv6 by its /64 (one host usually holds a whole /64).
pub fn ip_key(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(_) => ip,
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(Ipv6Addr::from_bits(
                v6.to_bits() & !0xffff_ffff_ffff_ffffu128,
            )),
        },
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

    /// Refuses to grow without bound under a flood of new keys, and lets
    /// new keys in again once buckets go idle.
    #[test]
    fn full_map_turns_new_keys_away() {
        let rl = RateLimiter::new(1, 2);
        let t0 = Instant::now();
        for k in 0..MAX_BUCKETS as u32 {
            assert!(rl.try_take(&k, t0));
        }
        assert!(!rl.try_take(&u32::MAX, t0));
        assert!(rl.try_take(&0, t0), "a known key is still served");
        assert_eq!(rl.len(), MAX_BUCKETS);
        assert!(rl.try_take(&u32::MAX, t0 + Duration::from_secs(3)));
        assert_eq!(rl.len(), 1);
    }

    #[test]
    fn idle_buckets_are_pruned_over_time() {
        let rl = RateLimiter::new(10, 2);
        let t0 = Instant::now();
        for k in 0..100u32 {
            assert!(rl.try_take(&k, t0));
        }
        assert_eq!(rl.len(), 100);
        // Refilled (idle) buckets are dropped once the prune interval passes.
        assert!(rl.try_take(&1000, t0 + PRUNE_EVERY + Duration::from_secs(1)));
        assert_eq!(rl.len(), 1);
    }

    #[test]
    fn ipv6_is_keyed_by_slash_64() {
        let a: IpAddr = "2001:db8:1:2:aaaa::1".parse().unwrap();
        let b: IpAddr = "2001:db8:1:2:bbbb::9".parse().unwrap();
        let c: IpAddr = "2001:db8:1:3::1".parse().unwrap();
        assert_eq!(ip_key(a), ip_key(b));
        assert_ne!(ip_key(a), ip_key(c));
        let v4: IpAddr = "10.0.0.1".parse().unwrap();
        let mapped: IpAddr = "::ffff:10.0.0.1".parse().unwrap();
        assert_eq!(ip_key(v4), v4);
        assert_eq!(ip_key(mapped), v4);
    }
}
