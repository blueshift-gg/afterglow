//! Latency percentiles and process CPU time.

use serde::Serialize;

#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize)]
pub struct Percentiles {
    pub n: usize,
    pub p50_ms: f64,
    pub p95_ms: f64,
    pub p99_ms: f64,
    pub max_ms: f64,
}

/// Nearest-rank percentile of `sorted` (ascending, non-empty), `q` in (0, 1].
fn rank(sorted: &[f64], q: f64) -> f64 {
    let k = ((q * sorted.len() as f64).ceil() as usize).clamp(1, sorted.len());
    sorted[k - 1]
}

impl Percentiles {
    pub fn of(samples: &[f64]) -> Percentiles {
        if samples.is_empty() {
            return Percentiles::default();
        }
        let mut s = samples.to_vec();
        s.sort_by(f64::total_cmp);
        Percentiles {
            n: s.len(),
            p50_ms: rank(&s, 0.50),
            p95_ms: rank(&s, 0.95),
            p99_ms: rank(&s, 0.99),
            max_ms: s[s.len() - 1],
        }
    }
}

impl std::fmt::Display for Percentiles {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.n == 0 {
            return write!(f, "lat n=0");
        }
        write!(
            f,
            "lat p50={:.0} p95={:.0} p99={:.0} max={:.0}ms n={}",
            self.p50_ms, self.p95_ms, self.p99_ms, self.max_ms, self.n
        )
    }
}

/// User + system CPU seconds of this process.
pub fn process_cpu_secs() -> f64 {
    // SAFETY: getrusage only writes the struct we pass.
    let mut ru: libc::rusage = unsafe { std::mem::zeroed() };
    if unsafe { libc::getrusage(libc::RUSAGE_SELF, &mut ru) } != 0 {
        return 0.0;
    }
    let tv = |t: libc::timeval| t.tv_sec as f64 + t.tv_usec as f64 / 1e6;
    tv(ru.ru_utime) + tv(ru.ru_stime)
}

/// Raise the soft open-file limit to `want` (capped at the hard limit).
/// One socket per simulated validator needs more than macOS's default 256.
pub fn raise_nofile(want: u64) -> u64 {
    // SAFETY: getrlimit/setrlimit only read/write the struct we pass.
    unsafe {
        let mut rl: libc::rlimit = std::mem::zeroed();
        if libc::getrlimit(libc::RLIMIT_NOFILE, &mut rl) != 0 {
            return 0;
        }
        let target = (want as libc::rlim_t).min(rl.rlim_max);
        if rl.rlim_cur < target {
            rl.rlim_cur = target;
            if libc::setrlimit(libc::RLIMIT_NOFILE, &rl) != 0 {
                libc::getrlimit(libc::RLIMIT_NOFILE, &mut rl);
            }
        }
        rl.rlim_cur as u64
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nearest_rank() {
        let v: Vec<f64> = (1..=100).map(f64::from).collect();
        let p = Percentiles::of(&v);
        assert_eq!(
            (p.n, p.p50_ms, p.p95_ms, p.p99_ms, p.max_ms),
            (100, 50.0, 95.0, 99.0, 100.0)
        );
        let p = Percentiles::of(&[30.0, 10.0, 20.0]);
        assert_eq!((p.p50_ms, p.p95_ms, p.max_ms), (20.0, 30.0, 30.0));
        assert_eq!(Percentiles::of(&[]), Percentiles::default());
        assert_eq!(Percentiles::of(&[]).to_string(), "lat n=0");
    }

    #[test]
    fn cpu_time_advances() {
        let a = process_cpu_secs();
        let mut x = 0u64;
        for i in 0..20_000_000u64 {
            x = x.wrapping_mul(31).wrapping_add(i);
        }
        std::hint::black_box(x);
        assert!(process_cpu_secs() > a);
    }
}
