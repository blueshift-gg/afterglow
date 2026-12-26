//! Prometheus text metrics (plain atomics; no global recorder).

use std::fmt::Write as _;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

use crate::ingest::Reject;

#[derive(Default)]
pub struct Metrics {
    pub attestations_accepted: AtomicU64,
    /// Rejections, indexed by `Reject as usize`.
    pub rejected: [AtomicU64; Reject::ALL.len()],
    /// Signature checks that failed with the cached key and triggered a
    /// FalconKey refetch.
    pub falcon_key_refetches: AtomicU64,
    /// Gauges, set on render from the state.
    pub candidates: AtomicU64,
}

impl Metrics {
    pub fn reject(&self, r: Reject) {
        self.rejected[r as usize].fetch_add(1, Relaxed);
    }

    pub fn render(&self) -> String {
        let mut s = String::new();
        let _ = writeln!(
            s,
            "# TYPE afterglow_server_attestations_accepted_total counter"
        );
        let _ = writeln!(
            s,
            "afterglow_server_attestations_accepted_total {}",
            self.attestations_accepted.load(Relaxed)
        );
        let _ = writeln!(
            s,
            "# TYPE afterglow_server_attestations_rejected_total counter"
        );
        for r in Reject::ALL {
            let _ = writeln!(
                s,
                "afterglow_server_attestations_rejected_total{{code=\"{}\"}} {}",
                r.code(),
                self.rejected[r as usize].load(Relaxed)
            );
        }
        let _ = writeln!(
            s,
            "# TYPE afterglow_server_falcon_key_refetches_total counter"
        );
        let _ = writeln!(
            s,
            "afterglow_server_falcon_key_refetches_total {}",
            self.falcon_key_refetches.load(Relaxed)
        );
        let _ = writeln!(s, "# TYPE afterglow_server_candidates gauge");
        let _ = writeln!(
            s,
            "afterglow_server_candidates {}",
            self.candidates.load(Relaxed)
        );
        s
    }
}
