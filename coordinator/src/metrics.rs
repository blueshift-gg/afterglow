//! Prometheus text metrics (plain atomics; no global recorder).

use std::fmt::Write as _;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};

use crate::ingest::Reject;

#[derive(Default)]
pub struct Metrics {
    pub attestations_accepted: AtomicU64,
    /// Rejections, indexed by `Reject as usize`.
    pub rejected: [AtomicU64; Reject::ALL.len()],
    /// Votes that signed a second message for a slot they had signed.
    pub equivocations: AtomicU64,
    /// Signature checks that failed with the cached key and triggered a
    /// FalconKey refetch.
    pub falcon_key_refetches: AtomicU64,
    /// Quorums the finalizer made final.
    pub finalized: AtomicU64,
    /// Candidates given up after repeated failed finalization attempts.
    pub finalize_giveups: AtomicU64,
    /// Transactions that landed with an error.
    pub tx_failures: AtomicU64,
    /// Epochs whose stake set was found missing (each counted once).
    pub epochs_without_stake_set: AtomicU64,
    /// Gauges, set on render from the state.
    pub candidates: AtomicU64,
    /// Slots from the last finalized checkpoint to the tip when it finalized.
    pub finalize_latency_slots: AtomicU64,
    /// The payer's balance in lamports, as last read.
    pub payer_balance: AtomicU64,
    /// Whether it was ever read. Until then (always, without a payer) the
    /// gauge is left out: 0 would look like an empty payer.
    pub payer_balance_read: AtomicBool,
}

impl Metrics {
    pub fn reject(&self, r: Reject) {
        self.rejected[r as usize].fetch_add(1, Relaxed);
    }

    pub fn render(&self) -> String {
        let mut s = String::new();
        let _ = writeln!(
            s,
            "# TYPE afterglow_coordinator_attestations_accepted_total counter"
        );
        let _ = writeln!(
            s,
            "afterglow_coordinator_attestations_accepted_total {}",
            self.attestations_accepted.load(Relaxed)
        );
        let _ = writeln!(
            s,
            "# TYPE afterglow_coordinator_attestations_rejected_total counter"
        );
        for r in Reject::ALL {
            let _ = writeln!(
                s,
                "afterglow_coordinator_attestations_rejected_total{{code=\"{}\"}} {}",
                r.code(),
                self.rejected[r as usize].load(Relaxed)
            );
        }
        let _ = writeln!(
            s,
            "# TYPE afterglow_coordinator_falcon_key_refetches_total counter"
        );
        let _ = writeln!(
            s,
            "afterglow_coordinator_falcon_key_refetches_total {}",
            self.falcon_key_refetches.load(Relaxed)
        );
        for (name, kind, v) in [
            ("equivocations_total", "counter", &self.equivocations),
            ("finalized_total", "counter", &self.finalized),
            ("finalize_giveups_total", "counter", &self.finalize_giveups),
            ("tx_failures_total", "counter", &self.tx_failures),
            (
                "epochs_without_stake_set_total",
                "counter",
                &self.epochs_without_stake_set,
            ),
            ("candidates", "gauge", &self.candidates),
            (
                "finalize_latency_slots",
                "gauge",
                &self.finalize_latency_slots,
            ),
            ("payer_balance_lamports", "gauge", &self.payer_balance),
        ] {
            if name == "payer_balance_lamports" && !self.payer_balance_read.load(Relaxed) {
                continue;
            }
            let _ = writeln!(s, "# TYPE afterglow_coordinator_{name} {kind}");
            let _ = writeln!(s, "afterglow_coordinator_{name} {}", v.load(Relaxed));
        }
        s
    }
}
