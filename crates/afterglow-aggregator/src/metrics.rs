//! Prometheus metrics. One process-global recorder, installed on first use.

use std::sync::OnceLock;

use metrics_exporter_prometheus::{PrometheusBuilder, PrometheusHandle};

static HANDLE: OnceLock<PrometheusHandle> = OnceLock::new();

/// Install the recorder (once per process) and return its handle.
pub fn handle() -> &'static PrometheusHandle {
    HANDLE.get_or_init(|| {
        let h = PrometheusBuilder::new()
            .install_recorder()
            .expect("no other metrics recorder is installed");
        // Register unlabeled series so they render as 0 before the first event.
        for name in [
            "afterglow_attestations_enqueued_total",
            "afterglow_signatures_valid_total",
            "afterglow_signatures_invalid_total",
            "afterglow_slots_finalized_total",
            "afterglow_slots_conflicting_total",
            "afterglow_registrations_total",
        ] {
            metrics::counter!(name).increment(0);
        }
        metrics::gauge!("afterglow_pending_rows").set(0.0);
        metrics::gauge!("afterglow_bundle_outbox_rows").set(0.0);
        metrics::gauge!("afterglow_bundle_outbox_failing_rows").set(0.0);
        for result in ["created", "already_present", "error", "mismatch"] {
            metrics::counter!("afterglow_bundle_uploads_total", "result" => result).increment(0);
        }
        h
    })
}

/// Render the current metrics in Prometheus text format.
pub fn render() -> String {
    handle().render()
}
