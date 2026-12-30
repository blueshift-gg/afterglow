//! 50 validators, 2 windows, against an in-process coordinator on a FakeChain:
//! everything is accepted and every window reaches the threshold and
//! advances `Latest`.

use afterglow_loadgen::{run_mock, Params};

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn loadgen_smoke() {
    let report = run_mock(&Params::new(50, 2)).await.unwrap();
    assert_eq!(report.windows.len(), 2);
    // Posts landing after a window finalized are `late`, not rejected.
    assert_eq!(report.accepted + report.late, 100);
    assert_eq!(report.rejected, 0);
    for w in &report.windows {
        assert!(w.time_to_threshold.is_some(), "threshold: {w:?}");
        assert!(w.time_to_latest.is_some(), "latest: {w:?}");
    }
}
