//! A short, small run against an in-process aggregator: registration, the
//! slot driver, real plugin senders and the measurement all work end to end.

use std::sync::Arc;
use std::time::Duration;

use afterglow_aggregator::config::{Config, ObjectStoreConfig};
use afterglow_aggregator::serve_with_pool;
use afterglow_loadgen::ids::{World, first_slot};
use afterglow_loadgen::mockrpc::{self, Chain};
use afterglow_loadgen::run::{RunConfig, run};
use object_store::{ObjectStore, memory::InMemory};
use sqlx::PgPool;
use tokio_util::sync::CancellationToken;

fn aggregator_config(genesis: [u8; 32], rpc_url: String) -> Config {
    Config {
        listen_addr: "127.0.0.1:0".into(),
        database_url: String::new(),
        genesis_hash: genesis,
        rpc_url,
        threshold_bps: 6000,
        conflict_threshold_bps: 2000,
        hot_window_secs: 604_800,
        workers: 2,
        claim_batch: 512,
        max_batch_items: 256,
        rate_limit_per_sec: 50,
        rate_limit_burst: 20_000,
        min_rotation_interval_secs: 600,
        max_clock_skew_secs: 300,
        stake_poll_secs: 30,
        prune_interval_secs: 300,
        db_max_connections: 8,
        verify_wait_ms: 1000,
        upload_interval_ms: 200,
        object_store: ObjectStoreConfig::Local {
            path: "/unused".into(),
        },
    }
}

#[sqlx::test(migrator = "afterglow_aggregator::db::MIGRATOR")]
async fn small_run_finalizes_slots(db: PgPool) {
    let epoch = 100;
    let world = Arc::new(World::new(5, 20));
    let chain = Arc::new(Chain::new(&world, first_slot(epoch)));
    let rpc = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let rpc_url = format!("http://{}", rpc.local_addr().unwrap());
    mockrpc::serve(rpc, chain.clone());

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());

    // The loadgen waits for /healthz, so it may start first, as in the CLI flow.
    let cfg = RunConfig {
        slot_ms: 200,
        duration: Duration::from_secs(5),
        participation: 0.97,
        epoch,
        report_every: Duration::from_secs(2),
        sample_every: 2,
        max_sign_delay_ms: 100,
        sign_threads: 2,
        wait_aggregator: Duration::from_secs(30),
        registry_timeout: Duration::from_secs(30),
        drain_timeout: Duration::from_secs(10),
        finalize_timeout: Duration::from_secs(15),
        ..RunConfig::new(base.clone())
    };
    let load = tokio::spawn(run(cfg, world.clone(), chain));

    let store: Arc<dyn ObjectStore> = Arc::new(InMemory::new());
    let shutdown = CancellationToken::new();
    let server = serve_with_pool(
        aggregator_config(world.genesis, rpc_url),
        db,
        listener,
        store,
        shutdown.clone(),
    )
    .await
    .unwrap();

    let s = load.await.unwrap().unwrap();
    shutdown.cancel();
    server.await.unwrap().unwrap();

    assert!(s.passed, "{s:#?}");
    // ~25 slots in 5 s at 200 ms.
    assert!((20..=27).contains(&s.slots_produced), "{s:#?}");
    assert!(s.slots_expected > 0, "{s:#?}");
    assert_eq!(s.pct_expected_finalized, 100.0, "{s:#?}");
    assert!(s.slots_finalized >= s.slots_expected, "{s:#?}");
    assert!(s.signatures_submitted > 0);
    assert_eq!(s.signatures_sent, s.signatures_submitted);
    assert_eq!(s.accepted, Some(s.signatures_submitted as f64), "{s:#?}");
    assert!(s.rejected.is_empty(), "{s:#?}");
    assert!(s.latency.n > 0, "{s:#?}");
    assert!(s.latency.max_ms < 10_000.0, "{s:#?}");
    assert_eq!(s.dropped_overflow + s.dropped_rejected + s.undelivered, 0);
    assert!(s.signer_busy_secs > 0.0);
}
