pub mod blobs;
pub mod config;
pub mod db;
pub mod epoch;
pub mod http;
pub mod ingest;
pub mod metrics;
pub mod prune;
pub mod ratelimit;
pub mod read;
pub mod registrations;
pub mod registry;
pub mod rpc;
pub mod slots;
pub mod stakes;
pub mod state;
pub mod worker;

use std::sync::Arc;
use std::time::Duration;

use anyhow::Context;
use object_store::ObjectStore;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use crate::epoch::{ChainView, EpochClock};
use crate::state::{Inner, KeyCache};

/// Connect to Postgres (running migrations) and serve. See [`serve_with_pool`].
pub async fn serve(
    config: config::Config,
    listener: tokio::net::TcpListener,
    store: Arc<dyn ObjectStore>,
    shutdown: CancellationToken,
) -> anyhow::Result<JoinHandle<anyhow::Result<()>>> {
    let db = db::connect(&config.database_url).await?;
    serve_with_pool(config, db, listener, store, shutdown).await
}

/// Startup steps shared by `main` and the tests: check the genesis hash, load the
/// epoch schedule and key cache, take one stake snapshot, then spawn the stake
/// poller, the verification workers, the pruner and the HTTP server.
///
/// The returned handle completes after `shutdown` is cancelled and everything
/// has stopped. `db` must already be migrated.
pub async fn serve_with_pool(
    config: config::Config,
    db: sqlx::PgPool,
    listener: tokio::net::TcpListener,
    store: Arc<dyn ObjectStore>,
    shutdown: CancellationToken,
) -> anyhow::Result<JoinHandle<anyhow::Result<()>>> {
    metrics::handle();
    let rpc = rpc::RpcClient::new(config.rpc_url.clone());
    let remote = rpc
        .get_genesis_hash()
        .await
        .context("fetching genesis hash from rpc")?;
    if remote != config.genesis_hash {
        anyhow::bail!(
            "genesis hash mismatch: config has {}, rpc node reports {}",
            bs58::encode(config.genesis_hash).into_string(),
            bs58::encode(remote).into_string(),
        );
    }
    let schedule = rpc
        .get_epoch_schedule()
        .await
        .context("fetching epoch schedule")?;
    let chain = Arc::new(ChainView::new(EpochClock::new(schedule)));
    let keys = KeyCache::load(&db).await?;
    // One attempt before serving; the poller retries on failure.
    if let Err(e) = stakes::snapshot_current(&db, &rpc, &chain, &config.genesis_hash).await {
        tracing::error!("initial stake snapshot failed: {e:#}");
    }

    let genesis = config.genesis_hash;
    let poll = Duration::from_secs(config.stake_poll_secs);
    let workers = config.workers;
    let rpc_url = config.rpc_url.clone();
    let state = Inner::new(db.clone(), config, chain.clone(), keys, store);

    // A child token lets a failed server stop the loops without cancelling the caller's token.
    let stop = shutdown.child_token();
    let mut loops: Vec<JoinHandle<()>> = vec![
        tokio::spawn(stakes::run_poller(
            db,
            rpc::RpcClient::new(rpc_url),
            chain,
            genesis,
            poll,
            stop.clone(),
        )),
        tokio::spawn(prune::run(state.clone(), stop.clone())),
    ];
    for _ in 0..workers {
        loops.push(tokio::spawn(worker::run(state.clone(), stop.clone())));
    }

    let app = http::router(state);
    let server_stop = stop.clone();
    Ok(tokio::spawn(async move {
        let res = axum::serve(listener, app)
            .with_graceful_shutdown(server_stop.cancelled_owned())
            .await
            .context("http server");
        stop.cancel();
        for l in loops {
            if let Err(e) = l.await {
                tracing::error!("background task failed: {e}");
            }
        }
        res
    }))
}
