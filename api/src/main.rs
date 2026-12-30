//! `afterglow-api`: the read-only API of one Afterglow network. Configured
//! by environment variables (see `afterglow_api::config`).

use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use tokio::signal::unix::{signal, SignalKind};

use afterglow_api::chain::RpcChain;
use afterglow_api::config::{Config, Database};
use afterglow_api::http::{router, App};
use afterglow_api::indexer::{self, Health, Indexer};
use afterglow_api::pg::PgStore;
use afterglow_api::store::{MemStore, Store};
use afterglow_api::stream::Hub;

/// How long requests in flight get after SIGTERM or Ctrl-C. `/v1/stream`
/// responses never finish on their own.
const SHUTDOWN_GRACE: Duration = Duration::from_secs(5);

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .init();
    let cfg = Config::from_env()?;
    let store: Arc<dyn Store> = match &cfg.database {
        Database::Postgres(url) => Arc::new(PgStore::connect(url).await?),
        Database::Memory => {
            tracing::warn!("DATABASE_URL=memory: the index is lost on restart");
            Arc::new(MemStore::new())
        }
    };
    let health = Arc::new(Health::default());
    let keys: afterglow_api::indexer::SharedKeys = Arc::default();
    let hub = Arc::new(Hub::new());

    let chain = Arc::new(RpcChain::new(cfg.rpc_url.clone(), cfg.ws_url.clone()));
    // Serve at once; the indexer starts when RPC answers (/health stays red).
    tokio::spawn({
        let (store, health, keys) = (store.clone(), health.clone(), Arc::clone(&keys));
        let from = cfg.index_from_slot;
        async move {
            let ix = loop {
                match Indexer::new(
                    chain.clone(),
                    store.clone(),
                    from,
                    health.clone(),
                    keys.clone(),
                )
                .await
                {
                    Ok(ix) => break ix,
                    Err(e) => {
                        tracing::warn!(error = %format!("{e:#}"), "indexer start failed; retrying");
                        tokio::time::sleep(Duration::from_secs(5)).await;
                    }
                }
            };
            indexer::run(ix).await
        }
    });

    tokio::spawn(afterglow_api::stream::relay(
        cfg.coordinator_url.clone(),
        hub.clone(),
        health.clone(),
    ));

    let app = Arc::new(App::new(store, keys, health, hub));
    let listener = tokio::net::TcpListener::bind(("0.0.0.0", cfg.port)).await?;
    tracing::info!(port = cfg.port, from_slot = cfg.index_from_slot, "serving");
    let shutdown = async {
        let mut term = signal(SignalKind::terminate()).expect("SIGTERM handler");
        tokio::select! {
            _ = term.recv() => {}
            _ = tokio::signal::ctrl_c() => {}
        }
    };
    afterglow_api::http::serve_until(
        listener,
        router(app, &cfg.cors_origins, &cfg.base_path),
        shutdown,
        SHUTDOWN_GRACE,
    )
    .await?;
    Ok(())
}
