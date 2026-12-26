//! `afterglow-server`: collects validators' Falcon-signed checkpoint
//! attestations, checks them against the registered Falcon keys and the
//! epoch stake set, and keeps candidates for 640 slots; with a payer
//! configured, finalizes them onchain, closes superseded quorums and submits
//! registrations and key actions for validators. In-memory and best effort.

mod chain;
mod config;
#[cfg(test)]
mod fake;
mod finalizer;
mod http;
mod ingest;
mod metrics;
mod purger;
mod ratelimit;
mod state;
mod submit;
#[cfg(test)]
mod tests;
mod tx;
mod verify;

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{bail, Result};
use clap::Parser;

use crate::chain::{Chain, RpcChain};
use crate::config::{parse_hash, read_keypair, Config};
use crate::http::{router, App};
use crate::state::State;
use crate::tx::Payer;

const DEFAULT_CONFIG: &str = "/etc/afterglow/server.toml";
/// How often the finalizer looks for a candidate (about one slot).
const FINALIZE_EVERY: Duration = Duration::from_millis(400);
/// How often the purger runs.
const PURGE_EVERY: Duration = Duration::from_secs(10);

#[derive(Parser)]
#[command(name = "afterglow-server", version, about)]
struct Cli {
    #[arg(long, default_value = DEFAULT_CONFIG)]
    config: PathBuf,
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .init();
    let cli = Cli::parse();
    let cfg = Config::load(&cli.config)?;

    let chain = RpcChain::new(cfg.rpc.clone());
    let genesis = chain.genesis().await?;
    if let Some(g) = &cfg.genesis_hash {
        if parse_hash(g)? != genesis {
            bail!(
                "RPC genesis hash {} differs from the configured {g}",
                bs58::encode(genesis).into_string()
            );
        }
    }
    let payer = match &cfg.payer {
        Some(path) => Some(Payer::new(read_keypair(path)?, cfg.priority_fee)),
        None => {
            tracing::warn!("no payer configured: ingest only (no finalizing, no paid endpoints)");
            None
        }
    };
    let app = Arc::new(App {
        state: State::new(cfg.state_config()),
        chain,
        payer,
    });
    let tip = app.state.tip(&app.chain).await?;
    tracing::info!(slot = tip.slot, latest = ?tip.latest.map(|l| l.slot), "connected");

    if let Some(payer) = &app.payer {
        tracing::info!(payer = %payer.pubkey(), priority_fee = payer.priority_fee, "finalizing");
        if let Err(e) = finalizer::ensure_latest(&app.state, &app.chain, payer).await {
            tracing::error!("init_latest: {e:#}");
        }
        match purger::recover_opened(&app.state, &app.chain, payer).await {
            Ok(n) => tracing::info!(quorums = n, "found quorums opened by the payer"),
            Err(e) => tracing::warn!("recovering opened quorums: {e:#}"),
        }
        let a = app.clone();
        tokio::spawn(async move {
            let payer = a.payer.as_ref().expect("payer");
            loop {
                finalizer::tick(&a.state, &a.chain, payer).await;
                tokio::time::sleep(FINALIZE_EVERY).await;
            }
        });
    }
    let a = app.clone();
    tokio::spawn(async move {
        loop {
            if let Err(e) = purger::tick(&a.state, &a.chain, a.payer.as_ref()).await {
                tracing::warn!("purger: {e:#}");
            }
            tokio::time::sleep(PURGE_EVERY).await;
        }
    });

    let listener = tokio::net::TcpListener::bind(cfg.bind).await?;
    tracing::info!(bind = %cfg.bind, "listening");
    axum::serve(
        listener,
        router(app).into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(async {
        let _ = tokio::signal::ctrl_c().await;
    })
    .await?;
    Ok(())
}
