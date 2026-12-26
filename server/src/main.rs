//! `afterglow-server`: collects validators' Falcon-signed checkpoint
//! attestations, checks them against the registered Falcon keys and the
//! epoch stake set, and keeps candidates for 640 slots. In-memory and best
//! effort.

mod chain;
mod config;
mod http;
mod ingest;
mod metrics;
mod ratelimit;
mod state;
#[cfg(test)]
mod tests;

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use anyhow::{bail, Result};
use clap::Parser;

use crate::chain::{Chain, RpcChain};
use crate::config::{parse_hash, Config};
use crate::http::{router, App};
use crate::state::State;

const DEFAULT_CONFIG: &str = "/etc/afterglow/server.toml";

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
    let app = Arc::new(App {
        state: State::new(cfg.state_config()),
        chain,
    });
    let tip = app.state.tip(&app.chain).await?;
    tracing::info!(slot = tip.slot, latest = ?tip.latest.map(|l| l.slot), "connected");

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
