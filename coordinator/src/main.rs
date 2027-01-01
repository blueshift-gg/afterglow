//! `afterglow-coordinator`: collects validators' Falcon-signed checkpoint
//! attestations, checks them against the registered Falcon keys and the
//! epoch stake set, and keeps candidates for 448 slots; with a payer
//! configured, finalizes them onchain, closes superseded quorums and submits
//! registrations and key actions for validators. In-memory and best effort.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{bail, Context, Result};
use clap::Parser;
use tokio::signal::unix::{signal, SignalKind};

use afterglow_coordinator::chain::{Chain, RpcChain};
use afterglow_coordinator::config::{parse_hash, read_keypair, Config};
use afterglow_coordinator::http::{router, serve_until, App};
use afterglow_coordinator::state::State;
use afterglow_coordinator::tx::Payer;
use afterglow_coordinator::{finalizer, purger};

const DEFAULT_CONFIG: &str = "/etc/afterglow/coordinator.toml";
/// How often the finalizer looks for a candidate (about one slot).
const FINALIZE_EVERY: Duration = Duration::from_millis(400);
/// How often the purger runs.
const PURGE_EVERY: Duration = Duration::from_secs(10);
/// How often cached FalconKeys due soon are refreshed together.
const KEY_REFRESH_EVERY: Duration = Duration::from_secs(60);
/// How long to wait for the RPC between attempts at startup.
const RPC_RETRY: Duration = Duration::from_secs(5);
/// How long requests in flight get after SIGTERM or Ctrl-C (see
/// [`serve_until`]).
const SHUTDOWN_GRACE: Duration = Duration::from_secs(5);

#[derive(Parser)]
#[command(name = "afterglow-coordinator", version, about)]
struct Cli {
    /// coordinator.toml. Default: /etc/afterglow/coordinator.toml, if it
    /// exists. RPC_URL, GENESIS_HASH, PAYER, PRIORITY_FEE and
    /// LOW_BALANCE_LAMPORTS override it; RPC_URL alone is enough.
    #[arg(long)]
    config: Option<PathBuf>,
}

/// A `--config` given must exist; the default is read only if it does.
fn load_config(given: Option<&Path>) -> Result<Config> {
    let path = given.unwrap_or(Path::new(DEFAULT_CONFIG));
    let text = match std::fs::read_to_string(path) {
        Ok(t) => Some(t),
        Err(e) if given.is_none() && e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(e).with_context(|| format!("reading {}", path.display())),
    };
    Config::from_sources(text.as_deref(), |k| std::env::var(k).ok())
        .with_context(|| format!("configuration ({})", path.display()))
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .init();
    let cli = Cli::parse();
    let cfg = load_config(cli.config.as_deref())?;

    let chain = RpcChain::new(cfg.rpc.clone());
    // An RPC that is down or rate limiting is waited for, not a reason to exit.
    let genesis = loop {
        match chain.genesis().await {
            Ok(g) => break g,
            Err(e) => tracing::warn!("waiting for the RPC: {e:#}"),
        }
        tokio::time::sleep(RPC_RETRY).await;
    };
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
    let tip = loop {
        match app.state.tip(&app.chain).await {
            Ok(t) => break t,
            Err(e) => tracing::warn!("waiting for the RPC: {e:#}"),
        }
        tokio::time::sleep(RPC_RETRY).await;
    };
    tracing::info!(slot = tip.slot, latest = ?tip.latest.map(|l| l.slot), "connected");
    tracing::info!(modulo = cfg.cadence.modulo, "checkpoint cadence");

    if let Some(payer) = &app.payer {
        tracing::info!(payer = %payer.pubkey(), priority_fee = payer.priority_fee, "finalizing");
        if let Err(e) = finalizer::ensure_latest(&app.state, &app.chain, payer).await {
            tracing::error!("init_latest: {e:#}");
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
        // Warm the key cache from this epoch's stake set, once, so first
        // posts need no fetch of their own; then refresh keys in batches.
        loop {
            match a.state.warm_epoch_keys(&a.chain, tip.slot).await {
                Ok(n) => {
                    tracing::info!(keys = n, "cached the registered FalconKeys");
                    break;
                }
                Err(e) => tracing::warn!("warming the FalconKey cache: {e:#}"),
            }
            tokio::time::sleep(RPC_RETRY).await;
        }
        loop {
            tokio::time::sleep(KEY_REFRESH_EVERY).await;
            if let Err(e) = a.state.refresh_keys(&a.chain).await {
                tracing::warn!("refreshing FalconKeys: {e:#}");
            }
        }
    });
    let a = app.clone();
    tokio::spawn(async move {
        // Quorums opened before a restart, asked for until the RPC answers.
        let mut recovered = a.payer.is_none();
        loop {
            if let (false, Some(payer)) = (recovered, &a.payer) {
                match purger::recover_opened(&a.state, &a.chain, payer).await {
                    Ok(n) => {
                        tracing::info!(quorums = n, "found quorums opened by the payer");
                        recovered = true;
                    }
                    Err(e) => tracing::warn!("recovering opened quorums: {e:#}"),
                }
            }
            if let Err(e) = purger::tick(&a.state, &a.chain, a.payer.as_ref()).await {
                tracing::warn!("purger: {e:#}");
            }
            tokio::time::sleep(PURGE_EVERY).await;
        }
    });

    let listener = tokio::net::TcpListener::bind(cfg.bind).await?;
    tracing::info!(bind = %cfg.bind, "listening");
    // SIGTERM is what `systemctl stop` sends.
    let mut term = signal(SignalKind::terminate())?;
    let stop = async move {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = term.recv() => {}
        }
    };
    serve_until(listener, router(app), stop, SHUTDOWN_GRACE).await?;
    Ok(())
}
