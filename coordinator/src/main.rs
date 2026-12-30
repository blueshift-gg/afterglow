//! `afterglow-coordinator`: collects validators' Falcon-signed checkpoint
//! attestations, checks them against the registered Falcon keys and the
//! epoch stake set, and keeps candidates for 448 slots; with a payer
//! configured, finalizes them onchain, closes superseded quorums and submits
//! registrations and key actions for validators. In-memory and best effort.

use std::future::IntoFuture;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{bail, Result};
use clap::Parser;
use tokio::signal::unix::{signal, SignalKind};

use afterglow_coordinator::chain::{Chain, RpcChain};
use afterglow_coordinator::config::{parse_hash, read_keypair, Config};
use afterglow_coordinator::http::{router, App};
use afterglow_coordinator::state::State;
use afterglow_coordinator::tx::Payer;
use afterglow_coordinator::{finalizer, purger};

const DEFAULT_CONFIG: &str = "/etc/afterglow/coordinator.toml";
/// How often the finalizer looks for a candidate (about one slot).
const FINALIZE_EVERY: Duration = Duration::from_millis(400);
/// How often the purger runs.
const PURGE_EVERY: Duration = Duration::from_secs(10);
/// How long requests in flight get after SIGTERM or Ctrl-C. `/v1/stream`
/// responses never end on their own, so without a bound one subscriber
/// would keep the process alive.
const SHUTDOWN_GRACE: Duration = Duration::from_secs(5);

#[derive(Parser)]
#[command(name = "afterglow-coordinator", version, about)]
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
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let server = axum::serve(
        listener,
        router(app).into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(async {
        let _ = stopped.await;
    })
    .into_future();
    tokio::pin!(server);
    // SIGTERM is what `systemctl stop` sends.
    let mut term = signal(SignalKind::terminate())?;
    tokio::select! {
        r = &mut server => return Ok(r?),
        _ = tokio::signal::ctrl_c() => {}
        _ = term.recv() => {}
    }
    let _ = stop.send(());
    match tokio::time::timeout(SHUTDOWN_GRACE, server).await {
        Ok(r) => r?,
        Err(_) => tracing::info!("stopping with connections still open (/v1/stream)"),
    }
    Ok(())
}
