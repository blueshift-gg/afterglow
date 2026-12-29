//! `afterglow-server`: for each configured network, collects validators'
//! Falcon-signed checkpoint attestations and finalizes them onchain, and
//! publishes each epoch's stake set at the rollover. The networks share the
//! payer and the policy, nothing else.

// `run` nests the SDK's and axum's futures deeper than the default 128.
#![recursion_limit = "256"]

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{atomic::Ordering::Relaxed, Arc};
use std::time::Duration;

use anyhow::{ensure, Context, Result};
use clap::Parser;
use epoch_stakes_sdk::client::EpochStakesClient;
use solana_pubkey::Pubkey;
use tokio::net::TcpListener;
use tokio::signal::unix::{signal, SignalKind};
use tokio::task::JoinSet;
use tokio::time::sleep;
use tracing::Instrument;

use afterglow_server::chain::{Chain, RpcChain};
use afterglow_server::config::{read_keypair, Config, Network};
use afterglow_server::http::{router, App};
use afterglow_server::state::{State, StateConfig};
use afterglow_server::tx::Payer;
use afterglow_server::{epoch, finalizer, purger};

const DEFAULT_CONFIG: &str = "/etc/afterglow/server.toml";
/// How often the finalizer looks for a candidate (about one slot).
const FINALIZE_EVERY: Duration = Duration::from_millis(400);
/// How often the purger runs, and how often startup asks the RPC again.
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
    let keypair = Arc::new(read_keypair(&cfg.payer)?);
    let state_config = cfg.state_config();

    let mut networks = JoinSet::new();
    for (name, net) in cfg.networks {
        let listener = TcpListener::bind(net.bind)
            .await
            .with_context(|| format!("{name}: binding {}", net.bind))?;
        let payer = Payer::new(keypair.clone(), cfg.priority_fee);
        // At error level so that no log filter drops the name.
        let span = tracing::error_span!("network", %name);
        let network = run(net, state_config.clone(), payer, listener);
        networks.spawn(async move { network.await.context(name) }.instrument(span));
    }
    let mut failed = false;
    while let Some(ended) = networks.join_next().await {
        if let Err(e) = ended.unwrap_or_else(|panic| Err(panic.into())) {
            tracing::error!("network stopped: {e:#}");
            failed = true;
        }
    }
    ensure!(!failed, "a network stopped with an error");
    Ok(())
}

/// Serves one network until shutdown, or until its RPC turns out to be
/// another cluster's.
async fn run(
    net: Network,
    state_config: StateConfig,
    payer: Payer,
    listener: TcpListener,
) -> Result<()> {
    let mut stakes = EpochStakesClient::new(net.rpc.clone(), payer.keypair.clone());
    stakes.priority_fee = net.crank_micro_lamports_per_cu;
    stakes.sigmabuffer = net.sigmabuffer.map(Pubkey::new_from_array);
    let app = Arc::new(App {
        state: State::new(state_config),
        chain: RpcChain::new(net.rpc),
        payer,
    });
    tracing::info!(bind = %net.bind, payer = %app.payer.pubkey(), "listening");
    let server = axum::serve(
        listener,
        router(app.clone()).into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown());

    let App {
        state,
        chain,
        payer,
    } = &*app;
    let workers = async {
        // Nothing is signed before the RPC proves to be the right cluster.
        let genesis = loop {
            match chain.genesis().await {
                Ok(genesis) => break genesis,
                Err(e) => tracing::warn!("waiting for the RPC: {e:#}"),
            }
            sleep(PURGE_EVERY).await;
        };
        ensure!(
            genesis == net.genesis_hash,
            "the RPC's genesis hash is {}, not the configured one",
            bs58::encode(genesis).into_string()
        );
        tokio::join!(
            epoch::run(state, chain, &stakes),
            finalize(state, chain, payer),
            purge(state, chain, payer),
        );
        Ok(())
    };
    tokio::select! {
        r = server => Ok(r?),
        r = workers => r,
    }
}

async fn finalize(state: &State, chain: &RpcChain, payer: &Payer) {
    // Only epoch-stakes may be deployed here: `/v1` waits for the program.
    loop {
        match chain.afterglow_deployed().await {
            Ok(true) => break,
            Ok(false) => tracing::debug!("the Afterglow program is not deployed"),
            Err(e) => tracing::warn!("looking for the Afterglow program: {e:#}"),
        }
        sleep(PURGE_EVERY).await;
    }
    state.serving.store(true, Relaxed);
    loop {
        finalizer::tick(state, chain, payer).await;
        sleep(FINALIZE_EVERY).await;
    }
}

async fn purge(state: &State, chain: &RpcChain, payer: &Payer) {
    // Quorums opened before a restart, asked for until the RPC answers.
    let mut recovered = false;
    loop {
        if !recovered {
            match purger::recover_opened(state, chain, payer).await {
                Ok(n) => {
                    tracing::info!(quorums = n, "found quorums opened by the payer");
                    recovered = true;
                }
                Err(e) => tracing::warn!("recovering opened quorums: {e:#}"),
            }
        }
        if let Err(e) = purger::tick(state, chain, payer).await {
            tracing::warn!("purger: {e:#}");
        }
        sleep(PURGE_EVERY).await;
    }
}

/// Every network awaits its own copy: a signal wakes them all.
async fn shutdown() {
    // SIGTERM is what `systemctl stop` sends.
    let mut term = signal(SignalKind::terminate()).expect("SIGTERM handler");
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {}
        _ = term.recv() => {}
    }
}
