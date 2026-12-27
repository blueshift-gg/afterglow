//! `afterglow-sidecar`: signs each 64-slot window's finalized checkpoint with
//! the validator's Falcon-512 key and posts it to the Afterglow server. Also
//! the one-shot key commands (keygen, register, rotate, BLS recovery,
//! re-registration).

mod commands;
mod config;
mod poster;
mod run;
mod signer;
mod source;
#[cfg(test)]
mod testutil;

use std::path::PathBuf;
use std::sync::Arc;

use anyhow::{Context, Result};
use clap::{Args, Parser, Subcommand};
use solana_pubkey::Pubkey;
use tokio::signal::unix::{signal, SignalKind};
use tokio::sync::watch;

use crate::config::{parse_hash, Config, SourceSpec};
use crate::poster::Poster;
use crate::run::{run_loop, serve_http, Metrics};
use crate::signer::{FalconKeypair, HighWater, Signer};
use crate::source::{RpcSource, SocketSource};

const DEFAULT_CONFIG: &str = "/etc/afterglow/sidecar.toml";
/// How often `run` looks at its own FalconKey (when `rpc` is set).
const KEY_CHECK_EVERY: std::time::Duration = std::time::Duration::from_secs(60);

#[derive(Parser)]
#[command(name = "afterglow-sidecar", version, about)]
struct Cli {
    #[command(subcommand)]
    cmd: Option<Cmd>,
}

#[derive(Subcommand)]
enum Cmd {
    /// Sign and post checkpoints (default).
    Run {
        #[arg(long, default_value = DEFAULT_CONFIG)]
        config: PathBuf,
    },
    /// Generate a Falcon-512 keypair: secret at <out>, public at <out>.pub.
    Keygen {
        #[arg(long)]
        out: PathBuf,
    },
    /// Register the Falcon key, authorized by the voter's Alpenglow BLS key.
    Register {
        /// Authorized-voter keypair file (JSON).
        #[arg(long)]
        voter: PathBuf,
        #[arg(long)]
        vote: Pubkey,
        #[arg(long)]
        falcon: PathBuf,
        /// Server to submit to (required unless --out is given).
        #[arg(long, required_unless_present = "out")]
        server: Option<String>,
        /// Write the signed registration here instead of posting it.
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Replace the registered Falcon key, signed by the current one.
    Rotate {
        #[command(flatten)]
        key: KeyCmd,
        /// The new key file; only its `.pub` is read.
        #[arg(long)]
        new_falcon: PathBuf,
    },
    /// Allow BLS-authorized (delayed) re-registration.
    EnableBlsRecovery {
        #[command(flatten)]
        key: KeyCmd,
    },
    /// Forbid BLS-authorized re-registration (clears any pending request).
    DisableBlsRecovery {
        #[command(flatten)]
        key: KeyCmd,
    },
    /// Refuse a pending re-registration, signed by the current Falcon key.
    CancelReregister {
        #[command(flatten)]
        key: KeyCmd,
    },
    /// Lost Falcon key: ask, with the voter's BLS key, to install a new one
    /// two epochs from now.
    RequestReregister {
        /// Authorized-voter keypair file (JSON).
        #[arg(long)]
        voter: PathBuf,
        #[arg(long)]
        vote: Pubkey,
        /// The new key file; only its `.pub` is read.
        #[arg(long)]
        new_falcon: PathBuf,
        /// Server to submit to (required unless --out is given).
        #[arg(long, required_unless_present = "out")]
        server: Option<String>,
        /// JSON-RPC URL, to read the FalconKey counter (or give --counter).
        #[arg(long, required_unless_present = "counter")]
        rpc: Option<String>,
        /// The FalconKey's current counter, for a host with no network.
        #[arg(long)]
        counter: Option<u64>,
        /// Write the signed request here instead of posting it.
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Install the requested key once the two epochs have passed.
    FinishReregister {
        #[arg(long)]
        vote: Pubkey,
        /// The new key file; only its `.pub` is read.
        #[arg(long)]
        new_falcon: PathBuf,
        #[arg(long)]
        server: String,
    },
}

#[derive(Args)]
struct KeyCmd {
    /// Current (registered) Falcon secret key file.
    #[arg(long)]
    falcon: PathBuf,
    #[arg(long)]
    vote: Pubkey,
    #[arg(long)]
    server: String,
    /// JSON-RPC URL, to read the FalconKey counter.
    #[arg(long)]
    rpc: String,
}

impl From<KeyCmd> for commands::KeyArgs {
    fn from(k: KeyCmd) -> Self {
        commands::KeyArgs {
            falcon: k.falcon,
            vote: k.vote,
            server: k.server,
            rpc: k.rpc,
        }
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .init();
    let cmd = Cli::parse().cmd.unwrap_or(Cmd::Run {
        config: DEFAULT_CONFIG.into(),
    });
    match cmd {
        Cmd::Run { config } => run(Config::load(&config)?).await,
        Cmd::Keygen { out } => commands::keygen(&out),
        Cmd::Register {
            voter,
            vote,
            falcon,
            server,
            out,
        } => {
            commands::register(&commands::RegisterArgs {
                voter,
                vote,
                falcon,
                server,
                out,
            })
            .await
        }
        Cmd::Rotate { key, new_falcon } => commands::rotate(&key.into(), &new_falcon).await,
        Cmd::EnableBlsRecovery { key } => commands::set_bls_recovery(&key.into(), true).await,
        Cmd::DisableBlsRecovery { key } => commands::set_bls_recovery(&key.into(), false).await,
        Cmd::CancelReregister { key } => commands::cancel_reregister(&key.into()).await,
        Cmd::RequestReregister {
            voter,
            vote,
            new_falcon,
            server,
            rpc,
            counter,
            out,
        } => {
            commands::request_reregister(&commands::ReregisterArgs {
                voter,
                vote,
                new_falcon,
                server,
                rpc,
                counter,
                out,
            })
            .await
        }
        Cmd::FinishReregister {
            vote,
            new_falcon,
            server,
        } => commands::finish_reregister(&vote, &new_falcon, &server).await,
    }
}

/// `source` for logs: RPC URLs reduced to scheme and host.
fn redacted_source(source: &str) -> String {
    match source.split_once(':') {
        Some(("rpc", url)) => format!("rpc:{}", commands::redact_url(url)),
        _ => source.to_string(),
    }
}

async fn run(cfg: Config) -> Result<()> {
    let vote = cfg.vote_pubkey()?;
    let falcon = FalconKeypair::load(&cfg.falcon_key)?;
    let genesis = match (&cfg.genesis_hash, &cfg.rpc) {
        (Some(g), _) => parse_hash(g)?,
        (None, Some(rpc)) => commands::fetch_genesis_hash(rpc)
            .await
            .context("fetching genesis hash")?,
        (None, None) => unreachable!("checked by Config::load"),
    };
    // Fail on an unusable source before starting anything else.
    let spec = cfg.source_spec()?;
    let rpc_source = match &spec {
        SourceSpec::Rpc(url) => Some(RpcSource::connect(url)?),
        SourceSpec::Socket(_) => None,
    };
    let registered = falcon.prepared()?;
    let signer = Signer {
        falcon_sk: falcon.secret,
        vote,
        genesis,
    };
    let mut mark = HighWater::load(&cfg.falcon_key, &vote)?;
    let metrics = Arc::new(Metrics::default());
    serve_http(cfg.metrics_bind, metrics.clone()).await?;
    if let Some(rpc) = cfg.rpc.clone() {
        let metrics = metrics.clone();
        tokio::spawn(async move {
            loop {
                // A stalled connection must not end the checks for good.
                if tokio::time::timeout(
                    KEY_CHECK_EVERY,
                    run::check_key(&rpc, &vote, &registered, &metrics),
                )
                .await
                .is_err()
                {
                    tracing::warn!("checking the FalconKey: timed out");
                }
                tokio::time::sleep(KEY_CHECK_EVERY).await;
            }
        });
    } else {
        tracing::warn!(
            "no `rpc` configured: a pending re-registration of the Falcon key will not be noticed"
        );
    }
    let (tip_tx, tip_rx) = watch::channel(0u64);
    let mut poster = Poster::new(&cfg.server, tip_rx, metrics.clone());
    tracing::info!(%vote, server = %cfg.server, source = %redacted_source(&cfg.source), "afterglow-sidecar running");

    // SIGTERM is what `systemctl stop` sends.
    let mut term = signal(SignalKind::terminate()).context("SIGTERM handler")?;
    let stop = async {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = term.recv() => {}
        }
    };
    let result = match (spec, rpc_source) {
        (_, Some(src)) => tokio::select! {
            r = run_loop(src, &signer, &mut mark, &mut poster, &tip_tx, &metrics) => r,
            _ = stop => Ok(()),
        },
        (SourceSpec::Socket(path), None) => {
            let src = SocketSource::bind(&path)?;
            tracing::info!(path = %path.display(), "waiting for afterglow-plugin");
            tokio::select! {
                r = run_loop(src, &signer, &mut mark, &mut poster, &tip_tx, &metrics) => r,
                _ = stop => Ok(()),
            }
        }
        (SourceSpec::Rpc(_), None) => unreachable!("connected above"),
    };
    tracing::info!("shutting down");
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn register_server_is_optional_with_out() {
        let base = [
            "afterglow-sidecar",
            "register",
            "--voter",
            "v.json",
            "--vote",
            "Vote111111111111111111111111111111111111111",
            "--falcon",
            "f.key",
        ];
        let with = |extra: &[&str]| Cli::try_parse_from(base.iter().chain(extra.iter()));
        assert!(with(&["--out", "r.json"]).is_ok());
        assert!(with(&["--server", "http://s"]).is_ok());
        assert!(with(&[]).is_err());
    }
}
