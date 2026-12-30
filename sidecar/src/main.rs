//! `afterglow-sidecar`: signs each 64-slot window's finalized checkpoint with
//! the validator's Falcon-512 key and posts it to the Afterglow coordinator. Also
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

use crate::config::{parse_hash, Client, Config};
use crate::poster::Poster;
use crate::run::{run_loop, serve_http, Metrics};
use crate::signer::{FalconKeypair, HighWater, Signer};
use crate::source::{agave::Agave, firedancer::Firedancer};

const DEFAULT_CONFIG: &str = "/etc/afterglow/sidecar.toml";
/// How often `run` looks at its own FalconKey.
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
    /// Print the vote's onchain Falcon key state against the configured key.
    Status {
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
        /// Coordinator to submit to (required unless --out is given).
        #[arg(long, alias = "server", required_unless_present = "out")]
        coordinator: Option<String>,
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
        /// Coordinator to submit to (required unless --out is given).
        #[arg(long, alias = "server", required_unless_present = "out")]
        coordinator: Option<String>,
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
        #[arg(long, alias = "server")]
        coordinator: String,
    },
}

#[derive(Args)]
struct KeyCmd {
    /// Current (registered) Falcon secret key file.
    #[arg(long, alias = "key")]
    falcon: PathBuf,
    #[arg(long)]
    vote: Pubkey,
    #[arg(long, alias = "server")]
    coordinator: String,
    /// JSON-RPC URL, to read the FalconKey counter.
    #[arg(long)]
    rpc: String,
}

impl From<KeyCmd> for commands::KeyArgs {
    fn from(k: KeyCmd) -> Self {
        commands::KeyArgs {
            falcon: k.falcon,
            vote: k.vote,
            coordinator: k.coordinator,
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
        Cmd::Status { config } => {
            print!("{}", commands::status(&Config::load(&config)?).await?);
            Ok(())
        }
        Cmd::Keygen { out } => commands::keygen(&out),
        Cmd::Register {
            voter,
            vote,
            falcon,
            coordinator,
            out,
        } => {
            commands::register(&commands::RegisterArgs {
                voter,
                vote,
                falcon,
                coordinator,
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
            coordinator,
            rpc,
            counter,
            out,
        } => {
            commands::request_reregister(&commands::ReregisterArgs {
                voter,
                vote,
                new_falcon,
                coordinator,
                rpc,
                counter,
                out,
            })
            .await
        }
        Cmd::FinishReregister {
            vote,
            new_falcon,
            coordinator,
        } => commands::finish_reregister(&vote, &new_falcon, &coordinator).await,
    }
}

async fn run(cfg: Config) -> Result<()> {
    let vote = cfg.vote_pubkey()?;
    let falcon = FalconKeypair::load(&cfg.falcon_key)?;
    let genesis = parse_hash(&cfg.genesis_hash)?;
    if let Some(rpc) = &cfg.rpc {
        anyhow::ensure!(
            commands::fetch_genesis_hash(rpc)
                .await
                .context("fetching genesis hash")?
                == genesis,
            "`rpc` is on another cluster than `genesis_hash`"
        );
    }
    let registered = falcon.prepared()?;
    let mut mark = HighWater::load(&cfg.falcon_key, &vote)?;
    let signer = Signer {
        falcon_sk: falcon.secret,
        vote,
        genesis,
    };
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
            "no `rpc`: the FalconKey alarm (pending re-registration, key mismatch) is off"
        );
    }
    let (tip_tx, tip_rx) = watch::channel(0u64);
    let lock_command = format!(
        "afterglow-sidecar disable-bls-recovery --key {} --vote {vote} --coordinator {} --rpc <RPC URL>",
        cfg.falcon_key.display(),
        cfg.coordinator
    );
    // Beside the slot record (`<vote>.slot`), so a restart can still re-post
    // what it signed before.
    let store = cfg.falcon_key.with_file_name(format!("{vote}.posts.json"));
    let mut poster = Poster::new(&cfg.coordinator, tip_rx, metrics.clone())
        .with_lock_command(lock_command)
        .with_store(store);
    // What was still retrying when the last run ended goes out again now,
    // whether or not the coordinator restarted.
    poster.redeliver_kept();
    tracing::info!(%vote, coordinator = %cfg.coordinator, "afterglow-sidecar running");

    // SIGTERM is what `systemctl stop` sends.
    let mut term = signal(SignalKind::terminate()).context("SIGTERM handler")?;
    let result = tokio::select! {
        r = async {
            match cfg.client {
                Client::Agave => {
                    let rpc = cfg.rpc.clone().context("`rpc` is required")?;
                    run_loop(&mut Agave { rpc }, &signer, &mut mark, &mut poster, &tip_tx, &metrics).await
                }
                Client::Firedancer => {
                    let tap = cfg.fd_tap_path.clone().context("`fd_tap_path` is required")?;
                    let fd = cfg.fd_config_path.clone().context("`fd_config_path` is required")?;
                    // The tap's output is signed: refuse a binary others could replace.
                    let tap = source::firedancer::trusted_tap(&tap)?;
                    let mut source = Firedancer::process(tap, fd, metrics.clone());
                    run_loop(&mut source, &signer, &mut mark, &mut poster, &tip_tx, &metrics).await
                }
            }
        } => r,
        _ = tokio::signal::ctrl_c() => Ok(()),
        _ = term.recv() => Ok(()),
    };
    tracing::info!("shutting down");
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn register_coordinator_is_optional_with_out() {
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
        assert!(with(&["--coordinator", "http://s"]).is_ok());
        assert!(with(&["--server", "http://s"]).is_ok(), "deprecated alias");
        assert!(with(&[]).is_err());
    }

    #[test]
    fn status_and_key_alias_parse() {
        let c = Cli::try_parse_from(["afterglow-sidecar", "status", "--config", "s.toml"]).unwrap();
        assert!(matches!(c.cmd, Some(Cmd::Status { .. })));
        // The lock hint's `--key` names the Falcon key file.
        let c = Cli::try_parse_from([
            "afterglow-sidecar",
            "disable-bls-recovery",
            "--key",
            "f.key",
            "--vote",
            "Vote111111111111111111111111111111111111111",
            "--coordinator",
            "http://c",
            "--rpc",
            "http://r",
        ])
        .unwrap();
        match c.cmd {
            Some(Cmd::DisableBlsRecovery { key }) => assert_eq!(key.falcon, PathBuf::from("f.key")),
            _ => panic!("parsed another command"),
        }
    }
}
