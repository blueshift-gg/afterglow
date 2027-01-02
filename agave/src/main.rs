//! `afterglow-agave`: the Afterglow sidecar for an Agave validator. Signs
//! each window's finalized checkpoint (on the coordinator's cadence), read
//! from the node's own JSON-RPC, with the validator's Falcon-512 key and
//! posts it to the Afterglow coordinator. Also `check`, `status` and the key commands.

mod config;

use std::path::PathBuf;

use afterglow_sidecar::check;
use afterglow_sidecar::cli::KeyCommand;
use afterglow_sidecar::config::{parse_hash, Client};
use afterglow_sidecar::init::{self, InitArgs};
use afterglow_sidecar::source::agave::Agave;
use anyhow::{Context, Result};
use clap::{CommandFactory, Parser, Subcommand};

#[derive(Parser)]
#[command(name = "afterglow-agave", version = afterglow_sidecar::VERSION, about)]
struct Cli {
    /// Read events and log the checkpoints that would be signed, without
    /// locking files, writing slot records, or posting to the coordinator.
    #[arg(long, global = true)]
    dry_run: bool,
    #[command(subcommand)]
    cmd: Option<Cmd>,
}

#[derive(Subcommand)]
enum Cmd {
    /// Set up a directory to run from: makes the Falcon key, writes the
    /// config, and registers the key if given the voter's keypair. Asks for
    /// what the flags leave out.
    Init(InitArgs),
    /// Sign and post checkpoints (default).
    Run {
        /// [default: agave.toml here, or else /etc/afterglow/agave.toml]
        #[arg(long)]
        config: Option<PathBuf>,
    },
    /// Check everything `run` needs, signing nothing: config, key files,
    /// slot-record directory, lock, RPC and genesis hash, coordinator,
    /// registration. Exits non-zero if any check fails.
    Check {
        /// [default: agave.toml here, or else /etc/afterglow/agave.toml]
        #[arg(long)]
        config: Option<PathBuf>,
    },
    /// Print the vote's onchain Falcon key state against the configured key.
    Status {
        /// [default: agave.toml here, or else /etc/afterglow/agave.toml]
        #[arg(long)]
        config: Option<PathBuf>,
    },
    /// Print the version and the commit it was built from (as --version).
    Version,
    #[command(flatten)]
    Key(KeyCommand),
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .init();
    let cli = Cli::parse();
    let dry_run = cli.dry_run;
    let cmd = cli.cmd.unwrap_or(Cmd::Run { config: None });
    let find = |config: Option<PathBuf>| config.unwrap_or_else(|| Client::Agave.find_config());
    match cmd {
        Cmd::Init(args) => init::run(args, Client::Agave).await,
        Cmd::Run { config } => {
            let config = find(config);
            tracing::info!("config {}", config.display());
            let cfg = config::load(&config)?;
            let rpc = cfg.rpc.clone().context("`rpc` is required")?;
            afterglow_sidecar::run::run(cfg, Client::Agave, dry_run, |_| Ok(Agave { rpc })).await
        }
        Cmd::Check { config } => {
            let config = find(config);
            let cfg = config::load(&config)?;
            println!("ok       config: {}", config.display());
            let rpc = cfg.rpc.clone().context("`rpc` is required")?;
            let genesis = parse_hash(&cfg.genesis_hash)?;
            let report = check::check(
                &cfg,
                Client::Agave.binary(),
                ("rpc", check::agave_source(&rpc, genesis)),
            )
            .await;
            print!("{report}");
            let failed = report.failed();
            anyhow::ensure!(failed.is_empty(), "check failed: {}", failed.join(", "));
            Ok(())
        }
        Cmd::Status { config } => {
            print!(
                "{}",
                afterglow_sidecar::commands::status(&config::load(&find(config))?).await?
            );
            Ok(())
        }
        Cmd::Version => {
            print!("{}", Cli::command().render_version());
            Ok(())
        }
        Cmd::Key(k) => k.execute().await,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_names_the_build() {
        let c = Cli::try_parse_from(["afterglow-agave", "version"]).unwrap();
        assert!(matches!(c.cmd, Some(Cmd::Version)));
        let v = Cli::command().render_version().to_string();
        let package = concat!("afterglow-agave ", env!("CARGO_PKG_VERSION"), " (");
        assert!(v.starts_with(package) && v.ends_with(")\n"), "{v}");
    }

    #[test]
    fn default_config_path() {
        assert_eq!(Client::Agave.default_config(), "/etc/afterglow/agave.toml");
        let c = Cli::try_parse_from(["afterglow-agave", "check"]).unwrap();
        assert!(matches!(c.cmd, Some(Cmd::Check { config: None })));
    }

    #[test]
    fn register_coordinator_is_optional_with_out() {
        let base = [
            "afterglow-agave",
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
        let c = Cli::try_parse_from(["afterglow-agave", "status", "--config", "s.toml"]).unwrap();
        assert!(matches!(c.cmd, Some(Cmd::Status { .. })));
        // The lock hint's `--key` names the Falcon key file.
        let c = Cli::try_parse_from([
            "afterglow-agave",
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
            Some(Cmd::Key(KeyCommand::DisableBlsRecovery { key })) => {
                assert_eq!(key.falcon, PathBuf::from("f.key"))
            }
            _ => panic!("parsed another command"),
        }
    }

    #[test]
    fn dry_run_flag_parses_globally_and_under_run() {
        let c = Cli::try_parse_from(["afterglow-agave", "--dry-run"]).unwrap();
        assert!(c.dry_run);
        let c = Cli::try_parse_from(["afterglow-agave", "run", "--dry-run"]).unwrap();
        assert!(c.dry_run);
    }
}
