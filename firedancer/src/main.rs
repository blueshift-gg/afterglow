//! `afterglow-firedancer`: the Afterglow sidecar for a Firedancer validator.
//! Signs each window's rooted checkpoint (on the coordinator's cadence),
//! read by `afterglow-fd-tap` from the validator's shared memory, with the
//! validator's Falcon-512 key and posts it to the Afterglow coordinator. Also `check`, `status` and
//! the key commands.

mod config;

use std::path::PathBuf;

use afterglow_sidecar::check;
use afterglow_sidecar::cli::KeyCommand;
use afterglow_sidecar::config::{parse_hash, Client};
use afterglow_sidecar::source::firedancer::{trusted_fd_config, trusted_tap, Firedancer};
use afterglow_sidecar::source::FD_TAP_PATH;
use anyhow::Result;
use clap::{CommandFactory, Parser, Subcommand};

const DEFAULT_CONFIG: &str = "/etc/afterglow/firedancer.toml";

#[derive(Parser)]
#[command(name = "afterglow-firedancer", version = afterglow_sidecar::VERSION, about)]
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
    /// Sign and post checkpoints (default).
    Run {
        #[arg(long, default_value = DEFAULT_CONFIG)]
        config: PathBuf,
        /// Tests and throwaway installs only: run the tap from here, not
        /// /usr/local/libexec/afterglow/afterglow-fd-tap. It must still be
        /// root-owned and read-only.
        #[arg(long, hide = true, default_value = FD_TAP_PATH)]
        tap_path: PathBuf,
    },
    /// Check everything `run` needs, signing nothing: config, key files,
    /// slot-record directory, lock, the tap (trusted, attaches, genesis
    /// hash; then stopped), coordinator, registration. Exits non-zero if
    /// any check fails.
    Check {
        #[arg(long, default_value = DEFAULT_CONFIG)]
        config: PathBuf,
        #[arg(long, hide = true, default_value = FD_TAP_PATH)]
        tap_path: PathBuf,
    },
    /// Print the vote's Falcon key state against the configured key (the
    /// onchain part needs `rpc`).
    Status {
        #[arg(long, default_value = DEFAULT_CONFIG)]
        config: PathBuf,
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
    let cmd = cli.cmd.unwrap_or(Cmd::Run {
        config: DEFAULT_CONFIG.into(),
        tap_path: FD_TAP_PATH.into(),
    });
    match cmd {
        Cmd::Run { config, tap_path } => {
            let (cfg, fd_config) = config::load(&config)?;
            // The tap's output is signed: refuse a tap, or a validator config
            // naming what it reads, that others could replace.
            let tap = trusted_tap(&tap_path)?;
            let fd_config = trusted_fd_config(&fd_config)?;
            afterglow_sidecar::run::run(cfg, Client::Firedancer, dry_run, move |metrics| {
                Ok(Firedancer::process(tap, fd_config, metrics).with_verbose(dry_run))
            })
            .await
        }
        Cmd::Check { config, tap_path } => {
            let (cfg, fd_config) = config::load(&config)?;
            println!("ok       config: {}", config.display());
            let genesis = parse_hash(&cfg.genesis_hash)?;
            let report = check::check(
                &cfg,
                Client::Firedancer.binary(),
                (
                    "tap",
                    check::firedancer_source(
                        &tap_path,
                        &fd_config,
                        genesis,
                        check::TAP_HELLO_TIMEOUT,
                    ),
                ),
            )
            .await;
            print!("{report}");
            let failed = report.failed();
            anyhow::ensure!(failed.is_empty(), "check failed: {}", failed.join(", "));
            Ok(())
        }
        Cmd::Status { config } => {
            let (cfg, _) = config::load(&config)?;
            print!("{}", afterglow_sidecar::commands::status(&cfg).await?);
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
        let c = Cli::try_parse_from(["afterglow-firedancer", "version"]).unwrap();
        assert!(matches!(c.cmd, Some(Cmd::Version)));
        let v = Cli::command().render_version().to_string();
        let package = concat!("afterglow-firedancer ", env!("CARGO_PKG_VERSION"), " (");
        assert!(v.starts_with(package) && v.ends_with(")\n"), "{v}");
    }
    use clap::CommandFactory;

    #[test]
    fn default_config_path() {
        assert_eq!(DEFAULT_CONFIG, Client::Firedancer.default_config());
    }

    /// The tap's path is the fixed one unless a hidden flag says otherwise;
    /// the help does not offer it.
    #[test]
    fn tap_path_flag_is_hidden() {
        let c = Cli::try_parse_from(["afterglow-firedancer", "run"]).unwrap();
        assert!(
            matches!(c.cmd, Some(Cmd::Run { tap_path, .. }) if tap_path.as_os_str() == FD_TAP_PATH)
        );
        let c = Cli::try_parse_from(["afterglow-firedancer", "check", "--tap-path", "/t"]).unwrap();
        assert!(matches!(c.cmd, Some(Cmd::Check { tap_path, .. }) if tap_path.as_os_str() == "/t"));
        let mut cmd = Cli::command();
        let help = cmd
            .find_subcommand_mut("run")
            .unwrap()
            .render_long_help()
            .to_string();
        assert!(!help.contains("tap-path"), "{help}");
    }

    #[test]
    fn dry_run_flag_parses_globally_and_under_run() {
        let c = Cli::try_parse_from(["afterglow-firedancer", "--dry-run"]).unwrap();
        assert!(c.dry_run);
        let c = Cli::try_parse_from(["afterglow-firedancer", "run", "--dry-run"]).unwrap();
        assert!(c.dry_run);
    }
}
