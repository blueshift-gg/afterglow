//! The command line both binaries share: the key commands (keygen,
//! register, rotate, BLS recovery, re-registration). Each binary adds
//! `run`, `check` and `status`, which read its own config.

use std::path::PathBuf;

use anyhow::Result;
use clap::{Args, Subcommand};
use solana_pubkey::Pubkey;

use crate::commands;

/// The key commands, the same in both binaries.
#[derive(Subcommand, Debug)]
pub enum KeyCommand {
    /// Generate a Falcon-512 key as a JSON file; prints its path.
    Keygen {
        /// A directory (default: the current one), which gets
        /// <key name>.json, or the exact file to write.
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Print a key's name; with --out, also write a JSON public key export.
    Pubkey {
        /// A key file, a .pub.json export, or a PQClean key.
        file: PathBuf,
        #[arg(long)]
        out: Option<PathBuf>,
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
        /// A key file, a .pub.json export, or a PQClean key (only its .pub is read).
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
        /// A key file, a .pub.json export, or a PQClean key (only its .pub is read).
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
        /// A key file, a .pub.json export, or a PQClean key (only its .pub is read).
        #[arg(long)]
        new_falcon: PathBuf,
        #[arg(long, alias = "server")]
        coordinator: String,
    },
}

#[derive(Args, Debug)]
pub struct KeyCmd {
    /// Current (registered) Falcon secret key file.
    #[arg(long, alias = "key")]
    pub falcon: PathBuf,
    #[arg(long)]
    pub vote: Pubkey,
    #[arg(long, alias = "server")]
    pub coordinator: String,
    /// JSON-RPC URL, to read the FalconKey counter.
    #[arg(long)]
    pub rpc: String,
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

impl KeyCommand {
    pub async fn execute(self) -> Result<()> {
        match self {
            KeyCommand::Keygen { out } => commands::keygen(out.as_deref()).map(|_| ()),
            KeyCommand::Pubkey { file, out } => {
                println!("{}", commands::pubkey(&file, out.as_deref())?);
                Ok(())
            }
            KeyCommand::Register {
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
            KeyCommand::Rotate { key, new_falcon } => {
                commands::rotate(&key.into(), &new_falcon).await
            }
            KeyCommand::EnableBlsRecovery { key } => {
                commands::set_bls_recovery(&key.into(), true).await
            }
            KeyCommand::DisableBlsRecovery { key } => {
                commands::set_bls_recovery(&key.into(), false).await
            }
            KeyCommand::CancelReregister { key } => commands::cancel_reregister(&key.into()).await,
            KeyCommand::RequestReregister {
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
            KeyCommand::FinishReregister {
                vote,
                new_falcon,
                coordinator,
            } => commands::finish_reregister(&vote, &new_falcon, &coordinator).await,
        }
    }
}
