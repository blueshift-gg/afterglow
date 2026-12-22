//! Operator CLI: key generation, registration message, registration submit.

use std::{
    path::{Path, PathBuf},
    process::ExitCode,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use afterglow_core::{
    api::{PATH_REGISTRATIONS, RegistrationRequest},
    crypto::AttestationSigner,
    encoding::{decode_b58, decode_b58_32},
    keyfile,
    registration::{self, Registration},
    token::ApiToken,
};
use base64::{Engine, engine::general_purpose::STANDARD};
use clap::Parser;

#[derive(Parser)]
#[command(name = "afterglow", version, about = "Afterglow operator tool")]
enum Cli {
    /// Create a key file (mode 0600) and print the base64 ML-DSA-44 public key.
    Keygen {
        #[arg(long)]
        out: PathBuf,
    },
    /// Print the registration message to be signed by the validator identity.
    RegistrationMessage {
        #[arg(long)]
        key: PathBuf,
        /// Validator identity pubkey (base58).
        #[arg(long)]
        identity: String,
        /// Genesis hash (base58).
        #[arg(long)]
        genesis: String,
        /// Unix seconds; defaults to now.
        #[arg(long)]
        timestamp: Option<u64>,
    },
    /// Verify the identity signature locally and submit the registration.
    Register {
        #[arg(long)]
        key: PathBuf,
        #[arg(long)]
        message_file: PathBuf,
        /// Base58 signature from `solana sign-offchain-message`.
        #[arg(long)]
        signature: String,
        /// Aggregator base URL.
        #[arg(long)]
        aggregator: String,
    },
}

fn load_seed(key: &Path) -> Result<[u8; 32], String> {
    keyfile::load(key).map_err(|e| format!("{}: {e}", key.display()))
}

fn public_key(key: &Path) -> Result<Vec<u8>, String> {
    Ok(AttestationSigner::from_seed(load_seed(key)?).public_key())
}

fn run(cli: Cli) -> Result<(), String> {
    match cli {
        Cli::Keygen { out } => {
            let seed = keyfile::generate(&out).map_err(|e| format!("{}: {e}", out.display()))?;
            println!(
                "{}",
                STANDARD.encode(AttestationSigner::from_seed(seed).public_key())
            );
        }
        Cli::RegistrationMessage {
            key,
            identity,
            genesis,
            timestamp,
        } => {
            let identity =
                decode_b58_32(&identity).ok_or("--identity is not a base58 32-byte value")?;
            let genesis_hash =
                decode_b58_32(&genesis).ok_or("--genesis is not a base58 32-byte value")?;
            let timestamp = timestamp.unwrap_or_else(|| {
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0)
            });
            let seed = load_seed(&key)?;
            let r = Registration {
                genesis_hash,
                identity,
                mldsa44_public_key: AttestationSigner::from_seed(seed).public_key(),
                api_token_sha256: ApiToken::from_seed(&seed).sha256(),
                timestamp,
            };
            // No trailing newline: the output is exactly the text to sign.
            print!("{}", r.to_message());
        }
        Cli::Register {
            key,
            message_file,
            signature,
            aggregator,
        } => {
            let pk = public_key(&key)?;
            let mut message = std::fs::read_to_string(&message_file)
                .map_err(|e| format!("{}: {e}", message_file.display()))?;
            // Tolerate a single trailing newline added by editors; it is not part of the signed text.
            if message.ends_with('\n') {
                message.pop();
            }
            let reg = registration::parse(&message, pk.clone()).map_err(|e| e.to_string())?;
            let sig: [u8; 64] = decode_b58::<64>(signature.trim())
                .ok_or("--signature is not a base58 64-byte value")?;
            if !registration::verify_identity_signature(&message, &reg.identity, &sig) {
                return Err(
                    "identity signature does not verify for this message; not submitting".into(),
                );
            }
            let body = serde_json::to_string(&RegistrationRequest {
                message,
                identity_signature: sig,
                mldsa44_public_key: pk,
            })
            .map_err(|e| e.to_string())?;
            let url = format!("{}{}", aggregator.trim_end_matches('/'), PATH_REGISTRATIONS);
            let client = reqwest::blocking::Client::builder()
                .timeout(Duration::from_secs(30))
                .build()
                .map_err(|e| e.to_string())?;
            let resp = client
                .post(&url)
                .header("content-type", "application/json")
                .body(body)
                .send()
                .map_err(|e| format!("POST {url}: {e}"))?;
            let status = resp.status();
            let text = resp.text().map_err(|e| e.to_string())?;
            if !status.is_success() {
                return Err(format!("aggregator returned {status}: {text}"));
            }
            println!("{text}");
        }
    }
    Ok(())
}

fn main() -> ExitCode {
    match run(Cli::parse()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::from(1)
        }
    }
}
