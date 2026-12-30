//! Transactions the coordinator pays for: building, sending and confirming.

use std::sync::atomic::Ordering::Relaxed;
use std::time::{Duration, Instant};

use afterglow_client::tx::{build_v1, DEFAULT_LOADED_DATA_LIMIT};
use anyhow::Result;
use solana_hash::Hash;
use solana_instruction::Instruction;
use solana_keypair::Keypair;
use solana_pubkey::Pubkey;
use solana_signature::Signature;
use solana_signer::Signer as _;

use crate::chain::{Chain, TxStatus};
use crate::state::State;

/// The coordinator's fee payer and how it sends.
pub struct Payer {
    pub keypair: Keypair,
    /// Total priority fee per transaction, lamports (0: none).
    pub priority_fee: u64,
    /// Upper bound on waiting for one transaction. The default (20 s) fires
    /// well before the blockhash expires (about 150 blocks, ~60 s), so a
    /// timed-out transaction may still land afterwards. That is deliberate:
    /// the finalizer runs one finalization at a time and must not stall for a
    /// minute on one stuck transaction. A late landing is harmless: the next
    /// attempt re-reads the quorum account (an `open` that landed is seen, and
    /// the program skips ranks a late `verify` already counted).
    pub confirm_timeout: Duration,
    /// How often to ask for its status.
    pub confirm_poll: Duration,
    /// How often to resend the same signed bytes while it is pending.
    pub resend_every: Duration,
}

impl Payer {
    pub fn new(keypair: Keypair, priority_fee: u64) -> Self {
        Self {
            keypair,
            priority_fee,
            confirm_timeout: Duration::from_secs(20),
            confirm_poll: Duration::from_millis(500),
            resend_every: Duration::from_secs(2),
        }
    }

    pub fn pubkey(&self) -> Pubkey {
        Pubkey::new_from_array(self.keypair.pubkey().to_bytes())
    }
}

/// How a sent transaction ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Sent {
    Ok(Signature),
    /// Landed with an error: the custom program error code, if it was one.
    Failed(Signature, Option<u32>),
    /// Not confirmed before its blockhash expired or `confirm_timeout` (it
    /// may still land after a timeout; see [`Payer::confirm_timeout`]).
    Unconfirmed(Signature),
}

/// Builds a TXv1 of `ixs` paid by `payer`, sends it, and resends the same
/// bytes every `resend_every` until it is confirmed, fails, or can no longer
/// land. `Err` is a transport failure before the first send went out.
pub async fn send(
    state: &State,
    chain: &impl Chain,
    payer: &Payer,
    ixs: &[Instruction],
    cu_limit: u32,
) -> Result<Sent> {
    let (blockhash, last_valid) = chain.latest_blockhash().await?;
    let tx = build_v1(
        &payer.keypair,
        ixs,
        Hash::new_from_array(blockhash),
        cu_limit,
        DEFAULT_LOADED_DATA_LIMIT,
        payer.priority_fee,
    )?;
    let sig = chain.send_v1(tx.clone()).await?;
    let start = Instant::now();
    let mut last_send = start;
    let mut expired = false;
    loop {
        match chain.confirm(&sig).await {
            Ok(TxStatus::Ok) => return Ok(Sent::Ok(sig)),
            Ok(TxStatus::Failed(code)) => {
                state.metrics.tx_failures.fetch_add(1, Relaxed);
                tracing::warn!(%sig, ?code, "transaction failed");
                return Ok(Sent::Failed(sig, code));
            }
            Ok(TxStatus::Pending) => {}
            Err(e) => tracing::warn!("rpc: {e:#}"),
        }
        // Give up one status check after the blockhash expired, so a
        // transaction in the last valid block is still seen.
        if expired || start.elapsed() >= payer.confirm_timeout {
            tracing::warn!(%sig, expired, "transaction not confirmed");
            return Ok(Sent::Unconfirmed(sig));
        }
        expired = match chain.block_height().await {
            Ok(h) => h > last_valid,
            Err(e) => {
                tracing::warn!("rpc: {e:#}");
                false
            }
        };
        if expired {
            continue;
        }
        tokio::time::sleep(payer.confirm_poll).await;
        if last_send.elapsed() >= payer.resend_every {
            if let Err(e) = chain.send_v1(tx.clone()).await {
                tracing::warn!("rpc: resend: {e:#}");
            }
            last_send = Instant::now();
        }
    }
}
