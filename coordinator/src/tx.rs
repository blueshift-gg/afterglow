//! Transactions the coordinator pays for: building, sending and confirming.

use std::collections::HashMap;
use std::sync::atomic::Ordering::Relaxed;
use std::sync::Mutex;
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

/// How long a fetched blockhash is reused for new transactions. Sends
/// started together (a wave of `verify`s) share one `getLatestBlockhash`.
pub const BLOCKHASH_TTL: Duration = Duration::from_secs(2);

/// How long a sent signature is remembered, so a rebuilt transaction that
/// came out byte-identical (same instructions, same shared blockhash) is
/// noticed: longer than a blockhash lives (about 150 blocks).
const RECENT_FOR: Duration = Duration::from_secs(120);

/// What concurrent sends share, so they cost one RPC call each per poll
/// tick instead of one per transaction: the status and block-height polls,
/// and the blockhash.
#[derive(Default)]
pub struct TxCache {
    /// Held by the poll or blockhash fetch in flight.
    polls: tokio::sync::Mutex<()>,
    inner: Mutex<TxInner>,
}

#[derive(Default)]
struct TxInner {
    /// Signatures being waited for, with how many sends wait for each.
    watching: HashMap<Signature, usize>,
    /// The last status poll's answers, and when that poll started.
    statuses: HashMap<Signature, TxStatus>,
    polled_at: Option<Instant>,
    /// The last block height, and when its poll started.
    height: Option<(u64, Instant)>,
    /// The shared blockhash, its last valid block height, when fetched.
    blockhash: Option<([u8; 32], u64, Instant)>,
    /// Signatures sent lately, and when.
    recent: HashMap<Signature, Instant>,
}

/// Stops watching a signature when its send returns.
struct Watch<'a> {
    cache: &'a TxCache,
    sig: Signature,
}

impl Drop for Watch<'_> {
    fn drop(&mut self) {
        let mut g = self.cache.inner.lock().unwrap();
        if let Some(n) = g.watching.get_mut(&self.sig) {
            *n -= 1;
            if *n == 0 {
                g.watching.remove(&self.sig);
                g.statuses.remove(&self.sig);
            }
        }
    }
}

impl TxCache {
    fn watch(&self, sig: Signature) -> Watch<'_> {
        *self.inner.lock().unwrap().watching.entry(sig).or_default() += 1;
        Watch { cache: self, sig }
    }

    /// Where `sig` (watched) stands: from a poll that started after this
    /// call did, or from a new poll of every watched signature. A failed
    /// poll is this caller's error only; the others poll again themselves.
    async fn status(&self, chain: &impl Chain, sig: &Signature) -> Result<TxStatus> {
        let asked = Instant::now();
        let _one = self.polls.lock().await;
        {
            let g = self.inner.lock().unwrap();
            if g.polled_at.is_some_and(|at| at >= asked) {
                return Ok(g.statuses.get(sig).copied().unwrap_or(TxStatus::Pending));
            }
        }
        let started = Instant::now();
        let sigs: Vec<Signature> = self.inner.lock().unwrap().watching.keys().copied().collect();
        let answers = chain.confirm(&sigs).await?;
        let mut g = self.inner.lock().unwrap();
        g.statuses = sigs.into_iter().zip(answers).collect();
        g.polled_at = Some(started);
        Ok(g.statuses.get(sig).copied().unwrap_or(TxStatus::Pending))
    }

    /// The block height, from a poll that started after this call did.
    async fn height(&self, chain: &impl Chain) -> Result<u64> {
        let asked = Instant::now();
        let _one = self.polls.lock().await;
        if let Some((h, _)) = self.inner.lock().unwrap().height.filter(|(_, at)| *at >= asked) {
            return Ok(h);
        }
        let started = Instant::now();
        let h = chain.block_height().await?;
        self.inner.lock().unwrap().height = Some((h, started));
        Ok(h)
    }

    /// A blockhash and its last valid block height: the shared one while
    /// younger than [`BLOCKHASH_TTL`], unless `fresh`.
    async fn blockhash(&self, chain: &impl Chain, fresh: bool) -> Result<([u8; 32], u64)> {
        let usable = |g: &TxInner| {
            g.blockhash
                .filter(|(_, _, at)| !fresh && at.elapsed() < BLOCKHASH_TTL)
                .map(|(h, v, _)| (h, v))
        };
        if let Some(b) = usable(&self.inner.lock().unwrap()) {
            return Ok(b);
        }
        let asked = Instant::now();
        let _one = self.polls.lock().await;
        {
            // Fetched while this call waited: good enough even if `fresh`.
            let g = self.inner.lock().unwrap();
            if let Some((h, v, at)) = g.blockhash {
                if at >= asked || usable(&g).is_some() {
                    return Ok((h, v));
                }
            }
        }
        let (h, v) = chain.latest_blockhash().await?;
        self.inner.lock().unwrap().blockhash = Some((h, v, Instant::now()));
        Ok((h, v))
    }

    /// Records `sig` as sent; false if it was sent lately.
    fn first_send(&self, sig: Signature) -> bool {
        let mut g = self.inner.lock().unwrap();
        g.recent.retain(|_, at| at.elapsed() < RECENT_FOR);
        g.recent.insert(sig, Instant::now()).is_none()
    }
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
    let txs = &state.txs;
    let build = |blockhash| {
        build_v1(
            &payer.keypair,
            ixs,
            Hash::new_from_array(blockhash),
            cu_limit,
            DEFAULT_LOADED_DATA_LIMIT,
            payer.priority_fee,
        )
    };
    let (blockhash, mut last_valid) = txs.blockhash(chain, false).await?;
    let mut tx = build(blockhash)?;
    if !txs.first_send(signature_of(&tx)) {
        // The same bytes went out lately: the cluster would answer with
        // their status. A new blockhash makes a new transaction.
        let (blockhash, valid) = txs.blockhash(chain, true).await?;
        last_valid = valid;
        tx = build(blockhash)?;
        txs.first_send(signature_of(&tx));
    }
    let sig = chain.send_v1(tx.clone()).await?;
    let _watch = txs.watch(sig);
    let start = Instant::now();
    let mut last_send = start;
    let mut expired = false;
    loop {
        match txs.status(chain, &sig).await {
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
        expired = match txs.height(chain).await {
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

/// The signature of a `build_v1` transaction (its last 64 bytes).
fn signature_of(tx: &[u8]) -> Signature {
    let sig: [u8; 64] = tx[tx.len() - 64..].try_into().expect("a signed transaction");
    Signature::from(sig)
}
