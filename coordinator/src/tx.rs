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

/// How often, and how far apart, a blockhash other than the shared one is
/// asked for (a slot is about 400 ms).
const NEW_BLOCKHASH_TRIES: u32 = 4;
const NEW_BLOCKHASH_PAUSE: Duration = Duration::from_millis(200);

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
    /// When the last failed status poll ended, and why it failed.
    status_failed: Option<(Instant, String)>,
    /// The last block height, and when its poll started.
    height: Option<(u64, Instant)>,
    /// When the last failed height poll ended, and why it failed.
    height_failed: Option<(Instant, String)>,
    /// When the last failed blockhash fetch ended, and why it failed.
    blockhash_failed: Option<(Instant, String)>,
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
    /// call did, or from a new poll of every watched signature. A poll that
    /// fails fails every call that was waiting for it (asked before it
    /// ended): each tries again on its next tick, instead of each running
    /// its own poll behind the lock while the node is down or hangs.
    async fn status(&self, chain: &impl Chain, sig: &Signature) -> Result<TxStatus> {
        let asked = Instant::now();
        let _one = self.polls.lock().await;
        {
            let g = self.inner.lock().unwrap();
            if g.polled_at.is_some_and(|at| at >= asked) {
                return Ok(g.statuses.get(sig).copied().unwrap_or(TxStatus::Pending));
            }
            shared_failure(&g.status_failed, asked)?;
        }
        let started = Instant::now();
        let sigs: Vec<Signature> = self
            .inner
            .lock()
            .unwrap()
            .watching
            .keys()
            .copied()
            .collect();
        let answers = match chain.confirm(&sigs).await {
            Ok(a) => a,
            Err(e) => {
                self.inner.lock().unwrap().status_failed = Some((Instant::now(), format!("{e:#}")));
                return Err(e);
            }
        };
        let mut g = self.inner.lock().unwrap();
        g.statuses = sigs.into_iter().zip(answers).collect();
        g.polled_at = Some(started);
        Ok(g.statuses.get(sig).copied().unwrap_or(TxStatus::Pending))
    }

    /// The block height, from a poll that started after this call did; a
    /// failed poll is shared as in [`Self::status`].
    async fn height(&self, chain: &impl Chain) -> Result<u64> {
        let asked = Instant::now();
        let _one = self.polls.lock().await;
        {
            let g = self.inner.lock().unwrap();
            if let Some((h, _)) = g.height.filter(|(_, at)| *at >= asked) {
                return Ok(h);
            }
            shared_failure(&g.height_failed, asked)?;
        }
        let started = Instant::now();
        match chain.block_height().await {
            Ok(h) => {
                self.inner.lock().unwrap().height = Some((h, started));
                Ok(h)
            }
            Err(e) => {
                self.inner.lock().unwrap().height_failed = Some((Instant::now(), format!("{e:#}")));
                Err(e)
            }
        }
    }

    /// A blockhash and its last valid block height: the shared one while
    /// younger than [`BLOCKHASH_TTL`]; a failed fetch is shared as in
    /// [`Self::status`].
    async fn blockhash(&self, chain: &impl Chain) -> Result<([u8; 32], u64)> {
        let usable = |g: &TxInner| {
            g.blockhash
                .filter(|(_, _, at)| at.elapsed() < BLOCKHASH_TTL)
                .map(|(h, v, _)| (h, v))
        };
        if let Some(b) = usable(&self.inner.lock().unwrap()) {
            return Ok(b);
        }
        let asked = Instant::now();
        let _one = self.polls.lock().await;
        {
            let g = self.inner.lock().unwrap();
            if let Some(b) = usable(&g) {
                return Ok(b); // fetched while this call waited
            }
            shared_failure(&g.blockhash_failed, asked)?;
        }
        match chain.latest_blockhash().await {
            Ok((h, v)) => {
                self.inner.lock().unwrap().blockhash = Some((h, v, Instant::now()));
                Ok((h, v))
            }
            Err(e) => {
                let failed = Some((Instant::now(), format!("{e:#}")));
                self.inner.lock().unwrap().blockhash_failed = failed;
                Err(e)
            }
        }
    }

    /// A blockhash other than `old`, which becomes the shared one. A node
    /// answers with the same hash until its next block: asked a few times,
    /// [`NEW_BLOCKHASH_PAUSE`] apart.
    async fn new_blockhash(&self, chain: &impl Chain, old: [u8; 32]) -> Result<([u8; 32], u64)> {
        let _one = self.polls.lock().await;
        for attempt in 0..NEW_BLOCKHASH_TRIES {
            if attempt > 0 {
                tokio::time::sleep(NEW_BLOCKHASH_PAUSE).await;
            }
            if let Some((h, v, _)) = self.inner.lock().unwrap().blockhash.filter(|b| b.0 != old) {
                return Ok((h, v)); // another send got one meanwhile
            }
            let (h, v) = chain.latest_blockhash().await?;
            if h != old {
                self.inner.lock().unwrap().blockhash = Some((h, v, Instant::now()));
                return Ok((h, v));
            }
        }
        anyhow::bail!("the RPC node keeps returning the same blockhash")
    }

    /// Drops the shared blockhash (tests).
    #[cfg(test)]
    pub fn forget_blockhash(&self) {
        self.inner.lock().unwrap().blockhash = None;
    }

    /// Records `sig` as sent; false if it was sent lately.
    fn first_send(&self, sig: Signature) -> bool {
        let mut g = self.inner.lock().unwrap();
        g.recent.retain(|_, at| at.elapsed() < RECENT_FOR);
        g.recent.insert(sig, Instant::now()).is_none()
    }
}

/// What the cluster would do with a TXv1 of `ixs` paid by `payer`, without
/// sending it.
pub async fn simulate(
    state: &State,
    chain: &impl Chain,
    payer: &Payer,
    ixs: &[Instruction],
    cu_limit: u32,
) -> Result<TxStatus> {
    let (blockhash, _) = state.txs.blockhash(chain).await?;
    chain
        .simulate_v1(build(payer, ixs, blockhash, cu_limit)?)
        .await
}

fn build(
    payer: &Payer,
    ixs: &[Instruction],
    blockhash: [u8; 32],
    cu_limit: u32,
) -> Result<Vec<u8>> {
    Ok(build_v1(
        &payer.keypair,
        ixs,
        Hash::new_from_array(blockhash),
        cu_limit,
        DEFAULT_LOADED_DATA_LIMIT,
        payer.priority_fee,
    )?)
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
    let build = |blockhash| build(payer, ixs, blockhash, cu_limit);
    let (blockhash, mut last_valid) = txs.blockhash(chain).await?;
    let mut tx = build(blockhash)?;
    if !txs.first_send(signature_of(&tx)) {
        // The same bytes went out lately: the cluster would answer with
        // their status. A new blockhash makes a new transaction.
        let (new, valid) = txs.new_blockhash(chain, blockhash).await?;
        last_valid = valid;
        tx = build(new)?;
        anyhow::ensure!(
            txs.first_send(signature_of(&tx)),
            "rebuilt transaction was sent lately"
        );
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

/// The failure of a poll that ended after `asked` (the caller was waiting
/// for it), as this caller's error.
fn shared_failure(failed: &Option<(Instant, String)>, asked: Instant) -> Result<()> {
    match failed {
        Some((at, why)) if *at >= asked => anyhow::bail!("{why}"),
        _ => Ok(()),
    }
}

/// The signature of a `build_v1` transaction (its last 64 bytes).
fn signature_of(tx: &[u8]) -> Signature {
    let sig: [u8; 64] = tx[tx.len() - 64..]
        .try_into()
        .expect("a signed transaction");
    Signature::from(sig)
}
