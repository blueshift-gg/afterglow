//! The coordinator's in-memory state: checkpoint candidates and the caches in
//! front of RPC. Nothing is persisted; a restart starts empty and the
//! sidecars' retries refill it.

use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;
use std::sync::atomic::Ordering::Relaxed;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use afterglow::{FALCON_SIG_LEN, MESSAGE_BANK_HASH, MESSAGE_LEN, PREPARED_LEN, THRESHOLD_BPS};
use afterglow_core::api::{CheckpointState, CheckpointStatus};
use afterglow_core::{Cadence, CANDIDATE_LIFETIME};
use anyhow::Result;
use solana_pubkey::Pubkey;

use crate::chain::{Chain, FalconKeyInfo, LatestInfo, OwnedStakeSet};
use crate::metrics::Metrics;
use crate::proxy::TrustedProxies;
use crate::ratelimit::RateLimiter;
use crate::stream::Events;
use afterglow::stakes::{STAKES_CURRENT, STAKES_PREVIOUS};

/// Slots a quorum this coordinator opened stays after `Latest` passes it
/// (a final one stays readable for anyone who read `Latest` just before it
/// moved on). Candidates live [`CANDIDATE_LIFETIME`] slots.
pub const CLOSE_DELAY: u64 = 640;
/// At most this many distinct `(slot, message)` candidates per vote per
/// window of the coordinator's cadence.
pub const MAX_CANDIDATES_PER_VOTE_WINDOW: usize = 2;
/// [`State::refresh_keys`] refreshes the cached keys due within this.
pub const KEY_REFRESH_AHEAD: Duration = Duration::from_secs(120);
/// Stake sets kept (highest epochs).
const STAKE_SETS_KEPT: usize = 4;

pub type CandidateKey = (u64, [u8; 32]);

#[cfg(test)]
pub type BeforeStore = Box<dyn FnOnce(&State) + Send>;

/// A checkpoint message validators are signing.
#[derive(Clone, Debug)]
pub struct Candidate {
    pub message: [u8; MESSAGE_LEN],
    pub epoch: u64,
    pub total_stake: u64,
    /// Rank in the epoch's stake set → signer.
    pub signers: BTreeMap<u16, Signer>,
    pub signed_stake: u64,
    /// `Pending` and `FinalOffchain` follow `signed_stake` (see
    /// [`Candidate::update_offchain`]); the rest are set by what the chain
    /// or the finalizer did.
    pub status: CheckpointState,
}

/// Whether `signed` reaches the program's threshold of `total`.
pub fn meets(signed: u64, total: u64) -> bool {
    signed as u128 * 10_000 >= total as u128 * THRESHOLD_BPS as u128
}

impl Candidate {
    /// After its signers changed: `FinalOffchain` while verified signatures
    /// meet the threshold, `Pending` otherwise. Other states are kept.
    pub fn update_offchain(&mut self) {
        if !matches!(
            self.status,
            CheckpointState::Pending | CheckpointState::FinalOffchain
        ) {
            return;
        }
        self.status = if meets(self.signed_stake, self.total_stake) {
            CheckpointState::FinalOffchain
        } else {
            CheckpointState::Pending
        };
    }
}

/// A stored, verified attestation signature.
#[derive(Clone, Copy, Debug)]
pub struct Signer {
    pub vote: Pubkey,
    pub signature: [u8; FALCON_SIG_LEN],
    /// The cache generation of the key it verified under (see
    /// [`KeyEntry::generation`]); the signer is valid while it is current.
    pub generation: u64,
    pub stake: u64,
}

/// A cached FalconKey.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeyEntry {
    pub prepared: [u8; PREPARED_LEN],
    pub counter: u64,
    /// It cannot sign checkpoints from before this slot.
    pub registered_slot: u64,
    /// When to refetch it: `falcon_key_ttl` after a fetch, or
    /// `refetch_backoff` after a failed one.
    pub refresh_at: Instant,
    /// Assigned by the cache: a fresh value on every change of `vote`'s key
    /// (new bytes or a new registration slot). Ignored on input to
    /// [`State::apply_fetched`].
    pub generation: u64,
    /// BLS can start a re-registration (`FalconKey::bls_recovery`).
    pub bls_recovery: bool,
    /// A re-registration is pending (`FalconKey::pending_key_hash`).
    pub pending: bool,
}

impl KeyEntry {
    /// Not the counter: every key action bumps it, and one that leaves the
    /// key in place (`set_bls_recovery`, a re-registration request) must not
    /// drop the signatures stored under it.
    fn same_key(&self, other: &KeyEntry) -> bool {
        self.prepared == other.prepared && self.registered_slot == other.registered_slot
    }

    /// Locked: BLS recovery off and no re-registration pending, so only the
    /// Falcon key can change it (design 2.3).
    pub fn locked(&self) -> bool {
        !self.bls_recovery && !self.pending
    }
}

/// The cluster tip as last seen.
#[derive(Clone, Copy, Debug)]
pub struct Tip {
    pub slot: u64,
    pub latest: Option<LatestInfo>,
    pub at: Instant,
}

#[derive(Default)]
pub struct Inner {
    /// Ordered by slot, so per-slot lookups and purges are range operations.
    pub candidates: BTreeMap<CandidateKey, Candidate>,
    /// (vote, first slot of a window) → the candidates it has signed in
    /// that window of `cadence`.
    pub vote_windows: HashMap<(Pubkey, u64), Vec<CandidateKey>>,
    /// The coordinator's checkpoint cadence (`StateConfig::cadence`).
    pub cadence: Cadence,
    falcon_keys: HashMap<Pubkey, KeyEntry>,
    /// Last generation handed out (global, so never reused for any vote).
    last_generation: u64,
    stake_sets: BTreeMap<u64, Arc<OwnedStakeSet>>,
    /// Epochs whose stake set was absent, and when we last looked.
    missing_stake_sets: HashMap<u64, Instant>,
    pub tip: Option<Tip>,
    /// Quorum accounts this coordinator opened, until closed.
    pub opened: BTreeMap<Pubkey, Opened>,
    /// Candidates whose finalization failed, and when to try again.
    pub finalize_failures: HashMap<CandidateKey, Failures>,
    /// The candidate whose last attempt ended with its quorum opened but
    /// unfinished, and how many attempts in a row did.
    pub resume: Option<(CandidateKey, u32)>,
    /// When `init_latest` may next be tried (it is missing).
    pub init_latest_after: Option<Instant>,
    /// Paid submissions: (vote, who authorized it) → the epoch of the latest
    /// ([`Auth::Falcon`]: of the one being submitted).
    pub paid: HashMap<(Pubkey, Auth), u64>,
    /// The live stream's channel (see [`crate::stream`]).
    pub events: Events,
    /// Vote → the key generation that has a signature in a candidate that
    /// reached `Finalized` (the key is proven; see [`Inner::lock_recommended`]).
    proven: HashMap<Pubkey, u64>,
    /// When the tip's slot last moved forward.
    slot_advanced_at: Option<Instant>,
}

/// Who authorized a paid submission. Each has its own allowance, so nothing
/// the BLS key signs (or anyone can send) uses up the Falcon key's.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Auth {
    /// `register`, `request_reregister`, and the permissionless
    /// `finish_reregister` that completes one.
    Bls,
    /// `rotate`, `cancel_reregister`, turning BLS recovery off. Only held
    /// while one is being submitted: none can be repeated at the payer's
    /// expense (the program limits rotations, a cancel needs a new request,
    /// and recovery is turned off once, for good).
    Falcon,
}

/// A quorum account this coordinator opened.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Opened {
    pub slot: u64,
    /// Seen final (it is or was `Latest`): closed only `CLOSE_DELAY` slots after
    /// `Latest` passes it. Any other is closed as soon as `Latest` reaches
    /// its slot.
    pub final_seen: bool,
    /// Consecutive failed closes, and when to try again.
    pub failures: Failures,
}

impl Opened {
    pub fn new(slot: u64) -> Self {
        Self {
            slot,
            final_seen: false,
            failures: Failures::default(),
        }
    }
}

/// Consecutive failures of something retried with exponential back-off.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Failures {
    pub count: u32,
    pub retry_at: Option<Instant>,
}

impl Failures {
    pub fn ready(&self, now: Instant) -> bool {
        self.retry_at.is_none_or(|t| now >= t)
    }
}

#[derive(Clone, Debug)]
pub struct StateConfig {
    /// How long a fetched slot / `Latest` is reused.
    pub tip_ttl: Duration,
    /// How long an absent stake set is remembered before asking again.
    pub missing_stake_set_ttl: Duration,
    /// A cached FalconKey older than this is refetched before use (rate
    /// permitting). A rotation does not wait for it: a signature the cached
    /// key rejects makes the coordinator refetch at once.
    pub falcon_key_ttl: Duration,
    /// After a failed TTL refetch, the cached key is used this long before
    /// trying again.
    pub refetch_backoff: Duration,
    /// FalconKey RPC fetches per vote: (per second, burst).
    pub vote_fetch_rate: (u32, u32),
    /// FalconKey RPC fetches in total: (per second, burst).
    pub refetch_rate: (u32, u32),
    /// Attestation posts per client IP: (per second, burst).
    pub ip_rate: (u32, u32),
    /// Paid submissions (registrations, key actions) per client IP.
    pub paid_ip_rate: (u32, u32),
    /// Paid submissions in total (bounds fees spent on failing ones).
    pub paid_rate: (u32, u32),
    /// Back-off after a failed finalization or close: first delay, cap.
    pub retry_backoff: (Duration, Duration),
    /// A candidate is given up after this many consecutive failed
    /// finalization attempts.
    pub finalize_max_failures: u32,
    /// Reverse proxies whose `X-Forwarded-For` is believed (see
    /// [`crate::proxy`]); empty: the TCP peer is the client.
    pub trusted_proxies: TrustedProxies,
    /// `/health` is red when RPC showed no new slot for this long.
    pub slot_stale_after: Duration,
    /// How long the payer's balance is reused: `/health` is public, and must
    /// not cost an RPC call per request.
    pub balance_ttl: Duration,
    /// `/health` is red while the payer holds fewer lamports than this.
    pub low_balance_lamports: u64,
    /// The checkpoint cadence announced at `GET /v1/cadence`; a vote's
    /// candidate allowance is per window of it.
    pub cadence: Cadence,
    /// Refuse posts whose slot is not a checkpoint of `cadence` (a multiple
    /// of its modulo). Always on in a deployment; off only for tests that
    /// post arbitrary slots.
    pub check_checkpoints: bool,
}

impl Default for StateConfig {
    fn default() -> Self {
        Self {
            tip_ttl: Duration::from_millis(400),
            missing_stake_set_ttl: Duration::from_secs(2),
            // Sidecars post once a window (64 slots, about 26 s, by
            // default): a shorter TTL is
            // one `getAccountInfo` for every post.
            falcon_key_ttl: Duration::from_secs(600),
            refetch_backoff: Duration::from_secs(5),
            vote_fetch_rate: (1, 5),
            refetch_rate: (100, 200),
            ip_rate: (50, 200),
            paid_ip_rate: (1, 5),
            paid_rate: (1, 10),
            retry_backoff: (Duration::from_secs(2), Duration::from_secs(60)),
            finalize_max_failures: 5,
            trusted_proxies: TrustedProxies::default(),
            slot_stale_after: Duration::from_secs(60),
            // Longer than the purger's period: with a payer, the purger's
            // reads keep it fresh and `/health` costs no call.
            balance_ttl: Duration::from_secs(15),
            low_balance_lamports: 1_000_000_000,
            cadence: Cadence::DEFAULT,
            check_checkpoints: true,
        }
    }
}

pub struct State {
    inner: Arc<Mutex<Inner>>,
    cfg: StateConfig,
    /// Gates FalconKey RPC fetches (first sight and refetch after a failed
    /// check) per vote. Accepting with a cached key is never limited, so
    /// posts spoofing a vote cannot lock its honest posts out.
    pub vote_limiter: RateLimiter<Pubkey>,
    /// Caps all FalconKey RPC fetches.
    pub refetch_limiter: RateLimiter<()>,
    pub ip_limiter: RateLimiter<IpAddr>,
    pub paid_ip_limiter: RateLimiter<IpAddr>,
    pub paid_limiter: RateLimiter<()>,
    /// Held by the finalization in flight (there is at most one).
    pub finalizing: tokio::sync::Mutex<()>,
    /// Held by the tip or stake-set fetch in flight.
    fetching: tokio::sync::Mutex<()>,
    /// What concurrent transaction sends share (see [`crate::tx::send`]).
    pub txs: crate::tx::TxCache,
    /// The payer's balance: when it was last asked for, and the last answer.
    balance: tokio::sync::Mutex<(Option<Instant>, Option<u64>)>,
    pub metrics: Metrics,
    /// Random per process (16 bytes, hex), in every attestation answer so
    /// sidecars notice a restart and re-post what this process lost.
    boot_id: String,
    /// Test hook run just before an accepted post is stored.
    #[cfg(test)]
    before_store: Mutex<Option<BeforeStore>>,
}

impl State {
    pub fn trusted_proxies(&self) -> &TrustedProxies {
        &self.cfg.trusted_proxies
    }

    /// The checkpoint cadence this coordinator announces and admits on.
    pub fn cadence(&self) -> Cadence {
        self.cfg.cadence
    }

    /// Whether posts must be checkpoints of the cadence.
    pub fn checks_checkpoints(&self) -> bool {
        self.cfg.check_checkpoints
    }

    pub fn new(cfg: StateConfig) -> Self {
        let inner = Arc::new(Mutex::new(Inner {
            cadence: cfg.cadence,
            ..Inner::default()
        }));
        inner
            .lock()
            .unwrap()
            .events
            .set_cell(Arc::downgrade(&inner));
        Self {
            inner,
            vote_limiter: RateLimiter::new(cfg.vote_fetch_rate.0, cfg.vote_fetch_rate.1),
            refetch_limiter: RateLimiter::new(cfg.refetch_rate.0, cfg.refetch_rate.1),
            ip_limiter: RateLimiter::new(cfg.ip_rate.0, cfg.ip_rate.1),
            paid_ip_limiter: RateLimiter::new(cfg.paid_ip_rate.0, cfg.paid_ip_rate.1),
            paid_limiter: RateLimiter::new(cfg.paid_rate.0, cfg.paid_rate.1),
            finalizing: tokio::sync::Mutex::new(()),
            fetching: tokio::sync::Mutex::new(()),
            txs: crate::tx::TxCache::default(),
            balance: tokio::sync::Mutex::new((None, None)),
            cfg,
            metrics: Metrics::default(),
            boot_id: new_boot_id(),
            #[cfg(test)]
            before_store: Mutex::new(None),
        }
    }

    pub fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap()
    }

    pub fn cfg(&self) -> &StateConfig {
        &self.cfg
    }

    pub fn boot_id(&self) -> &str {
        &self.boot_id
    }

    /// How long ago the tip's slot last moved forward; `None` before the
    /// first slot was read.
    pub fn slot_age(&self) -> Option<Duration> {
        self.lock().slot_advanced_at.map(|t| t.elapsed())
    }

    /// Records one more failure: the next try waits `start · 2^(count-1)`,
    /// at most `cap`.
    pub fn record_failure(&self, f: &mut Failures, now: Instant) {
        f.count = f.count.saturating_add(1);
        let (start, cap) = self.cfg.retry_backoff;
        let delay = start
            .checked_mul(1u32 << (f.count - 1).min(16))
            .unwrap_or(cap)
            .min(cap);
        f.retry_at = Some(now + delay);
    }

    /// The payer's balance, asked for at most once per `balance_ttl` whether
    /// or not RPC answers (the purger's reads count); `None` before the
    /// first answer.
    pub async fn payer_balance(&self, chain: &impl Chain, payer: &Pubkey) -> Option<u64> {
        let mut b = self.balance.lock().await;
        if b.0.is_none_or(|at| at.elapsed() >= self.cfg.balance_ttl) {
            match chain.snapshot(Some(payer), &[]).await {
                Ok(snap) => self.store_balance(&mut b, snap.balance),
                Err(e) => tracing::warn!("payer balance: {e:#}"),
            }
            b.0 = Some(Instant::now());
        }
        b.1
    }

    /// Records a balance read elsewhere (the purger's snapshot).
    pub async fn record_balance(&self, n: Option<u64>) {
        if n.is_some() {
            let mut b = self.balance.lock().await;
            self.store_balance(&mut b, n);
            b.0 = Some(Instant::now());
        }
    }

    fn store_balance(&self, b: &mut (Option<Instant>, Option<u64>), n: Option<u64>) {
        if let Some(n) = n {
            b.1 = Some(n);
            self.metrics.payer_balance.store(n, Relaxed);
            self.metrics.payer_balance_read.store(true, Relaxed);
        }
    }

    /// Counts a checkpoint this coordinator's quorum made final.
    pub(crate) fn count_finalized(&self, slot: u64, tip: u64) {
        self.metrics.finalized.fetch_add(1, Relaxed);
        self.metrics
            .finalize_latency_slots
            .store(tip.saturating_sub(slot), Relaxed);
    }

    /// Current slot and `Latest`, refetched when older than `tip_ttl`. A
    /// slot advance purges expired candidates.
    pub async fn tip(&self, chain: &impl Chain) -> Result<Tip> {
        let fresh = |t: &Tip| t.at.elapsed() < self.cfg.tip_ttl;
        let cached = self.lock().tip;
        if let Some(t) = cached.filter(fresh) {
            return Ok(t);
        }
        // One fetch at a time: the rest use the tip they have, or wait for
        // the first one, so a burst of posts costs one RPC call.
        let _one = match (self.fetching.try_lock(), cached) {
            (Ok(g), _) => g,
            (Err(_), Some(t)) => return Ok(t),
            (Err(_), None) => self.fetching.lock().await,
        };
        if let Some(t) = self.lock().tip.filter(fresh) {
            return Ok(t);
        }
        let (slot, latest) = chain.latest().await?;
        let mut g = self.lock();
        if g.tip.is_none_or(|t| slot > t.slot) {
            g.slot_advanced_at = Some(Instant::now());
        }
        // Never move the slot backwards (load-balanced RPC may lag).
        let slot = g.tip.map_or(slot, |t| t.slot.max(slot));
        let latest = match (g.tip.and_then(|t| t.latest), latest) {
            (Some(old), Some(new)) if old.slot > new.slot => Some(old),
            (old, None) => old,
            (_, new) => new,
        };
        let t = Tip {
            slot,
            latest,
            at: Instant::now(),
        };
        g.tip = Some(t);
        if let Some(l) = latest {
            // Ours, but its last `verify` landed unseen.
            if g.follow_latest(&l) && g.opened.contains_key(&l.quorum) {
                self.count_finalized(l.slot, slot);
            }
        }
        g.purge(slot);
        Ok(t)
    }

    /// The stake set for `epoch`, cached; `None` if not published.
    pub async fn stake_set(
        &self,
        chain: &impl Chain,
        epoch: u64,
    ) -> Result<Option<Arc<OwnedStakeSet>>> {
        // `Some(answer)` while the cache can answer.
        let cached = || {
            let g = self.lock();
            if let Some(s) = g.stake_sets.get(&epoch) {
                return Some(Some(s.clone()));
            }
            let looked = g.missing_stake_sets.get(&epoch)?;
            (looked.elapsed() < self.cfg.missing_stake_set_ttl).then_some(None)
        };
        if let Some(answer) = cached() {
            return Ok(answer);
        }
        // One fetch at a time; whoever waited finds the answer cached.
        let _one = self.fetching.lock().await;
        if let Some(answer) = cached() {
            return Ok(answer);
        }
        let fetched = chain.stake_set(epoch).await?.map(Arc::new);
        let mut g = self.lock();
        match &fetched {
            Some(s) => {
                g.missing_stake_sets.remove(&epoch);
                g.stake_sets.insert(epoch, s.clone());
                while g.stake_sets.len() > STAKE_SETS_KEPT {
                    g.stake_sets.pop_first();
                }
            }
            None => {
                g.missing_stake_sets.retain(|e, _| e.abs_diff(epoch) <= 2);
                if g.missing_stake_sets.insert(epoch, Instant::now()).is_none() {
                    self.metrics.epochs_without_stake_set.fetch_add(1, Relaxed);
                }
            }
        }
        Ok(fetched)
    }

    /// The stake set for `epoch` as the epoch-stakes accounts hold it now:
    /// its contents from the cache (read in full only the first time), its
    /// table from a read of the two accounts' headers, so `open` / `verify`
    /// name the account that holds the epoch after a rotation. `None` if
    /// neither holds it.
    pub async fn stake_set_now(
        &self,
        chain: &impl Chain,
        epoch: u64,
    ) -> Result<Option<Arc<OwnedStakeSet>>> {
        let headers = chain.stake_headers().await?;
        let holder = [STAKES_CURRENT, STAKES_PREVIOUS]
            .into_iter()
            .zip(headers)
            .find_map(|(t, h)| {
                h.filter(|h| h.epoch == epoch && h.count > 0)
                    .map(|h| (Pubkey::new_from_array(t), h))
            });
        let Some((table, header)) = holder else {
            return Ok(None);
        };
        let Some(cached) = self.stake_set(chain, epoch).await? else {
            return Ok(None);
        };
        if cached.table == table {
            return Ok(Some(cached));
        }
        let same = cached.total_stake() == header.total_stake
            && cached.view().len() == header.count as usize;
        let now = if same {
            Arc::new(cached.moved_to(table))
        } else {
            // Not the set the cache holds: read it again. A node behind the
            // one that answered the headers is not believed.
            match chain.stake_set(epoch).await? {
                Some(s) if s.table == table => Arc::new(s),
                _ => return Ok(None),
            }
        };
        self.lock().stake_sets.insert(epoch, now.clone());
        Ok(Some(now))
    }

    /// The cached FalconKey of `vote`, if any.
    pub fn cached_falcon_key(&self, vote: &Pubkey) -> Option<KeyEntry> {
        self.lock().falcon_keys.get(vote).copied()
    }

    /// Fetches `vote`'s FalconKey and updates the cache. If the key changed
    /// (or is gone), signatures stored under the old one are dropped: the
    /// program would reject them, and the vote's new posts must not be
    /// turned away as duplicates.
    pub async fn fetch_falcon_key(
        &self,
        chain: &impl Chain,
        vote: &Pubkey,
    ) -> Result<Option<KeyEntry>> {
        Ok(self
            .fetch_falcon_keys(chain, &[*vote])
            .await?
            .swap_remove(0))
    }

    /// [`Self::fetch_falcon_key`] for each of `votes`, in one read.
    pub async fn fetch_falcon_keys(
        &self,
        chain: &impl Chain,
        votes: &[Pubkey],
    ) -> Result<Vec<Option<KeyEntry>>> {
        let fetched = chain.falcon_keys(votes).await?;
        Ok(votes
            .iter()
            .zip(fetched)
            .map(|(vote, k)| self.apply_fetched(vote, k.map(|k| self.key_entry(k))))
            .collect())
    }

    /// Refreshes, in one read per 100, every cached key due for a refetch
    /// within [`KEY_REFRESH_AHEAD`], so posts seldom refetch one alone.
    /// Returns how many it asked for.
    pub async fn refresh_keys(&self, chain: &impl Chain) -> Result<usize> {
        let soon = Instant::now() + KEY_REFRESH_AHEAD;
        let due: Vec<Pubkey> = self
            .lock()
            .falcon_keys
            .iter()
            .filter(|(_, k)| k.refresh_at <= soon)
            .map(|(v, _)| *v)
            .collect();
        if !due.is_empty() {
            self.fetch_falcon_keys(chain, &due).await?;
        }
        Ok(due.len())
    }

    /// Caches the registered keys of `votes` (at startup, so first posts
    /// need no fetch of their own). Returns how many are registered.
    pub async fn warm_keys(&self, chain: &impl Chain, votes: &[Pubkey]) -> Result<usize> {
        let keys = self.fetch_falcon_keys(chain, votes).await?;
        Ok(keys.iter().flatten().count())
    }

    /// [`Self::warm_keys`] for every vote in the stake set of the epoch of
    /// `slot` (none if it is not published).
    pub async fn warm_epoch_keys(&self, chain: &impl Chain, slot: u64) -> Result<usize> {
        let epoch = chain.epoch_of(slot).await?;
        let Some(set) = self.stake_set(chain, epoch).await? else {
            return Ok(0);
        };
        let view = set.view();
        let votes: Vec<Pubkey> = (0..view.len())
            .filter_map(|r| view.address(r).map(|a| Pubkey::new_from_array(*a)))
            .collect();
        self.warm_keys(chain, &votes).await
    }

    fn key_entry(&self, k: FalconKeyInfo) -> KeyEntry {
        KeyEntry {
            prepared: k.prepared,
            counter: k.counter,
            registered_slot: k.registered_slot,
            refresh_at: Instant::now() + self.cfg.falcon_key_ttl,
            generation: 0,
            bls_recovery: k.bls_recovery,
            pending: k.pending.is_some(),
        }
    }

    /// Records a fetched FalconKey and returns the effective cached one. A
    /// key with a lower counter than the cached one, or none at all, is a
    /// stale answer (counters only go up, keys are never closed) and is
    /// ignored; a higher counter or the same
    /// counter with other bytes is a change: it gets a new generation and
    /// drops the signatures stored under the old one.
    pub fn apply_fetched(&self, vote: &Pubkey, fetched: Option<KeyEntry>) -> Option<KeyEntry> {
        let mut g = self.lock();
        let old = g.falcon_keys.get(vote).copied();
        if let (Some(o), Some(n)) = (old, fetched) {
            if n.counter < o.counter {
                // Don't let a lagging node's answers spend the refetch
                // budget on every post: wait a TTL as after a good fetch.
                let k = g.falcon_keys.get_mut(vote).expect("cached");
                k.refresh_at = Instant::now() + self.cfg.falcon_key_ttl;
                return Some(*k);
            }
        }
        let fetched = match (old, fetched) {
            // A FalconKey account is never closed, so "absent" for a key we
            // hold is a lagging node's answer, like a lower counter.
            (Some(_), None) => {
                let k = g.falcon_keys.get_mut(vote).expect("cached");
                k.refresh_at = Instant::now() + self.cfg.falcon_key_ttl;
                return Some(*k);
            }
            (None, None) => return None,
            (Some(o), Some(n)) if o.same_key(&n) => KeyEntry {
                generation: o.generation,
                ..n
            },
            (_, Some(n)) => {
                g.last_generation += 1;
                KeyEntry {
                    generation: g.last_generation,
                    ..n
                }
            }
        };
        g.falcon_keys.insert(*vote, fetched);
        if old.is_some_and(|o| o.generation != fetched.generation) {
            g.drop_signers(vote, fetched.generation);
        } else if old.is_some_and(|o| o.locked() != fetched.locked()) {
            // Locked stake moved without the signers changing.
            let keys: Vec<_> = g
                .candidates
                .iter()
                .filter(|(_, c)| c.signers.values().any(|s| s.vote == *vote))
                .map(|(k, _)| *k)
                .collect();
            for k in keys {
                g.publish(&k, None);
            }
        }
        Some(fetched)
    }

    /// After a failed refetch: keep using the cached key, and don't try
    /// again for `refetch_backoff`.
    pub fn back_off_refetch(&self, vote: &Pubkey) {
        if let Some(k) = self.lock().falcon_keys.get_mut(vote) {
            k.refresh_at = Instant::now() + self.cfg.refetch_backoff;
        }
    }

    #[cfg(test)]
    pub fn set_before_store(&self, f: BeforeStore) {
        *self.before_store.lock().unwrap() = Some(f);
    }

    /// Runs the test hook, if any (no-op outside tests).
    pub fn run_before_store(&self) {
        #[cfg(test)]
        if let Some(f) = self.before_store.lock().unwrap().take() {
            f(self);
        }
    }

    /// Status of the candidate at `slot` with the most signed stake.
    pub fn checkpoint(&self, slot: u64) -> Option<CheckpointStatus> {
        let g = self.lock();
        let latest = g.tip.and_then(|t| t.latest);
        g.candidates
            .range((slot, [0; 32])..=(slot, [0xff; 32]))
            .map(|((s, hash), c)| {
                let finalized = latest.is_some_and(|l| l.slot == *s && l.message_hash == *hash);
                (finalized, (s, hash), c)
            })
            // The onchain winner, else one this coordinator finalized, else the
            // best supported.
            .max_by_key(|(finalized, _, c)| {
                let done = c.status == CheckpointState::Finalized;
                (*finalized, done, c.signed_stake)
            })
            .map(|(finalized, (s, hash), c)| {
                // Same rule as `follow_latest`, for the window before the next
                // tip refresh applies it to the stored status.
                let superseded =
                    latest.is_some_and(|l| l.slot >= *s) && c.status != CheckpointState::Finalized;
                let locked_stake = g.locked_stake(c);
                CheckpointStatus {
                    slot: *s,
                    message_hash: hex::encode(hash),
                    bank_hash: hex::encode(&c.message[MESSAGE_BANK_HASH..]),
                    signed_stake: c.signed_stake,
                    locked_stake,
                    signers: c.signers.len() as u32,
                    total_stake: c.total_stake,
                    state: if finalized {
                        CheckpointState::Finalized
                    } else if superseded {
                        CheckpointState::Superseded
                    } else {
                        c.status
                    },
                }
            })
    }
}

fn new_boot_id() -> String {
    let mut b = [0u8; 16];
    getrandom::fill(&mut b).expect("OS randomness");
    hex::encode(b)
}

impl Inner {
    /// Records `key`'s signers' keys as proven: the candidate reached
    /// `Finalized`, so a quorum holding their signatures is (or was) `Latest`.
    pub fn prove_signers(&mut self, key: &CandidateKey) {
        let Some(c) = self.candidates.get(key) else {
            return;
        };
        for s in c.signers.values() {
            self.proven.insert(s.vote, s.generation);
        }
    }

    /// The vote's current key is proven (see [`Inner::prove_signers`]) and
    /// still has BLS recovery on: its operator should lock it (design 2.3).
    pub fn lock_recommended(&self, vote: &Pubkey) -> bool {
        self.falcon_keys
            .get(vote)
            .is_some_and(|k| k.bls_recovery && self.proven.get(vote) == Some(&k.generation))
    }

    /// Stake of `c`'s signers whose cached key is locked.
    pub fn locked_stake(&self, c: &Candidate) -> u64 {
        c.signers
            .values()
            .filter(|sg| {
                self.falcon_keys
                    .get(&sg.vote)
                    .is_some_and(|k| k.generation == sg.generation && k.locked())
            })
            .map(|sg| sg.stake)
            .sum()
    }

    /// `Latest` as last read: its candidate is finalized (and stays so once
    /// `Latest` moves on); every other one at or below its slot that is not
    /// is superseded (the program never finalizes at or below `Latest`).
    /// Whether that made its candidate finalized just now.
    fn follow_latest(&mut self, latest: &LatestInfo) -> bool {
        let won = (latest.slot, latest.message_hash);
        let mut changed = Vec::new();
        let mut proven = Vec::new();
        for (k, c) in self.candidates.range_mut(..=(latest.slot, [0xff; 32])) {
            let before = c.status;
            if *k == won {
                c.status = CheckpointState::Finalized;
                proven.push(*k);
            } else if c.status != CheckpointState::Finalized {
                c.status = CheckpointState::Superseded;
            }
            if c.status != before {
                changed.push(*k);
            }
        }
        for k in proven {
            self.prove_signers(&k);
        }
        let newly = changed.contains(&won);
        for k in changed {
            self.publish(&k, None);
        }
        newly
    }

    /// The generation of `vote`'s cached key.
    pub fn cached_generation(&self, vote: &Pubkey) -> Option<u64> {
        self.falcon_keys.get(vote).map(|k| k.generation)
    }

    /// Caches `k` for `vote` as a new generation, without dropping signers.
    #[cfg(test)]
    pub fn set_cached_key_raw(&mut self, vote: Pubkey, k: KeyEntry) {
        self.last_generation += 1;
        let generation = self.last_generation;
        self.falcon_keys.insert(vote, KeyEntry { generation, ..k });
    }

    /// Drops candidates (and per-vote window counts) more than
    /// `CANDIDATE_LIFETIME` slots behind `current_slot`. A `Pending` or
    /// `FinalOffchain` one is published as `Expired` first, so the stream
    /// never leaves it open.
    pub fn purge(&mut self, current_slot: u64) {
        let oldest = current_slot.saturating_sub(CANDIDATE_LIFETIME);
        let aged: Vec<CandidateKey> = self
            .candidates
            .range(..(oldest, [0; 32]))
            .filter(|(_, c)| {
                matches!(
                    c.status,
                    CheckpointState::Pending | CheckpointState::FinalOffchain
                )
            })
            .map(|(k, _)| *k)
            .collect();
        for k in aged {
            if let Some(c) = self.candidates.get_mut(&k) {
                c.status = CheckpointState::Expired;
            }
            self.publish(&k, None);
        }
        self.candidates = self.candidates.split_off(&(oldest, [0; 32]));
        let candidates = &self.candidates;
        self.finalize_failures
            .retain(|k, _| candidates.contains_key(k));
        let cadence = self.cadence;
        self.vote_windows
            .retain(|(_, start), _| cadence.window_end(*start) > oldest);
        let candidates = &self.candidates;
        self.events.retain(|k| candidates.contains_key(k));
    }

    /// Removes the signer at `rank` of candidate `key` if it still holds
    /// `signature` (which fails onchain), with its stake and window allowance.
    pub fn remove_signer(
        &mut self,
        key: &CandidateKey,
        rank: u16,
        signature: &[u8; FALCON_SIG_LEN],
    ) {
        let Some(c) = self.candidates.get_mut(key) else {
            return;
        };
        if c.signers
            .get(&rank)
            .is_none_or(|s| s.signature != *signature)
        {
            return;
        }
        let Some(s) = c.signers.remove(&rank) else {
            return;
        };
        c.signed_stake = c.signed_stake.saturating_sub(s.stake);
        c.update_offchain();
        self.publish(key, None);
        let w = (s.vote, self.cadence.window_start(key.0));
        if let Some(ks) = self.vote_windows.get_mut(&w) {
            ks.retain(|k| k != key);
            if ks.is_empty() {
                self.vote_windows.remove(&w);
            }
        }
    }

    /// Removes `vote`'s stored signatures not made under key `generation`,
    /// with their stake and window allowance. Finalized candidates keep
    /// theirs (the chain has them); a pending one left with no signer goes.
    fn drop_signers(&mut self, vote: &Pubkey, generation: u64) {
        let mut changed = Vec::new();
        for (key, c) in self.candidates.iter_mut() {
            if c.status == CheckpointState::Finalized {
                continue;
            }
            let before = c.signers.len();
            let mut removed = 0u64;
            c.signers.retain(|_, s| {
                let stale = s.vote == *vote && s.generation != generation;
                if stale {
                    removed += s.stake;
                }
                !stale
            });
            if c.signers.len() != before {
                c.signed_stake = c.signed_stake.saturating_sub(removed);
                c.update_offchain();
                changed.push(*key);
                let ks = self
                    .vote_windows
                    .entry((*vote, self.cadence.window_start(key.0)))
                    .or_default();
                ks.retain(|k| k != key);
            }
        }
        self.vote_windows.retain(|_, ks| !ks.is_empty());
        for key in &changed {
            self.publish(key, None);
        }
        self.candidates
            .retain(|_, c| c.status != CheckpointState::Pending || !c.signers.is_empty());
        let candidates = &self.candidates;
        self.events.retain(|k| candidates.contains_key(k));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn purge_drops_old_candidates_and_windows() {
        let mut g = Inner::default();
        let c = Candidate {
            message: [0; MESSAGE_LEN],
            epoch: 0,
            total_stake: 1,
            signers: BTreeMap::new(),
            signed_stake: 0,
            status: CheckpointState::Pending,
        };
        let v = Pubkey::new_unique();
        for slot in [63, 127, 1000] {
            g.candidates.insert((slot, [0; 32]), c.clone());
            let start = g.cadence.window_start(slot);
            g.vote_windows.insert((v, start), vec![(slot, [0; 32])]);
        }
        g.purge(127 + CANDIDATE_LIFETIME);
        let mut left: Vec<_> = g.candidates.keys().map(|k| k.0).collect();
        left.sort();
        assert_eq!(left, vec![127, 1000]);
        assert!(!g.vote_windows.contains_key(&(v, 0)));
        assert!(g.vote_windows.contains_key(&(v, 64)));
    }

    fn aged(
        status: CheckpointState,
    ) -> (
        Inner,
        tokio::sync::broadcast::Receiver<afterglow_core::api::CheckpointEvent>,
    ) {
        let mut g = Inner::default();
        let rx = g.events.subscribe();
        g.candidates.insert(
            (63, [0; 32]),
            Candidate {
                message: [0; MESSAGE_LEN],
                epoch: 0,
                total_stake: 1,
                signers: BTreeMap::new(),
                signed_stake: 0,
                status,
            },
        );
        g.purge(63 + CANDIDATE_LIFETIME + 1);
        assert!(g.candidates.is_empty());
        (g, rx)
    }

    #[test]
    fn purged_pending_candidate_emits_expired() {
        let (_g, mut rx) = aged(CheckpointState::Pending);
        assert_eq!(rx.try_recv().unwrap().state, CheckpointState::Expired);
    }

    #[test]
    fn purged_final_offchain_candidate_emits_expired() {
        let (_g, mut rx) = aged(CheckpointState::FinalOffchain);
        assert_eq!(rx.try_recv().unwrap().state, CheckpointState::Expired);
    }

    #[test]
    fn purged_settled_candidates_emit_nothing() {
        for st in [
            CheckpointState::Finalized,
            CheckpointState::Superseded,
            CheckpointState::Expired,
        ] {
            let (_g, mut rx) = aged(st);
            assert!(rx.try_recv().is_err());
        }
    }
}
