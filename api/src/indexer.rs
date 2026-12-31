//! Follows the program's transactions into the [`Store`], and keeps the
//! stake sets and the current Falcon key accounts.
//!
//! Everything is written by one path, [`Indexer::sync`], so the store
//! always holds a prefix of the chain's history, applied in order:
//!
//! - **Gap fill**: `getSignaturesForAddress` back to the store's cursor (or
//!   to `INDEX_FROM_SLOT` on an empty store), then `getTransaction` for
//!   each, oldest first, moving the cursor after each.
//! - **Seeding**: baselines for keys registered before the indexed range,
//!   from the last `FalconKey` snapshot, once a gap fill has passed its slot.
//! - **Deriving**: each dirty checkpoint's locked stake and PQ-finality
//!   (see [`crate::locked`]), stored so requests read them.
//!
//! A sync runs every [`GAP_FILL_EVERY`], when the `logsSubscribe`
//! websocket announces a program transaction (it only wakes the gap fill,
//! it never applies anything itself), when the websocket fails or is
//! silent for [`SILENCE`], and after each snapshot. **Snapshots** (every
//! [`SNAPSHOT_EVERY`]): the epoch-stakes `current` and `previous` accounts,
//! storing each epoch's set once, and the `FalconKey` account of every
//! known vote account, read at its PDA (`getProgramAccounts` is gone in
//! Agave 5.0), for `/v1/validators` and seeding.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{anyhow, ensure, Result};
use futures_util::StreamExt;
use sha2::{Digest, Sha256};
use solana_epoch_schedule::EpochSchedule;
use solana_pubkey::Pubkey;
use tokio::sync::mpsc;
use tokio::time::{interval, sleep_until, Instant, MissedTickBehavior};

use crate::chain::{Chain, Note, SigInfo, SIGNATURE_PAGE};
use crate::decode::decode;
use crate::keys::{falcon_key_address, KeyState};
use crate::locked::derive;
use crate::store::Store;

pub const GAP_FILL_EVERY: Duration = Duration::from_secs(30);
/// A subscription that has said nothing for this long is presumed dead
/// (websockets can drop without a close frame).
pub const SILENCE: Duration = Duration::from_secs(60);
pub const SNAPSHOT_EVERY: Duration = Duration::from_secs(60);
/// How often the key snapshot also reads unstaked vote accounts' keys (the
/// minute snapshots read staked ones, the stake sets' and the last
/// snapshot's).
pub const FULL_SCAN_EVERY: Duration = Duration::from_secs(30 * 60);
/// Checkpoints re-derived per store read.
pub const DERIVE_BATCH: u32 = 200;
/// `getTransaction` calls in flight during a gap fill.
pub const FETCH_CONCURRENCY: usize = 8;

pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// What `/health` and `/metrics` report.
#[derive(Debug, Default)]
pub struct Health {
    /// Wall-clock time (ms) of the last gap fill that reached the chain's
    /// finalized tip *and found it moved*; 0 before the first. A node stuck
    /// at one slot answers every call, so reaching its tip again proves
    /// nothing.
    pub last_indexed_unix_ms: AtomicU64,
    /// The finalized slot that gap fill caught up to.
    pub chain_slot: AtomicU64,
    /// Slot of the newest transaction applied in order (the cursor).
    pub indexed_slot: AtomicU64,
    /// Connected to the coordinator's stream.
    pub stream_up: AtomicBool,
}

impl Health {
    /// Seconds since the indexer last reached a new tip (`None` before it
    /// ever did).
    pub fn lag_secs(&self) -> Option<u64> {
        match self.last_indexed_unix_ms.load(Relaxed) {
            0 => None,
            t => Some(now_ms().saturating_sub(t) / 1000),
        }
    }
}

/// One `FalconKey` account as last read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyAccount {
    /// `sha256` of the stored (prepared) Falcon key, as `afterglow-agave
    /// status` prints it.
    pub key_hash: [u8; 32],
    pub state: KeyState,
}

/// Every `FalconKey` account by vote, as of `slot`.
#[derive(Clone, Debug, Default)]
pub struct KeySnapshot {
    pub slot: u64,
    pub keys: HashMap<Pubkey, KeyAccount>,
}

pub type SharedKeys = Arc<RwLock<Option<KeySnapshot>>>;

/// Parses `FalconKey` account data (the program's owner check was the RPC filter).
pub fn parse_keys(slot: u64, accounts: &[Vec<u8>]) -> KeySnapshot {
    let mut keys = HashMap::new();
    for data in accounts {
        let Ok(k) = afterglow::FalconKey::parse(&afterglow::ID, data) else {
            continue;
        };
        keys.insert(
            Pubkey::new_from_array(*k.vote()),
            KeyAccount {
                key_hash: Sha256::digest(k.prepared_key()).into(),
                state: KeyState {
                    registered_slot: k.registered_slot(),
                    bls_recovery: k.bls_recovery(),
                    pending_epoch: k.pending_key_hash().map(|_| k.pending_epoch()),
                    counter: k.counter(),
                },
            },
        );
    }
    KeySnapshot { slot, keys }
}

pub struct Indexer<C> {
    pub chain: Arc<C>,
    pub store: Arc<dyn Store>,
    pub from_slot: u64,
    pub health: Arc<Health>,
    pub keys: SharedKeys,
    schedule: EpochSchedule,
    /// The last key snapshot, until a gap fill passes its slot and its
    /// baselines are seeded.
    unseeded: Mutex<Option<KeySnapshot>>,
    /// When a key snapshot last read every vote account.
    full_scan_at: Mutex<Option<tokio::time::Instant>>,
}

impl<C: Chain> Indexer<C> {
    pub async fn new(
        chain: Arc<C>,
        store: Arc<dyn Store>,
        from_slot: u64,
        health: Arc<Health>,
        keys: SharedKeys,
    ) -> Result<Self> {
        let schedule = chain.epoch_schedule().await?;
        if let Some((slot, _)) = store.cursor().await? {
            health.indexed_slot.store(slot, Relaxed);
        } else {
            match chain.first_available_block().await {
                Ok(first) if first > from_slot => tracing::warn!(
                    first,
                    from_slot,
                    "the RPC node's history starts after INDEX_FROM_SLOT: anything older is \
                     missing from this index; use a node with full history if that matters"
                ),
                Ok(_) => {}
                Err(e) => tracing::warn!("reading the node's first available block: {e:#}"),
            }
        }
        Ok(Self {
            chain,
            store,
            from_slot,
            health,
            keys,
            schedule,
            unseeded: Mutex::new(None),
            full_scan_at: Mutex::new(None),
        })
    }

    /// Gap fill, then seeding, then deriving: the only writer of the index.
    pub async fn sync(&self) -> Result<usize> {
        let applied = self.gap_fill().await?;
        self.seed().await?;
        self.derive().await?;
        Ok(applied)
    }

    /// Applies every program transaction newer than the cursor, oldest
    /// first. Returns how many it applied. A transaction that cannot be
    /// read (missing on the node, or without its status) fails the gap fill
    /// before the cursor passes it: the next one retries. So does a node that
    /// does not list the cursor's own transaction right below the new ones:
    /// it pruned that range, or lags behind, and its list may have a hole.
    pub async fn gap_fill(&self) -> Result<usize> {
        let tip = self.chain.slot().await?;
        let cursor = self.store.cursor().await?;
        let until = cursor.map(|(_, s)| s);
        let mut newest_first: Vec<SigInfo> = Vec::new();
        let mut before = None;
        'pages: loop {
            // Page until an empty page, not a short one: some RPC
            // providers cap the page below `SIGNATURE_PAGE`.
            let page = self.chain.signatures(before, until, SIGNATURE_PAGE).await?;
            let Some(last) = page.last() else {
                if let (Some(oldest), Some(cursor)) = (before, until) {
                    let below = self.chain.signatures(Some(oldest), None, 1).await?;
                    ensure!(
                        below.first().is_some_and(|s| s.signature == cursor),
                        "the RPC node's transaction history does not reach back to {cursor}, \
                         where the index stopped; not skipping the hole. Use a node with older \
                         history"
                    );
                }
                break;
            };
            before = Some(last.signature);
            for s in page {
                if s.slot < self.from_slot {
                    break 'pages;
                }
                newest_first.push(s);
            }
        }
        // Fetch a few at a time, apply strictly in order.
        let mut fetched = futures_util::stream::iter(newest_first.into_iter().rev())
            .map(|s| async move {
                let tx = if s.failed {
                    None
                } else {
                    Some(self.chain.transaction(&s.signature).await?.ok_or_else(|| {
                        anyhow!("finalized transaction {} not found", s.signature)
                    })?)
                };
                Ok::<_, anyhow::Error>((s, tx))
            })
            .buffered(FETCH_CONCURRENCY);
        let mut applied = 0;
        while let Some(r) = fetched.next().await {
            let (s, tx) = r?;
            if let Some(tx) = &tx {
                let d = decode(tx, &self.schedule)?;
                applied += self.store.apply(&d).await? as usize;
            }
            self.store.set_cursor(s.slot, &s.signature).await?;
            self.health.indexed_slot.store(s.slot, Relaxed);
        }
        if tip > self.health.chain_slot.fetch_max(tip, Relaxed) {
            self.health.last_indexed_unix_ms.store(now_ms(), Relaxed);
        }
        Ok(applied)
    }

    /// Stores each new epoch's stake set.
    pub async fn snapshot_stakes(&self) -> Result<()> {
        let known = self.store.stake_set_epochs().await?;
        for data in self.chain.stake_sets().await? {
            let Ok(set) = afterglow::stakes::StakeSet::parse_data(&data) else {
                tracing::warn!("unparseable epoch-stakes account");
                continue;
            };
            if set.is_empty() || known.contains(&set.epoch()) {
                continue;
            }
            let entries: Vec<(Pubkey, u64)> = (0..set.len())
                .filter_map(|r| set.entry(r))
                .map(|(v, s)| (Pubkey::new_from_array(*v), s))
                .collect();
            self.store.put_stake_set(set.epoch(), &entries).await?;
            tracing::info!(
                epoch = set.epoch(),
                validators = entries.len(),
                "stored stake set"
            );
        }
        Ok(())
    }

    /// Reads the `FalconKey` account of every known vote account into
    /// [`Self::keys`], and keeps the snapshot for [`Self::seed`]. Known: the
    /// staked ones `getVoteAccounts` lists (every one, unstaked included, at
    /// most every [`FULL_SCAN_EVERY`]: thousands on devnet), every vote in a
    /// stored stake set, and every vote of the last snapshot (so a key stays
    /// visible after its vote account leaves RPC's list).
    pub async fn snapshot_keys(&self) -> Result<()> {
        let now = tokio::time::Instant::now();
        let full = self
            .full_scan_at
            .lock()
            .unwrap()
            .is_none_or(|at| now.duration_since(at) >= FULL_SCAN_EVERY);
        let mut votes: std::collections::BTreeSet<Pubkey> =
            self.chain.vote_accounts(full).await?.into_iter().collect();
        for epoch in self.store.stake_set_epochs().await? {
            if let Some(set) = self.store.stake_set(epoch).await? {
                votes.extend(set.entries.iter().map(|(v, _)| *v));
            }
        }
        if let Some(last) = self.keys.read().unwrap().as_ref() {
            votes.extend(last.keys.keys().copied());
        }
        let votes: Vec<Pubkey> = votes.into_iter().collect();
        let (slot, accounts) = self.chain.falcon_keys(&votes).await?;
        if full {
            *self.full_scan_at.lock().unwrap() = Some(now);
        }
        let snap = parse_keys(slot, &accounts);
        *self.unseeded.lock().unwrap() = Some(snap.clone());
        *self.keys.write().unwrap() = Some(snap);
        Ok(())
    }

    /// Seeds a baseline for each key of the kept snapshot whose state the
    /// indexed history cannot tell, once a gap fill has reached the
    /// snapshot's slot `S` (until then it waits for a later gap fill).
    ///
    /// A key registered before `INDEX_FROM_SLOT` has no `register` event.
    /// With every transaction up to `S` applied, no change happened between
    /// the key's last indexed event (or the start of the history) and `S`,
    /// so its account at `S` is its state from that event on. Returns how
    /// many it seeded.
    pub async fn seed(&self) -> Result<usize> {
        let Some(snap) = self.unseeded.lock().unwrap().clone() else {
            return Ok(0);
        };
        if self.health.chain_slot.load(Relaxed) < snap.slot {
            return Ok(0);
        }
        let slot = snap.slot;
        let history = self.store.key_history().await?;
        let mut seeded = 0;
        for (vote, acct) in &snap.keys {
            let pda = falcon_key_address(vote);
            match history.state_at(&pda, slot) {
                None => {
                    let at = history
                        .last_event_at_or_before(&pda, slot)
                        .unwrap_or(self.from_slot.min(slot));
                    self.store.add_baseline(&pda, at, acct.state).await?;
                    seeded += 1;
                }
                Some(s) if s != acct.state => {
                    tracing::warn!(%vote, ?s, onchain = ?acct.state, "replayed key state differs from the account");
                }
                Some(_) => {}
            }
        }
        // Only a newer snapshot replaces it meanwhile: keep that one.
        let mut kept = self.unseeded.lock().unwrap();
        if kept.as_ref().is_some_and(|k| k.slot == slot) {
            *kept = None;
        }
        Ok(seeded)
    }

    /// Re-derives every dirty checkpoint: see [`derive_dirty`].
    pub async fn derive(&self) -> Result<usize> {
        derive_dirty(&*self.store).await
    }
}

/// Re-derives every dirty checkpoint (see [`crate::store`]). Run after a
/// gap fill: every key event at or before a stored checkpoint's slot is
/// then applied, so the values hold until something marks it dirty again.
pub async fn derive_dirty(store: &dyn Store) -> Result<usize> {
    let mut history: Option<crate::keys::KeyHistory> = None;
    let mut sets: HashMap<u64, Option<crate::store::StakeSetRow>> = HashMap::new();
    let mut n = 0;
    loop {
        let batch = store.dirty_checkpoints(DERIVE_BATCH).await?;
        if batch.is_empty() {
            return Ok(n);
        }
        if history.is_none() {
            history = Some(store.key_history().await?);
        }
        let h = history.as_ref().expect("loaded");
        for cp in batch {
            if let std::collections::hash_map::Entry::Vacant(e) = sets.entry(cp.epoch) {
                e.insert(store.stake_set(cp.epoch).await?);
            }
            let (_, d) = derive(
                cp.slot,
                &cp.signers,
                cp.total_stake,
                sets[&cp.epoch].as_ref(),
                h,
            );
            store.set_derived(cp.slot, d).await?;
            n += 1;
        }
    }
}

/// Runs the indexer until the process stops. Errors are logged and retried
/// on the next tick.
pub async fn run<C: Chain>(indexer: Indexer<C>) {
    let mut sub: Option<mpsc::Receiver<Note>> = None;
    let mut gap = interval(GAP_FILL_EVERY);
    gap.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let mut snap = interval(SNAPSHOT_EVERY);
    snap.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let mut heard = Instant::now();
    let sync = |why: &'static str| {
        let ix = &indexer;
        async move {
            match ix.sync().await {
                Ok(n) if n > 0 => tracing::info!(applied = n, why, "synced"),
                Ok(_) => {}
                Err(e) => tracing::warn!(error = %format!("{e:#}"), why, "sync failed"),
            }
        }
    };
    loop {
        if sub.is_none() {
            match indexer.chain.subscribe().await {
                Ok(rx) => sub = Some(rx),
                Err(e) => tracing::warn!(error = %format!("{e:#}"), "subscribe failed"),
            }
            heard = Instant::now();
        }
        let next = async {
            match sub.as_mut() {
                Some(rx) => rx.recv().await,
                None => std::future::pending().await,
            }
        };
        tokio::select! {
            _ = gap.tick() => sync("tick").await,
            _ = snap.tick() => {
                if let Err(e) = indexer.snapshot_stakes().await {
                    tracing::warn!(error = %format!("{e:#}"), "stake snapshot failed");
                }
                if let Err(e) = indexer.snapshot_keys().await {
                    tracing::warn!(error = %format!("{e:#}"), "key snapshot failed");
                }
                sync("snapshot").await;
            }
            n = next => match n {
                Some(Note::Alive) => heard = Instant::now(),
                Some(Note::Transaction) => {
                    heard = Instant::now();
                    // Coalesce what arrived meanwhile into this one sync.
                    if let Some(rx) = sub.as_mut() {
                        while rx.try_recv().is_ok() {}
                    }
                    sync("notification").await;
                }
                None => {
                    tracing::warn!("subscription closed");
                    sub = None;
                    sync("subscription closed").await;
                }
            },
            _ = sleep_until(heard + SILENCE) => {
                tracing::info!("subscription silent; resubscribing");
                // Dropping the receiver ends its websocket.
                sub = None;
                sync("silence").await;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::chain::fake::FakeChain;
    use crate::chain::Note;
    use crate::decode::Decoded;
    use crate::keys::KeyHistory;
    use crate::locked::Derived;
    use crate::store::{CheckpointRow, MemStore, StakeSetRow};
    use crate::testutil::*;
    use async_trait::async_trait;
    use solana_signature::Signature;
    use std::sync::Mutex;

    /// A [`MemStore`] that records what the indexer did to it.
    #[derive(Default)]
    struct Recording {
        inner: MemStore,
        applied: Mutex<Vec<Signature>>,
        puts: Mutex<Vec<u64>>,
    }

    #[async_trait]
    impl Store for Recording {
        async fn apply(&self, tx: &Decoded) -> Result<bool> {
            self.applied.lock().unwrap().push(tx.signature);
            self.inner.apply(tx).await
        }
        async fn cursor(&self) -> Result<Option<(u64, Signature)>> {
            self.inner.cursor().await
        }
        async fn set_cursor(&self, slot: u64, s: &Signature) -> Result<()> {
            self.inner.set_cursor(slot, s).await
        }
        async fn put_stake_set(&self, epoch: u64, e: &[(Pubkey, u64)]) -> Result<()> {
            self.puts.lock().unwrap().push(epoch);
            self.inner.put_stake_set(epoch, e).await
        }
        async fn stake_set(&self, epoch: u64) -> Result<Option<StakeSetRow>> {
            self.inner.stake_set(epoch).await
        }
        async fn stake_set_epochs(&self) -> Result<Vec<u64>> {
            self.inner.stake_set_epochs().await
        }
        async fn key_history(&self) -> Result<KeyHistory> {
            self.inner.key_history().await
        }
        async fn add_baseline(&self, k: &Pubkey, slot: u64, s: KeyState) -> Result<()> {
            self.inner.add_baseline(k, slot, s).await
        }
        async fn last_signed(&self) -> Result<HashMap<Pubkey, u64>> {
            self.inner.last_signed().await
        }
        async fn checkpoints(&self, b: Option<u64>, l: u32) -> Result<Vec<CheckpointRow>> {
            self.inner.checkpoints(b, l).await
        }
        async fn checkpoint(&self, slot: u64) -> Result<Option<CheckpointRow>> {
            self.inner.checkpoint(slot).await
        }
        async fn key_history_for(&self, k: &[Pubkey], until: u64) -> Result<KeyHistory> {
            self.inner.key_history_for(k, until).await
        }
        async fn dirty_checkpoints(&self, l: u32) -> Result<Vec<CheckpointRow>> {
            self.inner.dirty_checkpoints(l).await
        }
        async fn set_derived(&self, slot: u64, d: Derived) -> Result<()> {
            self.inner.set_derived(slot, d).await
        }
        async fn latest_pq_final(&self) -> Result<Option<u64>> {
            self.inner.latest_pq_final().await
        }
        async fn recent_for_vote(&self, v: &Pubkey, l: u32) -> Result<Vec<(u64, Option<bool>)>> {
            self.inner.recent_for_vote(v, l).await
        }
    }

    fn recovery_tx(n: u64, slot: u64, vote: Pubkey, failed: bool) -> crate::decode::RpcTransaction {
        tx(
            sig(n),
            slot,
            &[afterglow_client::ix::set_bls_recovery(
                &vote, false, &[0; 666],
            )],
            &[],
            failed,
        )
    }

    async fn setup(chain: Arc<FakeChain>, from: u64) -> (Arc<Recording>, Indexer<FakeChain>) {
        let store = Arc::new(Recording::default());
        let ix = Indexer::new(
            chain,
            store.clone(),
            from,
            Arc::new(Health::default()),
            Arc::default(),
        )
        .await
        .unwrap();
        (store, ix)
    }

    /// Lets spawned tasks run while time is paused.
    async fn settle() {
        for _ in 0..50 {
            tokio::task::yield_now().await;
        }
    }

    #[tokio::test]
    async fn gap_fill_indexes_from_start_slot_oldest_first() {
        let chain = Arc::new(FakeChain::new());
        chain.0.lock().unwrap().page = 2;
        for (n, slot) in [(1, 50), (2, 100), (3, 150), (4, 200), (5, 250)] {
            chain.push(recovery_tx(n, slot, pk(n as u8), n == 4));
        }
        let (store, ix) = setup(chain.clone(), 100).await;
        assert_eq!(ix.gap_fill().await.unwrap(), 3);
        // Slot 50 is before the history; 4 failed (passed, not applied).
        assert_eq!(*store.applied.lock().unwrap(), vec![sig(2), sig(3), sig(5)]);
        assert_eq!(store.cursor().await.unwrap(), Some((250, sig(5))));
        assert_eq!(ix.health.indexed_slot.load(Relaxed), 250);
        assert!(ix.health.lag_secs().is_some());
        // Next time: only what is newer than the cursor.
        chain.push(recovery_tx(6, 300, pk(6), false));
        assert_eq!(ix.gap_fill().await.unwrap(), 1);
        assert_eq!(store.applied.lock().unwrap().len(), 4);
        assert_eq!(ix.gap_fill().await.unwrap(), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn gap_fill_after_silent_disconnect() {
        let chain = Arc::new(FakeChain::new());
        let (store, ix) = setup(chain.clone(), 0).await;
        tokio::spawn(run(ix));
        settle().await;
        assert_eq!(chain.0.lock().unwrap().subscribes, 1);
        // The subscription stays open and says nothing; three land.
        for n in 1..=3 {
            chain.push(recovery_tx(n, 100 + n, pk(n as u8), false));
        }
        settle().await;
        assert!(store.applied.lock().unwrap().is_empty());
        tokio::time::advance(GAP_FILL_EVERY + Duration::from_millis(1)).await;
        settle().await;
        assert_eq!(*store.applied.lock().unwrap(), vec![sig(1), sig(2), sig(3)]);
        // After SILENCE it resubscribes.
        tokio::time::advance(SILENCE).await;
        settle().await;
        assert!(chain.0.lock().unwrap().subscribes >= 2);
    }

    #[tokio::test(start_paused = true)]
    async fn notifications_wake_the_gap_fill() {
        let chain = Arc::new(FakeChain::new());
        let (store, ix) = setup(chain.clone(), 0).await;
        tokio::spawn(run(ix));
        settle().await;
        chain.push(recovery_tx(1, 101, pk(1), false));
        let sub = chain.0.lock().unwrap().subs[0].clone();
        sub.send(Note::Transaction).await.unwrap();
        settle().await;
        // Applied through the gap fill, in order, well before its tick.
        assert_eq!(*store.applied.lock().unwrap(), vec![sig(1)]);
        assert_eq!(store.cursor().await.unwrap(), Some((101, sig(1))));
        // Frames that are not notifications keep the subscription alive.
        for _ in 0..3 {
            tokio::time::advance(SILENCE / 2).await;
            sub.send(Note::Alive).await.unwrap();
            settle().await;
        }
        assert_eq!(chain.0.lock().unwrap().subscribes, 1);
    }

    /// A node whose finalized slot stands still is not "caught up".
    #[tokio::test]
    async fn frozen_node_does_not_reset_the_lag() {
        let chain = Arc::new(FakeChain::new());
        chain.push(recovery_tx(1, 101, pk(1), false));
        let (_, ix) = setup(chain.clone(), 0).await;
        ix.gap_fill().await.unwrap();
        ix.health
            .last_indexed_unix_ms
            .store(now_ms() - 400_000, Relaxed);
        ix.gap_fill().await.unwrap();
        assert!(ix.health.lag_secs().unwrap() >= 400);
        chain.0.lock().unwrap().slot += 1;
        ix.gap_fill().await.unwrap();
        assert!(ix.health.lag_secs().unwrap() < 5);
    }

    /// The node no longer has the transaction the index stopped at: what it
    /// lists may have a hole, so nothing is applied and the cursor stays.
    #[tokio::test]
    async fn pruned_history_fails_instead_of_leaving_a_hole() {
        let chain = Arc::new(FakeChain::new());
        chain.push(recovery_tx(1, 101, pk(1), false));
        let (store, ix) = setup(chain.clone(), 0).await;
        ix.gap_fill().await.unwrap();
        let cursor = store.cursor().await.unwrap();
        chain.0.lock().unwrap().txs.clear();
        chain.push(recovery_tx(3, 300, pk(3), false));
        let e = format!("{:#}", ix.gap_fill().await.unwrap_err());
        assert!(e.contains("history"), "{e}");
        assert_eq!(store.cursor().await.unwrap(), cursor);
    }

    #[tokio::test]
    async fn unreadable_transaction_is_retried_not_skipped() {
        let chain = Arc::new(FakeChain::new());
        let mut t = recovery_tx(1, 101, pk(1), false);
        t.meta = None;
        chain.push(t);
        let (store, ix) = setup(chain.clone(), 0).await;
        assert!(ix.gap_fill().await.is_err());
        assert_eq!(store.cursor().await.unwrap(), None);
        // The node serves it whole later.
        chain.0.lock().unwrap().txs[0] = recovery_tx(1, 101, pk(1), false);
        assert_eq!(ix.gap_fill().await.unwrap(), 1);
        assert_eq!(store.cursor().await.unwrap(), Some((101, sig(1))));
    }

    fn stake_data(epoch: u64, entries: &[(Pubkey, u64)]) -> Vec<u8> {
        let mut d = Vec::new();
        d.extend_from_slice(&epoch.to_le_bytes());
        d.extend_from_slice(&entries.iter().map(|(_, s)| s).sum::<u64>().to_le_bytes());
        d.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        d.extend_from_slice(&[0; 6]);
        for (_, s) in entries {
            d.extend_from_slice(&s.to_le_bytes());
        }
        for (v, _) in entries {
            d.extend_from_slice(v.as_ref());
        }
        d
    }

    #[tokio::test(start_paused = true)]
    async fn snapshots_each_new_epoch_once() {
        let chain = Arc::new(FakeChain::new());
        let (a, b) = (pk(1), pk(2));
        chain.0.lock().unwrap().stake_sets = vec![
            stake_data(5, &[(a, 60), (b, 40)]),
            stake_data(4, &[(b, 70), (a, 30)]),
        ];
        let (store, ix) = setup(chain.clone(), 0).await;
        tokio::spawn(run(ix));
        settle().await;
        assert_eq!(store.stake_set_epochs().await.unwrap(), vec![4, 5]);
        tokio::time::advance(SNAPSHOT_EVERY + Duration::from_millis(1)).await;
        settle().await;
        assert_eq!(store.puts.lock().unwrap().len(), 2);
        // The stakes program rotates: 6 is new, 5 moves to previous.
        chain.0.lock().unwrap().stake_sets =
            vec![stake_data(6, &[(a, 1)]), stake_data(5, &[(a, 60), (b, 40)])];
        tokio::time::advance(SNAPSHOT_EVERY + Duration::from_millis(1)).await;
        settle().await;
        let mut puts = store.puts.lock().unwrap().clone();
        puts.sort();
        assert_eq!(puts, vec![4, 5, 6]);
        assert_eq!(
            store.stake_set(6).await.unwrap().unwrap().entries,
            vec![(a, 1)]
        );
        // A skipped epoch zeroes `previous`: nothing to store.
        chain.0.lock().unwrap().stake_sets = vec![stake_data(8, &[(a, 1)]), stake_data(0, &[])];
        tokio::time::advance(SNAPSHOT_EVERY + Duration::from_millis(1)).await;
        settle().await;
        assert_eq!(store.stake_set_epochs().await.unwrap(), vec![4, 5, 6, 8]);
    }

    pub fn falcon_key_data(vote: &Pubkey, state: KeyState) -> Vec<u8> {
        let mut d = vec![0u8; afterglow::FALCON_KEY_LEN];
        d[..8].copy_from_slice(&afterglow::FALCON_KEY_DISC);
        d[afterglow::FK_VOTE..afterglow::FK_VOTE + 32].copy_from_slice(vote.as_ref());
        d[afterglow::FK_COUNTER..afterglow::FK_COUNTER + 8]
            .copy_from_slice(&state.counter.to_le_bytes());
        d[afterglow::FK_REGISTERED_SLOT..afterglow::FK_REGISTERED_SLOT + 8]
            .copy_from_slice(&state.registered_slot.to_le_bytes());
        if let Some(e) = state.pending_epoch {
            d[afterglow::FK_PENDING_HASH] = 1;
            d[afterglow::FK_PENDING_EPOCH..afterglow::FK_PENDING_EPOCH + 8]
                .copy_from_slice(&e.to_le_bytes());
        }
        d[afterglow::FK_BLS_RECOVERY] = state.bls_recovery as u8;
        d
    }

    /// Without `getProgramAccounts` (gone in Agave 5.0), keys are read at
    /// their PDAs: for every vote account RPC lists, every vote in a stored
    /// stake set, and every vote of the last snapshot.
    #[tokio::test]
    async fn key_snapshot_reads_the_keys_of_known_vote_accounts() {
        let chain = Arc::new(FakeChain::new());
        let (listed, staked, dropped, unknown) = (pk(1), pk(2), pk(3), pk(4));
        let st = KeyState {
            registered_slot: 5,
            bls_recovery: true,
            pending_epoch: None,
            counter: 1,
        };
        chain.0.lock().unwrap().votes = vec![(listed, 1), (dropped, 1)];
        chain.0.lock().unwrap().stake_sets = vec![stake_data(2, &[(staked, 10)])];
        chain.0.lock().unwrap().keys = (
            50,
            [listed, staked, dropped, unknown]
                .iter()
                .map(|v| falcon_key_data(v, st))
                .collect(),
        );
        let (_store, ix) = setup(chain.clone(), 0).await;
        ix.snapshot_stakes().await.unwrap();
        ix.snapshot_keys().await.unwrap();
        let found = |ix: &Indexer<FakeChain>| {
            let mut v: Vec<Pubkey> = ix
                .keys
                .read()
                .unwrap()
                .as_ref()
                .unwrap()
                .keys
                .keys()
                .copied()
                .collect();
            v.sort();
            v
        };
        let mut want = vec![listed, staked, dropped];
        want.sort();
        assert_eq!(found(&ix), want);
        // `dropped` leaves getVoteAccounts: still read, from the last snapshot.
        chain.0.lock().unwrap().votes = vec![(listed, 1)];
        ix.snapshot_keys().await.unwrap();
        assert_eq!(found(&ix), want);
    }

    /// Each minute reads only staked vote accounts (with the stake sets and
    /// the last snapshot); every [`FULL_SCAN_EVERY`] it reads them all, so a
    /// public RPC is not flooded (devnet has thousands of unstaked ones).
    #[tokio::test(start_paused = true)]
    async fn unstaked_vote_accounts_are_read_every_half_hour() {
        let chain = Arc::new(FakeChain::new());
        let (staked, unstaked, later) = (pk(1), pk(2), pk(3));
        let st = KeyState {
            registered_slot: 5,
            bls_recovery: true,
            pending_epoch: None,
            counter: 1,
        };
        chain.0.lock().unwrap().votes = vec![(staked, 5), (unstaked, 0)];
        chain.0.lock().unwrap().keys = (
            50,
            vec![falcon_key_data(&staked, st), falcon_key_data(&unstaked, st)],
        );
        let (_store, ix) = setup(chain.clone(), 0).await;
        let has = |ix: &Indexer<FakeChain>, v: &Pubkey| {
            ix.keys
                .read()
                .unwrap()
                .as_ref()
                .unwrap()
                .keys
                .contains_key(v)
        };
        // The first snapshot reads every vote account.
        ix.snapshot_keys().await.unwrap();
        assert!(has(&ix, &staked) && has(&ix, &unstaked));
        // An unstaked validator registers: not read by the minute snapshots...
        chain.0.lock().unwrap().votes.push((later, 0));
        chain
            .0
            .lock()
            .unwrap()
            .keys
            .1
            .push(falcon_key_data(&later, st));
        tokio::time::advance(Duration::from_secs(60)).await;
        ix.snapshot_keys().await.unwrap();
        assert!(!has(&ix, &later));
        assert!(has(&ix, &unstaked), "kept from the last snapshot");
        // ...until the next full read.
        tokio::time::advance(FULL_SCAN_EVERY).await;
        ix.snapshot_keys().await.unwrap();
        assert!(has(&ix, &later));
    }

    #[tokio::test]
    async fn key_snapshot_seeds_keys_older_than_the_history() {
        let chain = Arc::new(FakeChain::new());
        let (old, quiet, new) = (pk(1), pk(2), pk(3));
        // `old` registered before the history and changed in it; `quiet`
        // registered before and never changed; `new` registered in it.
        chain.push(recovery_tx(1, 120, old, false));
        chain.push(tx(
            sig(2),
            130,
            &[afterglow_client::ix::register(
                &pk(9),
                &afterglow_client::registration::SignedRegistration {
                    vote: new,
                    falcon_pubkey: vec![7; 897],
                    bls_signature: [1; 96],
                    hints: [2; 576],
                },
            )],
            &[],
            false,
        ));
        let locked = |counter, registered_slot| KeyState {
            registered_slot,
            bls_recovery: false,
            pending_epoch: None,
            counter,
        };
        let new_state = KeyState {
            registered_slot: 130,
            bls_recovery: true,
            pending_epoch: None,
            counter: 1,
        };
        chain.0.lock().unwrap().votes = vec![(old, 1), (quiet, 1), (new, 1)];
        chain.0.lock().unwrap().keys = (
            190,
            vec![
                falcon_key_data(&old, locked(4, 5)),
                falcon_key_data(&quiet, locked(2, 6)),
                falcon_key_data(&new, new_state),
            ],
        );
        let (store, ix) = setup(chain.clone(), 100).await;
        // The real order: a gap fill reaches the finalized tip (180), then
        // the snapshot is read at a newer slot (190) than that tip.
        chain.0.lock().unwrap().slot = 180;
        ix.sync().await.unwrap();
        ix.snapshot_keys().await.unwrap();
        assert_eq!(ix.keys.read().unwrap().as_ref().unwrap().keys.len(), 3);
        // A sync whose tip is still below the snapshot seeds nothing yet...
        assert_eq!(ix.sync().await.unwrap(), 0);
        assert!(store.key_state_at(&quiet, 150).await.unwrap().is_none());
        // ...the next one past it does, without a new snapshot.
        chain.0.lock().unwrap().slot = 200;
        ix.sync().await.unwrap();
        assert_eq!(
            store.key_state_at(&quiet, 100).await.unwrap(),
            Some(locked(2, 6))
        );
        assert_eq!(store.key_state_at(&old, 119).await.unwrap(), None);
        assert_eq!(
            store.key_state_at(&old, 120).await.unwrap(),
            Some(locked(4, 5))
        );
        assert_eq!(
            store.key_state_at(&new, 130).await.unwrap(),
            Some(new_state)
        );
        // Seeded once.
        ix.snapshot_keys().await.unwrap();
        chain.0.lock().unwrap().slot = 210;
        ix.sync().await.unwrap();
        let h = store.key_history().await.unwrap();
        assert_eq!(h.events[&falcon_key_address(&quiet)].len(), 1);
        assert_eq!(h.events[&falcon_key_address(&old)].len(), 2);
        let snap = ix.keys.read().unwrap().clone().unwrap();
        assert_eq!(snap.slot, 190);
        assert_eq!(
            snap.keys[&new].key_hash,
            <[u8; 32]>::from(Sha256::digest([0u8; 1024]))
        );
    }
}
