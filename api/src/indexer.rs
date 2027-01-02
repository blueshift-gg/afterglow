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
        let mut stakes = StakeCache::default();
        while let Some(r) = fetched.next().await {
            let (s, tx) = r?;
            if let Some(tx) = &tx {
                let mut d = decode(tx, &self.schedule)?;
                self.resolve_quorum_ops(&mut d, &mut stakes).await?;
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

    async fn fetch_quorum(&self, quorum: Pubkey, min_slot: u64) -> Result<Tracked> {
        let Some(data) = self.chain.quorum_account(&quorum, min_slot).await? else {
            return Ok(Tracked::Unknown);
        };
        let Ok(q) = afterglow::Quorum::parse(&afterglow::ID, &data) else {
            return Ok(Tracked::Unknown);
        };
        let ranks = (0..q.bitmap_len())
            .filter(|r| q.has_signed(*r))
            .map(|r| r as u16)
            .collect();
        Ok(if q.is_final() {
            Tracked::NewFinal {
                slot: q.slot(),
                epoch: q.epoch(),
                message: *q.message(),
                signed_stake: q.signed_stake(),
                total_stake: q.total_stake(),
                bitmap_len: q.bitmap_len() as u32,
                ranks,
                changed: false,
            }
        } else {
            Tracked::Open {
                open: crate::decode::OpenQuorum {
                    quorum,
                    slot: q.slot(),
                    epoch: q.epoch(),
                    message: *q.message(),
                    ranks,
                },
                dirty: true,
            }
        })
    }

    /// Resolves `OPEN`/`VERIFY`/`CLOSE` ops into [`Record`]s so stores only
    /// keep lightweight `open_quorums` state and share one threshold /
    /// finalization implementation here. When `d.has_inner` is `true`, only
    /// existing `open_quorums` rows are updated or closed for quorums that
    /// did not already emit a `Finalized` or `Signed` event in this tx.
    async fn resolve_quorum_ops(
        &self,
        d: &mut crate::decode::Decoded,
        stakes: &mut StakeCache,
    ) -> Result<()> {
        use crate::decode::{Finalized, OpenQuorum, QuorumOp, Record};
        use crate::locked::meets_threshold;
        use std::collections::{BTreeMap, BTreeSet};

        if d.quorum_ops.is_empty() {
            return Ok(());
        }
        let emitted: BTreeSet<Pubkey> = if d.has_inner {
            d.records
                .iter()
                .filter_map(|r| match r {
                    Record::Finalized(f) => Some(f.quorum),
                    Record::Signed { quorum, .. } => Some(*quorum),
                    _ => None,
                })
                .collect()
        } else {
            BTreeSet::new()
        };
        let mut tracked: BTreeMap<Pubkey, Tracked> = BTreeMap::new();
        let mut chain_checked: BTreeSet<Pubkey> = BTreeSet::new();
        for op in std::mem::take(&mut d.quorum_ops) {
            match op {
                QuorumOp::Open {
                    quorum,
                    slot,
                    epoch,
                    message,
                } => {
                    tracked.insert(
                        quorum,
                        Tracked::Open {
                            open: OpenQuorum {
                                quorum,
                                slot,
                                epoch,
                                message,
                                ranks: BTreeSet::new(),
                            },
                            dirty: true,
                        },
                    );
                }
                QuorumOp::Close { quorum } => {
                    if emitted.contains(&quorum) {
                        continue;
                    }
                    let keep = matches!(
                        tracked.get(&quorum),
                        Some(
                            Tracked::NewFinal { .. }
                                | Tracked::AlreadyFinal { .. }
                                | Tracked::Unknown
                        )
                    );
                    if !keep {
                        tracked.insert(quorum, Tracked::Closed);
                    }
                }
                QuorumOp::Verify { quorum, ranks } => {
                    if emitted.contains(&quorum) {
                        continue;
                    }
                    let entry = match tracked.entry(quorum) {
                        std::collections::btree_map::Entry::Occupied(e) => e.into_mut(),
                        std::collections::btree_map::Entry::Vacant(e) => {
                            let loaded = if let Some(open) = self.store.open_quorum(&quorum).await?
                            {
                                Tracked::Open { open, dirty: false }
                            } else if d.has_inner {
                                Tracked::Unknown
                            } else if let Some(f) = self.store.finalized_signers(&quorum).await? {
                                Tracked::AlreadyFinal {
                                    epoch: f.epoch,
                                    signed_stake: f.signed_stake,
                                    signers: f.signers,
                                    added: Vec::new(),
                                }
                            } else {
                                chain_checked.insert(quorum);
                                self.fetch_quorum(quorum, d.slot).await?
                            };
                            e.insert(loaded)
                        }
                    };
                    match entry {
                        Tracked::Open { open, dirty } => {
                            let mut added_any = false;
                            for r in ranks {
                                if open.ranks.insert(r) {
                                    added_any = true;
                                }
                            }
                            if added_any {
                                *dirty = true;
                                if !d.has_inner {
                                    if let Some(set) = stakes.get(self, open.epoch).await? {
                                        let total_stake = set.total();
                                        let signed_stake =
                                            stake_sum(set, open.ranks.iter().copied());
                                        if total_stake > 0
                                            && meets_threshold(signed_stake, total_stake)
                                        {
                                            let slot = open.slot;
                                            let epoch = open.epoch;
                                            let message = open.message;
                                            let final_ranks = std::mem::take(&mut open.ranks);
                                            *entry = Tracked::NewFinal {
                                                slot,
                                                epoch,
                                                message,
                                                signed_stake,
                                                total_stake,
                                                bitmap_len: set.entries.len() as u32,
                                                ranks: final_ranks,
                                                changed: false,
                                            };
                                        }
                                    } else if chain_checked.insert(quorum) {
                                        // Stake set for this epoch was pruned before snapshot:
                                        // recover from the live Quorum account if still onchain.
                                        match self.fetch_quorum(quorum, d.slot).await? {
                                            f @ Tracked::NewFinal { .. } => *entry = f,
                                            Tracked::Open { open: fetched, .. } => {
                                                open.ranks.extend(fetched.ranks);
                                            }
                                            _ => {}
                                        }
                                    }
                                }
                            }
                        }
                        Tracked::NewFinal {
                            bitmap_len,
                            ranks: seen,
                            changed,
                            ..
                        } => {
                            for r in ranks {
                                if (r as usize) < *bitmap_len as usize && seen.insert(r) {
                                    *changed = true;
                                }
                            }
                        }
                        Tracked::AlreadyFinal { signers, added, .. } => {
                            for r in ranks {
                                if signers.insert(r) {
                                    added.push(r);
                                }
                            }
                        }
                        Tracked::Closed | Tracked::Unknown => {}
                    }
                }
            }
        }
        for (quorum, state) in tracked {
            match state {
                Tracked::Open { open, dirty: true } => d.records.push(Record::Open(open)),
                Tracked::NewFinal {
                    slot,
                    epoch,
                    message,
                    mut signed_stake,
                    total_stake,
                    bitmap_len,
                    ranks,
                    changed,
                } => {
                    // Load the epoch's stake set into the store now so
                    // Store::apply can credit last_signed immediately.
                    if let Some(set) = stakes.get(self, epoch).await? {
                        if changed {
                            signed_stake = stake_sum(set, ranks.iter().copied());
                        }
                    }
                    let bitmap = build_bitmap(bitmap_len as usize, &ranks);
                    d.records.push(Record::Finalized(Finalized {
                        slot,
                        epoch,
                        quorum,
                        message,
                        signed_stake,
                        total_stake,
                        bitmap,
                        bitmap_len,
                    }));
                }
                Tracked::AlreadyFinal {
                    epoch,
                    mut signed_stake,
                    mut signers,
                    mut added,
                } if !added.is_empty() => {
                    if let Some(set) = stakes.get(self, epoch).await? {
                        signed_stake = stake_sum(set, signers.iter().copied());
                    } else if let Tracked::NewFinal {
                        signed_stake: acct_stake,
                        ranks: acct_ranks,
                        ..
                    } = self.fetch_quorum(quorum, d.slot).await?
                    {
                        for r in acct_ranks {
                            if signers.insert(r) {
                                added.push(r);
                            }
                        }
                        signed_stake = signed_stake.max(acct_stake);
                    }
                    d.records.push(Record::Signed {
                        quorum,
                        ranks: added,
                        signed_stake,
                    });
                }
                Tracked::Closed => d.records.push(Record::Close { quorum }),
                Tracked::Open { dirty: false, .. }
                | Tracked::AlreadyFinal { .. }
                | Tracked::Unknown => {}
            }
        }
        Ok(())
    }

    /// Stores each new epoch's stake set and returns the `(min, max)` epoch
    /// range of the non-empty stake sets currently onchain, or `None` if no
    /// non-empty set was found or any stake-set account failed to parse.
    pub async fn snapshot_stakes(&self) -> Result<Option<(u64, u64)>> {
        let known = self.store.stake_set_epochs().await?;
        let mut range: Option<(u64, u64)> = None;
        let mut incomplete = false;
        for data in self.chain.stake_sets().await? {
            let Ok(set) = afterglow::stakes::StakeSet::parse_data(&data) else {
                tracing::warn!("unparseable epoch-stakes account");
                incomplete = true;
                continue;
            };
            if set.is_empty() {
                continue;
            }
            let epoch = set.epoch();
            range = Some(match range {
                None => (epoch, epoch),
                Some((lo, hi)) => (lo.min(epoch), hi.max(epoch)),
            });
            if known.contains(&epoch) {
                continue;
            }
            let entries: Vec<(Pubkey, u64)> = (0..set.len())
                .filter_map(|r| set.entry(r))
                .map(|(v, s)| (Pubkey::new_from_array(*v), s))
                .collect();
            self.store.put_stake_set(epoch, &entries).await?;
            tracing::info!(epoch, validators = entries.len(), "stored stake set");
        }
        Ok(if incomplete { None } else { range })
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

enum Tracked {
    Open {
        open: crate::decode::OpenQuorum,
        dirty: bool,
    },
    NewFinal {
        slot: u64,
        epoch: u64,
        message: [u8; afterglow::MESSAGE_LEN],
        signed_stake: u64,
        total_stake: u64,
        bitmap_len: u32,
        ranks: std::collections::BTreeSet<u16>,
        changed: bool,
    },
    AlreadyFinal {
        epoch: u64,
        signed_stake: u64,
        signers: std::collections::BTreeSet<u16>,
        added: Vec<u16>,
    },
    Closed,
    Unknown,
}

/// Per-`gap_fill` cache of epoch stake sets. Refreshes from chain when an
/// epoch is missing and either no refresh ran yet or the epoch is newer than
/// the newest stake set returned by the last `snapshot_stakes` refresh; errors
/// if a non-pruned epoch is still absent so `gap_fill` retries instead of
/// missing a checkpoint or update.
#[derive(Default)]
struct StakeCache {
    sets: HashMap<u64, Option<crate::store::StakeSetRow>>,
    chain_epochs: Option<(u64, u64)>,
}

impl StakeCache {
    async fn get<C: Chain>(
        &mut self,
        indexer: &Indexer<C>,
        epoch: u64,
    ) -> Result<Option<&crate::store::StakeSetRow>> {
        if !self.sets.contains_key(&epoch) {
            let mut set = indexer.store.stake_set(epoch).await?;
            if set.is_none() && self.chain_epochs.is_none_or(|(_, max)| epoch > max) {
                match indexer.snapshot_stakes().await? {
                    Some(range) => {
                        self.chain_epochs = Some(range);
                        if (range.0..=range.1).contains(&epoch) {
                            set = indexer.store.stake_set(epoch).await?;
                        }
                    }
                    None => set = indexer.store.stake_set(epoch).await?,
                }
            }
            if set.is_none() && !self.chain_epochs.is_some_and(|(min_e, _)| epoch < min_e) {
                return Err(anyhow!("stake set for epoch {epoch} not yet available"));
            }
            self.sets.insert(epoch, set);
        }
        Ok(self.sets.get(&epoch).and_then(Option::as_ref))
    }
}

fn build_bitmap(bitmap_len: usize, ranks: &std::collections::BTreeSet<u16>) -> Vec<u8> {
    let mut bitmap = vec![0u8; bitmap_len.div_ceil(8)];
    for &r in ranks {
        if (r as usize) < bitmap_len {
            bitmap[r as usize / 8] |= 1 << (r % 8);
        }
    }
    bitmap
}

fn stake_sum(set: &crate::store::StakeSetRow, ranks: impl IntoIterator<Item = u16>) -> u64 {
    ranks
        .into_iter()
        .filter_map(|r| set.entries.get(r as usize).map(|(_, s)| *s))
        .sum()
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
                if let Err(e) = indexer.store.prune().await {
                    tracing::warn!(error = %format!("{e:#}"), "pruning failed");
                }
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
        async fn open_quorum(&self, q: &Pubkey) -> Result<Option<crate::decode::OpenQuorum>> {
            self.inner.open_quorum(q).await
        }
        async fn finalized_signers(
            &self,
            q: &Pubkey,
        ) -> Result<Option<crate::store::FinalizedQuorum>> {
            self.inner.finalized_signers(q).await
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
        let ix = indexer_with(chain, store.clone(), from).await;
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

    fn quorum_account_data(
        slot: u64,
        epoch: u64,
        stakes: (u64, u64),
        finalized: bool,
        msg: &[u8; afterglow::MESSAGE_LEN],
        bitmap_len: u32,
        ranks: &[u16],
    ) -> Vec<u8> {
        let (signed, total) = stakes;
        let signers = ranks.len() as u32;
        let mut d = vec![0u8; afterglow::quorum_len(bitmap_len as usize)];
        d[..8].copy_from_slice(&afterglow::QUORUM_DISC);
        d[afterglow::Q_SLOT..afterglow::Q_SLOT + 8].copy_from_slice(&slot.to_le_bytes());
        d[afterglow::Q_EPOCH..afterglow::Q_EPOCH + 8].copy_from_slice(&epoch.to_le_bytes());
        d[afterglow::Q_TOTAL..afterglow::Q_TOTAL + 8].copy_from_slice(&total.to_le_bytes());
        d[afterglow::Q_SIGNED..afterglow::Q_SIGNED + 8].copy_from_slice(&signed.to_le_bytes());
        d[afterglow::Q_SIGNERS..afterglow::Q_SIGNERS + 4].copy_from_slice(&signers.to_le_bytes());
        d[afterglow::Q_STATUS] = finalized as u8;
        d[afterglow::Q_MESSAGE..afterglow::Q_MESSAGE + afterglow::MESSAGE_LEN].copy_from_slice(msg);
        d[afterglow::Q_BITMAP_LEN..afterglow::Q_BITMAP_LEN + 4]
            .copy_from_slice(&bitmap_len.to_le_bytes());
        let bm = bitmap(bitmap_len as usize, ranks);
        d[afterglow::Q_BITMAP..afterglow::Q_BITMAP + bm.len()].copy_from_slice(&bm);
        d
    }

    fn without_inner(mut t: crate::decode::RpcTransaction) -> crate::decode::RpcTransaction {
        t.meta.as_mut().unwrap().inner_instructions = None;
        t
    }

    async fn indexer_with(
        chain: Arc<FakeChain>,
        store: Arc<dyn Store>,
        from: u64,
    ) -> Indexer<FakeChain> {
        Indexer::new(
            chain,
            store,
            from,
            Arc::new(Health::default()),
            Arc::default(),
        )
        .await
        .unwrap()
    }

    #[tokio::test]
    async fn gap_fill_reconstructs_checkpoints_without_inner_instructions() {
        for (name, store) in crate::store::tests::stores().await {
            let chain = Arc::new(FakeChain::new());
            let (a, b, c) = (pk(1), pk(2), pk(3));
            // FakeChain uses 32-slot epochs: slot 128 is epoch 4.
            // Stake set is NOT pre-stored: gap_fill must snapshot it on demand.
            chain.0.lock().unwrap().stake_sets = vec![stake_data(4, &[(a, 59), (b, 1), (c, 40)])];
            let table = Pubkey::new_from_array(afterglow::stakes::STAKES_CURRENT);
            let msg = message(128, 0xaa);
            let q = afterglow_client::ix::quorum_address(128, &msg);
            chain.push(without_inner(tx(
                sig(1),
                129,
                &[afterglow_client::ix::open(&pk(9), &table, &msg)],
                &[],
                false,
            )));
            // 59/100 stays open (< 60%).
            chain.push(without_inner(tx(
                sig(2),
                130,
                &[afterglow_client::ix::verify(
                    &q,
                    &table,
                    &[(0, a, [1; 666]), (0, a, [1; 666])],
                )],
                &[],
                false,
            )));
            let ix = indexer_with(chain.clone(), store.clone(), 0).await;
            ix.sync().await.unwrap();
            assert!(store.checkpoint(128).await.unwrap().is_none(), "{name}");
            assert!(store.open_quorum(&q).await.unwrap().is_some(), "{name}");

            // Restart with a fresh Indexer instance sharing the same store.
            // Duplicate rank 0 must not double-count; rank 1 hits exactly 60/100.
            chain.push(without_inner(tx(
                sig(3),
                130,
                &[afterglow_client::ix::verify(
                    &q,
                    &table,
                    &[(0, a, [1; 666]), (1, b, [2; 666])],
                )],
                &[],
                false,
            )));
            // Post-final duplicate verify adds no update tx.
            chain.push(without_inner(tx(
                sig(4),
                131,
                &[afterglow_client::ix::verify(
                    &q,
                    &table,
                    &[(1, b, [2; 666])],
                )],
                &[],
                false,
            )));
            // Post-final new signer appends update and credits last_signed.
            chain.push(without_inner(tx(
                sig(5),
                132,
                &[afterglow_client::ix::verify(
                    &q,
                    &table,
                    &[(2, c, [3; 666])],
                )],
                &[],
                false,
            )));
            chain.push(without_inner(tx(
                sig(6),
                200,
                &[afterglow_client::ix::close(&q, &pk(9))],
                &[],
                false,
            )));
            let ix2 = indexer_with(chain, store.clone(), 0).await;
            ix2.sync().await.unwrap();
            let cp = store
                .checkpoint(128)
                .await
                .unwrap()
                .expect("checkpoint indexed");
            assert_eq!(cp.quorum, q, "{name}");
            assert_eq!(cp.epoch, 4, "{name}");
            assert_eq!(cp.signed_stake, 100, "{name}");
            assert_eq!(cp.total_stake, 100, "{name}");
            assert_eq!(cp.signer_count, 3, "{name}");
            assert_eq!(cp.signers, vec![0, 1, 2], "{name}");
            assert_eq!(cp.txs, vec![sig(3), sig(5)], "{name}");
            let ls = store.last_signed().await.unwrap();
            assert_eq!(
                (ls.get(&a), ls.get(&b), ls.get(&c)),
                (Some(&128), Some(&128), Some(&128)),
                "{name}"
            );
            assert!(store.open_quorum(&q).await.unwrap().is_none(), "{name}");
        }
    }

    #[tokio::test]
    async fn gap_fill_folds_same_tx_ops_and_cleans_unfinalized_close() {
        for (name, store) in crate::store::tests::stores().await {
            let chain = Arc::new(FakeChain::new());
            let (a, b, c) = (pk(1), pk(2), pk(3));
            chain.0.lock().unwrap().stake_sets = vec![stake_data(4, &[(a, 40), (b, 30), (c, 30)])];
            let table = Pubkey::new_from_array(afterglow::stakes::STAKES_CURRENT);
            let msg1 = message(128, 0x11);
            let q1 = afterglow_client::ix::quorum_address(128, &msg1);
            // Same tx: OPEN -> VERIFY(<60%) -> VERIFY(>=60%) -> VERIFY(extra) -> CLOSE.
            chain.push(without_inner(tx(
                sig(1),
                129,
                &[
                    afterglow_client::ix::open(&pk(9), &table, &msg1),
                    afterglow_client::ix::verify(&q1, &table, &[(0, a, [1; 666])]),
                    afterglow_client::ix::verify(&q1, &table, &[(1, b, [2; 666])]),
                    afterglow_client::ix::verify(&q1, &table, &[(2, c, [3; 666])]),
                    afterglow_client::ix::close(&q1, &pk(9)),
                ],
                &[],
                false,
            )));
            let msg2 = message(136, 0x22);
            let q2 = afterglow_client::ix::quorum_address(136, &msg2);
            // Same tx: unfinalized quorum opened, partially verified, then closed.
            chain.push(without_inner(tx(
                sig(2),
                137,
                &[
                    afterglow_client::ix::open(&pk(9), &table, &msg2),
                    afterglow_client::ix::verify(&q2, &table, &[(0, a, [1; 666])]),
                    afterglow_client::ix::close(&q2, &pk(9)),
                ],
                &[],
                false,
            )));
            // Cross-tx: unfinalized quorum opened in tx 3, closed in tx 4 (even with inner_instructions present).
            let msg3 = message(144, 0x33);
            let q3 = afterglow_client::ix::quorum_address(144, &msg3);
            chain.push(without_inner(tx(
                sig(3),
                145,
                &[
                    afterglow_client::ix::open(&pk(9), &table, &msg3),
                    afterglow_client::ix::verify(&q3, &table, &[(0, a, [1; 666])]),
                ],
                &[],
                false,
            )));
            chain.push(tx(
                sig(4),
                146,
                &[afterglow_client::ix::close(&q3, &pk(9))],
                &[],
                false,
            ));
            let ix = indexer_with(chain, store.clone(), 0).await;
            ix.sync().await.unwrap();
            let cp = store.checkpoint(128).await.unwrap().expect("folded");
            assert_eq!(cp.signed_stake, 100, "{name}");
            assert_eq!(cp.signers, vec![0, 1, 2], "{name}");
            assert_eq!(cp.txs, vec![sig(1)], "{name}");
            assert!(store.open_quorum(&q1).await.unwrap().is_none(), "{name}");
            assert!(store.open_quorum(&q2).await.unwrap().is_none(), "{name}");
            assert!(store.open_quorum(&q3).await.unwrap().is_none(), "{name}");
            assert!(store.checkpoint(136).await.unwrap().is_none(), "{name}");
            assert!(store.checkpoint(144).await.unwrap().is_none(), "{name}");
        }
    }

    #[tokio::test]
    async fn gap_fill_recovers_mid_checkpoint_from_quorum_account_when_open_preceded_from_slot() {
        for (name, store) in crate::store::tests::stores().await {
            let chain = Arc::new(FakeChain::new());
            let (a, b) = (pk(1), pk(2));
            chain.0.lock().unwrap().stake_sets = vec![stake_data(4, &[(a, 40), (b, 60)])];
            let table = Pubkey::new_from_array(afterglow::stakes::STAKES_CURRENT);
            let msg1 = message(128, 0xbb);
            let q1 = afterglow_client::ix::quorum_address(128, &msg1);
            // Case 1: quorum is already finalized onchain when recovered.
            chain.0.lock().unwrap().quorums.insert(
                q1,
                quorum_account_data(128, 4, (100, 100), true, &msg1, 2, &[0, 1]),
            );
            chain.push(without_inner(tx(
                sig(10),
                130,
                &[afterglow_client::ix::verify(
                    &q1,
                    &table,
                    &[(1, b, [2; 666])],
                )],
                &[],
                false,
            )));
            // Case 2: quorum is still open (<60%) onchain, then this tx pushes it over 60%.
            let msg2 = message(160, 0xcc);
            let q2 = afterglow_client::ix::quorum_address(160, &msg2);
            chain.0.lock().unwrap().quorums.insert(
                q2,
                quorum_account_data(160, 4, (40, 100), false, &msg2, 2, &[0]),
            );
            chain.push(without_inner(tx(
                sig(11),
                161,
                &[afterglow_client::ix::verify(
                    &q2,
                    &table,
                    &[(1, b, [2; 666])],
                )],
                &[],
                false,
            )));
            // Case 3: quorum account missing (closed before catch-up) or unparseable -> ignored.
            let msg3 = message(192, 0xdd);
            let q3 = afterglow_client::ix::quorum_address(192, &msg3);
            let msg4 = message(224, 0xee);
            let q4 = afterglow_client::ix::quorum_address(224, &msg4);
            chain.0.lock().unwrap().quorums.insert(q4, vec![1, 2, 3]);
            chain.push(without_inner(tx(
                sig(12),
                193,
                &[afterglow_client::ix::verify(
                    &q3,
                    &table,
                    &[(1, b, [2; 666])],
                )],
                &[],
                false,
            )));
            chain.push(without_inner(tx(
                sig(13),
                225,
                &[afterglow_client::ix::verify(
                    &q4,
                    &table,
                    &[(1, b, [2; 666])],
                )],
                &[],
                false,
            )));
            let ix = indexer_with(chain, store.clone(), 130).await;
            ix.sync().await.unwrap();
            let cp1 = store
                .checkpoint(128)
                .await
                .unwrap()
                .expect("recovered finalized quorum");
            assert_eq!(cp1.signed_stake, 100, "{name}");
            assert_eq!(cp1.signers, vec![0, 1], "{name}");
            assert_eq!(cp1.txs, vec![sig(10)], "{name}");
            let cp2 = store
                .checkpoint(160)
                .await
                .unwrap()
                .expect("recovered open quorum");
            assert_eq!(cp2.signed_stake, 100, "{name}");
            assert_eq!(cp2.signers, vec![0, 1], "{name}");
            assert_eq!(cp2.txs, vec![sig(11)], "{name}");
            assert!(store.open_quorum(&q2).await.unwrap().is_none(), "{name}");
            assert!(store.checkpoint(192).await.unwrap().is_none(), "{name}");
            assert!(store.checkpoint(224).await.unwrap().is_none(), "{name}");
            let ls = store.last_signed().await.unwrap();
            assert_eq!((ls.get(&a), ls.get(&b)), (Some(&160), Some(&160)), "{name}");
        }
    }

    #[tokio::test]
    async fn gap_fill_handles_stake_rollover_pruned_epoch_and_mixed_emit_fallback() {
        for (name, store) in crate::store::tests::stores().await {
            let chain = Arc::new(FakeChain::new());
            let (a, b) = (pk(1), pk(2));
            let table = Pubkey::new_from_array(afterglow::stakes::STAKES_CURRENT);
            // Only epoch 5 is initially served; epoch 4 is pruned and epoch 6 lags.
            chain.0.lock().unwrap().stake_sets = vec![stake_data(5, &[(a, 60), (b, 40)])];

            // Pre-insert a finalized checkpoint for pruned epoch 4 (slot 128) to confirm
            // a fallback post-final VERIFY preserves its signed_stake (60) instead of 0.
            let msg4 = message(128, 0x44);
            let q4 = afterglow_client::ix::quorum_address(128, &msg4);
            chain.push(tx(
                sig(1),
                129,
                &[verify_ix(&q4)],
                &[(
                    0,
                    finalized_emit(PROGRAM, &q4, 128, 4, 60, 100, &msg4, 2, &[0]),
                )],
                false,
            ));
            chain.push(without_inner(tx(
                sig(2),
                130,
                &[afterglow_client::ix::verify(
                    &q4,
                    &table,
                    &[(1, b, [2; 666])],
                )],
                &[],
                false,
            )));
            // Epoch 5 (slot 160): fallback OPEN finalized by EMIT.
            let msg5 = message(160, 0x55);
            let q5 = afterglow_client::ix::quorum_address(160, &msg5);
            chain.push(without_inner(tx(
                sig(3),
                161,
                &[afterglow_client::ix::open(&pk(9), &table, &msg5)],
                &[],
                false,
            )));
            chain.push(tx(
                sig(4),
                162,
                &[verify_ix(&q5)],
                &[(
                    0,
                    finalized_emit(PROGRAM, &q5, 160, 5, 60, 100, &msg5, 2, &[0]),
                )],
                false,
            ));
            // Epoch 6 (slot 192): stake set not yet returned by RPC -> gap_fill must fail
            // before advancing the cursor to tx 6.
            let msg6 = message(192, 0x66);
            let q6 = afterglow_client::ix::quorum_address(192, &msg6);
            chain.push(without_inner(tx(
                sig(5),
                193,
                &[afterglow_client::ix::open(&pk(9), &table, &msg6)],
                &[],
                false,
            )));
            chain.push(without_inner(tx(
                sig(6),
                194,
                &[afterglow_client::ix::verify(
                    &q6,
                    &table,
                    &[(0, a, [1; 666])],
                )],
                &[],
                false,
            )));

            let ix = indexer_with(chain.clone(), store.clone(), 0).await;
            let err = ix.sync().await.unwrap_err();
            assert!(err.to_string().contains("epoch 6"), "{name}: {err}");
            assert_eq!(store.cursor().await.unwrap(), Some((193, sig(5))), "{name}");
            // Epoch 4 post-final fallback preserved signed_stake = 60 (never fabricated 0).
            let cp4 = store.checkpoint(128).await.unwrap().unwrap();
            assert_eq!(cp4.signed_stake, 60, "{name}");
            assert_eq!(cp4.signers, vec![0, 1], "{name}");
            // Epoch 5 fallback OPEN was cleared by EMIT finalization.
            assert!(store.open_quorum(&q5).await.unwrap().is_none(), "{name}");
            assert!(store.checkpoint(160).await.unwrap().is_some(), "{name}");

            // Once epoch 6 rolls onto the RPC, retry succeeds and finalizes slot 192.
            chain.0.lock().unwrap().stake_sets = vec![
                stake_data(6, &[(a, 60), (b, 40)]),
                stake_data(5, &[(a, 60), (b, 40)]),
            ];
            ix.sync().await.unwrap();
            let cp6 = store
                .checkpoint(192)
                .await
                .unwrap()
                .expect("epoch 6 finalized on retry");
            assert_eq!(cp6.signed_stake, 60, "{name}");
            assert_eq!(cp6.signers, vec![0], "{name}");
            assert_eq!(store.cursor().await.unwrap(), Some((194, sig(6))), "{name}");
        }
    }

    #[tokio::test]
    async fn gap_fill_tracks_open_quorum_across_null_empty_null_mode_switch() {
        for (name, store) in crate::store::tests::stores().await {
            let chain = Arc::new(FakeChain::new());
            let (a, b, c) = (pk(1), pk(2), pk(3));
            chain.0.lock().unwrap().stake_sets = vec![stake_data(4, &[(a, 20), (b, 20), (c, 20)])];
            let table = Pubkey::new_from_array(afterglow::stakes::STAKES_CURRENT);
            let msg = message(128, 0x77);
            let q = afterglow_client::ix::quorum_address(128, &msg);
            let msg_other = message(136, 0x78);
            let q_other = afterglow_client::ix::quorum_address(136, &msg_other);
            // Tx 1 (innerInstructions: null): OPEN q + VERIFY [0] (20/60) and OPEN q_other.
            chain.push(without_inner(tx(
                sig(1),
                129,
                &[
                    afterglow_client::ix::open(&pk(9), &table, &msg),
                    afterglow_client::ix::verify(&q, &table, &[(0, a, [1; 666])]),
                    afterglow_client::ix::open(&pk(9), &table, &msg_other),
                ],
                &[],
                false,
            )));
            // Tx 2 (innerInstructions: [...]): q_other emits Finalized (with VERIFY/CLOSE ops)
            // while q runs an intermediate non-finalizing VERIFY [1] (40/60) in the same tx.
            chain.push(tx(
                sig(2),
                130,
                &[
                    afterglow_client::ix::verify(
                        &q_other,
                        &table,
                        &[(0, a, [1; 666]), (1, b, [2; 666])],
                    ),
                    afterglow_client::ix::close(&q_other, &pk(9)),
                    afterglow_client::ix::verify(&q, &table, &[(1, b, [2; 666])]),
                ],
                &[(
                    0,
                    finalized_emit(PROGRAM, &q_other, 136, 4, 40, 60, &msg_other, 3, &[0, 1]),
                )],
                false,
            ));
            // Tx 3 (innerInstructions: null): VERIFY [2] pushes total to 60/60 (100%).
            chain.push(without_inner(tx(
                sig(3),
                131,
                &[afterglow_client::ix::verify(
                    &q,
                    &table,
                    &[(2, c, [3; 666])],
                )],
                &[],
                false,
            )));
            let ix = indexer_with(chain.clone(), store.clone(), 0).await;
            ix.sync().await.unwrap();
            let cp = store
                .checkpoint(128)
                .await
                .unwrap()
                .expect("mode-switch checkpoint finalized");
            assert_eq!(cp.signed_stake, 60, "{name}");
            assert_eq!(cp.signers, vec![0, 1, 2], "{name}");
            assert_eq!(cp.txs, vec![sig(3)], "{name}");
            assert!(store.open_quorum(&q).await.unwrap().is_none(), "{name}");
            assert!(store.checkpoint(136).await.unwrap().is_some(), "{name}");
            assert!(
                store.open_quorum(&q_other).await.unwrap().is_none(),
                "{name}"
            );
            assert!(
                chain.0.lock().unwrap().quorum_min_slots.is_empty(),
                "{name}"
            );
        }
    }

    #[tokio::test]
    async fn gap_fill_recovers_open_and_final_quorums_on_pruned_epoch_with_min_context_slot() {
        for (name, store) in crate::store::tests::stores().await {
            let chain = Arc::new(FakeChain::new());
            let (a, b) = (pk(1), pk(2));
            let table = Pubkey::new_from_array(afterglow::stakes::STAKES_CURRENT);
            // Only epoch 5 is served; epoch 4 is already pruned.
            chain.0.lock().unwrap().stake_sets = vec![stake_data(5, &[(a, 60), (b, 40)])];

            // Case 1: existing open_quorums row from epoch 4 hits pruned stake set on VERIFY,
            // falling back to live finalized Quorum account at min_context_slot = tx.slot.
            let msg1 = message(128, 0x81);
            let q1 = afterglow_client::ix::quorum_address(128, &msg1);
            chain.0.lock().unwrap().quorums.insert(
                q1,
                quorum_account_data(128, 4, (100, 100), true, &msg1, 2, &[0, 1]),
            );
            chain.push(without_inner(tx(
                sig(1),
                129,
                &[afterglow_client::ix::open(&pk(9), &table, &msg1)],
                &[],
                false,
            )));
            chain.push(without_inner(tx(
                sig(2),
                130,
                &[afterglow_client::ix::verify(
                    &q1,
                    &table,
                    &[(0, a, [1; 666]), (1, b, [2; 666])],
                )],
                &[],
                false,
            )));

            // Case 2: missed OPEN on pruned epoch 4 recovered directly from finalized Quorum account.
            let msg2 = message(136, 0x82);
            let q2 = afterglow_client::ix::quorum_address(136, &msg2);
            chain.0.lock().unwrap().quorums.insert(
                q2,
                quorum_account_data(136, 4, (60, 100), true, &msg2, 2, &[0]),
            );
            chain.push(without_inner(tx(
                sig(3),
                137,
                &[afterglow_client::ix::verify(
                    &q2,
                    &table,
                    &[(0, a, [1; 666])],
                )],
                &[],
                false,
            )));

            // Case 3: existing open_quorums row on pruned epoch 4 whose live Quorum account
            // is still open merges ranks from the account into open_quorums.
            let msg3 = message(144, 0x83);
            let q3 = afterglow_client::ix::quorum_address(144, &msg3);
            chain.0.lock().unwrap().quorums.insert(
                q3,
                quorum_account_data(144, 4, (40, 100), false, &msg3, 2, &[0]),
            );
            chain.push(without_inner(tx(
                sig(4),
                145,
                &[afterglow_client::ix::open(&pk(9), &table, &msg3)],
                &[],
                false,
            )));
            chain.push(without_inner(tx(
                sig(5),
                146,
                &[afterglow_client::ix::verify(
                    &q3,
                    &table,
                    &[(1, b, [2; 666])],
                )],
                &[],
                false,
            )));

            // Case 4: already-final checkpoint on pruned epoch 4 recovers signed_stake from
            // the live finalized Quorum account when a late fallback VERIFY arrives.
            let msg4 = message(152, 0x84);
            let q4 = afterglow_client::ix::quorum_address(152, &msg4);
            chain.0.lock().unwrap().quorums.insert(
                q4,
                quorum_account_data(152, 4, (100, 100), true, &msg4, 2, &[0, 1]),
            );
            chain.push(tx(
                sig(6),
                153,
                &[verify_ix(&q4)],
                &[(
                    0,
                    finalized_emit(PROGRAM, &q4, 152, 4, 60, 100, &msg4, 2, &[0]),
                )],
                false,
            ));
            chain.push(without_inner(tx(
                sig(7),
                154,
                &[afterglow_client::ix::verify(
                    &q4,
                    &table,
                    &[(1, b, [2; 666])],
                )],
                &[],
                false,
            )));
            // Follow-up VERIFY for rank 1 (already absorbed from the live account) emits no duplicate update.
            chain.push(without_inner(tx(
                sig(8),
                155,
                &[afterglow_client::ix::verify(
                    &q4,
                    &table,
                    &[(1, b, [2; 666])],
                )],
                &[],
                false,
            )));

            let ix = indexer_with(chain.clone(), store.clone(), 0).await;
            ix.sync().await.unwrap();
            let cp1 = store
                .checkpoint(128)
                .await
                .unwrap()
                .expect("recovered open");
            assert_eq!(cp1.signed_stake, 100, "{name}");
            assert_eq!(cp1.signers, vec![0, 1], "{name}");
            assert!(store.open_quorum(&q1).await.unwrap().is_none(), "{name}");
            let cp2 = store
                .checkpoint(136)
                .await
                .unwrap()
                .expect("recovered final");
            assert_eq!(cp2.signed_stake, 60, "{name}");
            assert_eq!(cp2.signers, vec![0], "{name}");
            let open3 = store
                .open_quorum(&q3)
                .await
                .unwrap()
                .expect("still open merged");
            assert_eq!(
                open3.ranks.into_iter().collect::<Vec<_>>(),
                vec![0, 1],
                "{name}"
            );
            let cp4 = store
                .checkpoint(152)
                .await
                .unwrap()
                .expect("already final recovered");
            assert_eq!(cp4.signed_stake, 100, "{name}");
            assert_eq!(cp4.signers, vec![0, 1], "{name}");
            assert_eq!(cp4.txs, vec![sig(6), sig(7)], "{name}");
            assert_eq!(
                chain.0.lock().unwrap().quorum_min_slots,
                vec![(q1, 130), (q2, 137), (q3, 146), (q4, 154)],
                "{name}"
            );

            // Corrupt stake-set account makes snapshot_stakes return None so missing epochs retry
            // instead of pruning, while StakeCache::get still reads a sibling epoch written in the same scan.
            chain.0.lock().unwrap().stake_sets =
                vec![stake_data(6, &[(a, 60), (b, 40)]), vec![1, 2, 3]];
            let mut cache = StakeCache::default();
            assert!(cache.get(&ix, 6).await.unwrap().is_some(), "{name}");
            assert!(cache.get(&ix, 7).await.is_err(), "{name}");
        }
    }

    #[tokio::test]
    async fn gap_fill_preserves_already_final_on_same_tx_close_and_is_crash_idempotent() {
        for (name, store) in crate::store::tests::stores().await {
            let chain = Arc::new(FakeChain::new());
            let (a, b, c) = (pk(1), pk(2), pk(3));
            chain.0.lock().unwrap().stake_sets = vec![stake_data(4, &[(a, 40), (b, 30), (c, 30)])];
            let table = Pubkey::new_from_array(afterglow::stakes::STAKES_CURRENT);
            let msg = message(128, 0x91);
            let q = afterglow_client::ix::quorum_address(128, &msg);
            let t1 = without_inner(tx(
                sig(1),
                129,
                &[
                    afterglow_client::ix::open(&pk(9), &table, &msg),
                    afterglow_client::ix::verify(&q, &table, &[(0, a, [1; 666])]),
                ],
                &[],
                false,
            ));
            // t2 finalizes q (40 + 30 = 70 >= 60%).
            let t2 = without_inner(tx(
                sig(2),
                130,
                &[afterglow_client::ix::verify(
                    &q,
                    &table,
                    &[(1, b, [2; 666])],
                )],
                &[],
                false,
            ));
            // t3 exercises Tracked::AlreadyFinal + same-tx CLOSE (keeping the Signed update).
            let t3 = without_inner(tx(
                sig(3),
                131,
                &[
                    afterglow_client::ix::verify(&q, &table, &[(2, c, [3; 666])]),
                    afterglow_client::ix::close(&q, &pk(9)),
                ],
                &[],
                false,
            ));
            chain.push(t1.clone());
            chain.push(t2.clone());
            chain.push(t3.clone());
            // Second quorum: crash after applying t4, t5, AND finalizing/closing t6 before cursor.
            let msg2 = message(136, 0x92);
            let q2 = afterglow_client::ix::quorum_address(136, &msg2);
            let t4 = without_inner(tx(
                sig(4),
                137,
                &[
                    afterglow_client::ix::open(&pk(9), &table, &msg2),
                    afterglow_client::ix::verify(&q2, &table, &[(0, a, [1; 666])]),
                ],
                &[],
                false,
            ));
            let t5 = without_inner(tx(
                sig(5),
                138,
                &[afterglow_client::ix::verify(
                    &q2,
                    &table,
                    &[(1, b, [2; 666])],
                )],
                &[],
                false,
            ));
            let t6 = without_inner(tx(
                sig(6),
                139,
                &[
                    afterglow_client::ix::verify(&q2, &table, &[(2, c, [3; 666])]),
                    afterglow_client::ix::close(&q2, &pk(9)),
                ],
                &[],
                false,
            ));
            chain.push(t4.clone());
            chain.push(t5.clone());
            chain.push(t6.clone());

            let ix = indexer_with(chain.clone(), store.clone(), 0).await;
            // Simulate crashes after applying t1/t2 (final, not yet closed) and t4/t5/t6 (final+close) without cursor.
            let mut stakes = StakeCache::default();
            for t in [&t1, &t2, &t4, &t5, &t6] {
                let mut d = decode(t, &ix.schedule).unwrap();
                ix.resolve_quorum_ops(&mut d, &mut stakes).await.unwrap();
                store.apply(&d).await.unwrap();
            }
            ix.sync().await.unwrap();
            for (slot, quorum, txs) in [
                (128, q, vec![sig(2), sig(3)]),
                (136, q2, vec![sig(5), sig(6)]),
            ] {
                let cp = store.checkpoint(slot).await.unwrap().expect("finalized");
                assert_eq!(cp.signed_stake, 100, "{name}");
                assert_eq!(cp.signers, vec![0, 1, 2], "{name}");
                assert_eq!(cp.txs, txs, "{name}");
                assert!(
                    store.open_quorum(&quorum).await.unwrap().is_none(),
                    "{name}"
                );
            }
            assert!(
                chain.0.lock().unwrap().quorum_min_slots.is_empty(),
                "{name}"
            );
        }
    }

    #[tokio::test]
    async fn gap_fill_switches_from_emit_signed_to_fallback_verify_and_recovers_still_open_across_txs(
    ) {
        for (name, store) in crate::store::tests::stores().await {
            let chain = Arc::new(FakeChain::new());
            let (a, b, c) = (pk(1), pk(2), pk(3));
            chain.0.lock().unwrap().stake_sets = vec![stake_data(4, &[(a, 60), (b, 20), (c, 20)])];
            let table = Pubkey::new_from_array(afterglow::stakes::STAKES_CURRENT);

            // Case 1: EMIT Finalized (60) -> stale open_quorums row cleared by EMIT Signed (80)
            // -> fallback VERIFY deduplicates rank 1 and recomputes signed_stake = 100.
            let msg1 = message(128, 0xa1);
            let q1 = afterglow_client::ix::quorum_address(128, &msg1);
            let t1 = tx(
                sig(1),
                129,
                &[verify_ix(&q1)],
                &[(
                    0,
                    finalized_emit(PROGRAM, &q1, 128, 4, 60, 100, &msg1, 3, &[0]),
                )],
                false,
            );
            let t2 = tx(
                sig(2),
                130,
                &[verify_ix(&q1)],
                &[(0, signed_emit(PROGRAM, &q1, 80, 3, &[1]))],
                false,
            );
            let t3 = without_inner(tx(
                sig(3),
                131,
                &[afterglow_client::ix::verify(
                    &q1,
                    &table,
                    &[(1, b, [2; 666]), (2, c, [3; 666])],
                )],
                &[],
                false,
            ));
            let ix = indexer_with(chain.clone(), store.clone(), 0).await;
            // Apply t1 first, then insert a stale open_quorums row so t2 (Record::Signed) clears it.
            store
                .apply(&decode(&t1, &ix.schedule).unwrap())
                .await
                .unwrap();
            store
                .apply(&crate::store::tests::dtx(
                    99,
                    129,
                    vec![crate::decode::Record::Open(crate::decode::OpenQuorum {
                        quorum: q1,
                        slot: 128,
                        epoch: 4,
                        message: msg1,
                        ranks: std::collections::BTreeSet::new(),
                    })],
                ))
                .await
                .unwrap();
            assert!(store.open_quorum(&q1).await.unwrap().is_some(), "{name}");
            chain.push(t1);
            chain.push(t2);
            chain.push(t3);

            // Case 2: missed OPEN recovered as still-open (<60%) in tx 4 where the live
            // Quorum account already includes rank 2 (real minContextSlot behavior, so
            // added_any is false and persistence depends on dirty: true), then finalized
            // in tx 5 with only one quorum_account RPC call.
            let msg2 = message(136, 0xa2);
            let q2 = afterglow_client::ix::quorum_address(136, &msg2);
            chain.0.lock().unwrap().quorums.insert(
                q2,
                quorum_account_data(136, 4, (40, 100), false, &msg2, 3, &[1, 2]),
            );
            chain.push(without_inner(tx(
                sig(4),
                137,
                &[afterglow_client::ix::verify(
                    &q2,
                    &table,
                    &[(2, c, [3; 666])],
                )],
                &[],
                false,
            )));
            chain.push(without_inner(tx(
                sig(5),
                138,
                &[afterglow_client::ix::verify(
                    &q2,
                    &table,
                    &[(0, a, [1; 666])],
                )],
                &[],
                false,
            )));

            ix.sync().await.unwrap();
            let cp1 = store.checkpoint(128).await.unwrap().expect("cp1");
            assert_eq!(cp1.signed_stake, 100, "{name}");
            assert_eq!(cp1.signers, vec![0, 1, 2], "{name}");
            assert_eq!(cp1.txs, vec![sig(1), sig(2), sig(3)], "{name}");
            assert!(store.open_quorum(&q1).await.unwrap().is_none(), "{name}");
            let cp2 = store.checkpoint(136).await.unwrap().expect("cp2");
            assert_eq!(cp2.signed_stake, 100, "{name}");
            assert_eq!(cp2.signers, vec![0, 1, 2], "{name}");
            assert_eq!(cp2.txs, vec![sig(5)], "{name}");
            assert!(store.open_quorum(&q2).await.unwrap().is_none(), "{name}");
            assert_eq!(
                chain.0.lock().unwrap().quorum_min_slots,
                vec![(q2, 137)],
                "{name}"
            );
        }
    }
}
