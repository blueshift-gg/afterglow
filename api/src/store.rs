//! What the indexer writes and the HTTP handlers read. [`MemStore`] here
//! (tests, and an explicit `DATABASE_URL=memory` dev run);
//! [`crate::pg::PgStore`] in production.
//!
//! Signed events are kept per quorum, not per checkpoint, so they join the
//! checkpoint whichever of the two transactions is indexed first.
//!
//! Key events are ordered by `(slot, transaction index in the block,
//! instruction index)`, the order the program applied them, not by the
//! order they were indexed in.
//!
//! Postgres is kept small: a checkpoint's signers are one bitmap on its row,
//! and [`Store::prune`] forgets old transaction signatures and folds the
//! history of a key with very many events.
//!
//! Each checkpoint stores its [`Derived`] values (locked stake, PQ-final),
//! computed by the indexer. Anything that can change them marks the
//! checkpoint *dirty*: its finalization or a later `Signed` event, its
//! epoch's stake set arriving, a key event or baseline at or before its
//! slot. The indexer re-derives dirty checkpoints after each gap fill
//! ([`crate::indexer`]); the indexer is the only writer.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::Mutex;

use anyhow::Result;
use async_trait::async_trait;
use solana_pubkey::Pubkey;
use solana_signature::Signature;

use crate::decode::{Decoded, KeyChange, OpenQuorum, Record, BASELINE_ORDER};
use crate::keys::{KeyHistory, KeyState};
use crate::locked::Derived;

/// One finalized checkpoint as indexed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CheckpointRow {
    pub slot: u64,
    pub quorum: Pubkey,
    pub message: [u8; afterglow::MESSAGE_LEN],
    pub epoch: u64,
    /// The newest of the finalization event's and later `Signed` events'.
    pub signed_stake: u64,
    pub total_stake: u64,
    /// Ranks in the finalized bitmap and every later `Signed` event.
    pub signer_count: u32,
    /// Those ranks, ascending: filled by [`Store::checkpoint`] and
    /// [`Store::dirty_checkpoints`] only (lists leave it empty).
    pub signers: Vec<u16>,
    /// The finalizing transaction, then the `Signed` ones, oldest first.
    pub txs: Vec<Signature>,
    /// As last derived (all `None` before the first derivation).
    pub derived: Derived,
}

impl CheckpointRow {
    pub fn bank_hash(&self) -> &[u8] {
        &self.message[afterglow::MESSAGE_BANK_HASH..]
    }
}

/// An epoch's stake set: `entries[rank] = (vote, stake)`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StakeSetRow {
    pub epoch: u64,
    pub entries: Vec<(Pubkey, u64)>,
}

impl StakeSetRow {
    pub fn total(&self) -> u64 {
        self.entries.iter().map(|(_, s)| s).sum()
    }

    pub fn rank_of(&self, vote: &Pubkey) -> Option<u16> {
        self.entries
            .iter()
            .position(|(v, _)| v == vote)
            .map(|r| r as u16)
    }
}

/// Stored metadata and signer ranks of an already finalized quorum.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FinalizedQuorum {
    pub epoch: u64,
    pub signed_stake: u64,
    pub signers: BTreeSet<u16>,
}

#[async_trait]
pub trait Store: Send + Sync {
    /// Applies one decoded transaction. Idempotent per signature: returns
    /// `false`, changing nothing, when it was applied before.
    async fn apply(&self, tx: &Decoded) -> Result<bool>;
    /// The newest transaction up to which every older one is applied (the
    /// gap fill's resume point).
    async fn cursor(&self) -> Result<Option<(u64, Signature)>>;
    async fn set_cursor(&self, slot: u64, signature: &Signature) -> Result<()>;
    /// Stores an epoch's stake set (rank = index) unless one is stored.
    async fn put_stake_set(&self, epoch: u64, entries: &[(Pubkey, u64)]) -> Result<()>;
    async fn stake_set(&self, epoch: u64) -> Result<Option<StakeSetRow>>;
    /// Epochs with a stored stake set, ascending.
    async fn stake_set_epochs(&self) -> Result<Vec<u64>>;
    /// An open (unfinalized) quorum tracked for fallback indexing, if any.
    async fn open_quorum(&self, quorum: &Pubkey) -> Result<Option<OpenQuorum>>;
    /// Stored state of an already finalized quorum, if any.
    async fn finalized_signers(&self, quorum: &Pubkey) -> Result<Option<FinalizedQuorum>>;
    /// Every key event, in program order per key.
    async fn key_history(&self) -> Result<KeyHistory>;
    /// The events at or before `until` of the keys at PDAs `keys`.
    async fn key_history_for(&self, keys: &[Pubkey], until: u64) -> Result<KeyHistory>;
    /// Records `state` as `key`'s state from `slot` on (after every event
    /// at that slot).
    async fn add_baseline(&self, key: &Pubkey, slot: u64, state: KeyState) -> Result<()>;
    /// The newest checkpoint slot each vote signed.
    async fn last_signed(&self) -> Result<HashMap<Pubkey, u64>>;
    /// Checkpoints newest first, older than `before` if given (without
    /// their signer lists).
    async fn checkpoints(&self, before: Option<u64>, limit: u32) -> Result<Vec<CheckpointRow>>;
    /// One checkpoint, with its signer list.
    async fn checkpoint(&self, slot: u64) -> Result<Option<CheckpointRow>>;
    /// Up to `limit` dirty checkpoints, oldest first, with signer lists.
    async fn dirty_checkpoints(&self, limit: u32) -> Result<Vec<CheckpointRow>>;
    /// Stores the derived values of the checkpoint at `slot` and clears
    /// its dirty mark.
    async fn set_derived(&self, slot: u64, derived: Derived) -> Result<()>;
    /// The newest checkpoint stored as PQ-final.
    async fn latest_pq_final(&self) -> Result<Option<u64>>;
    /// The newest `limit` checkpoints, each with whether `vote` signed it:
    /// `None` when that epoch's stake set is unknown.
    async fn recent_for_vote(&self, vote: &Pubkey, limit: u32) -> Result<Vec<(u64, Option<bool>)>>;
    /// Drops what is no longer needed: old transaction signatures, and the
    /// oldest events of a key with very many. Memory keeps everything.
    async fn prune(&self) -> Result<()> {
        Ok(())
    }
    /// Size of the database on disk, if there is one.
    async fn size_bytes(&self) -> Result<Option<u64>> {
        Ok(None)
    }

    /// `vote`'s key state at `slot` (see [`KeyHistory::state_at`]).
    async fn key_state_at(&self, vote: &Pubkey, slot: u64) -> Result<Option<KeyState>> {
        let key = crate::keys::falcon_key_address(vote);
        Ok(self
            .key_history_for(&[key], slot)
            .await?
            .state_at(&key, slot))
    }
}

struct Checkpoint {
    quorum: Pubkey,
    message: [u8; afterglow::MESSAGE_LEN],
    epoch: u64,
    signed_stake: u64,
    total_stake: u64,
    tx: Signature,
    derived: Derived,
}

/// A key event's place in program order, then arrival.
type Order = (u64, u32, u32, u64);

#[derive(Default)]
struct Mem {
    txs: HashSet<Signature>,
    cursor: Option<(u64, Signature)>,
    checkpoints: BTreeMap<u64, Checkpoint>,
    by_quorum: HashMap<Pubkey, u64>,
    open_quorums: HashMap<Pubkey, OpenQuorum>,
    signers: HashMap<Pubkey, BTreeSet<u16>>,
    /// `Signed` events per quorum: `(slot, tx, signed_stake)`.
    updates: HashMap<Pubkey, Vec<(u64, Signature, u64)>>,
    keys: HashMap<Pubkey, BTreeMap<Order, KeyChange>>,
    seq: u64,
    stake_sets: BTreeMap<u64, Vec<(Pubkey, u64)>>,
    last_signed: HashMap<Pubkey, u64>,
    dirty: BTreeSet<u64>,
}

impl Mem {
    /// Credits `ranks` of the checkpoint at `slot` to their votes.
    fn credit(&mut self, slot: u64, ranks: impl IntoIterator<Item = u16>) {
        let Some(c) = self.checkpoints.get(&slot) else {
            return;
        };
        let Some(set) = self.stake_sets.get(&c.epoch) else {
            return;
        };
        for r in ranks {
            if let Some((v, _)) = set.get(r as usize) {
                let e = self.last_signed.entry(*v).or_insert(slot);
                *e = (*e).max(slot);
            }
        }
    }

    fn add_key(&mut self, key: Pubkey, slot: u64, tx_index: u32, ix_index: u32, change: KeyChange) {
        self.seq += 1;
        let seq = self.seq;
        self.keys
            .entry(key)
            .or_default()
            .insert((slot, tx_index, ix_index, seq), change);
        let affected: Vec<u64> = self.checkpoints.range(slot..).map(|(s, _)| *s).collect();
        self.dirty.extend(affected);
    }

    fn history(&self, keys: Option<&[Pubkey]>, until: u64) -> KeyHistory {
        let mut h = KeyHistory::default();
        for (k, events) in &self.keys {
            if keys.is_some_and(|ks| !ks.contains(k)) {
                continue;
            }
            h.events.insert(
                *k,
                events
                    .iter()
                    .filter(|((s, ..), _)| *s <= until)
                    .map(|((s, ..), c)| (*s, *c))
                    .collect(),
            );
        }
        h
    }

    fn signed_stake(&self, quorum: &Pubkey, base: u64) -> u64 {
        self.updates
            .get(quorum)
            .into_iter()
            .flatten()
            .map(|(_, _, s)| *s)
            .fold(base, u64::max)
    }

    fn row(&self, slot: u64, with_signers: bool) -> Option<CheckpointRow> {
        let c = self.checkpoints.get(&slot)?;
        let mut ordered = self
            .updates
            .get(&c.quorum)
            .map(Vec::as_slice)
            .unwrap_or_default()
            .to_vec();
        ordered.sort_by_key(|(s, _, _)| *s);
        let mut txs = vec![c.tx];
        txs.extend(ordered.iter().map(|(_, t, _)| *t));
        let signers = self.signers.get(&c.quorum);
        Some(CheckpointRow {
            slot,
            quorum: c.quorum,
            message: c.message,
            epoch: c.epoch,
            signed_stake: self.signed_stake(&c.quorum, c.signed_stake),
            total_stake: c.total_stake,
            signer_count: signers.map_or(0, |s| s.len() as u32),
            signers: match (with_signers, signers) {
                (true, Some(s)) => s.iter().copied().collect(),
                _ => Vec::new(),
            },
            txs,
            derived: c.derived,
        })
    }
}

/// An in-memory [`Store`].
#[derive(Default)]
pub struct MemStore(Mutex<Mem>);

impl MemStore {
    pub fn new() -> Self {
        Self::default()
    }
}

#[async_trait]
impl Store for MemStore {
    async fn apply(&self, tx: &Decoded) -> Result<bool> {
        let mut m = self.0.lock().unwrap();
        if !m.txs.insert(tx.signature) {
            return Ok(false);
        }
        for r in &tx.records {
            match r {
                Record::Finalized(f) => {
                    m.open_quorums.remove(&f.quorum);
                    if m.checkpoints.contains_key(&f.slot) || m.by_quorum.contains_key(&f.quorum) {
                        continue;
                    }
                    m.checkpoints.insert(
                        f.slot,
                        Checkpoint {
                            quorum: f.quorum,
                            message: f.message,
                            epoch: f.epoch,
                            signed_stake: f.signed_stake,
                            total_stake: f.total_stake,
                            tx: tx.signature,
                            derived: Derived::default(),
                        },
                    );
                    m.by_quorum.insert(f.quorum, f.slot);
                    m.signers.entry(f.quorum).or_default().extend(f.ranks());
                    let all: Vec<u16> = m.signers[&f.quorum].iter().copied().collect();
                    m.credit(f.slot, all);
                    m.dirty.insert(f.slot);
                }
                Record::Signed {
                    quorum,
                    ranks,
                    signed_stake,
                } => {
                    // Clear any open_quorums row left when a CPI finalized this quorum while innerInstructions was null.
                    m.open_quorums.remove(quorum);
                    m.updates.entry(*quorum).or_default().push((
                        tx.slot,
                        tx.signature,
                        *signed_stake,
                    ));
                    m.signers.entry(*quorum).or_default().extend(ranks);
                    if let Some(slot) = m.by_quorum.get(quorum).copied() {
                        m.credit(slot, ranks.iter().copied());
                        m.dirty.insert(slot);
                    }
                }
                Record::Key(k) => m.add_key(k.key, k.slot, k.tx_index, k.ix_index, k.change),
                Record::Open(o) => {
                    m.open_quorums.insert(o.quorum, o.clone());
                }
                Record::Close { quorum } => {
                    m.open_quorums.remove(quorum);
                }
            }
        }
        Ok(true)
    }

    async fn cursor(&self) -> Result<Option<(u64, Signature)>> {
        Ok(self.0.lock().unwrap().cursor)
    }

    async fn set_cursor(&self, slot: u64, signature: &Signature) -> Result<()> {
        self.0.lock().unwrap().cursor = Some((slot, *signature));
        Ok(())
    }

    async fn put_stake_set(&self, epoch: u64, entries: &[(Pubkey, u64)]) -> Result<()> {
        let mut m = self.0.lock().unwrap();
        if m.stake_sets.contains_key(&epoch) {
            return Ok(());
        }
        m.stake_sets.insert(epoch, entries.to_vec());
        let in_epoch: Vec<(u64, Pubkey)> = m
            .checkpoints
            .iter()
            .filter(|(_, c)| c.epoch == epoch)
            .map(|(s, c)| (*s, c.quorum))
            .collect();
        for (slot, q) in in_epoch {
            let ranks: Vec<u16> = m.signers.get(&q).into_iter().flatten().copied().collect();
            m.credit(slot, ranks);
            m.dirty.insert(slot);
        }
        Ok(())
    }

    async fn stake_set(&self, epoch: u64) -> Result<Option<StakeSetRow>> {
        Ok(self
            .0
            .lock()
            .unwrap()
            .stake_sets
            .get(&epoch)
            .map(|e| StakeSetRow {
                epoch,
                entries: e.clone(),
            }))
    }

    async fn stake_set_epochs(&self) -> Result<Vec<u64>> {
        Ok(self.0.lock().unwrap().stake_sets.keys().copied().collect())
    }

    async fn open_quorum(&self, quorum: &Pubkey) -> Result<Option<OpenQuorum>> {
        Ok(self.0.lock().unwrap().open_quorums.get(quorum).cloned())
    }

    async fn finalized_signers(&self, quorum: &Pubkey) -> Result<Option<FinalizedQuorum>> {
        let m = self.0.lock().unwrap();
        let Some(slot) = m.by_quorum.get(quorum) else {
            return Ok(None);
        };
        let Some(cp) = m.checkpoints.get(slot) else {
            return Ok(None);
        };
        let signed_stake = m.signed_stake(quorum, cp.signed_stake);
        let signers = m
            .signers
            .get(quorum)
            .into_iter()
            .flatten()
            .copied()
            .collect();
        Ok(Some(FinalizedQuorum {
            epoch: cp.epoch,
            signed_stake,
            signers,
        }))
    }

    async fn key_history(&self) -> Result<KeyHistory> {
        Ok(self.0.lock().unwrap().history(None, u64::MAX))
    }

    async fn key_history_for(&self, keys: &[Pubkey], until: u64) -> Result<KeyHistory> {
        Ok(self.0.lock().unwrap().history(Some(keys), until))
    }

    async fn add_baseline(&self, key: &Pubkey, slot: u64, state: KeyState) -> Result<()> {
        let (t, i) = BASELINE_ORDER;
        self.0
            .lock()
            .unwrap()
            .add_key(*key, slot, t, i, KeyChange::Baseline(state));
        Ok(())
    }

    async fn last_signed(&self) -> Result<HashMap<Pubkey, u64>> {
        Ok(self.0.lock().unwrap().last_signed.clone())
    }

    async fn checkpoints(&self, before: Option<u64>, limit: u32) -> Result<Vec<CheckpointRow>> {
        let m = self.0.lock().unwrap();
        Ok(m.checkpoints
            .range(..before.unwrap_or(u64::MAX))
            .rev()
            .take(limit as usize)
            .filter_map(|(s, _)| m.row(*s, false))
            .collect())
    }

    async fn checkpoint(&self, slot: u64) -> Result<Option<CheckpointRow>> {
        Ok(self.0.lock().unwrap().row(slot, true))
    }

    async fn dirty_checkpoints(&self, limit: u32) -> Result<Vec<CheckpointRow>> {
        let m = self.0.lock().unwrap();
        Ok(m.dirty
            .iter()
            .take(limit as usize)
            .filter_map(|s| m.row(*s, true))
            .collect())
    }

    async fn set_derived(&self, slot: u64, derived: Derived) -> Result<()> {
        let mut m = self.0.lock().unwrap();
        if let Some(c) = m.checkpoints.get_mut(&slot) {
            c.derived = derived;
        }
        m.dirty.remove(&slot);
        Ok(())
    }

    async fn latest_pq_final(&self) -> Result<Option<u64>> {
        let m = self.0.lock().unwrap();
        Ok(m.checkpoints
            .iter()
            .rev()
            .find(|(_, c)| c.derived.pq_final == Some(true))
            .map(|(s, _)| *s))
    }

    async fn recent_for_vote(&self, vote: &Pubkey, limit: u32) -> Result<Vec<(u64, Option<bool>)>> {
        let m = self.0.lock().unwrap();
        Ok(m.checkpoints
            .iter()
            .rev()
            .take(limit as usize)
            .map(|(slot, c)| {
                let signed = m.stake_sets.get(&c.epoch).map(|set| {
                    set.iter().position(|(v, _)| v == vote).is_some_and(|r| {
                        m.signers
                            .get(&c.quorum)
                            .is_some_and(|s| s.contains(&(r as u16)))
                    })
                });
                (*slot, signed)
            })
            .collect())
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::decode::{Finalized, KeyEvent, UNKNOWN_TX_INDEX};
    use crate::keys::falcon_key_address;
    use crate::testutil::{bitmap, message, pk, sig};
    use std::sync::Arc;

    pub fn finalized(slot: u64, epoch: u64, quorum: Pubkey, ranks: &[u16], signed: u64) -> Record {
        Record::Finalized(Finalized {
            slot,
            epoch,
            quorum,
            message: message(slot, slot as u8),
            signed_stake: signed,
            total_stake: 100,
            bitmap: bitmap(16, ranks),
            bitmap_len: 16,
        })
    }

    pub fn key(vote: Pubkey, slot: u64, change: KeyChange) -> Record {
        key_at(vote, slot, UNKNOWN_TX_INDEX, 0, change)
    }

    pub fn key_at(
        vote: Pubkey,
        slot: u64,
        tx_index: u32,
        ix_index: u32,
        change: KeyChange,
    ) -> Record {
        Record::Key(KeyEvent {
            key: falcon_key_address(&vote),
            vote: None,
            slot,
            tx_index,
            ix_index,
            change,
        })
    }

    pub fn dtx(n: u64, slot: u64, records: Vec<Record>) -> Decoded {
        Decoded {
            signature: sig(n),
            slot,
            has_inner: true,
            records,
            quorum_ops: Vec::new(),
        }
    }

    /// The stores to run a test against: always memory, and Postgres when
    /// `TEST_DATABASE_URL` is set (a fresh database each).
    pub async fn stores() -> Vec<(&'static str, Arc<dyn Store>)> {
        let mut v: Vec<(&'static str, Arc<dyn Store>)> = vec![("mem", Arc::new(MemStore::new()))];
        if let Ok(url) = std::env::var("TEST_DATABASE_URL") {
            v.push(("pg", Arc::new(crate::pg::tests::fresh(&url).await)));
        }
        v
    }

    fn signed(quorum: Pubkey, ranks: Vec<u16>, signed_stake: u64) -> Record {
        Record::Signed {
            quorum,
            ranks,
            signed_stake,
        }
    }

    #[tokio::test]
    async fn duplicate_transaction_is_idempotent() {
        for (name, s) in stores().await {
            let v = pk(1);
            let t = dtx(
                1,
                130,
                vec![
                    finalized(128, 2, pk(50), &[0, 1], 70),
                    key(v, 130, KeyChange::Registered),
                ],
            );
            assert!(s.apply(&t).await.unwrap(), "{name}");
            assert!(!s.apply(&t).await.unwrap(), "{name}");
            let cps = s.checkpoints(None, 10).await.unwrap();
            assert_eq!(cps.len(), 1, "{name}");
            assert_eq!(cps[0].signer_count, 2, "{name}");
            assert_eq!(cps[0].txs, vec![sig(1)], "{name}");
            assert_eq!(
                s.checkpoint(128).await.unwrap().unwrap().signers,
                vec![0, 1],
                "{name}"
            );
            let h = s.key_history().await.unwrap();
            assert_eq!(h.events[&falcon_key_address(&v)].len(), 1, "{name}");
            // A Signed event delivered twice counts once.
            let late = dtx(2, 140, vec![signed(pk(50), vec![3], 80)]);
            assert!(s.apply(&late).await.unwrap());
            assert!(!s.apply(&late).await.unwrap());
            let c = s.checkpoint(128).await.unwrap().unwrap();
            assert_eq!((c.txs, c.signer_count), (vec![sig(1), sig(2)], 3), "{name}");
        }
    }

    #[tokio::test]
    async fn key_state_at_replays_changes_up_to_slot() {
        for (name, s) in stores().await {
            let v = pk(1);
            s.apply(&dtx(1, 10, vec![key(v, 10, KeyChange::Registered)]))
                .await
                .unwrap();
            s.apply(&dtx(
                2,
                20,
                vec![key(v, 20, KeyChange::RecoverySet { enabled: false })],
            ))
            .await
            .unwrap();
            s.apply(&dtx(
                3,
                30,
                vec![key(v, 30, KeyChange::ReregisterRequested { epoch: 1 })],
            ))
            .await
            .unwrap();
            assert_eq!(s.key_state_at(&v, 5).await.unwrap(), None, "{name}");
            assert!(
                !s.key_state_at(&v, 15).await.unwrap().unwrap().locked(),
                "{name}"
            );
            let at25 = s.key_state_at(&v, 25).await.unwrap().unwrap();
            assert!(at25.locked(), "{name}");
            assert_eq!(at25.counter, 2, "{name}");
            let at35 = s.key_state_at(&v, 35).await.unwrap().unwrap();
            assert!(!at35.locked(), "{name}");
            assert_eq!(at35.pending_epoch, Some(1), "{name}");
            // A key with history before the index: unknown until a baseline.
            let old = pk(2);
            s.apply(&dtx(
                4,
                40,
                vec![key(old, 40, KeyChange::ReregisterCancelled)],
            ))
            .await
            .unwrap();
            assert_eq!(s.key_state_at(&old, 45).await.unwrap(), None, "{name}");
            let base = KeyState {
                registered_slot: 3,
                bls_recovery: false,
                pending_epoch: None,
                counter: 9,
            };
            s.add_baseline(&falcon_key_address(&old), 40, base)
                .await
                .unwrap();
            assert_eq!(s.key_state_at(&old, 39).await.unwrap(), None, "{name}");
            assert_eq!(
                s.key_state_at(&old, 45).await.unwrap(),
                Some(base),
                "{name}"
            );
        }
    }

    #[tokio::test]
    async fn same_slot_key_events_replay_in_program_order() {
        for (name, s) in stores().await {
            let v = pk(1);
            s.apply(&dtx(1, 10, vec![key(v, 10, KeyChange::Registered)]))
                .await
                .unwrap();
            // In slot 20's block, tx 3 turned recovery off and tx 7 turned
            // it back on. Indexed in the opposite order:
            let on = key_at(v, 20, 7, 0, KeyChange::RecoverySet { enabled: true });
            let off = key_at(v, 20, 3, 1, KeyChange::RecoverySet { enabled: false });
            s.apply(&dtx(3, 20, vec![on])).await.unwrap();
            s.apply(&dtx(2, 20, vec![off])).await.unwrap();
            let st = s.key_state_at(&v, 20).await.unwrap().unwrap();
            assert!(st.bls_recovery, "{name}: tx 7 ran last");
            // Within one transaction, by instruction index.
            let w = pk(2);
            s.apply(&dtx(
                4,
                30,
                vec![
                    key_at(w, 30, 1, 0, KeyChange::Registered),
                    key_at(w, 30, 1, 2, KeyChange::RecoverySet { enabled: false }),
                ],
            ))
            .await
            .unwrap();
            assert!(
                s.key_state_at(&w, 30).await.unwrap().unwrap().locked(),
                "{name}"
            );
            // A baseline at a slot comes after every event at it.
            s.add_baseline(
                &falcon_key_address(&v),
                20,
                KeyState {
                    registered_slot: 10,
                    bls_recovery: false,
                    pending_epoch: None,
                    counter: 5,
                },
            )
            .await
            .unwrap();
            assert_eq!(
                s.key_state_at(&v, 20).await.unwrap().unwrap().counter,
                5,
                "{name}"
            );
        }
    }

    #[tokio::test]
    async fn late_signed_ranks_join_checkpoint_signers() {
        for (name, s) in stores().await {
            let q = pk(50);
            // A Signed event indexed before its quorum's finalization...
            s.apply(&dtx(3, 150, vec![signed(q, vec![7], 90)]))
                .await
                .unwrap();
            s.apply(&dtx(1, 130, vec![finalized(128, 2, q, &[0, 2], 70)]))
                .await
                .unwrap();
            // ...and one after.
            s.apply(&dtx(2, 140, vec![signed(q, vec![5], 80)]))
                .await
                .unwrap();
            let c = s.checkpoint(128).await.unwrap().unwrap();
            assert_eq!(c.signers, vec![0, 2, 5, 7], "{name}");
            assert_eq!(c.signer_count, 4, "{name}");
            assert_eq!(c.signed_stake, 90, "{name}");
            assert_eq!(c.txs, vec![sig(1), sig(2), sig(3)], "{name}");
            assert_eq!(c.quorum, q);
            assert_eq!(c.bank_hash(), &[128u8; 32]);
        }
    }

    #[tokio::test]
    async fn checkpoints_page_newest_first() {
        for (name, s) in stores().await {
            for i in 1..=5u64 {
                s.apply(&dtx(
                    i,
                    i * 64 + 1,
                    vec![finalized(i * 64, 0, pk(i as u8 + 100), &[0], 70)],
                ))
                .await
                .unwrap();
            }
            let slots = |v: Vec<CheckpointRow>| v.into_iter().map(|c| c.slot).collect::<Vec<_>>();
            assert_eq!(
                slots(s.checkpoints(None, 2).await.unwrap()),
                vec![320, 256],
                "{name}"
            );
            assert_eq!(
                slots(s.checkpoints(Some(256), 2).await.unwrap()),
                vec![192, 128],
                "{name}"
            );
            assert_eq!(
                slots(s.checkpoints(Some(128), 50).await.unwrap()),
                vec![64],
                "{name}"
            );
            assert!(s.checkpoint(65).await.unwrap().is_none());
        }
    }

    #[tokio::test]
    async fn last_signed_follows_stake_sets() {
        for (name, s) in stores().await {
            let (a, b) = (pk(1), pk(2));
            s.apply(&dtx(1, 70, vec![finalized(64, 1, pk(60), &[0, 1], 70)]))
                .await
                .unwrap();
            s.apply(&dtx(2, 130, vec![finalized(128, 2, pk(61), &[1], 70)]))
                .await
                .unwrap();
            assert!(s.last_signed().await.unwrap().is_empty(), "{name}");
            // Epoch 1's set arrives after its checkpoint: backfilled.
            s.put_stake_set(1, &[(a, 60), (b, 40)]).await.unwrap();
            s.put_stake_set(2, &[(b, 60), (a, 40)]).await.unwrap();
            // A second write of a stored epoch changes nothing.
            s.put_stake_set(2, &[(a, 1)]).await.unwrap();
            assert_eq!(
                s.stake_set(2).await.unwrap().unwrap().entries,
                vec![(b, 60), (a, 40)]
            );
            assert_eq!(s.stake_set_epochs().await.unwrap(), vec![1, 2]);
            let ls = s.last_signed().await.unwrap();
            assert_eq!((ls.get(&a), ls.get(&b)), (Some(&128), Some(&64)), "{name}");
            // Later signers count at once.
            s.apply(&dtx(3, 135, vec![signed(pk(61), vec![0], 100)]))
                .await
                .unwrap();
            assert_eq!(s.last_signed().await.unwrap()[&b], 128, "{name}");
            s.set_cursor(135, &sig(3)).await.unwrap();
            assert_eq!(s.cursor().await.unwrap(), Some((135, sig(3))));
            // Recent checkpoints of a vote.
            assert_eq!(
                s.recent_for_vote(&a, 10).await.unwrap(),
                vec![(128, Some(true)), (64, Some(true))],
                "{name}"
            );
            s.apply(&dtx(4, 200, vec![finalized(192, 3, pk(62), &[0], 70)]))
                .await
                .unwrap();
            assert_eq!(
                s.recent_for_vote(&b, 2).await.unwrap(),
                vec![(192, None), (128, Some(true))],
                "{name}"
            );
            assert_eq!(
                s.recent_for_vote(&pk(9), 1).await.unwrap(),
                vec![(192, None)],
                "{name}"
            );
        }
    }

    #[tokio::test]
    async fn dirty_marks_follow_everything_that_changes_derived_values() {
        for (name, s) in stores().await {
            let dirty = |s: Arc<dyn Store>| async move {
                s.dirty_checkpoints(100)
                    .await
                    .unwrap()
                    .into_iter()
                    .map(|c| c.slot)
                    .collect::<Vec<_>>()
            };
            s.apply(&dtx(1, 70, vec![finalized(64, 1, pk(60), &[0, 1], 70)]))
                .await
                .unwrap();
            s.apply(&dtx(2, 130, vec![finalized(128, 2, pk(61), &[1], 70)]))
                .await
                .unwrap();
            assert_eq!(dirty(s.clone()).await, vec![64, 128], "{name}");
            let d = Derived {
                locked_stake: Some(65),
                unknown_stake: Some(0),
                pq_final: Some(true),
            };
            s.set_derived(64, d).await.unwrap();
            s.set_derived(128, Derived::default()).await.unwrap();
            assert!(dirty(s.clone()).await.is_empty(), "{name}");
            assert_eq!(
                s.checkpoint(64).await.unwrap().unwrap().derived,
                d,
                "{name}"
            );
            assert_eq!(
                s.checkpoints(None, 5).await.unwrap()[1].derived,
                d,
                "{name}"
            );
            assert_eq!(s.latest_pq_final().await.unwrap(), Some(64), "{name}");
            // Its epoch's stake set arrives.
            s.put_stake_set(2, &[(pk(1), 1)]).await.unwrap();
            assert_eq!(dirty(s.clone()).await, vec![128], "{name}");
            s.set_derived(128, Derived::default()).await.unwrap();
            // A later Signed event.
            s.apply(&dtx(3, 140, vec![signed(pk(60), vec![2], 80)]))
                .await
                .unwrap();
            assert_eq!(dirty(s.clone()).await, vec![64], "{name}");
            s.set_derived(64, d).await.unwrap();
            // A baseline (or key event) at slot 100: checkpoints from 100 on.
            s.add_baseline(
                &pk(7),
                100,
                KeyState {
                    registered_slot: 1,
                    bls_recovery: true,
                    pending_epoch: None,
                    counter: 1,
                },
            )
            .await
            .unwrap();
            assert_eq!(dirty(s.clone()).await, vec![128], "{name}");
            s.set_derived(128, Derived::default()).await.unwrap();
            s.apply(&dtx(4, 50, vec![key(pk(3), 50, KeyChange::Registered)]))
                .await
                .unwrap();
            assert_eq!(dirty(s.clone()).await, vec![64, 128], "{name}");
            // Dirty lists carry signers.
            assert_eq!(
                s.dirty_checkpoints(1).await.unwrap()[0].signers,
                vec![0, 1, 2],
                "{name}"
            );
        }
    }

    #[tokio::test]
    async fn open_quorums_persist_upsert_clear_and_report_finalized_signers() {
        for (name, s) in stores().await {
            let q = pk(70);
            let m = message(128, 0xab);
            let mut open = OpenQuorum {
                quorum: q,
                slot: 128,
                epoch: 4,
                message: m,
                ranks: [0, u16::MAX].into_iter().collect(),
            };
            assert!(s.open_quorum(&q).await.unwrap().is_none(), "{name}");
            assert!(s.finalized_signers(&q).await.unwrap().is_none(), "{name}");

            s.apply(&dtx(1, 129, vec![Record::Open(open.clone())]))
                .await
                .unwrap();
            assert_eq!(
                s.open_quorum(&q).await.unwrap(),
                Some(open.clone()),
                "{name}"
            );

            // Upserting replaces ranks; re-applying the same tx is a no-op.
            open.ranks.insert(2);
            let tx2 = dtx(2, 130, vec![Record::Open(open.clone())]);
            assert!(s.apply(&tx2).await.unwrap(), "{name}");
            assert!(!s.apply(&tx2).await.unwrap(), "{name}");
            assert_eq!(s.open_quorum(&q).await.unwrap(), Some(open), "{name}");

            // Finalized clears open_quorums and makes finalized_signers available.
            s.apply(&dtx(3, 131, vec![finalized(128, 4, q, &[0, 2], 70)]))
                .await
                .unwrap();
            assert!(s.open_quorum(&q).await.unwrap().is_none(), "{name}");
            assert_eq!(
                s.finalized_signers(&q).await.unwrap(),
                Some(FinalizedQuorum {
                    epoch: 4,
                    signed_stake: 70,
                    signers: [0, 2].into_iter().collect(),
                }),
                "{name}"
            );

            // Signed adds ranks and updates signed_stake in finalized_signers.
            s.apply(&dtx(4, 132, vec![signed(q, vec![3], 90)]))
                .await
                .unwrap();
            assert_eq!(
                s.finalized_signers(&q).await.unwrap(),
                Some(FinalizedQuorum {
                    epoch: 4,
                    signed_stake: 90,
                    signers: [0, 2, 3].into_iter().collect(),
                }),
                "{name}"
            );

            // Signed with lower stake keeps max signed_stake in finalized_signers.
            s.apply(&dtx(8, 133, vec![signed(q, vec![4], 85)]))
                .await
                .unwrap();
            assert_eq!(
                s.finalized_signers(&q).await.unwrap(),
                Some(FinalizedQuorum {
                    epoch: 4,
                    signed_stake: 90,
                    signers: [0, 2, 3, 4].into_iter().collect(),
                }),
                "{name}"
            );

            // Empty ranks round-trip through open_quorums; Finalized clears it even on slot conflict.
            let q3 = pk(72);
            let open3 = OpenQuorum {
                quorum: q3,
                slot: 128,
                epoch: 4,
                message: message(128, 0xf0),
                ranks: std::collections::BTreeSet::new(),
            };
            s.apply(&dtx(9, 134, vec![Record::Open(open3.clone())]))
                .await
                .unwrap();
            assert_eq!(s.open_quorum(&q3).await.unwrap(), Some(open3), "{name}");
            s.apply(&dtx(10, 135, vec![finalized(128, 4, q3, &[0], 60)]))
                .await
                .unwrap();
            assert!(s.open_quorum(&q3).await.unwrap().is_none(), "{name}");
            assert!(s.finalized_signers(&q3).await.unwrap().is_none(), "{name}");

            // Closing a finalized quorum preserves the checkpoint and finalized_signers.
            s.apply(&dtx(5, 190, vec![Record::Close { quorum: q }]))
                .await
                .unwrap();
            assert_eq!(
                s.finalized_signers(&q).await.unwrap().map(|f| f.signers),
                Some([0, 2, 3, 4].into_iter().collect()),
                "{name}"
            );

            // Close on an unfinalized quorum removes it; duplicate close tx is idempotent.
            let q2 = pk(71);
            let open2 = OpenQuorum {
                quorum: q2,
                slot: 192,
                epoch: 4,
                message: message(192, 0xef),
                ranks: [1].into_iter().collect(),
            };
            s.apply(&dtx(6, 193, vec![Record::Open(open2)]))
                .await
                .unwrap();
            assert!(s.open_quorum(&q2).await.unwrap().is_some(), "{name}");
            let close_tx = dtx(7, 200, vec![Record::Close { quorum: q2 }]);
            assert!(s.apply(&close_tx).await.unwrap(), "{name}");
            assert!(!s.apply(&close_tx).await.unwrap(), "{name}");
            assert!(s.open_quorum(&q2).await.unwrap().is_none(), "{name}");
        }
    }
}
