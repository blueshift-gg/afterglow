//! What the indexer writes and the HTTP handlers read. [`MemStore`] here
//! (tests, and a database-less dev run); [`crate::pg::PgStore`] in
//! production.
//!
//! Signed events are kept per quorum, not per checkpoint, so they join the
//! checkpoint whichever of the two transactions is indexed first (the live
//! subscription and the gap fill can deliver them in either order).

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::Mutex;

use anyhow::Result;
use async_trait::async_trait;
use solana_pubkey::Pubkey;
use solana_signature::Signature;

use crate::decode::{Decoded, KeyChange, Record};
use crate::keys::{KeyHistory, KeyState};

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
    /// Ranks in the finalized bitmap and every later `Signed` event, ascending.
    pub signers: Vec<u16>,
    /// The finalizing transaction, then the `Signed` ones, oldest first.
    pub txs: Vec<Signature>,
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

#[async_trait]
pub trait Store: Send + Sync {
    /// Applies one decoded transaction. Idempotent per signature: returns
    /// `false`, changing nothing, when it was applied before.
    async fn apply(&self, tx: &Decoded) -> Result<bool>;
    /// The newest transaction up to which every older one is applied (the
    /// gap fill's resume point). The live path applies out of order and
    /// never moves it.
    async fn cursor(&self) -> Result<Option<(u64, Signature)>>;
    async fn set_cursor(&self, slot: u64, signature: &Signature) -> Result<()>;
    /// Stores an epoch's stake set (rank = index) unless one is stored.
    async fn put_stake_set(&self, epoch: u64, entries: &[(Pubkey, u64)]) -> Result<()>;
    async fn stake_set(&self, epoch: u64) -> Result<Option<StakeSetRow>>;
    /// Epochs with a stored stake set, ascending.
    async fn stake_set_epochs(&self) -> Result<Vec<u64>>;
    /// Every key event, oldest first per key.
    async fn key_history(&self) -> Result<KeyHistory>;
    /// Records `state` as `key`'s state from `slot` on (after any event at
    /// that slot already stored).
    async fn add_baseline(&self, key: &Pubkey, slot: u64, state: KeyState) -> Result<()>;
    /// The newest checkpoint slot each vote signed (by rank in that
    /// checkpoint's epoch stake set; checkpoints of an epoch whose set was
    /// never stored do not count).
    async fn last_signed(&self) -> Result<HashMap<Pubkey, u64>>;
    /// Checkpoints newest first, older than `before` if given.
    async fn checkpoints(&self, before: Option<u64>, limit: u32) -> Result<Vec<CheckpointRow>>;
    async fn checkpoint(&self, slot: u64) -> Result<Option<CheckpointRow>>;

    /// `vote`'s key state at `slot` (see [`KeyHistory::state_at`]).
    async fn key_state_at(&self, vote: &Pubkey, slot: u64) -> Result<Option<KeyState>> {
        Ok(self.key_history().await?.vote_state_at(vote, slot))
    }
}

struct Checkpoint {
    quorum: Pubkey,
    message: [u8; afterglow::MESSAGE_LEN],
    epoch: u64,
    signed_stake: u64,
    total_stake: u64,
    tx: Signature,
}

#[derive(Default)]
struct Mem {
    txs: HashSet<Signature>,
    cursor: Option<(u64, Signature)>,
    checkpoints: BTreeMap<u64, Checkpoint>,
    by_quorum: HashMap<Pubkey, u64>,
    signers: HashMap<Pubkey, BTreeSet<u16>>,
    /// `Signed` events per quorum: `(slot, tx, signed_stake)`.
    updates: HashMap<Pubkey, Vec<(u64, Signature, u64)>>,
    keys: KeyHistory,
    stake_sets: BTreeMap<u64, Vec<(Pubkey, u64)>>,
    last_signed: HashMap<Pubkey, u64>,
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

    fn row(&self, slot: u64) -> Option<CheckpointRow> {
        let c = self.checkpoints.get(&slot)?;
        let updates = self
            .updates
            .get(&c.quorum)
            .map(Vec::as_slice)
            .unwrap_or_default();
        let mut txs = vec![c.tx];
        let mut ordered = updates.to_vec();
        ordered.sort_by_key(|(s, _, _)| *s);
        txs.extend(ordered.iter().map(|(_, t, _)| *t));
        Some(CheckpointRow {
            slot,
            quorum: c.quorum,
            message: c.message,
            epoch: c.epoch,
            signed_stake: updates
                .iter()
                .map(|(_, _, s)| *s)
                .fold(c.signed_stake, u64::max),
            total_stake: c.total_stake,
            signers: self
                .signers
                .get(&c.quorum)
                .map(|s| s.iter().copied().collect())
                .unwrap_or_default(),
            txs,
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
                        },
                    );
                    m.by_quorum.insert(f.quorum, f.slot);
                    m.signers.entry(f.quorum).or_default().extend(f.ranks());
                    let all: Vec<u16> = m.signers[&f.quorum].iter().copied().collect();
                    m.credit(f.slot, all);
                }
                Record::Signed {
                    quorum,
                    ranks,
                    signed_stake,
                } => {
                    m.updates.entry(*quorum).or_default().push((
                        tx.slot,
                        tx.signature,
                        *signed_stake,
                    ));
                    m.signers.entry(*quorum).or_default().extend(ranks);
                    if let Some(slot) = m.by_quorum.get(quorum).copied() {
                        m.credit(slot, ranks.iter().copied());
                    }
                }
                Record::Key(k) => {
                    let events = m.keys.events.entry(k.key).or_default();
                    // Keep slot order; same-slot events in arrival order.
                    let at = events.partition_point(|(s, _)| *s <= k.slot);
                    events.insert(at, (k.slot, k.change));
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

    async fn key_history(&self) -> Result<KeyHistory> {
        Ok(self.0.lock().unwrap().keys.clone())
    }

    async fn add_baseline(&self, key: &Pubkey, slot: u64, state: KeyState) -> Result<()> {
        let mut m = self.0.lock().unwrap();
        let events = m.keys.events.entry(*key).or_default();
        let at = events.partition_point(|(s, _)| *s <= slot);
        events.insert(at, (slot, KeyChange::Baseline(state)));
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
            .filter_map(|(s, _)| m.row(*s))
            .collect())
    }

    async fn checkpoint(&self, slot: u64) -> Result<Option<CheckpointRow>> {
        Ok(self.0.lock().unwrap().row(slot))
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::decode::{Finalized, KeyEvent};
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
        Record::Key(KeyEvent {
            key: falcon_key_address(&vote),
            vote: None,
            slot,
            change,
        })
    }

    pub fn dtx(n: u64, slot: u64, records: Vec<Record>) -> Decoded {
        Decoded {
            signature: sig(n),
            slot,
            records,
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
            assert_eq!(cps[0].signers, vec![0, 1], "{name}");
            assert_eq!(cps[0].txs, vec![sig(1)], "{name}");
            let h = s.key_history().await.unwrap();
            assert_eq!(h.events[&falcon_key_address(&v)].len(), 1, "{name}");
            // A Signed event delivered twice counts once.
            let late = dtx(
                2,
                140,
                vec![Record::Signed {
                    quorum: pk(50),
                    ranks: vec![3],
                    signed_stake: 80,
                }],
            );
            assert!(s.apply(&late).await.unwrap());
            assert!(!s.apply(&late).await.unwrap());
            assert_eq!(
                s.checkpoint(128).await.unwrap().unwrap().txs,
                vec![sig(1), sig(2)],
                "{name}"
            );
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
    async fn late_signed_ranks_join_checkpoint_signers() {
        for (name, s) in stores().await {
            let q = pk(50);
            // A Signed event indexed before its quorum's finalization...
            s.apply(&dtx(
                3,
                150,
                vec![Record::Signed {
                    quorum: q,
                    ranks: vec![7],
                    signed_stake: 90,
                }],
            ))
            .await
            .unwrap();
            s.apply(&dtx(1, 130, vec![finalized(128, 2, q, &[0, 2], 70)]))
                .await
                .unwrap();
            // ...and one after.
            s.apply(&dtx(
                2,
                140,
                vec![Record::Signed {
                    quorum: q,
                    ranks: vec![5],
                    signed_stake: 80,
                }],
            ))
            .await
            .unwrap();
            let c = s.checkpoint(128).await.unwrap().unwrap();
            assert_eq!(c.signers, vec![0, 2, 5, 7], "{name}");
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
            s.apply(&dtx(
                3,
                135,
                vec![Record::Signed {
                    quorum: pk(61),
                    ranks: vec![0],
                    signed_stake: 100,
                }],
            ))
            .await
            .unwrap();
            assert_eq!(s.last_signed().await.unwrap()[&b], 128, "{name}");
            s.set_cursor(135, &sig(3)).await.unwrap();
            assert_eq!(s.cursor().await.unwrap(), Some((135, sig(3))));
        }
    }
}
