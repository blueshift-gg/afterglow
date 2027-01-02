//! [`FakeChain`]: an in-memory [`Chain`] for tests, with a model of the
//! program that runs sent transactions.

use std::collections::{HashMap, HashSet};
use std::sync::Mutex;

use afterglow::stakes::{StakeSet, STAKES_CURRENT, STAKES_PREVIOUS};
use afterglow::*;
use afterglow_client::ix::{
    event_authority_address, falcon_key_address, latest_address, message_slot, quorum_address,
};
use afterglow_client::quorum::signature_valid;
use anyhow::{bail, Result};
use sha2::{Digest, Sha256};
use solana_pubkey::Pubkey;
use solana_signature::Signature;

use crate::chain::{
    Chain, FalconKeyInfo, LatestInfo, OwnedStakeSet, Snapshot, StakeHeader, TxStatus,
};
use crate::verify::{bls_valid, falcon_valid, prepare_falcon};

/// In-memory [`Chain`] for tests. Epochs are `slot / slots_per_epoch`.
///
/// The epoch-stakes `current` account holds the highest epoch in
/// `stake_sets` and `previous` the one before it (if present). Sent
/// transactions are decoded and run against a model of the program, all or
/// nothing per transaction; repeats of a processed transaction are ignored,
/// as the cluster does.
pub struct FakeChain {
    pub inner: Mutex<FakeState>,
}

/// One decoded instruction of a sent transaction.
#[derive(Clone, Debug)]
pub struct FakeIx {
    pub program: Pubkey,
    pub accounts: Vec<Pubkey>,
    pub data: Vec<u8>,
}

impl FakeIx {
    pub fn tag(&self) -> u8 {
        self.data[0]
    }

    /// The ranks of a `verify` instruction.
    pub fn verify_ranks(&self) -> Vec<u16> {
        self.data[1..]
            .chunks(2 + FALCON_SIG_LEN)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect()
    }
}

#[derive(Clone, Debug)]
pub struct SentTx {
    pub payer: Pubkey,
    pub ixs: Vec<FakeIx>,
    pub cu_limit: Option<u32>,
    pub priority_fee: Option<u64>,
    /// Whether the program model accepted it.
    pub ok: bool,
    /// Why it failed.
    pub error: Option<&'static str>,
}

impl SentTx {
    /// The program instruction tags, in order.
    pub fn tags(&self) -> Vec<u8> {
        self.ixs.iter().map(FakeIx::tag).collect()
    }
}

/// `FalconKey` fields besides the key and counter.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeyMeta {
    pub registered_slot: u64,
    pub pending: Option<([u8; 32], u64)>,
    pub bls_recovery: bool,
}

impl Default for KeyMeta {
    fn default() -> Self {
        Self {
            registered_slot: 0,
            pending: None,
            bls_recovery: true,
        }
    }
}

/// The program state a transaction changes.
#[derive(Clone)]
struct World {
    accounts: HashMap<Pubkey, Vec<u8>>,
    latest: Option<LatestInfo>,
    falcon_keys: HashMap<Pubkey, ([u8; PREPARED_LEN], u64)>,
    key_meta: HashMap<Pubkey, KeyMeta>,
}

pub struct FakeState {
    pub slot: u64,
    pub slots_per_epoch: u64,
    pub genesis: [u8; 32],
    /// Stake-set account data by epoch.
    pub stake_sets: HashMap<u64, Vec<u8>>,
    pub falcon_keys: HashMap<Pubkey, ([u8; PREPARED_LEN], u64)>,
    pub key_meta: HashMap<Pubkey, KeyMeta>,
    /// Vote accounts' compressed BLS keys.
    pub bls_keys: HashMap<Pubkey, [u8; 48]>,
    pub latest: Option<LatestInfo>,
    /// Becomes `latest` just before the next `send_v1` is processed (another
    /// quorum finalizing in between).
    pub latest_before_next_send: Option<LatestInfo>,
    /// Runs (outside the fake's lock) at the start of the next `send_v1`.
    pub on_next_send: Option<Box<dyn FnOnce() + Send>>,
    /// Every transaction processed (repeats of one are not).
    pub sent: Vec<SentTx>,
    /// Number of `send_v1` calls, repeats included.
    pub sends: usize,
    /// The next this many `send_v1` calls are lost (never processed).
    pub drop_sends: usize,
    /// Program-owned accounts (quorums).
    pub accounts: HashMap<Pubkey, Vec<u8>>,
    pub statuses: HashMap<Signature, TxStatus>,
    /// Instructions with these tags fail once sent (not when simulated).
    pub fail_tags: HashSet<u8>,
    /// Slots whose SlotHashes entry is missing (or holds another bank
    /// hash): `open` fails `UnknownSlotHash`. Slots 512 or more behind
    /// `slot` always do.
    pub unknown_slot_hashes: HashSet<u64>,
    /// `confirm` answers pending until this many transactions were processed.
    pub confirm_after_sent: usize,
    /// The next this many quorum reads (in `snapshot`) find nothing.
    pub miss_quorum_reads: usize,
    /// The payer's lamports (any payer).
    pub balance: u64,
    /// Number of `snapshot` calls that asked for a payer's balance.
    pub balance_reads: u64,
    /// `snapshot` fails when asked for a payer's balance.
    pub balance_down: bool,
    /// `verify` transactions land, but their status stays pending.
    pub hide_verifies: bool,
    pub block_height: u64,
    /// Number of `latest_blockhash` calls (each returns a new hash).
    pub blockhashes: u64,
    /// `block_height` advances this much on each call.
    pub blocks_per_call: u64,
    /// A blockhash is usable for this many blocks after it is fetched.
    pub blockhash_valid_for: u64,
    /// `falcon_keys` fails (RPC error) while set.
    pub fail_falcon_key: bool,
    /// Number of `falcon_keys` calls (to observe caching).
    pub falcon_key_fetches: usize,
    /// Number of `stake_set` calls.
    pub stake_set_fetches: usize,
    /// The next this many `confirm` calls answer pending for every signature.
    pub pending_polls: usize,
    /// `confirm` fails (RPC error) while set.
    pub confirm_down: bool,
    /// `latest_blockhash` fails (RPC error) while set.
    pub blockhash_down: bool,
    /// The next this many `latest_blockhash` calls return the previous hash
    /// again (a node still at the same slot).
    pub repeat_blockhash: usize,
    /// Number of `latest_blockhash` calls, failed ones included.
    pub blockhash_fetches: usize,
    /// Number of `confirm` calls.
    pub status_calls: usize,
    /// Number of `block_height` calls.
    pub height_calls: usize,
    /// Number of `snapshot` calls.
    pub snapshot_calls: usize,
    /// Number of `stake_headers` calls.
    pub stake_header_calls: usize,
    /// Number of `latest` calls (each is also a tip read).
    pub latest_fetches: usize,
}

impl FakeChain {
    pub fn new(genesis: [u8; 32], slots_per_epoch: u64) -> Self {
        Self {
            inner: Mutex::new(FakeState {
                slot: 0,
                slots_per_epoch,
                genesis,
                stake_sets: HashMap::new(),
                falcon_keys: HashMap::new(),
                key_meta: HashMap::new(),
                bls_keys: HashMap::new(),
                latest: None,
                latest_before_next_send: None,
                on_next_send: None,
                sent: Vec::new(),
                sends: 0,
                drop_sends: 0,
                confirm_after_sent: 0,
                miss_quorum_reads: 0,
                accounts: HashMap::new(),
                statuses: HashMap::new(),
                fail_tags: HashSet::new(),
                unknown_slot_hashes: HashSet::new(),
                balance: 0,
                balance_reads: 0,
                balance_down: false,
                hide_verifies: false,
                block_height: 0,
                blockhashes: 0,
                blocks_per_call: 0,
                blockhash_valid_for: 150,
                fail_falcon_key: false,
                falcon_key_fetches: 0,
                stake_set_fetches: 0,
                pending_polls: 0,
                confirm_down: false,
                blockhash_down: false,
                blockhash_fetches: 0,
                repeat_blockhash: 0,
                status_calls: 0,
                height_calls: 0,
                snapshot_calls: 0,
                stake_header_calls: 0,
                latest_fetches: 0,
            }),
        }
    }

    pub fn with<R>(&self, f: impl FnOnce(&mut FakeState) -> R) -> R {
        f(&mut self.inner.lock().unwrap())
    }
}

/// Entries the SlotHashes sysvar keeps.
const SLOT_HASHES_LEN: u64 = 512;

/// The program's custom error code for the error `name` (program/src/lib.rs
/// `Error`, in order).
fn program_error_code(name: &str) -> Option<u32> {
    const ERRORS: [&str; 26] = [
        "BadInstruction",
        "NotVoteAccount",
        "NoBlsKey",
        "BadBlsSignature",
        "BadHints",
        "BadFalconKey",
        "AlreadyRegistered",
        "NotRegistered",
        "WrongPda",
        "BadFalconSignature",
        "RecoveryDisabled",
        "NoPending",
        "TooEarly",
        "PendingMismatch",
        "WrongTable",
        "TableNotFinal",
        "WrongEpoch",
        "BadRank",
        "VoteMismatch",
        "TooManySignatures",
        "WrongSlot",
        "WrongOpener",
        "NotOwned",
        "AlreadyInitialized",
        "Superseded",
        "UnknownSlotHash",
    ];
    ERRORS.iter().position(|e| *e == name).map(|i| i as u32)
}

fn u64_at(d: &[u8], o: usize) -> u64 {
    u64::from_le_bytes(d[o..o + 8].try_into().unwrap())
}

/// Decodes a `build_v1` transaction: version byte ‖ message ‖ signature.
fn decode(tx: &[u8]) -> (SentTx, Signature) {
    use solana_message::v1;
    assert_eq!(tx[0], v1::V1_PREFIX);
    let m = v1::deserialize(&tx[1..tx.len() - 64]).expect("decodes");
    let keys: Vec<Pubkey> = m
        .account_keys
        .iter()
        .map(|k| Pubkey::new_from_array(k.to_bytes()))
        .collect();
    let ixs = m
        .instructions
        .iter()
        .map(|ix| FakeIx {
            program: keys[ix.program_id_index as usize],
            accounts: ix.accounts.iter().map(|i| keys[*i as usize]).collect(),
            data: ix.data.clone(),
        })
        .collect();
    let sig: [u8; 64] = tx[tx.len() - 64..].try_into().unwrap();
    (
        SentTx {
            payer: keys[0],
            ixs,
            cu_limit: m.config.compute_unit_limit,
            priority_fee: m.config.priority_fee,
            ok: false,
            error: None,
        },
        Signature::from(sig),
    )
}

fn sha256(d: &[u8]) -> [u8; 32] {
    Sha256::digest(d).into()
}

fn sig_at(d: &[u8], o: usize) -> Result<[u8; FALCON_SIG_LEN], &'static str> {
    d.get(o..o + FALCON_SIG_LEN)
        .and_then(|s| s.try_into().ok())
        .ok_or("BadInstruction")
}

impl FakeState {
    fn epoch_of(&self, slot: u64) -> u64 {
        slot / self.slots_per_epoch
    }

    /// `(epoch, data)` held by stake account `table`, if any.
    fn table(&self, table: &Pubkey) -> Option<(u64, &Vec<u8>)> {
        let top = *self.stake_sets.keys().max()?;
        let epoch = if *table == Pubkey::new_from_array(STAKES_CURRENT) {
            top
        } else if *table == Pubkey::new_from_array(STAKES_PREVIOUS) {
            top.checked_sub(1)?
        } else {
            return None;
        };
        self.stake_sets.get(&epoch).map(|d| (epoch, d))
    }

    /// The vote whose FalconKey PDA is `pda`, if registered.
    fn vote_of(w: &World, pda: &Pubkey) -> Result<Pubkey, &'static str> {
        w.falcon_keys
            .keys()
            .find(|v| falcon_key_address(v) == *pda)
            .copied()
            .ok_or("NotRegistered")
    }

    /// A copy of what transactions change.
    fn world(&self) -> World {
        World {
            accounts: self.accounts.clone(),
            latest: self.latest,
            falcon_keys: self.falcon_keys.clone(),
            key_meta: self.key_meta.clone(),
        }
    }

    /// Runs one instruction against `w`.
    fn exec(&self, ix: &FakeIx, w: &mut World) -> Result<(), &'static str> {
        if ix.program.to_bytes() != ID {
            return Err("unknown program");
        }
        let tag = *ix.data.first().ok_or("empty")?;
        if self.fail_tags.contains(&tag) {
            return Err("injected failure");
        }
        let a = &ix.accounts;
        let d = &ix.data[1..];
        let epoch_now = self.epoch_of(self.slot);
        match tag {
            INIT_LATEST => {
                if w.latest.is_some() {
                    return Err("AlreadyInitialized");
                }
                w.latest = Some(LatestInfo {
                    slot: 0,
                    quorum: Pubkey::default(),
                    message_hash: [0; 32],
                });
            }
            OPEN => {
                let message: [u8; MESSAGE_LEN] = d.try_into().map_err(|_| "BadInstruction")?;
                let slot = message_slot(&message);
                if a[1] != quorum_address(slot, &message) {
                    return Err("WrongPda");
                }
                if w.accounts.contains_key(&a[1]) {
                    return Err("AlreadyInitialized");
                }
                let Some(latest) = w.latest.filter(|_| a[3] == latest_address()) else {
                    return Err("WrongPda");
                };
                if slot <= latest.slot {
                    return Err("Superseded");
                }
                if slot.saturating_add(SLOT_HASHES_LEN) <= self.slot
                    || self.unknown_slot_hashes.contains(&slot)
                {
                    return Err("UnknownSlotHash");
                }
                let epoch = self.epoch_of(slot);
                let (held, data) = self.table(&a[2]).ok_or("WrongTable")?;
                if held != epoch {
                    return Err("WrongEpoch");
                }
                let set = StakeSet::parse_data(data).unwrap();
                let mut q = vec![0u8; quorum_len(set.len())];
                q[..8].copy_from_slice(&QUORUM_DISC);
                q[Q_SLOT..Q_SLOT + 8].copy_from_slice(&slot.to_le_bytes());
                q[Q_EPOCH..Q_EPOCH + 8].copy_from_slice(&epoch.to_le_bytes());
                q[Q_TABLE..Q_TABLE + 32].copy_from_slice(a[2].as_ref());
                q[Q_TOTAL..Q_TOTAL + 8].copy_from_slice(&set.total_stake().to_le_bytes());
                q[Q_OPENER..Q_OPENER + 32].copy_from_slice(a[0].as_ref());
                q[Q_MESSAGE..Q_MESSAGE + MESSAGE_LEN].copy_from_slice(&message);
                q[Q_BITMAP_LEN..Q_BITMAP_LEN + 4]
                    .copy_from_slice(&(set.len() as u32).to_le_bytes());
                w.accounts.insert(a[1], q);
            }
            VERIFY => {
                let n = d.len() / (2 + FALCON_SIG_LEN);
                if d.is_empty()
                    || !d.len().is_multiple_of(2 + FALCON_SIG_LEN)
                    || n > MAX_VERIFY
                    || a.len() != 5 + n
                {
                    return Err("BadInstruction");
                }
                if a[3] != event_authority_address() || a[4] != ix.program {
                    return Err("WrongPda");
                }
                let Some(latest) = w.latest else {
                    return Err("WrongPda");
                };
                let q = w.accounts.get_mut(&a[0]).ok_or("NotOwned")?;
                let slot = u64_at(q, Q_SLOT);
                if q[Q_STATUS] == 0 && slot <= latest.slot {
                    return Err("Superseded");
                }
                let (held, data) = self.table(&a[1]).ok_or("WrongTable")?;
                let set = StakeSet::parse_data(data).unwrap();
                if held != u64_at(q, Q_EPOCH) || set.total_stake() != u64_at(q, Q_TOTAL) {
                    return Err("WrongEpoch");
                }
                let message: [u8; MESSAGE_LEN] =
                    q[Q_MESSAGE..Q_MESSAGE + MESSAGE_LEN].try_into().unwrap();
                let mut signed = u64_at(q, Q_SIGNED);
                let mut signers =
                    u32::from_le_bytes(q[Q_SIGNERS..Q_SIGNERS + 4].try_into().unwrap());
                for (i, item) in d.chunks(2 + FALCON_SIG_LEN).enumerate() {
                    let rank = u16::from_le_bytes([item[0], item[1]]) as usize;
                    let sig: [u8; FALCON_SIG_LEN] = item[2..].try_into().unwrap();
                    let (vote, stake) = set.entry(rank).ok_or("BadRank")?;
                    let vote = Pubkey::new_from_array(*vote);
                    if a[5 + i] != falcon_key_address(&vote) {
                        return Err("WrongPda");
                    }
                    let (prepared, _) = w.falcon_keys.get(&vote).ok_or("NotRegistered")?;
                    let bit = &mut q[Q_BITMAP + rank / 8];
                    if *bit >> (rank % 8) & 1 != 0 {
                        continue;
                    }
                    let meta = w.key_meta.get(&vote).copied().unwrap_or_default();
                    if meta.registered_slot > slot {
                        return Err("NotRegistered");
                    }
                    if !signature_valid(prepared, &message, &sig) {
                        return Err("BadFalconSignature");
                    }
                    *bit |= 1 << (rank % 8);
                    signed += stake;
                    signers += 1;
                }
                q[Q_SIGNED..Q_SIGNED + 8].copy_from_slice(&signed.to_le_bytes());
                q[Q_SIGNERS..Q_SIGNERS + 4].copy_from_slice(&signers.to_le_bytes());
                if q[Q_STATUS] == 0 && set.meets(signed, THRESHOLD_BPS) {
                    // `slot > latest.slot`: checked above.
                    q[Q_STATUS] = 1;
                    w.latest = Some(LatestInfo {
                        slot,
                        quorum: a[0],
                        message_hash: sha256(&message),
                    });
                }
            }
            CLOSE => {
                let q = w.accounts.get(&a[0]).ok_or("NotOwned")?;
                let slot = u64_at(q, Q_SLOT);
                if w.latest
                    .is_none_or(|l| l.slot < slot || (l.slot == slot && l.quorum == a[0]))
                {
                    return Err("TooEarly");
                }
                if q[Q_OPENER..Q_OPENER + 32] != a[1].to_bytes() {
                    return Err("WrongOpener");
                }
                w.accounts.remove(&a[0]);
            }
            REGISTER => {
                if d.len() != FALCON_PK_LEN + BLS_SIG_LEN + HINTS_LEN {
                    return Err("BadInstruction");
                }
                let vote = a[1];
                if a[2] != falcon_key_address(&vote) {
                    return Err("WrongPda");
                }
                if w.falcon_keys.contains_key(&vote) {
                    return Err("AlreadyRegistered");
                }
                let (pk, rest) = d.split_at(FALCON_PK_LEN);
                let bls = self.bls_keys.get(&vote).ok_or("NoBlsKey")?;
                let prepared = prepare_falcon(pk).ok_or("BadFalconKey")?;
                let msg = register_message(&ID, &vote.to_bytes(), &sha256(pk), 0);
                let (sig, hints) = rest.split_at(BLS_SIG_LEN);
                if !bls_valid(
                    bls,
                    &msg,
                    sig.try_into().unwrap(),
                    hints.try_into().unwrap(),
                ) {
                    return Err("BadBlsSignature");
                }
                w.falcon_keys.insert(vote, (prepared, 1));
                let meta = KeyMeta {
                    registered_slot: self.slot,
                    ..KeyMeta::default()
                };
                w.key_meta.insert(vote, meta);
            }
            ROTATE | CANCEL_REREGISTER | SET_BLS_RECOVERY | FINISH_REREGISTER => {
                let vote = Self::vote_of(w, &a[0])?;
                let (prepared, counter) = w.falcon_keys[&vote];
                let meta = w.key_meta.get(&vote).copied().unwrap_or_default();
                let v = vote.to_bytes();
                let (new_key, new_meta) = match tag {
                    ROTATE => {
                        let pk = d.get(..FALCON_PK_LEN).ok_or("BadInstruction")?;
                        if self.slot < meta.registered_slot + afterglow::ROTATE_COOLDOWN {
                            return Err("TooEarly");
                        }
                        let new = prepare_falcon(pk).ok_or("BadFalconKey")?;
                        let msg = rotate_message(&ID, &v, &sha256(pk), counter);
                        if !falcon_valid(&prepared, &msg, &sig_at(d, FALCON_PK_LEN)?) {
                            return Err("BadFalconSignature");
                        }
                        (
                            new,
                            KeyMeta {
                                registered_slot: self.slot,
                                pending: None,
                                ..meta
                            },
                        )
                    }
                    CANCEL_REREGISTER => {
                        let (hash, _) = meta.pending.ok_or("NoPending")?;
                        let msg = cancel_message(&ID, &v, &hash, counter);
                        if !falcon_valid(&prepared, &msg, &sig_at(d, 0)?) {
                            return Err("BadFalconSignature");
                        }
                        (
                            prepared,
                            KeyMeta {
                                pending: None,
                                ..meta
                            },
                        )
                    }
                    SET_BLS_RECOVERY => {
                        if d.first() != Some(&0) {
                            return Err("BadInstruction");
                        }
                        let msg = recovery_message(&ID, &v, false, counter);
                        if !falcon_valid(&prepared, &msg, &sig_at(d, 1)?) {
                            return Err("BadFalconSignature");
                        }
                        if !meta.bls_recovery {
                            return Err("RecoveryDisabled");
                        }
                        (
                            prepared,
                            KeyMeta {
                                pending: None,
                                bls_recovery: false,
                                ..meta
                            },
                        )
                    }
                    _ => {
                        let (hash, epoch) = meta.pending.ok_or("NoPending")?;
                        if !reregister_ready(epoch, epoch_now) {
                            return Err("TooEarly");
                        }
                        if sha256(d) != hash {
                            return Err("PendingMismatch");
                        }
                        let new = prepare_falcon(d).ok_or("BadFalconKey")?;
                        (
                            new,
                            KeyMeta {
                                registered_slot: self.slot,
                                pending: None,
                                ..meta
                            },
                        )
                    }
                };
                w.falcon_keys.insert(vote, (new_key, counter + 1));
                w.key_meta.insert(vote, new_meta);
            }
            REQUEST_REREGISTER => {
                if d.len() != 32 + BLS_SIG_LEN + HINTS_LEN {
                    return Err("BadInstruction");
                }
                let vote = Self::vote_of(w, &a[0])?;
                if a[1] != vote {
                    return Err("VoteMismatch");
                }
                let (prepared, counter) = w.falcon_keys[&vote];
                let meta = w.key_meta.get(&vote).copied().unwrap_or_default();
                if !meta.bls_recovery {
                    return Err("RecoveryDisabled");
                }
                if meta.pending.is_some_and(|(_, e)| e == epoch_now) {
                    return Err("TooEarly");
                }
                let hash: [u8; 32] = d[..32].try_into().unwrap();
                let bls = self.bls_keys.get(&vote).ok_or("NoBlsKey")?;
                let msg = reregister_message(&ID, &vote.to_bytes(), &hash, counter);
                let (sig, hints) = d[32..].split_at(BLS_SIG_LEN);
                if !bls_valid(
                    bls,
                    &msg,
                    sig.try_into().unwrap(),
                    hints.try_into().unwrap(),
                ) {
                    return Err("BadBlsSignature");
                }
                w.falcon_keys.insert(vote, (prepared, counter + 1));
                w.key_meta.insert(
                    vote,
                    KeyMeta {
                        pending: Some((hash, epoch_now)),
                        ..meta
                    },
                );
            }
            _ => return Err("BadInstruction"),
        }
        Ok(())
    }
}

impl Chain for FakeChain {
    async fn epoch_of(&self, slot: u64) -> Result<u64> {
        Ok(self.with(|s| slot / s.slots_per_epoch))
    }

    async fn stake_set(&self, epoch: u64) -> Result<Option<OwnedStakeSet>> {
        let found = self.with(|s| {
            s.stake_set_fetches += 1;
            [STAKES_CURRENT, STAKES_PREVIOUS]
                .into_iter()
                .map(Pubkey::new_from_array)
                .find_map(|t| match s.table(&t) {
                    Some((e, d)) if e == epoch => Some((t, d.clone())),
                    _ => None,
                })
        });
        found.map(|(t, d)| OwnedStakeSet::new(t, d)).transpose()
    }

    async fn falcon_keys(&self, votes: &[Pubkey]) -> Result<Vec<Option<FalconKeyInfo>>> {
        self.with(|s| {
            s.falcon_key_fetches += 1;
            if s.fail_falcon_key {
                bail!("injected RPC failure");
            }
            Ok(votes
                .iter()
                .map(|vote| {
                    let meta = s.key_meta.get(vote).copied().unwrap_or_default();
                    s.falcon_keys
                        .get(vote)
                        .map(|(prepared, counter)| FalconKeyInfo {
                            registered_slot: meta.registered_slot,
                            prepared: *prepared,
                            counter: *counter,
                            pending: meta.pending,
                            bls_recovery: meta.bls_recovery,
                        })
                })
                .collect())
        })
    }

    async fn vote_bls_key(&self, vote: &Pubkey) -> Result<Option<[u8; 48]>> {
        Ok(self.with(|s| s.bls_keys.get(vote).copied()))
    }

    async fn latest(&self) -> Result<(u64, Option<LatestInfo>)> {
        Ok(self.with(|s| {
            s.latest_fetches += 1;
            (s.slot, s.latest)
        }))
    }

    async fn genesis(&self) -> Result<[u8; 32]> {
        Ok(self.with(|s| s.genesis))
    }

    async fn send_v1(&self, tx: Vec<u8>) -> Result<Signature> {
        let (mut sent, sig) = decode(&tx);
        if let Some(f) = self.with(|s| s.on_next_send.take()) {
            f();
        }
        self.with(|s| {
            s.sends += 1;
            if let Some(l) = s.latest_before_next_send.take() {
                s.latest = Some(l);
            }
            if s.drop_sends > 0 {
                s.drop_sends -= 1;
                return;
            }
            if s.statuses.contains_key(&sig) {
                return; // already processed
            }
            let mut w = s.world();
            let r = sent.ixs.iter().try_for_each(|ix| s.exec(ix, &mut w));
            sent.ok = r.is_ok();
            sent.error = r.err();
            if sent.ok {
                s.accounts = w.accounts;
                s.latest = w.latest;
                s.falcon_keys = w.falcon_keys;
                s.key_meta = w.key_meta;
            }
            let status = if s.hide_verifies && sent.tags().contains(&afterglow::VERIFY) {
                TxStatus::Pending
            } else if sent.ok {
                TxStatus::Ok
            } else {
                TxStatus::Failed(sent.error.and_then(program_error_code))
            };
            s.statuses.insert(sig, status);
            s.sent.push(sent);
        });
        Ok(sig)
    }

    async fn simulate_v1(&self, tx: Vec<u8>) -> Result<TxStatus> {
        let (tx, _) = decode(&tx);
        Ok(self.with(|s| {
            // Injected failures only happen once sent.
            let fail_tags = std::mem::take(&mut s.fail_tags);
            let mut w = s.world();
            let r = tx.ixs.iter().try_for_each(|ix| s.exec(ix, &mut w));
            s.fail_tags = fail_tags;
            match r {
                Ok(()) => TxStatus::Ok,
                Err(e) => TxStatus::Failed(program_error_code(e)),
            }
        }))
    }

    async fn confirm(&self, sigs: &[Signature]) -> Result<Vec<TxStatus>> {
        // A network call: others run meanwhile.
        tokio::task::yield_now().await;
        self.with(|s| {
            s.status_calls += 1;
            anyhow::ensure!(!s.confirm_down, "rpc down");
            if s.pending_polls > 0 {
                s.pending_polls -= 1;
                return Ok(vec![TxStatus::Pending; sigs.len()]);
            }
            Ok(sigs
                .iter()
                .map(|sig| match s.statuses.get(sig) {
                    Some(st) if s.sent.len() >= s.confirm_after_sent => *st,
                    _ => TxStatus::Pending,
                })
                .collect())
        })
    }

    async fn latest_blockhash(&self) -> Result<([u8; 32], u64)> {
        // A network call: others run meanwhile.
        tokio::task::yield_now().await;
        self.with(|s| {
            s.blockhash_fetches += 1;
            anyhow::ensure!(!s.blockhash_down, "rpc down");
            if s.repeat_blockhash > 0 && s.blockhashes > 0 {
                s.repeat_blockhash -= 1;
            } else {
                s.blockhashes += 1;
            }
            let hash = sha256(&s.blockhashes.to_le_bytes());
            Ok((hash, s.block_height + s.blockhash_valid_for))
        })
    }

    async fn block_height(&self) -> Result<u64> {
        // A network call: others run meanwhile.
        tokio::task::yield_now().await;
        Ok(self.with(|s| {
            s.height_calls += 1;
            s.block_height += s.blocks_per_call;
            s.block_height
        }))
    }

    async fn quorums_opened_by(&self, opener: &Pubkey) -> Result<Vec<(Pubkey, Vec<u8>)>> {
        Ok(self.with(|s| {
            s.accounts
                .iter()
                .filter(|(_, d)| {
                    d[..8] == QUORUM_DISC && d[Q_OPENER..Q_OPENER + 32] == opener.to_bytes()
                })
                .map(|(a, d)| (*a, d.clone()))
                .collect()
        }))
    }

    async fn snapshot(&self, payer: Option<&Pubkey>, quorums: &[Pubkey]) -> Result<Snapshot> {
        self.with(|s| {
            s.snapshot_calls += 1;
            let balance = match payer {
                Some(_) => {
                    s.balance_reads += 1;
                    anyhow::ensure!(!s.balance_down, "rpc down");
                    Some(s.balance)
                }
                None => None,
            };
            let quorums = quorums
                .iter()
                .map(|q| {
                    if s.miss_quorum_reads > 0 {
                        s.miss_quorum_reads -= 1;
                        return None;
                    }
                    s.accounts.get(q).cloned()
                })
                .collect();
            Ok(Snapshot {
                slot: s.slot,
                latest: s.latest,
                balance,
                quorums,
            })
        })
    }

    async fn stake_headers(&self) -> Result<[Option<StakeHeader>; 2]> {
        Ok(self.with(|s| {
            s.stake_header_calls += 1;
            [STAKES_CURRENT, STAKES_PREVIOUS].map(|t| {
                let (_, data) = s.table(&Pubkey::new_from_array(t))?;
                let set = StakeSet::parse_data(data).ok()?;
                Some(StakeHeader {
                    epoch: set.epoch(),
                    total_stake: set.total_stake(),
                    count: set.len() as u16,
                })
            })
        }))
    }
}

/// Builds epoch-stakes account data: `entries` must be ordered by stake desc.
pub fn stake_set_data(epoch: u64, entries: &[(Pubkey, u64)]) -> Vec<u8> {
    use afterglow::stakes::*;
    let n = entries.len();
    let total: u64 = entries.iter().map(|e| e.1).sum();
    let mut d = vec![0u8; STAKES_HEADER_LEN + n * STAKES_ENTRY_LEN];
    d[SE_EPOCH..SE_EPOCH + 8].copy_from_slice(&epoch.to_le_bytes());
    d[SE_TOTAL_STAKE..SE_TOTAL_STAKE + 8].copy_from_slice(&total.to_le_bytes());
    d[SE_COUNT..SE_COUNT + 2].copy_from_slice(&(n as u16).to_le_bytes());
    for (i, (vote, stake)) in entries.iter().enumerate() {
        let s = STAKES_HEADER_LEN + i * 8;
        d[s..s + 8].copy_from_slice(&stake.to_le_bytes());
        let a = STAKES_HEADER_LEN + n * 8 + i * 32;
        d[a..a + 32].copy_from_slice(vote.as_ref());
    }
    d
}
