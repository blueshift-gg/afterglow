#![allow(deprecated)] // solana_account::Account::new in fixtures

mod common;

use std::collections::{BTreeMap, HashMap};

use afterglow::{FinalizedEvent, Latest, Quorum, SignedEvent, MESSAGE_LEN};
use common::*;
use mollusk_svm::program::{create_program_account_loader_v3, keyed_account_for_system_program};
use mollusk_svm::result::InstructionResult;
use mollusk_svm::Mollusk;
use solana_account::Account;
use solana_falcon512::Falcon512Pubkey;
use solana_hash::Hash;
use solana_instruction::{AccountMeta, Instruction};
use solana_pubkey::Pubkey;
use solana_slot_hashes::SlotHashes;

type Sk = pqcrypto_falcon::falcon512::SecretKey;

const STAKES_JSON: &str = include_str!("fixtures/stakes.json");

/// The 690 stakes of a mainnet epoch (1123), most first.
fn mainnet_stakes() -> Vec<u64> {
    STAKES_JSON
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .split(',')
        .map(|s| s.trim().parse().unwrap())
        .collect()
}

/// A small table where the top two ranks already hold 70% of the stake.
fn small_stakes() -> Vec<u64> {
    vec![400, 300, 100, 80, 50, 40, 20, 10]
}

struct Validator {
    vote: Pubkey,
    stake: u64,
    sk: Option<Sk>,
}

/// A registered FalconKey account for `vote`, written directly.
fn falcon_key_account(vote: &Pubkey, pk: &[u8]) -> Account {
    use afterglow::*;
    let prepared = Falcon512Pubkey::<false>::try_from_slice(pk)
        .unwrap()
        .try_prepare_pubkey()
        .unwrap();
    let mut d = vec![0u8; FALCON_KEY_LEN];
    d[..8].copy_from_slice(&FALCON_KEY_DISC);
    d[FK_VOTE..FK_VOTE + 32].copy_from_slice(vote.as_ref());
    d[FK_COUNTER..FK_COUNTER + 8].copy_from_slice(&1u64.to_le_bytes());
    d[FK_BLS_RECOVERY] = 1;
    d[FK_BUMP] = falcon_pda(vote).1;
    d[FK_PREPARED..FK_PREPARED + PREPARED_LEN].copy_from_slice(&prepared.as_bytes()[..]);
    Account {
        lamports: 1_000_000_000,
        data: d,
        owner: PROGRAM,
        executable: false,
        rent_epoch: 0,
    }
}

/// Afterglow's attestation message for `slot`.
fn message(slot: u64, block: u8) -> [u8; MESSAGE_LEN] {
    let mut m = [0u8; MESSAGE_LEN];
    m[..21].copy_from_slice(b"afterglow-attestation");
    m[21] = 2;
    m[22..54].copy_from_slice(&[0x11; 32]);
    m[54..62].copy_from_slice(&slot.to_le_bytes());
    m[62..94].copy_from_slice(&[block; 32]);
    m
}

fn quorum_pda(slot: u64, msg: &[u8]) -> (Pubkey, u8) {
    Pubkey::find_program_address(
        &[afterglow::QUORUM_SEED, &slot.to_le_bytes(), &sha256(msg)],
        &PROGRAM,
    )
}

fn latest_pda() -> (Pubkey, u8) {
    Pubkey::find_program_address(&[afterglow::LATEST_SEED], &PROGRAM)
}

fn open_ix(
    payer: &Pubkey,
    quorum: &Pubkey,
    table: &Pubkey,
    latest: &Pubkey,
    msg: &[u8],
) -> Instruction {
    let mut data = vec![afterglow::OPEN];
    data.extend_from_slice(msg);
    Instruction::new_with_bytes(
        PROGRAM,
        &data,
        vec![
            AccountMeta::new(*payer, true),
            AccountMeta::new(*quorum, false),
            AccountMeta::new_readonly(*table, false),
            AccountMeta::new_readonly(*latest, false),
            AccountMeta::new_readonly(SYSTEM, false),
        ],
    )
}

fn init_latest_ix(payer: &Pubkey, latest: &Pubkey) -> Instruction {
    Instruction::new_with_bytes(
        PROGRAM,
        &[afterglow::INIT_LATEST],
        vec![
            AccountMeta::new(*payer, true),
            AccountMeta::new(*latest, false),
            AccountMeta::new_readonly(SYSTEM, false),
        ],
    )
}

/// `items`: `(rank, signature)` in the same order as `keys`.
fn verify_ix_raw(
    quorum: &Pubkey,
    table: &Pubkey,
    latest: &Pubkey,
    items: &[(u16, [u8; 666])],
    keys: &[Pubkey],
) -> Instruction {
    let mut data = vec![afterglow::VERIFY];
    for (rank, sig) in items {
        data.extend_from_slice(&rank.to_le_bytes());
        data.extend_from_slice(sig);
    }
    let mut metas = vec![
        AccountMeta::new(*quorum, false),
        AccountMeta::new_readonly(*table, false),
        AccountMeta::new(*latest, false),
        AccountMeta::new_readonly(event_authority(), false),
        AccountMeta::new_readonly(PROGRAM, false),
    ];
    metas.extend(keys.iter().map(|k| AccountMeta::new_readonly(*k, false)));
    Instruction::new_with_bytes(PROGRAM, &data, metas)
}

fn event_authority() -> Pubkey {
    Pubkey::new_from_array(afterglow::EVENT_AUTHORITY)
}

/// The payloads (`disc ‖ fields`) of the events `r` emitted: its inner
/// instructions, each a self-CPI `EMIT` signed by the event authority.
fn events(r: &InstructionResult) -> Vec<Vec<u8>> {
    let keys = r.message.as_ref().unwrap().account_keys();
    r.inner_instructions
        .iter()
        .map(|inner| {
            let ix = &inner.instruction;
            assert_eq!(keys.get(ix.program_id_index as usize), Some(&PROGRAM));
            assert_eq!(inner.stack_height, Some(2));
            let accs: Vec<Pubkey> = ix
                .accounts
                .iter()
                .map(|&i| *keys.get(i as usize).unwrap())
                .collect();
            assert_eq!(accs, [event_authority()]);
            assert_eq!(ix.data[0], afterglow::EMIT);
            ix.data[1..].to_vec()
        })
        .collect()
}

fn close_ix(quorum: &Pubkey, opener: &Pubkey, latest: &Pubkey) -> Instruction {
    Instruction::new_with_bytes(
        PROGRAM,
        &[afterglow::CLOSE],
        vec![
            AccountMeta::new(*quorum, false),
            AccountMeta::new(*opener, false),
            AccountMeta::new_readonly(*latest, false),
        ],
    )
}

struct Env {
    m: Mollusk,
    accounts: HashMap<Pubkey, Account>,
    payer: Pubkey,
    /// Table order: stake desc, vote asc.
    vals: Vec<Validator>,
    /// The stake account quorums are opened against: `current`, holding
    /// epoch 0 (the epoch of every slot used below).
    table: Pubkey,
    latest: Pubkey,
    /// This cluster's SlotHashes, slot -> bank hash (written to Mollusk's
    /// sysvar newest first).
    slot_hashes: BTreeMap<u64, [u8; 32]>,
}

impl Env {
    /// `current` holds the epoch-0 set over `stakes` (sorted desc); the first
    /// `registered` ranks get Falcon keys. Latest is initialized.
    fn new(stakes: &[u64], registered: usize) -> Self {
        let mut vals: Vec<Validator> = stakes
            .iter()
            .map(|&stake| Validator {
                vote: Pubkey::new_unique(),
                stake,
                sk: None,
            })
            .collect();
        vals.sort_by(|a, b| b.stake.cmp(&a.stake).then(a.vote.cmp(&b.vote)));

        let mut accounts = HashMap::new();
        for v in vals.iter_mut().take(registered) {
            let (pk, sk) = falcon_keypair();
            accounts.insert(falcon_pda(&v.vote).0, falcon_key_account(&v.vote, &pk));
            v.sk = Some(sk);
        }
        let payer = Pubkey::new_unique();
        accounts.insert(payer, Account::new(100_000_000_000, 0, &SYSTEM));
        let mut env = Env {
            m: mollusk(),
            accounts,
            payer,
            vals,
            table: CURRENT,
            latest: latest_pda().0,
            slot_hashes: BTreeMap::new(),
        };
        env.set_slot_hashes(&[(0, [0; 32])]);
        env.set_stakes(CURRENT, 0);
        let r = env.run(&init_latest_ix(&env.payer, &env.latest));
        assert!(r.program_result.is_ok(), "{:?}", r.program_result);
        env
    }

    /// Replaces SlotHashes with `entries`.
    fn set_slot_hashes(&mut self, entries: &[(u64, [u8; 32])]) {
        self.slot_hashes = entries.iter().copied().collect();
        self.sync_slot_hashes();
    }

    /// Records `msg`'s `(slot, bank_hash)` in SlotHashes, replacing any
    /// other hash at that slot.
    fn know(&mut self, msg: &[u8; MESSAGE_LEN]) {
        let slot = u64::from_le_bytes(msg[54..62].try_into().unwrap());
        self.slot_hashes
            .insert(slot, msg[62..94].try_into().unwrap());
        self.sync_slot_hashes();
    }

    fn sync_slot_hashes(&mut self) {
        let entries: Vec<_> = self
            .slot_hashes
            .iter()
            .map(|(&s, h)| (s, Hash::new_from_array(*h)).into())
            .collect();
        self.m.sysvars_mut().slot_hashes = SlotHashes::new(&entries);
    }

    /// Writes the validator set as the stake account at `key` for `epoch`.
    fn set_stakes(&mut self, key: Pubkey, epoch: u64) {
        let entries: Vec<(Pubkey, u64)> = self.vals.iter().map(|v| (v.vote, v.stake)).collect();
        self.accounts.insert(key, stakes_account(&entries, epoch));
    }

    /// A zeroed account, as `previous` is after a skipped epoch.
    fn zero_stakes(&mut self, key: Pubkey) {
        let mut acc = stakes_account(&[], 0);
        acc.data = vec![0u8; 4096];
        self.accounts.insert(key, acc);
    }

    fn run(&mut self, ix: &Instruction) -> InstructionResult {
        let (sys_key, sys_acc) = keyed_account_for_system_program();
        let accs: Vec<(Pubkey, Account)> = ix
            .accounts
            .iter()
            .map(|a| {
                if a.pubkey == sys_key {
                    (sys_key, sys_acc.clone())
                } else if a.pubkey == PROGRAM {
                    (PROGRAM, create_program_account_loader_v3(&PROGRAM))
                } else {
                    (
                        a.pubkey,
                        self.accounts.get(&a.pubkey).cloned().unwrap_or_default(),
                    )
                }
            })
            .collect();
        let r = self.m.process_instruction(ix, &accs);
        if r.program_result.is_ok() {
            for (k, a) in &r.resulting_accounts {
                self.accounts.insert(*k, a.clone());
            }
        }
        r
    }

    fn ok(&mut self, ix: &Instruction) -> InstructionResult {
        let r = self.run(ix);
        assert!(r.program_result.is_ok(), "{:?}", r.program_result);
        r
    }

    /// Opens the quorum for `msg` against `self.table`.
    fn open(&mut self, msg: &[u8; MESSAGE_LEN]) -> Pubkey {
        let table = self.table;
        self.open_with(msg, &table)
    }

    /// Opens the quorum for `msg` against `table`, first recording `msg`'s
    /// `(slot, bank_hash)` in SlotHashes.
    fn open_with(&mut self, msg: &[u8; MESSAGE_LEN], table: &Pubkey) -> Pubkey {
        self.know(msg);
        let slot = u64::from_le_bytes(msg[54..62].try_into().unwrap());
        let q = quorum_pda(slot, msg).0;
        let ix = open_ix(&self.payer, &q, table, &self.latest, msg);
        let r = self.ok(&ix);
        println!("open: {} CU", r.compute_units_consumed);
        q
    }

    fn quorum<T>(&self, q: &Pubkey, f: impl FnOnce(Quorum) -> T) -> T {
        let acc = &self.accounts[q];
        f(Quorum::parse(&acc.owner.to_bytes(), &acc.data).unwrap())
    }

    fn latest<T>(&self, f: impl FnOnce(Latest) -> T) -> T {
        let acc = &self.accounts[&self.latest];
        f(Latest::parse(&acc.owner.to_bytes(), &acc.data).unwrap())
    }

    fn key(&self, rank: usize) -> Pubkey {
        falcon_pda(&self.vals[rank].vote).0
    }

    fn sign(&self, rank: usize, msg: &[u8]) -> [u8; 666] {
        falcon_sign(self.vals[rank].sk.as_ref().unwrap(), msg)
    }

    /// A verify ix where rank `r` signs `msg` with its own key.
    fn verify_ix(&self, q: &Pubkey, msg: &[u8], ranks: &[usize]) -> Instruction {
        self.verify_ix_with(q, &self.table, msg, ranks)
    }

    /// [`Self::verify_ix`] passing `table` as the stake account.
    fn verify_ix_with(
        &self,
        q: &Pubkey,
        table: &Pubkey,
        msg: &[u8],
        ranks: &[usize],
    ) -> Instruction {
        let items: Vec<(u16, [u8; 666])> = ranks
            .iter()
            .map(|&r| (r as u16, self.sign(r, msg)))
            .collect();
        let keys: Vec<Pubkey> = ranks.iter().map(|&r| self.key(r)).collect();
        verify_ix_raw(q, table, &self.latest, &items, &keys)
    }

    fn stake_sum(&self, ranks: impl IntoIterator<Item = usize>) -> u64 {
        ranks.into_iter().map(|r| self.vals[r].stake).sum()
    }

    fn total(&self) -> u64 {
        self.stake_sum(0..self.vals.len())
    }

    /// Opens and finalizes a quorum for `msg` with ranks 0 and 1 (small table).
    fn finalize(&mut self, msg: &[u8; MESSAGE_LEN]) -> Pubkey {
        let q = self.open(msg);
        let ix = self.verify_ix(&q, msg, &[0, 1]);
        self.ok(&ix);
        assert!(self.quorum(&q, |q| q.is_final()));
        q
    }
}

fn meets(signed: u64, total: u64) -> bool {
    signed as u128 * 10_000 >= total as u128 * afterglow::THRESHOLD_BPS as u128
}

#[test]
fn init_latest_writes_empty_latest() {
    let env = Env::new(&small_stakes(), 0);
    let acc = &env.accounts[&env.latest];
    assert_eq!(acc.owner, PROGRAM);
    assert_eq!(acc.data.len(), afterglow::LATEST_LEN);
    assert_eq!(acc.data[afterglow::L_BUMP], latest_pda().1);
    env.latest(|l| {
        assert_eq!(l.slot(), 0);
        assert_eq!(l.quorum(), &[0u8; 32]);
        assert_eq!(l.message_hash(), &[0u8; 32]);
    });
}

/// A `Latest` from before it carried the message grows in place and keeps
/// what it recorded.
#[test]
fn init_latest_grows_an_old_latest() {
    let mut env = Env::new(&small_stakes(), 0);
    let old = env.accounts.get_mut(&env.latest).unwrap();
    old.data.truncate(afterglow::L_MESSAGE);
    old.data[afterglow::L_SLOT] = 64;
    let ix = init_latest_ix(&env.payer, &env.latest);
    env.ok(&ix);
    assert_eq!(env.accounts[&env.latest].data.len(), afterglow::LATEST_LEN);
    env.latest(|l| {
        assert_eq!(l.slot(), 64);
        assert_eq!(l.message(), &[0u8; MESSAGE_LEN]);
    });
}

#[test]
fn init_latest_twice_fails() {
    let mut env = Env::new(&small_stakes(), 0);
    let ix = init_latest_ix(&env.payer, &env.latest);
    let r = env.run(&ix);
    assert_err(&r, Error::AlreadyInitialized);
}

#[test]
fn init_latest_rejects_wrong_address() {
    let mut env = Env::new(&small_stakes(), 0);
    let ix = init_latest_ix(&env.payer, &Pubkey::new_unique());
    let r = env.run(&ix);
    assert_err(&r, Error::WrongPda);
}

#[test]
fn open_writes_quorum() {
    let mut env = Env::new(&small_stakes(), 0);
    let msg = message(64, 1);
    let q = env.open(&msg);
    let acc = &env.accounts[&q];
    assert_eq!(acc.owner, PROGRAM);
    assert_eq!(acc.data.len(), afterglow::quorum_len(8));
    assert_eq!(acc.data[afterglow::Q_BUMP], quorum_pda(64, &msg).1);
    let total = env.total();
    let (table, payer) = (env.table, env.payer);
    env.quorum(&q, |q| {
        assert_eq!(q.slot(), 64);
        assert_eq!(q.epoch(), 0);
        assert_eq!(q.table(), &table.to_bytes());
        assert_eq!(q.total_stake(), total);
        assert_eq!(q.signed_stake(), 0);
        assert_eq!(q.signers(), 0);
        assert!(!q.is_final());
        assert_eq!(q.opener(), &payer.to_bytes());
        assert_eq!(q.message(), &msg);
        assert_eq!(q.bitmap_len(), 8);
        assert!((0..8).all(|r| !q.has_signed(r)));
    });
}

#[test]
fn open_twice_fails() {
    let mut env = Env::new(&small_stakes(), 0);
    let msg = message(64, 1);
    let q = env.open(&msg);
    let ix = open_ix(&env.payer, &q, &env.table, &env.latest, &msg);
    let r = env.run(&ix);
    assert_err(&r, Error::AlreadyInitialized);
}

#[test]
fn open_rejects_slot_mismatch() {
    let mut env = Env::new(&small_stakes(), 0);
    let msg = message(64, 1);
    env.know(&msg);
    let wrong = quorum_pda(65, &msg).0;
    let ix = open_ix(&env.payer, &wrong, &env.table, &env.latest, &msg);
    let r = env.run(&ix);
    assert_err(&r, Error::WrongPda);
}

/// Refuses a quorum over anything but an Afterglow v2 attestation, so
/// `Latest` can never point at another kind of signed message.
#[test]
fn open_rejects_other_message_kinds() {
    let mut env = Env::new(&small_stakes(), 0);
    for at in [0, 21] {
        let mut msg = message(64, 1);
        msg[at] ^= 1;
        let ix = open_ix(
            &env.payer,
            &quorum_pda(64, &msg).0,
            &env.table,
            &env.latest,
            &msg,
        );
        assert_err(&env.run(&ix), Error::BadInstruction);
    }
}

#[test]
fn key_must_be_registered_by_the_checkpoint_slot() {
    let mut env = Env::new(&small_stakes(), 1);
    let key = env.key(0);
    let at = afterglow::FK_REGISTERED_SLOT;
    let register_at = |env: &mut Env, slot: u64| {
        env.accounts.get_mut(&key).unwrap().data[at..at + 8].copy_from_slice(&slot.to_le_bytes())
    };
    register_at(&mut env, 64);
    let msg = message(63, 1);
    let q = env.open(&msg);
    let ix = env.verify_ix(&q, &msg, &[0]);
    assert_err(&env.run(&ix), Error::NotRegistered);

    let msg = message(64, 1);
    let q = env.open(&msg);
    let ix = env.verify_ix(&q, &msg, &[0]);
    env.ok(&ix);

    // A rank already credited stays so when its key is replaced later.
    register_at(&mut env, 65);
    env.ok(&ix);
    assert_eq!(env.quorum(&q, |q| q.signers()), 1);
}

/// A zeroed `previous` (an epoch was skipped) has `count == 0`, and its
/// epoch 0 would otherwise match slot 64.
#[test]
fn open_rejects_empty_stakes() {
    let mut env = Env::new(&small_stakes(), 0);
    env.zero_stakes(PREVIOUS);
    let msg = message(64, 1);
    env.know(&msg);
    let ix = open_ix(
        &env.payer,
        &quorum_pda(64, &msg).0,
        &PREVIOUS,
        &env.latest,
        &msg,
    );
    let r = env.run(&ix);
    assert_err(&r, Error::TableNotFinal);
}

/// Refuses a table with no stake: zero signers would meet 60% of zero.
#[test]
fn open_rejects_zero_total_stake() {
    let mut env = Env::new(&small_stakes(), 0);
    env.accounts.get_mut(&CURRENT).unwrap().data[8..16].fill(0);
    let msg = message(64, 1);
    env.know(&msg);
    let ix = open_ix(
        &env.payer,
        &quorum_pda(64, &msg).0,
        &CURRENT,
        &env.latest,
        &msg,
    );
    assert_err(&env.run(&ix), Error::TableNotFinal);
}

#[test]
fn open_rejects_table_of_other_epoch() {
    let mut env = Env::new(&small_stakes(), 0);
    env.set_stakes(PREVIOUS, 1);
    let msg = message(64, 1);
    env.know(&msg);
    let ix = open_ix(
        &env.payer,
        &quorum_pda(64, &msg).0,
        &PREVIOUS,
        &env.latest,
        &msg,
    );
    let r = env.run(&ix);
    assert_err(&r, Error::WrongEpoch);
}

#[test]
fn open_rejects_table_not_owned_by_epoch_stakes() {
    let mut env = Env::new(&small_stakes(), 0);
    env.accounts.get_mut(&CURRENT).unwrap().owner = PROGRAM;
    let msg = message(64, 1);
    env.know(&msg);
    let ix = open_ix(
        &env.payer,
        &quorum_pda(64, &msg).0,
        &CURRENT,
        &env.latest,
        &msg,
    );
    let r = env.run(&ix);
    assert_err(&r, Error::WrongTable);
}

/// A well-formed, program-owned stake set at any other address.
#[test]
fn open_rejects_stakes_not_at_current_or_previous() {
    let mut env = Env::new(&small_stakes(), 0);
    let fake = Pubkey::new_unique();
    env.set_stakes(fake, 0);
    let msg = message(64, 1);
    env.know(&msg);
    let ix = open_ix(
        &env.payer,
        &quorum_pda(64, &msg).0,
        &fake,
        &env.latest,
        &msg,
    );
    let r = env.run(&ix);
    assert_err(&r, Error::WrongTable);
}

/// Data shorter than `count` entries.
#[test]
fn open_rejects_truncated_stakes() {
    let mut env = Env::new(&small_stakes(), 0);
    let acc = env.accounts.get_mut(&CURRENT).unwrap();
    acc.data.truncate(24 + 40 * 8 - 1);
    let msg = message(64, 1);
    env.know(&msg);
    let ix = open_ix(
        &env.payer,
        &quorum_pda(64, &msg).0,
        &CURRENT,
        &env.latest,
        &msg,
    );
    let r = env.run(&ix);
    assert_err(&r, Error::WrongTable);
}

/// Just after the epoch boundary, the stakes program may not have been
/// updated yet (`current` still holds the old epoch); once it has, the
/// previous epoch's set is in `previous`. Both work for open.
#[test]
fn open_with_previous_records_it() {
    let mut env = Env::new(&small_stakes(), 2);
    env.set_stakes(CURRENT, 1);
    env.set_stakes(PREVIOUS, 0);
    let msg = message(64, 1);
    let q = env.open_with(&msg, &PREVIOUS);
    let total = env.total();
    env.quorum(&q, |q| {
        assert_eq!(q.epoch(), 0);
        assert_eq!(q.table(), &PREVIOUS.to_bytes());
        assert_eq!(q.total_stake(), total);
        assert_eq!(q.bitmap_len(), 8);
    });
    assert_err(
        &env.run(&env.verify_ix_with(&q, &CURRENT, &msg, &[0])),
        Error::WrongEpoch,
    );
    env.ok(&env.verify_ix_with(&q, &PREVIOUS, &msg, &[0, 1]));
    assert!(env.quorum(&q, |q| q.is_final()));
    assert_eq!(env.latest(|l| l.slot()), 64);
}

/// Opened against `current`; the stakes program then rotates the set into
/// `previous`. Verify follows the set, not the address recorded at open.
#[test]
fn verify_with_previous_after_rotation() {
    let mut env = Env::new(&small_stakes(), 4);
    let msg = message(64, 1);
    let q = env.open(&msg);
    env.ok(&env.verify_ix(&q, &msg, &[2]));

    // Rotation: previous <- current (epoch 0), current <- epoch 1 (a
    // different set).
    let old = env.accounts[&CURRENT].clone();
    env.accounts.insert(PREVIOUS, old);
    let next: Vec<(Pubkey, u64)> = (0..5).map(|i| (Pubkey::new_unique(), 1000 - i)).collect();
    env.accounts.insert(CURRENT, stakes_account(&next, 1));

    assert_err(
        &env.run(&env.verify_ix_with(&q, &CURRENT, &msg, &[0, 1])),
        Error::WrongEpoch,
    );
    env.ok(&env.verify_ix_with(&q, &PREVIOUS, &msg, &[0, 1]));
    let want = env.stake_sum([0, 1, 2]);
    env.quorum(&q, |q| {
        assert!(q.is_final());
        assert_eq!(q.table(), &CURRENT.to_bytes());
        assert_eq!(q.signed_stake(), want);
        assert_eq!(q.signers(), 3);
    });
}

#[test]
fn verify_rejects_bad_stake_accounts() {
    let mut env = Env::new(&small_stakes(), 1);
    let msg = message(64, 1);
    let q = env.open(&msg);
    let good = env.accounts[&CURRENT].clone();
    let ix = env.verify_ix_with(&q, &CURRENT, &msg, &[0]);

    // Wrong owner.
    env.accounts.get_mut(&CURRENT).unwrap().owner = PROGRAM;
    assert_err(&env.run(&ix), Error::WrongTable);

    // Wrong epoch.
    env.set_stakes(CURRENT, 1);
    assert_err(&env.run(&ix), Error::WrongEpoch);

    // Empty (zeroed).
    env.zero_stakes(CURRENT);
    assert_err(&env.run(&ix), Error::TableNotFinal);

    // Same epoch, different total stake.
    let mut acc = good.clone();
    let total = u64::from_le_bytes(acc.data[8..16].try_into().unwrap());
    acc.data[8..16].copy_from_slice(&(total + 1).to_le_bytes());
    env.accounts.insert(CURRENT, acc);
    assert_err(&env.run(&ix), Error::WrongTable);

    // The original passes.
    env.accounts.insert(CURRENT, good);
    env.ok(&ix);
}

/// The epoch comes from the EpochSchedule sysvar, warmup included.
#[test]
fn open_uses_epoch_schedule() {
    let mut env = Env::new(&small_stakes(), 0);
    // Without warmup (Mollusk's default, 432,000 slots per epoch):
    // slot 1,000,000 is in epoch 2.
    env.set_stakes(CURRENT, 2);
    env.set_stakes(PREVIOUS, 1);
    let msg = message(1_000_000, 1);
    env.know(&msg);
    let q = quorum_pda(1_000_000, &msg).0;
    assert_err(
        &env.run(&open_ix(&env.payer, &q, &PREVIOUS, &env.latest, &msg)),
        Error::WrongEpoch,
    );
    env.ok(&open_ix(&env.payer, &q, &CURRENT, &env.latest, &msg));
    assert_eq!(env.quorum(&q, |q| q.epoch()), 2);

    // With warmup (mainnet's schedule shape): epoch 0 is slots 0..32,
    // epoch 1 is 32..96, epoch 2 is 96..224; normal epochs from 14.
    let es = &mut env.m.sysvars_mut().epoch_schedule;
    es.warmup = true;
    es.first_normal_epoch = 14;
    es.first_normal_slot = 524_256;
    for (slot, epoch) in [(64u64, 1u64), (100, 2), (1_000_000, 15)] {
        // `current` holds `epoch`, `previous` a neighbouring one.
        env.set_stakes(CURRENT, epoch);
        env.set_stakes(PREVIOUS, epoch + 1);
        let msg = message(slot, 2);
        env.know(&msg);
        let q = quorum_pda(slot, &msg).0;
        assert_err(
            &env.run(&open_ix(&env.payer, &q, &PREVIOUS, &env.latest, &msg)),
            Error::WrongEpoch,
        );
        env.ok(&open_ix(&env.payer, &q, &CURRENT, &env.latest, &msg));
        assert_eq!(env.quorum(&q, |q| q.epoch()), epoch, "slot {slot}");
    }
}

#[test]
fn quorum_finalizes_at_sixty_percent() {
    let stakes = mainnet_stakes();
    assert_eq!(stakes.len(), 690);
    let mut env = Env::new(&stakes, 65);
    let total = env.total();
    let msg = message(64, 1);
    let q = env.open(&msg);

    let mut signed = 0u64;
    let mut final_batch = None;
    for (b, chunk) in (0..65).collect::<Vec<_>>().chunks(5).enumerate() {
        let ix = env.verify_ix(&q, &msg, chunk);
        let r = env.ok(&ix);
        println!(
            "verify batch {b:2} (ranks {:2}..={:2}): {} CU",
            chunk[0],
            chunk[chunk.len() - 1],
            r.compute_units_consumed
        );
        assert!(r.compute_units_consumed < 1_000_000);
        let was = meets(signed, total);
        signed += env.stake_sum(chunk.iter().copied());
        let now = meets(signed, total);
        if now && !was {
            final_batch = Some(b);
        }
        env.quorum(&q, |q| {
            assert_eq!(q.is_final(), now, "batch {b}");
            assert_eq!(q.signed_stake(), signed);
            assert_eq!(q.signers() as usize, chunk[chunk.len() - 1] + 1);
        });
    }
    // Mainnet epoch 1123: 58 validators hold 60%, so batch 11 (ranks 55..=59).
    assert_eq!(final_batch, Some(11));
    env.quorum(&q, |qq| {
        assert_eq!(qq.signed_stake(), env.stake_sum(0..65));
        assert!((0..65).all(|r| qq.has_signed(r)));
        assert!((65..690).all(|r| !qq.has_signed(r)));
    });
    env.latest(|l| {
        assert_eq!(l.slot(), 64);
        assert_eq!(l.quorum(), &q.to_bytes());
        assert_eq!(l.message_hash(), &sha256(&msg));
        // The checkpoint itself, readable without the quorum account.
        assert_eq!(l.message()[..], msg[..]);
        assert_eq!(l.genesis_hash()[..], msg[22..54]);
        assert_eq!(l.bank_hash()[..], msg[62..94]);
    });
}

#[test]
fn skips_already_signed() {
    let mut env = Env::new(&small_stakes(), 4);
    let msg = message(64, 1);
    let q = env.open(&msg);
    env.ok(&env.verify_ix(&q, &msg, &[2, 3]));
    env.ok(&env.verify_ix(&q, &msg, &[3, 1]));
    let want = env.stake_sum([1, 2, 3]);
    env.quorum(&q, |q| {
        assert_eq!(q.signers(), 3);
        assert_eq!(q.signed_stake(), want);
        assert!(q.has_signed(1) && q.has_signed(2) && q.has_signed(3) && !q.has_signed(0));
    });
}

#[test]
fn same_signer_twice_in_one_tx_counts_once() {
    let mut env = Env::new(&small_stakes(), 4);
    let msg = message(64, 1);
    let q = env.open(&msg);
    env.ok(&env.verify_ix(&q, &msg, &[2, 2]));
    let want = env.stake_sum([2]);
    env.quorum(&q, |q| {
        assert_eq!(q.signers(), 1);
        assert_eq!(q.signed_stake(), want);
    });
}

#[test]
fn verify_after_final_adds_signers() {
    let mut env = Env::new(&small_stakes(), 4);
    let msg = message(64, 1);
    let q = env.finalize(&msg);
    env.ok(&env.verify_ix(&q, &msg, &[2, 3]));
    let want = env.stake_sum(0..4);
    env.quorum(&q, |q| {
        assert!(q.is_final());
        assert_eq!(q.signers(), 4);
        assert_eq!(q.signed_stake(), want);
    });
}

#[test]
fn rejects_bad_signature() {
    let mut env = Env::new(&small_stakes(), 2);
    let msg = message(64, 1);
    let q = env.open(&msg);
    let items = vec![
        (0u16, env.sign(0, &msg)),
        (1u16, env.sign(1, &message(64, 2))),
    ];
    let ix = verify_ix_raw(
        &q,
        &env.table,
        &env.latest,
        &items,
        &[env.key(0), env.key(1)],
    );
    let r = env.run(&ix);
    assert_err(&r, Error::BadFalconSignature);
    env.quorum(&q, |q| {
        assert_eq!(q.signers(), 0);
        assert_eq!(q.signed_stake(), 0);
        assert!(!q.has_signed(0) && !q.has_signed(1));
    });
}

#[test]
fn rejects_rank_out_of_range() {
    let mut env = Env::new(&small_stakes(), 1);
    let msg = message(64, 1);
    let q = env.open(&msg);
    let items = vec![(8u16, env.sign(0, &msg))];
    let ix = verify_ix_raw(&q, &env.table, &env.latest, &items, &[env.key(0)]);
    assert_err(&env.run(&ix), Error::BadRank);
}

#[test]
fn rejects_vote_mismatch() {
    let mut env = Env::new(&small_stakes(), 4);
    let msg = message(64, 1);
    let q = env.open(&msg);
    // Rank 3's key and signature, claimed for rank 2.
    let items = vec![(2u16, env.sign(3, &msg))];
    let ix = verify_ix_raw(&q, &env.table, &env.latest, &items, &[env.key(3)]);
    assert_err(&env.run(&ix), Error::VoteMismatch);
}

#[test]
fn rejects_quorum_as_falcon_key() {
    let mut env = Env::new(&small_stakes(), 1);
    let msg = message(64, 1);
    let q = env.open(&msg);
    let other = env.open(&message(64, 2));
    let items = vec![(0u16, env.sign(0, &msg))];
    for fake in [other, q] {
        let ix = verify_ix_raw(&q, &env.table, &env.latest, &items, &[fake]);
        assert_err(&env.run(&ix), Error::NotRegistered);
    }
}

#[test]
fn rejects_unregistered_key_account() {
    let mut env = Env::new(&small_stakes(), 1);
    let msg = message(64, 1);
    let q = env.open(&msg);
    // The right address, but not a program-owned FalconKey.
    let mut fake = env.accounts[&env.key(0)].clone();
    fake.owner = Pubkey::new_unique();
    let key = env.key(0);
    env.accounts.insert(key, fake);
    let ix = env.verify_ix(&q, &msg, &[0]);
    assert_err(&env.run(&ix), Error::NotRegistered);
}

#[test]
fn rejects_other_table() {
    let mut env = Env::new(&small_stakes(), 1);
    let msg = message(64, 1);
    let q = env.open(&msg);
    // Same epoch, same entries, program-owned, but not `current` or
    // `previous`.
    let other = Pubkey::new_unique();
    env.set_stakes(other, 0);
    let items = vec![(0u16, env.sign(0, &msg))];
    let ix = verify_ix_raw(&q, &other, &env.latest, &items, &[env.key(0)]);
    assert_err(&env.run(&ix), Error::WrongTable);
}

#[test]
fn rejects_six_items() {
    let mut env = Env::new(&small_stakes(), 6);
    let msg = message(64, 1);
    let q = env.open(&msg);
    let ix = env.verify_ix(&q, &msg, &[0, 1, 2, 3, 4, 5]);
    assert_err(&env.run(&ix), Error::TooManySignatures);
}

#[test]
fn rejects_item_account_count_mismatch() {
    let mut env = Env::new(&small_stakes(), 2);
    let msg = message(64, 1);
    let q = env.open(&msg);
    let two = vec![(0u16, env.sign(0, &msg)), (1u16, env.sign(1, &msg))];
    let ix = verify_ix_raw(&q, &env.table, &env.latest, &two, &[env.key(0)]);
    assert_err(&env.run(&ix), Error::BadInstruction);
    let ix = verify_ix_raw(
        &q,
        &env.table,
        &env.latest,
        &two[..1],
        &[env.key(0), env.key(1)],
    );
    assert_err(&env.run(&ix), Error::BadInstruction);
    // No items at all, and a truncated item.
    let ix = verify_ix_raw(&q, &env.table, &env.latest, &[], &[]);
    assert_err(&env.run(&ix), Error::BadInstruction);
    let mut ix = verify_ix_raw(&q, &env.table, &env.latest, &two[..1], &[env.key(0)]);
    ix.data.pop();
    assert_err(&env.run(&ix), Error::BadInstruction);
}

#[test]
fn verify_rejects_fake_latest() {
    let mut env = Env::new(&small_stakes(), 2);
    let msg = message(64, 1);
    let q = env.open(&msg);
    let fake = Pubkey::new_unique();
    let latest = env.accounts[&env.latest].clone();
    env.accounts.insert(fake, latest);
    let items = vec![(0u16, env.sign(0, &msg)), (1u16, env.sign(1, &msg))];
    let ix = verify_ix_raw(&q, &env.table, &fake, &items, &[env.key(0), env.key(1)]);
    assert_err(&env.run(&ix), Error::WrongPda);
}

#[test]
fn latest_advances_on_finalize() {
    let mut env = Env::new(&small_stakes(), 2);
    let m64 = message(64, 1);
    let q64 = env.finalize(&m64);
    env.latest(|l| {
        assert_eq!(l.slot(), 64);
        assert_eq!(l.quorum(), &q64.to_bytes());
        assert_eq!(l.message_hash(), &sha256(&m64));
    });
    let m128 = message(128, 1);
    let q128 = env.finalize(&m128);
    env.latest(|l| {
        assert_eq!(l.slot(), 128);
        assert_eq!(l.quorum(), &q128.to_bytes());
        assert_eq!(l.message_hash(), &sha256(&m128));
    });
}

/// Latest at 128: no quorum can be opened at 128 or below.
#[test]
fn open_at_or_below_latest_fails_superseded() {
    let mut env = Env::new(&small_stakes(), 2);
    env.finalize(&message(128, 1));
    for msg in [message(128, 2), message(64, 1)] {
        let slot = u64::from_le_bytes(msg[54..62].try_into().unwrap());
        let q = quorum_pda(slot, &msg).0;
        let ix = open_ix(&env.payer, &q, &env.table, &env.latest, &msg);
        assert_err(&env.run(&ix), Error::Superseded);
    }
    // Newer slots still open.
    env.open(&message(129, 1));
}

#[test]
fn open_rejects_fake_latest() {
    let mut env = Env::new(&small_stakes(), 0);
    let msg = message(64, 1);
    let fake = Pubkey::new_unique();
    let latest = env.accounts[&env.latest].clone();
    env.accounts.insert(fake, latest);
    let ix = open_ix(&env.payer, &quorum_pda(64, &msg).0, &env.table, &fake, &msg);
    assert_err(&env.run(&ix), Error::WrongPda);
}

fn open_raw(env: &mut Env, msg: &[u8; MESSAGE_LEN]) -> InstructionResult {
    let slot = u64::from_le_bytes(msg[54..62].try_into().unwrap());
    let ix = open_ix(
        &env.payer,
        &quorum_pda(slot, msg).0,
        &env.table,
        &env.latest,
        msg,
    );
    env.run(&ix)
}

#[test]
fn open_accepts_slot_hash_present() {
    let mut env = Env::new(&small_stakes(), 0);
    env.set_slot_hashes(&[(66, [6; 32]), (65, [5; 32]), (64, [1; 32]), (63, [3; 32])]);
    let r = open_raw(&mut env, &message(64, 1));
    assert!(r.program_result.is_ok(), "{:?}", r.program_result);
}

/// Slot 64 was skipped on this cluster (or the message is another
/// cluster's): no entry.
#[test]
fn open_rejects_unknown_slot() {
    let mut env = Env::new(&small_stakes(), 0);
    env.set_slot_hashes(&[(66, [6; 32]), (65, [5; 32]), (63, [3; 32]), (62, [2; 32])]);
    assert_err(&open_raw(&mut env, &message(64, 1)), Error::UnknownSlotHash);
    // Newer than the newest entry.
    assert_err(&open_raw(&mut env, &message(67, 1)), Error::UnknownSlotHash);
}

#[test]
fn open_rejects_wrong_bank_hash() {
    let mut env = Env::new(&small_stakes(), 0);
    env.set_slot_hashes(&[(65, [5; 32]), (64, [2; 32]), (63, [3; 32])]);
    assert_err(&open_raw(&mut env, &message(64, 1)), Error::UnknownSlotHash);
}

/// 512 entries with irregular skips: every listed slot (newest, oldest and
/// deep ones) is found, every skipped one is not.
#[test]
fn open_finds_slot_with_skips() {
    let mut env = Env::new(&small_stakes(), 0);
    // Skip slots by a mixed pattern, including a run of 40.
    let mut entries = Vec::new();
    let mut slot = 100_000u64;
    let mut skipped = Vec::new();
    while entries.len() < 512 {
        let skip = slot.is_multiple_of(7) || slot % 11 == 3 || (99_600..99_640).contains(&slot);
        if skip {
            skipped.push(slot);
        } else {
            entries.push((slot, [(slot % 251) as u8; 32]));
        }
        slot -= 1;
    }
    env.set_slot_hashes(&entries);
    let mut max_cu = 0;
    for i in [0usize, 1, 2, 100, 255, 300, 400, 448, 500, 510, 511] {
        let (s, h) = entries[i];
        let r = open_raw(&mut env, &message(s, h[0]));
        assert!(
            r.program_result.is_ok(),
            "index {i}: {:?}",
            r.program_result
        );
        // A wrong hash at the same slot fails right after the same search,
        // before the PDA work: its cost is the check's.
        let bad = open_raw(&mut env, &message(s, h[0] ^ 1));
        assert_err(&bad, Error::UnknownSlotHash);
        max_cu = max_cu.max(bad.compute_units_consumed);
    }
    // A slot newer than the newest entry: rejected after the first read.
    let msg = message(entries[0].0 + 1, 1);
    let base = open_raw(&mut env, &msg).compute_units_consumed;
    println!("open's SlotHashes check with skips: max {max_cu} CU vs {base} CU for one read");
    assert!(max_cu - base < 5_000);
    for &s in skipped.iter().step_by(7) {
        assert_err(&open_raw(&mut env, &message(s, 1)), Error::UnknownSlotHash);
    }
}

#[test]
fn open_rejects_slot_older_than_slot_hashes() {
    let mut env = Env::new(&small_stakes(), 0);
    let entries: Vec<_> = (0..512u64).map(|i| (10_000 - i, [1; 32])).collect();
    env.set_slot_hashes(&entries);
    // The oldest entry is 9,489; 9,488 has aged out.
    assert!(open_raw(&mut env, &message(9_489, 1))
        .program_result
        .is_ok());
    assert_err(
        &open_raw(&mut env, &message(9_488, 1)),
        Error::UnknownSlotHash,
    );
    assert_err(&open_raw(&mut env, &message(64, 1)), Error::UnknownSlotHash);
}

/// A quorum opened before Latest moved past its slot can no longer collect
/// signatures, final or not: it fails before any signature is checked.
#[test]
fn verify_nonfinal_quorum_below_latest_fails_superseded() {
    let mut env = Env::new(&small_stakes(), 2);
    let m64 = message(64, 1);
    let q64 = env.open(&m64);
    env.finalize(&message(128, 1));
    assert_err(
        &env.run(&env.verify_ix(&q64, &m64, &[0, 1])),
        Error::Superseded,
    );
    // Even with a bad signature: the slot check comes first.
    let items = vec![(0u16, env.sign(0, &message(64, 9)))];
    let ix = verify_ix_raw(&q64, &env.table, &env.latest, &items, &[env.key(0)]);
    assert_err(&env.run(&ix), Error::Superseded);
    env.quorum(&q64, |q| {
        assert!(!q.is_final());
        assert_eq!(q.signers(), 0);
        assert_eq!(q.signed_stake(), 0);
    });
    assert_eq!(env.latest(|l| l.slot()), 128);
}

/// Opens A and B at 128 (different bank hashes) and finalizes A. SlotHashes
/// holds A's hash when A opens and B's when B opens (as across a fork
/// switch).
fn two_bank_hashes_at_128(env: &mut Env) -> (Pubkey, Pubkey) {
    let (ma, mb) = (message(128, 1), message(128, 2));
    let a = env.open(&ma);
    let b = env.open(&mb);
    env.ok(&env.verify_ix(&a, &ma, &[0, 1]));
    assert!(env.quorum(&a, |q| q.is_final()));
    (a, b)
}

#[test]
fn second_bank_hash_at_finalized_slot_never_finalizes() {
    let mut env = Env::new(&small_stakes(), 8);
    let (a, b) = two_bank_hashes_at_128(&mut env);
    let mb = message(128, 2);
    env.latest(|l| {
        assert_eq!(l.slot(), 128);
        assert_eq!(l.quorum(), &a.to_bytes());
        assert_eq!(l.bank_hash()[..], [1u8; 32]);
    });
    // 100% of stake signs B: refused in every batch.
    for ranks in [&[0usize, 1, 2, 3, 4][..], &[5, 6, 7]] {
        assert_err(&env.run(&env.verify_ix(&b, &mb, ranks)), Error::Superseded);
    }
    env.quorum(&b, |q| {
        assert!(!q.is_final());
        assert_eq!(q.signed_stake(), 0);
    });
    env.latest(|l| {
        assert_eq!(l.slot(), 128);
        assert_eq!(l.quorum(), &a.to_bytes());
    });
}

#[test]
fn close_noncanonical_quorum_at_latest_slot() {
    let mut env = Env::new(&small_stakes(), 2);
    let (a, b) = two_bank_hashes_at_128(&mut env);
    let payer = env.payer;
    env.ok(&close_ix(&b, &payer, &env.latest));
    assert_eq!(env.accounts[&b].lamports, 0);
    assert_err(
        &env.run(&close_ix(&a, &payer, &env.latest)),
        Error::TooEarly,
    );
    env.finalize(&message(200, 1));
    env.ok(&close_ix(&a, &payer, &env.latest));
    assert_eq!(env.accounts[&a].lamports, 0);
}

#[test]
fn verify_after_finalization_still_adds_signers() {
    let mut env = Env::new(&small_stakes(), 4);
    let (a, _) = two_bank_hashes_at_128(&mut env);
    let ma = message(128, 1);
    let before = env.quorum(&a, |q| q.signed_stake());
    env.ok(&env.verify_ix(&a, &ma, &[2]));
    let want = before + env.stake_sum([2]);
    env.quorum(&a, |q| {
        assert!(q.is_final());
        assert_eq!(q.signers(), 3);
        assert_eq!(q.signed_stake(), want);
        assert!(q.has_signed(2));
    });
    assert_eq!(env.latest(|l| *l.quorum()), a.to_bytes());
}

#[test]
fn latest_moves_only_on_the_finalizing_batch() {
    let mut env = Env::new(&small_stakes(), 4);
    let msg = message(64, 1);
    let q = env.open(&msg);
    env.ok(&env.verify_ix(&q, &msg, &[2]));
    assert_eq!(env.latest(|l| l.slot()), 0);
    env.ok(&env.verify_ix(&q, &msg, &[0, 1]));
    assert_eq!(env.latest(|l| l.slot()), 64);
}

#[test]
fn close_superseded_returns_rent() {
    let mut env = Env::new(&small_stakes(), 2);
    let final64 = env.finalize(&message(64, 1));
    let open100 = env.open(&message(100, 1)); // never final
    env.finalize(&message(128, 1));
    for q in [final64, open100] {
        let rent = env.accounts[&q].lamports;
        let before = env.accounts[&env.payer].lamports;
        let r = env.ok(&close_ix(&q, &env.payer.clone(), &env.latest));
        println!("close: {} CU", r.compute_units_consumed);
        assert_eq!(env.accounts[&env.payer].lamports, before + rent);
        let acc = &env.accounts[&q];
        assert_eq!(acc.lamports, 0);
        assert!(acc.data.is_empty());
        assert_eq!(acc.owner, SYSTEM);
    }
}

#[test]
fn close_rejects_current_latest() {
    let mut env = Env::new(&small_stakes(), 2);
    let q = env.finalize(&message(128, 1));
    let newer_open = env.open(&message(200, 1)); // newer slot, not final
    for q in [q, newer_open] {
        let r = env.run(&close_ix(&q, &env.payer.clone(), &env.latest));
        assert_err(&r, Error::TooEarly);
    }
}

#[test]
fn close_rejects_wrong_opener() {
    let mut env = Env::new(&small_stakes(), 2);
    let q = env.finalize(&message(64, 1));
    env.finalize(&message(128, 1));
    let thief = Pubkey::new_unique();
    let r = env.run(&close_ix(&q, &thief, &env.latest));
    assert_err(&r, Error::WrongOpener);
}

#[test]
fn close_rejects_fake_latest() {
    let mut env = Env::new(&small_stakes(), 2);
    let q = env.finalize(&message(64, 1));
    // A program-owned copy of Latest claiming a newer slot, at another address.
    let fake = Pubkey::new_unique();
    let mut acc = env.accounts[&env.latest].clone();
    acc.data[afterglow::L_SLOT..afterglow::L_SLOT + 8].copy_from_slice(&u64::MAX.to_le_bytes());
    env.accounts.insert(fake, acc);
    let r = env.run(&close_ix(&q, &env.payer.clone(), &fake));
    assert_err(&r, Error::WrongPda);
}

#[test]
fn verify_rejects_non_quorum_account() {
    let mut env = Env::new(&small_stakes(), 1);
    let msg = message(64, 1);
    env.open(&msg);
    // Latest is program-owned but not a Quorum.
    let items = vec![(0u16, env.sign(0, &msg))];
    let ix = verify_ix_raw(&env.latest, &env.table, &env.latest, &items, &[env.key(0)]);
    assert_err(&env.run(&ix), Error::NotOwned);
}

#[test]
fn finalizing_batch_emits_finalized_event() {
    let mut env = Env::new(&small_stakes(), 4);
    let msg = message(64, 1);
    let q = env.open(&msg);
    let r = env.ok(&env.verify_ix(&q, &msg, &[2]));
    assert!(events(&r).is_empty());
    let r = env.ok(&env.verify_ix(&q, &msg, &[0, 1]));
    let ev = events(&r);
    assert_eq!(ev.len(), 1);
    let e = FinalizedEvent::parse(&ev[0]).unwrap();
    let acc = &env.accounts[&q];
    let qq = Quorum::parse(&acc.owner.to_bytes(), &acc.data).unwrap();
    assert!(qq.is_final());
    assert_eq!(e.quorum(), &q.to_bytes());
    assert_eq!(e.slot(), qq.slot());
    assert_eq!(e.epoch(), qq.epoch());
    assert_eq!(e.signed_stake(), qq.signed_stake());
    assert_eq!(e.signed_stake(), env.stake_sum([0, 1, 2]));
    assert_eq!(e.total_stake(), qq.total_stake());
    assert_eq!(e.message(), qq.message());
    assert_eq!(e.bitmap_len(), qq.bitmap_len());
    assert_eq!(e.bitmap(), &acc.data[afterglow::Q_BITMAP..]);
    assert!((0..8).all(|r| e.has_signed(r) == (r < 3)));
}

#[test]
fn late_signer_emits_signed_event() {
    let mut env = Env::new(&small_stakes(), 5);
    let msg = message(64, 1);
    let q = env.finalize(&msg);
    // Rank 1 is already signed: only 3 and 4 are new.
    let r = env.ok(&env.verify_ix(&q, &msg, &[3, 1, 4]));
    let ev = events(&r);
    assert_eq!(ev.len(), 1);
    let e = SignedEvent::parse(&ev[0]).unwrap();
    assert_eq!(e.quorum(), &q.to_bytes());
    assert_eq!(e.ranks().collect::<Vec<_>>(), [3, 4]);
    assert_eq!(e.signed_stake(), env.stake_sum([0, 1, 3, 4]));
    assert_eq!(e.signers(), 4);
    // A batch that adds nobody emits nothing.
    let r = env.ok(&env.verify_ix(&q, &msg, &[0, 4]));
    assert!(events(&r).is_empty());
}

#[test]
fn nonfinal_batch_emits_nothing() {
    let mut env = Env::new(&small_stakes(), 4);
    let msg = message(64, 1);
    let q = env.open(&msg);
    let r = env.ok(&env.verify_ix(&q, &msg, &[1, 2, 3]));
    assert!(!env.quorum(&q, |q| q.is_final()));
    assert!(events(&r).is_empty());
}

fn emit_ix(authority: &Pubkey, signer: bool) -> Instruction {
    let mut data = vec![afterglow::EMIT];
    data.extend_from_slice(&afterglow::SIGNED_EVENT_DISC);
    data.extend_from_slice(&[0u8; 46]);
    Instruction::new_with_bytes(
        PROGRAM,
        &data,
        vec![AccountMeta::new_readonly(*authority, signer)],
    )
}

#[test]
fn emit_without_event_authority_fails() {
    let mut env = Env::new(&small_stakes(), 0);
    let payer = env.payer;
    // Any other signer.
    assert_err(&env.run(&emit_ix(&payer, true)), Error::WrongPda);
    // The PDA, but not signing (a top-level caller cannot sign for it).
    assert_err(
        &env.run(&emit_ix(&event_authority(), false)),
        Error::WrongPda,
    );
    let none = Instruction::new_with_bytes(PROGRAM, &[afterglow::EMIT], vec![]);
    assert!(env.run(&none).program_result.is_err());
}

#[test]
fn verify_rejects_wrong_event_authority_or_program() {
    let mut env = Env::new(&small_stakes(), 2);
    let msg = message(64, 1);
    let q = env.open(&msg);
    let mut ix = env.verify_ix(&q, &msg, &[0, 1]);
    ix.accounts[3].pubkey = Pubkey::new_unique();
    assert_err(&env.run(&ix), Error::WrongPda);
    let mut ix = env.verify_ix(&q, &msg, &[0, 1]);
    ix.accounts[4].pubkey = Pubkey::new_unique();
    assert_err(&env.run(&ix), Error::WrongPda);
}

/// CU profile of `verify` on the mainnet table. Falcon costs vary per
/// signature, so the event's cost is measured by replaying one identical
/// 5-signature batch from one snapshot three ways: as the finalizing batch,
/// with the quorum's signed stake zeroed (no threshold, no event, no Latest
/// write) and with the quorum already final (Signed event). Also a batch of
/// only already-signed ranks (no Falcon at all). Prints; run with --nocapture.
#[test]
fn verify_cu_profile() {
    let mut env = Env::new(&mainnet_stakes(), 70);
    let msg = message(64, 1);
    let q = env.open(&msg);
    let one = env
        .ok(&env.verify_ix(&q, &msg, &[0]))
        .compute_units_consumed;
    let mut five = Vec::new();
    for c in (1..56).collect::<Vec<_>>().chunks(5) {
        five.push(env.ok(&env.verify_ix(&q, &msg, c)).compute_units_consumed);
    }
    let skip = env
        .ok(&env.verify_ix(&q, &msg, &[1, 2, 3, 4, 5]))
        .compute_units_consumed;
    assert!(!env.quorum(&q, |q| q.is_final()));
    let batch = env.verify_ix(&q, &msg, &[56, 57, 58, 59, 60]);
    let snapshot = env.accounts.clone();
    let mut replay = |edit: &dyn Fn(&mut Vec<u8>)| {
        env.accounts = snapshot.clone();
        edit(&mut env.accounts.get_mut(&q).unwrap().data);
        env.ok(&batch).compute_units_consumed
    };
    let fin = replay(&|_| {});
    let nonfinal = replay(&|d| d[afterglow::Q_SIGNED..afterglow::Q_SIGNED + 8].fill(0));
    let late = replay(&|d| d[afterglow::Q_STATUS] = 1);
    let avg5 = five.iter().sum::<u64>() / five.len() as u64;
    println!(
        "cu: one={one} five_avg={avg5} per_sig~{} skip5={skip} | same batch: finalizing={fin} \
         nonfinal={nonfinal} on_final={late} (fin-nonfinal={} late-nonfinal={})",
        (avg5 - one) / 4,
        fin as i64 - nonfinal as i64,
        late as i64 - nonfinal as i64,
    );
}
