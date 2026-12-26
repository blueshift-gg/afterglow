#![allow(deprecated)] // solana_account::Account::new in fixtures

mod common;

use std::collections::HashMap;
use std::str::FromStr;

use common::*;
use mollusk_svm::program::keyed_account_for_system_program;
use mollusk_svm::result::InstructionResult;
use mollusk_svm::Mollusk;
use pq_quorum::FalconKey;
use solana_account::Account;
use solana_bls_signatures::Keypair as BlsKeypair;
use solana_falcon512::Falcon512Pubkey;
use solana_instruction::Instruction;
use solana_keypair::Keypair;
use solana_pubkey::Pubkey;

struct Env {
    m: Mollusk,
    accounts: HashMap<Pubkey, Account>,
    payer: Pubkey,
    vote: Pubkey,
    bls: BlsKeypair,
}

impl Env {
    fn new() -> Self {
        let voter = Keypair::new();
        let bls = bls_keypair(&voter);
        let vote = Pubkey::new_unique();
        let payer = Pubkey::new_unique();
        let mut accounts = HashMap::new();
        accounts.insert(payer, Account::new(10_000_000_000, 0, &SYSTEM));
        accounts.insert(vote, vote_account_v4(Some(bls_pubkey(&bls))));
        Env {
            m: mollusk(),
            accounts,
            payer,
            vote,
            bls,
        }
    }

    fn run(&mut self, ix: &Instruction) -> InstructionResult {
        let (sys_key, sys_acc) = keyed_account_for_system_program();
        let accs: Vec<(Pubkey, Account)> = ix
            .accounts
            .iter()
            .map(|a| {
                if a.pubkey == sys_key {
                    (sys_key, sys_acc.clone())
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

    /// A correctly signed register ix for `falcon_pk` at the canonical PDA.
    fn register_ix(&self, falcon_pk: &[u8]) -> Instruction {
        let (sig, hints) = register_auth(&self.bls, &pq_quorum::ID, &self.vote, falcon_pk, 0);
        register_ix(
            &self.payer,
            &self.vote,
            &falcon_pda(&self.vote).0,
            falcon_pk,
            &sig,
            &hints,
        )
    }
}

#[test]
fn vote_program_id_matches() {
    assert_eq!(
        VOTE_PROGRAM,
        Pubkey::from_str("Vote111111111111111111111111111111111111111").unwrap()
    );
}

#[test]
fn registers_with_valid_bls_signature() {
    let mut env = Env::new();
    let (pk, _sk) = falcon_keypair();
    let ix = env.register_ix(&pk);
    let r = env.run(&ix);
    assert!(r.program_result.is_ok(), "{:?}", r.program_result);
    println!("register: {} CU", r.compute_units_consumed);

    let (pda, bump) = falcon_pda(&env.vote);
    let acc = &env.accounts[&pda];
    assert_eq!(acc.owner, PROGRAM);
    let fk = FalconKey::parse(&acc.owner.to_bytes(), &acc.data).unwrap();
    assert_eq!(fk.vote(), &env.vote.to_bytes());
    assert_eq!(fk.counter(), 1);
    assert_eq!(fk.registered_slot(), env.m.sysvars().clock.slot);
    assert!(fk.bls_recovery());
    assert_eq!(fk.pending_key_hash(), None);
    assert_eq!(fk.pending_epoch(), 0);
    assert_eq!(acc.data[pq_quorum::FK_BUMP], bump);
    let prepared = Falcon512Pubkey::<false>::try_from_slice(&pk)
        .unwrap()
        .try_prepare_pubkey()
        .unwrap();
    assert_eq!(fk.prepared_key(), prepared.as_bytes());
    let rent = env
        .m
        .sysvars()
        .rent
        .minimum_balance(pq_quorum::FALCON_KEY_LEN);
    assert!(acc.lamports >= rent);
}

#[test]
fn registers_into_prefunded_pda() {
    let mut env = Env::new();
    let (pda, _) = falcon_pda(&env.vote);
    env.accounts.insert(pda, Account::new(1_000, 0, &SYSTEM));
    let (pk, _sk) = falcon_keypair();
    let ix = env.register_ix(&pk);
    let r = env.run(&ix);
    assert!(r.program_result.is_ok(), "{:?}", r.program_result);
    let acc = &env.accounts[&pda];
    assert_eq!(acc.owner, PROGRAM);
    assert!(
        acc.lamports
            >= env
                .m
                .sysvars()
                .rent
                .minimum_balance(pq_quorum::FALCON_KEY_LEN)
    );
    FalconKey::parse(&acc.owner.to_bytes(), &acc.data).unwrap();
}

#[test]
fn rejects_signature_over_other_key_hash() {
    let mut env = Env::new();
    let (pk, _) = falcon_keypair();
    let (other, _) = falcon_keypair();
    let (sig, _) = register_auth(&env.bls, &pq_quorum::ID, &env.vote, &other, 0);
    // Hints for the message actually checked, so only the signature is wrong.
    let (_, good_hints) = register_auth(&env.bls, &pq_quorum::ID, &env.vote, &pk, 0);
    let ix = register_ix(
        &env.payer,
        &env.vote,
        &falcon_pda(&env.vote).0,
        &pk,
        &sig,
        &good_hints,
    );
    assert_err(&env.run(&ix), Error::BadBlsSignature);
}

#[test]
fn rejects_signature_for_other_program_id() {
    let mut env = Env::new();
    let (pk, _) = falcon_keypair();
    let (sig, _) = register_auth(&env.bls, &[7u8; 32], &env.vote, &pk, 0);
    let (_, hints) = register_auth(&env.bls, &pq_quorum::ID, &env.vote, &pk, 0);
    let ix = register_ix(
        &env.payer,
        &env.vote,
        &falcon_pda(&env.vote).0,
        &pk,
        &sig,
        &hints,
    );
    assert_err(&env.run(&ix), Error::BadBlsSignature);
}

#[test]
fn rejects_signature_from_other_bls_key() {
    let mut env = Env::new();
    let (pk, _) = falcon_keypair();
    let other = bls_keypair(&Keypair::new());
    let (sig, hints) = register_auth(&other, &pq_quorum::ID, &env.vote, &pk, 0);
    let ix = register_ix(
        &env.payer,
        &env.vote,
        &falcon_pda(&env.vote).0,
        &pk,
        &sig,
        &hints,
    );
    assert_err(&env.run(&ix), Error::BadBlsSignature);
}

#[test]
fn rejects_tampered_hints() {
    let mut env = Env::new();
    let (pk, _) = falcon_keypair();
    let (sig, mut hints) = register_auth(&env.bls, &pq_quorum::ID, &env.vote, &pk, 0);
    hints[95] ^= 1; // low bit of map 0's y.c1: still canonical, now wrong
    let ix = register_ix(
        &env.payer,
        &env.vote,
        &falcon_pda(&env.vote).0,
        &pk,
        &sig,
        &hints,
    );
    assert_err(&env.run(&ix), Error::BadHints);
}

#[test]
fn rejects_non_canonical_hints() {
    let mut env = Env::new();
    let (pk, _) = falcon_keypair();
    let (sig, mut hints) = register_auth(&env.bls, &pq_quorum::ID, &env.vote, &pk, 0);
    hints[..48].fill(0xff); // >= p
    let ix = register_ix(
        &env.payer,
        &env.vote,
        &falcon_pda(&env.vote).0,
        &pk,
        &sig,
        &hints,
    );
    assert_err(&env.run(&ix), Error::BadHints);
}

fn with_vote_account(f: impl FnOnce(&mut Account)) -> InstructionResult {
    let mut env = Env::new();
    f(env.accounts.get_mut(&env.vote).unwrap());
    let (pk, _) = falcon_keypair();
    let ix = env.register_ix(&pk);
    env.run(&ix)
}

#[test]
fn rejects_non_vote_owner() {
    assert_err(
        &with_vote_account(|a| a.owner = SYSTEM),
        Error::NotVoteAccount,
    );
}

#[test]
fn rejects_vote_v3_discriminant() {
    assert_err(
        &with_vote_account(|a| a.data[..4].copy_from_slice(&2u32.to_le_bytes())),
        Error::NotVoteAccount,
    );
}

#[test]
fn rejects_missing_bls_key() {
    assert_err(&with_vote_account(|a| a.data[144] = 0), Error::NoBlsKey);
}

#[test]
fn rejects_short_vote_data() {
    assert_err(
        &with_vote_account(|a| a.data.truncate(192)),
        Error::NotVoteAccount,
    );
}

#[test]
fn rejects_second_register() {
    let mut env = Env::new();
    let (pk, _) = falcon_keypair();
    let ix = env.register_ix(&pk);
    assert!(env.run(&ix).program_result.is_ok());
    let (pk2, _) = falcon_keypair();
    let ix = env.register_ix(&pk2);
    assert_err(&env.run(&ix), Error::AlreadyRegistered);
}

#[test]
fn rejects_non_canonical_pda() {
    let mut env = Env::new();
    let (_, canonical) = falcon_pda(&env.vote);
    let other = (0..canonical)
        .rev()
        .find_map(|b| {
            Pubkey::create_program_address(
                &[pq_quorum::FALCON_SEED, env.vote.as_ref(), &[b]],
                &PROGRAM,
            )
            .ok()
        })
        .unwrap();
    let (pk, _) = falcon_keypair();
    let (sig, hints) = register_auth(&env.bls, &pq_quorum::ID, &env.vote, &pk, 0);
    let ix = register_ix(&env.payer, &env.vote, &other, &pk, &sig, &hints);
    assert_err(&env.run(&ix), Error::WrongPda);
}

#[test]
fn rejects_malformed_falcon_key() {
    let mut env = Env::new();
    let (mut pk, _) = falcon_keypair();
    pk[0] = 0x0a; // wrong header
    let ix = env.register_ix(&pk);
    assert_err(&env.run(&ix), Error::BadFalconKey);
}

#[test]
fn rejects_out_of_range_falcon_coefficient() {
    let mut env = Env::new();
    let (mut pk, _) = falcon_keypair();
    pk[1] = 0xff; // first 14-bit coefficient >= q
    pk[2] |= 0xfc;
    let ix = env.register_ix(&pk);
    assert_err(&env.run(&ix), Error::BadFalconKey);
}

#[test]
fn rejects_wrong_data_length() {
    let mut env = Env::new();
    let (pk, _) = falcon_keypair();
    let mut ix = env.register_ix(&pk);
    ix.data.pop();
    assert_err(&env.run(&ix), Error::BadInstruction);
}
