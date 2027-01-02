#![allow(deprecated)] // solana_account::Account::new in fixtures

mod common;

use std::collections::HashMap;
use std::str::FromStr;

use afterglow::FalconKey;
use common::*;
use mollusk_svm::program::keyed_account_for_system_program;
use mollusk_svm::result::InstructionResult;
use mollusk_svm::Mollusk;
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
        let (sig, hints) = register_auth(&self.bls, &afterglow::ID, &self.vote, falcon_pk, 0);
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

impl Env {
    fn register(&mut self, pk: &[u8]) {
        let ix = self.register_ix(pk);
        let r = self.run(&ix);
        assert!(r.program_result.is_ok(), "{:?}", r.program_result);
    }

    fn pda(&self) -> Pubkey {
        falcon_pda(&self.vote).0
    }

    fn fk<T>(&self, f: impl FnOnce(FalconKey) -> T) -> T {
        let acc = &self.accounts[&self.pda()];
        f(FalconKey::parse(&acc.owner.to_bytes(), &acc.data).unwrap())
    }

    fn counter(&self) -> u64 {
        self.fk(|k| k.counter())
    }

    /// Moves to the first slot at which the current key may be rotated.
    fn cool_down(&mut self) {
        let slot = self.fk(|k| k.registered_slot()) + afterglow::ROTATE_COOLDOWN;
        self.m.warp_to_slot(slot);
    }

    fn set_epoch(&mut self, epoch: u64) {
        let slot = self
            .m
            .sysvars()
            .epoch_schedule
            .get_first_slot_in_epoch(epoch);
        self.m.warp_to_slot(slot);
        assert_eq!(self.m.sysvars().clock.epoch, epoch);
    }

    fn ix(&self, data: Vec<u8>, with_vote: bool) -> Instruction {
        let mut metas = vec![solana_instruction::AccountMeta::new(self.pda(), false)];
        if with_vote {
            metas.push(solana_instruction::AccountMeta::new_readonly(
                self.vote, false,
            ));
        }
        Instruction::new_with_bytes(PROGRAM, &data, metas)
    }

    fn rotate_ix_with(&self, sk: &Sk, new_pk: &[u8], counter: u64) -> Instruction {
        let msg = afterglow::rotate_message(
            &afterglow::ID,
            &self.vote.to_bytes(),
            &sha256(new_pk),
            counter,
        );
        let mut d = vec![afterglow::ROTATE];
        d.extend_from_slice(new_pk);
        d.extend_from_slice(&falcon_sign(sk, &msg));
        self.ix(d, false)
    }

    fn rotate_ix(&self, sk: &Sk, new_pk: &[u8]) -> Instruction {
        self.rotate_ix_with(sk, new_pk, self.counter())
    }

    fn request_ix(&self, bls: &BlsKeypair, new_pk: &[u8]) -> Instruction {
        let hash = sha256(new_pk);
        let msg = afterglow::reregister_message(
            &afterglow::ID,
            &self.vote.to_bytes(),
            &hash,
            self.counter(),
        );
        let hints = solana_bls::compute::compute_hints(&msg, afterglow::BLS_DST).to_bytes();
        let mut d = vec![afterglow::REQUEST_REREGISTER];
        d.extend_from_slice(&hash);
        d.extend_from_slice(&bls_sign(bls, &msg));
        d.extend_from_slice(&hints);
        self.ix(d, true)
    }

    fn cancel_ix(&self, sk: &Sk) -> Instruction {
        let pending = self.fk(|k| *k.pending_key_hash().unwrap());
        let msg = afterglow::cancel_message(
            &afterglow::ID,
            &self.vote.to_bytes(),
            &pending,
            self.counter(),
        );
        let mut d = vec![afterglow::CANCEL_REREGISTER];
        d.extend_from_slice(&falcon_sign(sk, &msg));
        self.ix(d, false)
    }

    fn finish_ix(&self, new_pk: &[u8]) -> Instruction {
        let mut d = vec![afterglow::FINISH_REREGISTER];
        d.extend_from_slice(new_pk);
        self.ix(d, false)
    }

    fn recovery_ix(&self, sk: &Sk, enabled: bool) -> Instruction {
        let msg = afterglow::recovery_message(
            &afterglow::ID,
            &self.vote.to_bytes(),
            enabled,
            self.counter(),
        );
        let mut d = vec![afterglow::SET_BLS_RECOVERY, enabled as u8];
        d.extend_from_slice(&falcon_sign(sk, &msg));
        self.ix(d, false)
    }

    fn prepared(pk: &[u8]) -> Vec<u8> {
        Falcon512Pubkey::<false>::try_from_slice(pk)
            .unwrap()
            .try_prepare_pubkey()
            .unwrap()
            .as_bytes()
            .to_vec()
    }
}

type Sk = pqcrypto_falcon::falcon512::SecretKey;

#[test]
fn rotate_replaces_key_and_bumps_counter() {
    let mut env = Env::new();
    let (pk, sk) = falcon_keypair();
    let (pk2, sk2) = falcon_keypair();
    env.register(&pk);
    env.cool_down();
    let r = env.run(&env.rotate_ix(&sk, &pk2));
    assert!(r.program_result.is_ok(), "{:?}", r.program_result);
    println!("rotate: {} CU", r.compute_units_consumed);
    env.fk(|k| {
        assert_eq!(k.counter(), 2);
        assert_eq!(k.prepared_key().to_vec(), Env::prepared(&pk2));
        assert_eq!(k.pending_key_hash(), None);
    });
    // The new key is now the one that authorizes.
    let (pk3, _) = falcon_keypair();
    env.cool_down();
    assert!(env.run(&env.rotate_ix(&sk2, &pk3)).program_result.is_ok());
    assert_eq!(env.counter(), 3);
}

#[test]
fn rotate_waits_for_the_cooldown() {
    let mut env = Env::new();
    let (pk, sk) = falcon_keypair();
    let (pk2, sk2) = falcon_keypair();
    let (pk3, _) = falcon_keypair();
    env.m.warp_to_slot(777);
    env.register(&pk);
    let cooldown = afterglow::ROTATE_COOLDOWN;
    // Other actions neither wait nor restart the wait.
    assert!(env.run(&env.recovery_ix(&sk, false)).program_result.is_ok());
    // Neither a registered nor a rotated key can be replaced a slot too soon,
    // and the same signed rotation works once the time has passed.
    for (at, sk, new) in [(777, &sk, &pk2), (777 + cooldown, &sk2, &pk3)] {
        let ix = env.rotate_ix(sk, new);
        env.m.warp_to_slot(at + cooldown - 1);
        assert_err(&env.run(&ix), Error::TooEarly);
        env.m.warp_to_slot(at + cooldown);
        let r = env.run(&ix);
        assert!(r.program_result.is_ok(), "{:?}", r.program_result);
        assert_eq!(env.fk(|k| k.registered_slot()), at + cooldown);
    }
}

#[test]
fn rotate_signature_replay_fails() {
    let mut env = Env::new();
    let (pk, sk) = falcon_keypair();
    let (pk2, _) = falcon_keypair();
    env.register(&pk);
    env.cool_down();
    let ix = env.rotate_ix(&sk, &pk2);
    assert!(env.run(&ix).program_result.is_ok());
    env.cool_down();
    assert_err(&env.run(&ix), Error::BadFalconSignature);
}

#[test]
fn rotate_rejects_bls_only() {
    let mut env = Env::new();
    let (pk, _sk) = falcon_keypair();
    let (pk2, _) = falcon_keypair();
    let (_, other_sk) = falcon_keypair();
    env.register(&pk);
    env.cool_down();
    // Signed by a different Falcon key.
    assert_err(
        &env.run(&env.rotate_ix(&other_sk, &pk2)),
        Error::BadFalconSignature,
    );
    // Garbage signature.
    let mut ix = env.rotate_ix(&other_sk, &pk2);
    let n = ix.data.len();
    ix.data[n - 666..].fill(0);
    assert_err(&env.run(&ix), Error::BadFalconSignature);
}

#[test]
fn rotate_rejects_wrong_counter_and_bad_new_key() {
    let mut env = Env::new();
    let (pk, sk) = falcon_keypair();
    let (pk2, _) = falcon_keypair();
    env.register(&pk);
    env.cool_down();
    assert_err(
        &env.run(&env.rotate_ix_with(&sk, &pk2, 7)),
        Error::BadFalconSignature,
    );
    let bad = [0xffu8; 897];
    assert_err(&env.run(&env.rotate_ix(&sk, &bad)), Error::BadFalconKey);
}

#[test]
fn rejects_foreign_falcon_key_account() {
    let mut env = Env::new();
    let (pk, sk) = falcon_keypair();
    let (pk2, _) = falcon_keypair();
    env.register(&pk);
    env.cool_down();
    let mut ix = env.rotate_ix(&sk, &pk2);
    // A copy of the account at a non-canonical address.
    let fake = Pubkey::new_unique();
    let acc = env.accounts[&env.pda()].clone();
    env.accounts.insert(fake, acc);
    ix.accounts[0].pubkey = fake;
    assert_err(&env.run(&ix), Error::WrongPda);
    // Wrong owner.
    let ix = env.rotate_ix(&sk, &pk2);
    let pda = env.pda();
    env.accounts.get_mut(&pda).unwrap().owner = SYSTEM;
    assert_err(&env.run(&ix), Error::NotRegistered);
}

#[test]
fn request_rejects_other_vote_account() {
    let mut env = Env::new();
    let (pk, _sk) = falcon_keypair();
    let (pk2, _) = falcon_keypair();
    env.register(&pk);
    let mut ix = env.request_ix(&env.bls, &pk2);
    let other = Pubkey::new_unique();
    env.accounts
        .insert(other, vote_account_v4(Some(bls_pubkey(&env.bls))));
    ix.accounts[1].pubkey = other;
    assert_err(&env.run(&ix), Error::VoteMismatch);
}

#[test]
fn reregister_flow_after_two_epochs() {
    let mut env = Env::new();
    env.set_epoch(5);
    let (pk, _sk) = falcon_keypair();
    let (pk2, _) = falcon_keypair();
    env.register(&pk);
    let ix = env.request_ix(&env.bls, &pk2);
    let r = env.run(&ix);
    assert!(r.program_result.is_ok(), "{:?}", r.program_result);
    println!("request_reregister: {} CU", r.compute_units_consumed);
    env.fk(|k| {
        assert_eq!(k.counter(), 2);
        assert_eq!(k.pending_key_hash(), Some(&sha256(&pk2)));
        assert_eq!(k.pending_epoch(), 5);
    });
    // Two full epochs: a request at the very end of epoch 5 still waits
    // through all of 6 and 7.
    env.set_epoch(7);
    assert_err(&env.run(&env.finish_ix(&pk2)), Error::TooEarly);
    env.set_epoch(8);
    let r = env.run(&env.finish_ix(&pk2));
    assert!(r.program_result.is_ok(), "{:?}", r.program_result);
    env.fk(|k| {
        assert_eq!(k.counter(), 3);
        assert_eq!(k.pending_key_hash(), None);
        assert_eq!(k.prepared_key().to_vec(), Env::prepared(&pk2));
        assert_eq!(k.registered_slot(), env.m.sysvars().clock.slot);
    });
    assert_err(&env.run(&env.finish_ix(&pk2)), Error::NoPending);
}

#[test]
fn request_rejects_wrong_bls_key() {
    let mut env = Env::new();
    let (pk, _) = falcon_keypair();
    let (pk2, _) = falcon_keypair();
    env.register(&pk);
    let other = bls_keypair(&Keypair::new());
    assert_err(
        &env.run(&env.request_ix(&other, &pk2)),
        Error::BadBlsSignature,
    );
}

#[test]
fn finish_rejects_wrong_key() {
    let mut env = Env::new();
    let (pk, _sk) = falcon_keypair();
    let (pk2, _) = falcon_keypair();
    let (pk3, _) = falcon_keypair();
    env.register(&pk);
    assert!(env
        .run(&env.request_ix(&env.bls, &pk2))
        .program_result
        .is_ok());
    env.set_epoch(3);
    assert_err(&env.run(&env.finish_ix(&pk3)), Error::PendingMismatch);
}

#[test]
fn cancel_clears_pending() {
    let mut env = Env::new();
    let (pk, sk) = falcon_keypair();
    let (pk2, _) = falcon_keypair();
    env.register(&pk);
    assert!(env
        .run(&env.request_ix(&env.bls, &pk2))
        .program_result
        .is_ok());
    let r = env.run(&env.cancel_ix(&sk));
    assert!(r.program_result.is_ok(), "{:?}", r.program_result);
    env.fk(|k| {
        assert_eq!(k.pending_key_hash(), None);
        assert_eq!(k.counter(), 3);
    });
    env.set_epoch(5);
    assert_err(&env.run(&env.finish_ix(&pk2)), Error::NoPending);
}

#[test]
fn cancel_requires_pending_and_falcon_signature() {
    let mut env = Env::new();
    let (pk, sk) = falcon_keypair();
    let (pk2, _) = falcon_keypair();
    let (_, other_sk) = falcon_keypair();
    env.register(&pk);
    // No pending: send a cancel with a zeroed pending hash.
    let mut d = vec![afterglow::CANCEL_REREGISTER];
    d.extend_from_slice(&[0u8; 666]);
    assert_err(&env.run(&env.ix(d, false)), Error::NoPending);
    assert!(env
        .run(&env.request_ix(&env.bls, &pk2))
        .program_result
        .is_ok());
    assert_err(
        &env.run(&env.cancel_ix(&other_sk)),
        Error::BadFalconSignature,
    );
    assert!(env.run(&env.cancel_ix(&sk)).program_result.is_ok());
}

#[test]
fn cancel_signature_replay_fails() {
    let mut env = Env::new();
    let (pk, sk) = falcon_keypair();
    let (pk2, _) = falcon_keypair();
    env.register(&pk);
    assert!(env
        .run(&env.request_ix(&env.bls, &pk2))
        .program_result
        .is_ok());
    let cancel = env.cancel_ix(&sk);
    assert!(env.run(&cancel).program_result.is_ok());
    // Re-request the same key (new counter), then replay the old cancel.
    assert!(env
        .run(&env.request_ix(&env.bls, &pk2))
        .program_result
        .is_ok());
    assert_err(&env.run(&cancel), Error::BadFalconSignature);
}

#[test]
fn request_rejected_when_recovery_disabled() {
    let mut env = Env::new();
    let (pk, sk) = falcon_keypair();
    let (pk2, _) = falcon_keypair();
    env.register(&pk);
    assert!(env.run(&env.recovery_ix(&sk, false)).program_result.is_ok());
    env.fk(|k| assert!(!k.bls_recovery()));
    assert_err(
        &env.run(&env.request_ix(&env.bls, &pk2)),
        Error::RecoveryDisabled,
    );
    // One way: nothing turns it back on, and a rotated key keeps it off.
    assert_err(&env.run(&env.recovery_ix(&sk, true)), Error::BadInstruction);
    assert_err(
        &env.run(&env.recovery_ix(&sk, false)),
        Error::RecoveryDisabled,
    );
    env.cool_down();
    assert!(env.run(&env.rotate_ix(&sk, &pk2)).program_result.is_ok());
    assert_err(
        &env.run(&env.request_ix(&env.bls, &pk)),
        Error::RecoveryDisabled,
    );
}

#[test]
fn disabling_recovery_clears_pending() {
    let mut env = Env::new();
    let (pk, sk) = falcon_keypair();
    let (pk2, _) = falcon_keypair();
    env.register(&pk);
    assert!(env
        .run(&env.request_ix(&env.bls, &pk2))
        .program_result
        .is_ok());
    assert!(env.run(&env.recovery_ix(&sk, false)).program_result.is_ok());
    env.fk(|k| {
        assert_eq!(k.pending_key_hash(), None);
        assert_eq!(k.counter(), 3);
    });
    env.set_epoch(5);
    assert_err(&env.run(&env.finish_ix(&pk2)), Error::NoPending);
}

#[test]
fn recovery_signature_replay_fails() {
    let mut env = Env::new();
    let (pk, sk) = falcon_keypair();
    env.register(&pk);
    let ix = env.recovery_ix(&sk, false);
    assert!(env.run(&ix).program_result.is_ok());
    assert_err(&env.run(&ix), Error::BadFalconSignature);
}

#[test]
fn recovery_rejects_bad_flag() {
    let mut env = Env::new();
    let (pk, sk) = falcon_keypair();
    env.register(&pk);
    let mut ix = env.recovery_ix(&sk, false);
    ix.data[1] = 2;
    assert_err(&env.run(&ix), Error::BadInstruction);
}

/// Refuses a second request in the epoch of a pending one: each request
/// bumps the counter the Falcon actions sign over, so a stolen BLS key could
/// otherwise outrun `set_bls_recovery(false)`, `rotate` and `cancel` forever.
#[test]
fn request_replaces_older_pending() {
    let mut env = Env::new();
    env.set_epoch(1);
    let (pk, _sk) = falcon_keypair();
    let (pk2, _) = falcon_keypair();
    let (pk3, _) = falcon_keypair();
    env.register(&pk);
    assert!(env
        .run(&env.request_ix(&env.bls, &pk2))
        .program_result
        .is_ok());
    assert_err(&env.run(&env.request_ix(&env.bls, &pk3)), Error::TooEarly);
    env.fk(|k| assert_eq!(k.counter(), 2));
    env.set_epoch(2);
    assert!(env
        .run(&env.request_ix(&env.bls, &pk3))
        .program_result
        .is_ok());
    env.fk(|k| {
        assert_eq!(k.pending_key_hash(), Some(&sha256(&pk3)));
        assert_eq!(k.pending_epoch(), 2);
    });
    env.set_epoch(4);
    assert_err(&env.run(&env.finish_ix(&pk3)), Error::TooEarly);
    env.set_epoch(5);
    assert_err(&env.run(&env.finish_ix(&pk2)), Error::PendingMismatch);
    assert!(env.run(&env.finish_ix(&pk3)).program_result.is_ok());
}

#[test]
fn rotate_clears_pending() {
    let mut env = Env::new();
    let (pk, sk) = falcon_keypair();
    let (pk2, _) = falcon_keypair();
    let (pk3, _) = falcon_keypair();
    env.register(&pk);
    env.cool_down();
    assert!(env
        .run(&env.request_ix(&env.bls, &pk2))
        .program_result
        .is_ok());
    assert!(env.run(&env.rotate_ix(&sk, &pk3)).program_result.is_ok());
    env.fk(|k| assert_eq!(k.pending_key_hash(), None));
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
    assert_eq!(acc.data[afterglow::FK_BUMP], bump);
    let prepared = Falcon512Pubkey::<false>::try_from_slice(&pk)
        .unwrap()
        .try_prepare_pubkey()
        .unwrap();
    assert_eq!(fk.prepared_key(), prepared.as_bytes());
    let rent = env
        .m
        .sysvars()
        .rent
        .minimum_balance(afterglow::FALCON_KEY_LEN);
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
                .minimum_balance(afterglow::FALCON_KEY_LEN)
    );
    FalconKey::parse(&acc.owner.to_bytes(), &acc.data).unwrap();
}

#[test]
fn rejects_signature_over_other_key_hash() {
    let mut env = Env::new();
    let (pk, _) = falcon_keypair();
    let (other, _) = falcon_keypair();
    let (sig, _) = register_auth(&env.bls, &afterglow::ID, &env.vote, &other, 0);
    // Hints for the message actually checked, so only the signature is wrong.
    let (_, good_hints) = register_auth(&env.bls, &afterglow::ID, &env.vote, &pk, 0);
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
    let (_, hints) = register_auth(&env.bls, &afterglow::ID, &env.vote, &pk, 0);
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
    let (sig, hints) = register_auth(&other, &afterglow::ID, &env.vote, &pk, 0);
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
    let (sig, mut hints) = register_auth(&env.bls, &afterglow::ID, &env.vote, &pk, 0);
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
    let (sig, mut hints) = register_auth(&env.bls, &afterglow::ID, &env.vote, &pk, 0);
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

/// A `VoteStateV5` account (SIMD-0701) holds the key itself, where
/// solana-vote-interface puts it; all zero means none.
#[test]
fn registers_with_vote_state_v5() {
    use solana_vote_interface::state::vote_state_v5::{VoteStateV5, VOTE_STATE_V5_DISCRIMINANT};
    let at = std::mem::offset_of!(VoteStateV5, bls_pubkey_compressed);
    let v5 = |a: &mut Account| {
        let key: [u8; 48] = a.data[145..193].try_into().unwrap();
        a.data.fill(0);
        a.data[..4].copy_from_slice(&VOTE_STATE_V5_DISCRIMINANT.to_le_bytes());
        a.data[at..at + 48].copy_from_slice(&key);
    };
    assert!(with_vote_account(v5).program_result.is_ok());
    let unset = |a: &mut Account| {
        v5(a);
        a.data[at..at + 48].fill(0);
    };
    assert_err(&with_vote_account(unset), Error::NoBlsKey);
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
                &[afterglow::FALCON_SEED, env.vote.as_ref(), &[b]],
                &PROGRAM,
            )
            .ok()
        })
        .unwrap();
    let (pk, _) = falcon_keypair();
    let (sig, hints) = register_auth(&env.bls, &afterglow::ID, &env.vote, &pk, 0);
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
