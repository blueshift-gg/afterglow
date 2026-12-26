#![allow(dead_code)]
#![allow(deprecated)] // solana_account::Account::new in fixtures

use mollusk_svm::result::{InstructionResult, ProgramResult};
use mollusk_svm::Mollusk;
use pqcrypto_traits::sign::PublicKey as _;
use solana_account::Account;
use solana_bls_signatures::{Keypair as BlsKeypair, PubkeyCompressed, SignatureCompressed};
use solana_instruction::{AccountMeta, Instruction};
use solana_keypair::Keypair;
use solana_program_error::ProgramError;
use solana_pubkey::Pubkey;

pub use pq_quorum_program::Error;

pub const PROGRAM: Pubkey = Pubkey::new_from_array(pq_quorum::ID);
pub const SYSTEM: Pubkey = Pubkey::new_from_array([0; 32]);
pub const VOTE_PROGRAM: Pubkey = Pubkey::new_from_array(pq_quorum_program::VOTE_PROGRAM_ID);

/// `VoteStateV4::size_of()` (solana-vote-interface 10.0.0).
pub const VOTE_V4_LEN: usize = 3762;

pub fn mollusk() -> Mollusk {
    Mollusk::new(&PROGRAM, "pq_quorum_program")
}

/// A vote account holding `VoteStateV4` (discriminant 3) with the BLS key
/// `Option` at offset 144 (tag) / 145..193 (key).
pub fn vote_account_v4(bls: Option<[u8; 48]>) -> Account {
    let mut data = vec![0u8; VOTE_V4_LEN];
    data[..4].copy_from_slice(&3u32.to_le_bytes());
    // node_pubkey, authorized_withdrawer, inflation/block revenue collectors:
    // non-zero like real accounts.
    for b in &mut data[4..140] {
        *b = 0x5a;
    }
    if let Some(key) = bls {
        data[144] = 1;
        data[145..193].copy_from_slice(&key);
    }
    Account {
        lamports: 1_000_000_000,
        data,
        owner: VOTE_PROGRAM,
        executable: false,
        rent_epoch: 0,
    }
}

/// The voter's BLS keypair, derived like Alpenglow does.
pub fn bls_keypair(voter: &Keypair) -> BlsKeypair {
    BlsKeypair::derive_from_signer(voter, b"alpenglow").unwrap()
}

pub fn bls_pubkey(kp: &BlsKeypair) -> [u8; 48] {
    PubkeyCompressed::from(*kp.public).0
}

pub fn bls_sign(kp: &BlsKeypair, msg: &[u8]) -> [u8; 96] {
    SignatureCompressed::from(kp.sign(msg)).0
}

/// A Falcon-512 keypair from PQClean. PQClean draws keys from the system RNG,
/// so keys are random on every call.
pub fn falcon_keypair() -> ([u8; 897], pqcrypto_falcon::falcon512::SecretKey) {
    let (pk, sk) = pqcrypto_falcon::falcon512::keypair();
    (pk.as_bytes().try_into().unwrap(), sk)
}

/// Detached Falcon-512 signature in the 666-byte zero-padded wire format
/// (PQClean emits header 0x39 and a variable-length compressed body).
pub fn falcon_sign(sk: &pqcrypto_falcon::falcon512::SecretKey, msg: &[u8]) -> [u8; 666] {
    use pqcrypto_traits::sign::DetachedSignature as _;
    let sig = pqcrypto_falcon::falcon512::detached_sign(msg, sk);
    let b = sig.as_bytes();
    assert_eq!(b[0], 0x39);
    let mut out = [0u8; 666];
    out[..b.len()].copy_from_slice(b);
    out
}

pub fn sha256(data: &[u8]) -> [u8; 32] {
    use sha2::Digest;
    sha2::Sha256::digest(data).into()
}

pub fn falcon_pda(vote: &Pubkey) -> (Pubkey, u8) {
    Pubkey::find_program_address(&[pq_quorum::FALCON_SEED, vote.as_ref()], &PROGRAM)
}

/// Signature and hints authorizing `falcon_pk` for `vote` at `counter`.
pub fn register_auth(
    bls: &BlsKeypair,
    program: &[u8; 32],
    vote: &Pubkey,
    falcon_pk: &[u8],
    counter: u64,
) -> ([u8; 96], [u8; 576]) {
    let msg = pq_quorum::register_message(program, &vote.to_bytes(), &sha256(falcon_pk), counter);
    let hints = pq_quorum_bls::compute::compute_hints(&msg, pq_quorum::BLS_DST).to_bytes();
    (bls_sign(bls, &msg), hints)
}

/// Accounts `[payer (s,w), vote, falcon_key (w), system]`, data
/// `REGISTER ‖ falcon_pk ‖ bls_sig ‖ hints`.
pub fn register_ix(
    payer: &Pubkey,
    vote: &Pubkey,
    falcon_key: &Pubkey,
    falcon_pk: &[u8],
    bls_sig: &[u8; 96],
    hints: &[u8; 576],
) -> Instruction {
    let mut data = vec![pq_quorum::REGISTER];
    data.extend_from_slice(falcon_pk);
    data.extend_from_slice(bls_sig);
    data.extend_from_slice(hints);
    Instruction::new_with_bytes(
        PROGRAM,
        &data,
        vec![
            AccountMeta::new(*payer, true),
            AccountMeta::new_readonly(*vote, false),
            AccountMeta::new(*falcon_key, false),
            AccountMeta::new_readonly(SYSTEM, false),
        ],
    )
}

pub fn assert_err(r: &InstructionResult, e: Error) {
    match &r.program_result {
        ProgramResult::Failure(ProgramError::Custom(c)) if *c == e as u32 => {}
        other => panic!("expected {e:?} ({}), got {other:?}", e as u32),
    }
}
