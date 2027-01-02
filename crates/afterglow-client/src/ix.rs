//! Instruction builders. Layouts mirror `program/src/{registry,quorum}.rs`.

use afterglow::{
    BLS_SIG_LEN, CANCEL_REREGISTER, CLOSE, FALCON_PK_LEN, FALCON_SEED, FALCON_SIG_LEN,
    FINISH_REREGISTER, HINTS_LEN, INIT_LATEST, LATEST_SEED, MESSAGE_LEN, MESSAGE_SLOT, OPEN,
    QUORUM_SEED, REGISTER, REQUEST_REREGISTER, ROTATE, SET_BLS_RECOVERY, VERIFY,
};
use sha2::{Digest, Sha256};
use solana_instruction::{AccountMeta, Instruction};
use solana_pubkey::Pubkey;

use crate::registration::SignedRegistration;

pub const PROGRAM_ID: Pubkey = Pubkey::new_from_array(afterglow::ID);
pub const SYSTEM_PROGRAM: Pubkey = Pubkey::new_from_array([0; 32]);

pub fn falcon_key_address(vote: &Pubkey) -> Pubkey {
    Pubkey::find_program_address(&[FALCON_SEED, vote.as_ref()], &PROGRAM_ID).0
}

/// The quorum PDA for a checkpoint: `["quorum", slot_le, sha256(message)]`.
pub fn quorum_address(slot: u64, message: &[u8; MESSAGE_LEN]) -> Pubkey {
    let hash = Sha256::digest(message);
    Pubkey::find_program_address(&[QUORUM_SEED, &slot.to_le_bytes(), &hash], &PROGRAM_ID).0
}

pub fn latest_address() -> Pubkey {
    Pubkey::find_program_address(&[LATEST_SEED], &PROGRAM_ID).0
}

/// The `["event_authority"]` PDA that signs the program's event self-CPIs.
pub fn event_authority_address() -> Pubkey {
    Pubkey::new_from_array(afterglow::EVENT_AUTHORITY)
}

/// The slot an Afterglow checkpoint message commits to.
pub fn message_slot(message: &[u8; MESSAGE_LEN]) -> u64 {
    u64::from_le_bytes(message[MESSAGE_SLOT..MESSAGE_SLOT + 8].try_into().unwrap())
}

fn ix(accounts: Vec<AccountMeta>, data: Vec<u8>) -> Instruction {
    Instruction::new_with_bytes(PROGRAM_ID, &data, accounts)
}

fn falcon_key_w(vote: &Pubkey) -> AccountMeta {
    AccountMeta::new(falcon_key_address(vote), false)
}

fn tagged(tag: u8, parts: &[&[u8]]) -> Vec<u8> {
    let mut d = vec![tag];
    for p in parts {
        d.extend_from_slice(p);
    }
    d
}

/// `[payer s,w; vote; falcon_key w; system]`, `REGISTER ‖ pk ‖ bls_sig ‖ hints`.
pub fn register(payer: &Pubkey, r: &SignedRegistration) -> Instruction {
    assert_eq!(r.falcon_pubkey.len(), FALCON_PK_LEN);
    ix(
        vec![
            AccountMeta::new(*payer, true),
            AccountMeta::new_readonly(r.vote, false),
            falcon_key_w(&r.vote),
            AccountMeta::new_readonly(SYSTEM_PROGRAM, false),
        ],
        tagged(REGISTER, &[&r.falcon_pubkey, &r.bls_signature, &r.hints]),
    )
}

/// `[falcon_key w]`, `ROTATE ‖ new_pk ‖ sig`, signed by the current Falcon key.
pub fn rotate(vote: &Pubkey, new_pk: &[u8], sig: &[u8; FALCON_SIG_LEN]) -> Instruction {
    assert_eq!(new_pk.len(), FALCON_PK_LEN);
    ix(vec![falcon_key_w(vote)], tagged(ROTATE, &[new_pk, sig]))
}

/// `[falcon_key w; vote]`, `REQUEST_REREGISTER ‖ sha256(new_pk) ‖ bls_sig ‖ hints`.
/// `r` comes from `sign_reregister`.
pub fn request_reregister(r: &SignedRegistration) -> Instruction {
    let hash: [u8; 32] = Sha256::digest(&r.falcon_pubkey).into();
    debug_assert_eq!(
        r.bls_signature.len() + r.hints.len(),
        BLS_SIG_LEN + HINTS_LEN
    );
    ix(
        vec![
            falcon_key_w(&r.vote),
            AccountMeta::new_readonly(r.vote, false),
        ],
        tagged(REQUEST_REREGISTER, &[&hash, &r.bls_signature, &r.hints]),
    )
}

/// `[falcon_key w]`, `CANCEL_REREGISTER ‖ sig`.
pub fn cancel_reregister(vote: &Pubkey, sig: &[u8; FALCON_SIG_LEN]) -> Instruction {
    ix(vec![falcon_key_w(vote)], tagged(CANCEL_REREGISTER, &[sig]))
}

/// `[falcon_key w]`, `FINISH_REREGISTER ‖ new_pk`.
pub fn finish_reregister(vote: &Pubkey, new_pk: &[u8]) -> Instruction {
    assert_eq!(new_pk.len(), FALCON_PK_LEN);
    ix(
        vec![falcon_key_w(vote)],
        tagged(FINISH_REREGISTER, &[new_pk]),
    )
}

/// `[falcon_key w]`, `SET_BLS_RECOVERY ‖ enabled ‖ sig`. The program only
/// takes `false`: recovery is never turned back on.
pub fn set_bls_recovery(vote: &Pubkey, enabled: bool, sig: &[u8; FALCON_SIG_LEN]) -> Instruction {
    ix(
        vec![falcon_key_w(vote)],
        tagged(SET_BLS_RECOVERY, &[&[enabled as u8], sig]),
    )
}

/// `[payer s,w; quorum w; table; latest; system]`, `OPEN ‖ message`. `table`
/// is the epoch-stakes `current` or `previous` account
/// ([`afterglow::stakes::STAKES_CURRENT`] / [`afterglow::stakes::STAKES_PREVIOUS`]),
/// whichever holds the epoch of the message's slot. Fails `Superseded` unless
/// the message's slot is newer than `Latest.slot`, and `UnknownSlotHash` (25)
/// unless this cluster's SlotHashes sysvar holds the message's
/// `(slot, bank_hash)`: send it while the slot is among the newest 512.
pub fn open(payer: &Pubkey, table: &Pubkey, message: &[u8; MESSAGE_LEN]) -> Instruction {
    ix(
        vec![
            AccountMeta::new(*payer, true),
            AccountMeta::new(quorum_address(message_slot(message), message), false),
            AccountMeta::new_readonly(*table, false),
            AccountMeta::new_readonly(latest_address(), false),
            AccountMeta::new_readonly(SYSTEM_PROGRAM, false),
        ],
        tagged(OPEN, &[message]),
    )
}

/// `[quorum w; table; latest w; event_authority; program; falcon_key × n]`,
/// `VERIFY ‖ n × (rank u16 LE ‖ sig)`. At most `MAX_VERIFY` items. `table`
/// is whichever of `current` / `previous` now holds the quorum's epoch (after
/// the stakes program rotates, that is `previous`).
pub fn verify(
    quorum: &Pubkey,
    table: &Pubkey,
    items: &[(u16, Pubkey, [u8; FALCON_SIG_LEN])],
) -> Instruction {
    let mut accounts = vec![
        AccountMeta::new(*quorum, false),
        AccountMeta::new_readonly(*table, false),
        AccountMeta::new(latest_address(), false),
        AccountMeta::new_readonly(event_authority_address(), false),
        AccountMeta::new_readonly(PROGRAM_ID, false),
    ];
    let mut data = vec![VERIFY];
    for (rank, vote, sig) in items {
        accounts.push(AccountMeta::new_readonly(falcon_key_address(vote), false));
        data.extend_from_slice(&rank.to_le_bytes());
        data.extend_from_slice(sig);
    }
    ix(accounts, data)
}

/// `[quorum w; opener w; latest]`, `CLOSE`.
pub fn close(quorum: &Pubkey, opener: &Pubkey) -> Instruction {
    ix(
        vec![
            AccountMeta::new(*quorum, false),
            AccountMeta::new(*opener, false),
            AccountMeta::new_readonly(latest_address(), false),
        ],
        vec![CLOSE],
    )
}

/// `[payer s,w; latest w; system]`, `INIT_LATEST`.
pub fn init_latest(payer: &Pubkey) -> Instruction {
    ix(
        vec![
            AccountMeta::new(*payer, true),
            AccountMeta::new(latest_address(), false),
            AccountMeta::new_readonly(SYSTEM_PROGRAM, false),
        ],
        vec![INIT_LATEST],
    )
}
