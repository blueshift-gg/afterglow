//! afterglow: Falcon-512 keys bound to vote accounts, authorized by the vote
//! account's BLS key (Alpenglow, SIMD-0387).
//!
//! - `register` binds a Falcon-512 key to a vote account at the PDA
//!   `["falcon", vote]`, authorized by a BLS signature from the BLS key stored
//!   in the vote account. The program checks RFC 9380 hash-to-G2 from client
//!   hints and the pairing equation with the BLS12-381 syscalls, then stores
//!   the key in prepared (NTT) form.
//! - `open` / `verify` / `close` prove that >= 60% of an epoch's stake (per
//!   the epoch-stakes program's `current` / `previous` account) signed an
//!   Afterglow checkpoint message with registered Falcon keys; `Latest` (`init_latest`) records the newest
//!   finalized quorum.
//! - `verify` announces a quorum becoming final (`FinalizedEvent`) and
//!   signers added after that (`SignedEvent`) as self-CPI `EMIT` inner
//!   instructions signed by the `["event_authority"]` PDA.

pub mod bls;
pub mod event;
pub mod quorum;
pub mod registry;

use afterglow::{
    CANCEL_REREGISTER, CLOSE, EMIT, FINISH_REREGISTER, INIT_LATEST, OPEN, REGISTER,
    REQUEST_REREGISTER, ROTATE, SET_BLS_RECOVERY, VERIFY,
};
use pinocchio::{entrypoint, error::ProgramError, AccountView, Address, ProgramResult};

entrypoint!(process);

/// `Vote111111111111111111111111111111111111111`
pub const VOTE_PROGRAM_ID: [u8; 32] = [
    7, 97, 72, 29, 53, 116, 116, 187, 124, 77, 118, 36, 235, 211, 189, 179, 216, 53, 94, 115, 209,
    16, 67, 252, 13, 163, 83, 128, 0, 0, 0, 0,
];

/// Custom error codes. Append only: never reorder.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum Error {
    BadInstruction = 0,
    NotVoteAccount,
    NoBlsKey,
    BadBlsSignature,
    BadHints,
    BadFalconKey,
    AlreadyRegistered,
    NotRegistered,
    WrongPda,
    BadFalconSignature,
    RecoveryDisabled,
    NoPending,
    TooEarly,
    PendingMismatch,
    /// The stake account is not the epoch-stakes program's `current` or
    /// `previous` (address, owner, length), or its total stake differs from
    /// the quorum's.
    WrongTable,
    /// The stake account is empty (`count == 0`: `previous` is zeroed after
    /// a skipped epoch). Named for the earlier per-builder tables.
    TableNotFinal,
    /// The stake account holds another epoch than the message slot's (open)
    /// or the quorum's (verify).
    WrongEpoch,
    BadRank,
    VoteMismatch,
    TooManySignatures,
    WrongSlot,
    WrongOpener,
    NotOwned,
    AlreadyInitialized,
    /// The quorum's slot is at or below `Latest.slot`: it can no longer be
    /// opened, or collect signatures unless it is already final.
    Superseded,
    /// `open`: this cluster's SlotHashes sysvar has no entry for the
    /// message's slot, or holds another bank hash for it (another cluster's
    /// message, a fork that lost, or a slot older than the 512 kept).
    UnknownSlotHash,
}

impl From<Error> for ProgramError {
    fn from(e: Error) -> Self {
        ProgramError::Custom(e as u32)
    }
}

pub fn process(program_id: &Address, accounts: &mut [AccountView], data: &[u8]) -> ProgramResult {
    match data.split_first() {
        Some((&REGISTER, rest)) => registry::register(program_id, accounts, rest),
        Some((&ROTATE, rest)) => registry::rotate(program_id, accounts, rest),
        Some((&REQUEST_REREGISTER, rest)) => {
            registry::request_reregister(program_id, accounts, rest)
        }
        Some((&CANCEL_REREGISTER, rest)) => registry::cancel_reregister(program_id, accounts, rest),
        Some((&FINISH_REREGISTER, rest)) => registry::finish_reregister(program_id, accounts, rest),
        Some((&SET_BLS_RECOVERY, rest)) => registry::set_bls_recovery(program_id, accounts, rest),
        Some((&OPEN, rest)) => quorum::open(program_id, accounts, rest),
        Some((&VERIFY, rest)) => quorum::verify(program_id, accounts, rest),
        Some((&CLOSE, rest)) => quorum::close(program_id, accounts, rest),
        Some((&INIT_LATEST, rest)) => quorum::init_latest(program_id, accounts, rest),
        Some((&EMIT, rest)) => event::process_emit(accounts, rest),
        _ => Err(Error::BadInstruction.into()),
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn unknown_slot_hash_code_matches_shared_constant() {
        assert_eq!(
            super::Error::UnknownSlotHash as u32,
            afterglow::ERR_UNKNOWN_SLOT_HASH
        );
    }
}
