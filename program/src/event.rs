//! Events by self-CPI: `verify` invokes this program's own `EMIT` with the
//! event as instruction data, signed by the `["event_authority"]` PDA. The
//! inner instruction is kept in the transaction record (logs may be
//! truncated by RPC), and only this program can produce one, since only it
//! can sign for the PDA.

extern crate alloc;

use afterglow::{
    finalized_event_len, signed_event_len, EMIT, EVENT_AUTHORITY, EVENT_AUTHORITY_BUMP,
    EVENT_AUTHORITY_SEED, FINALIZED_EVENT_DISC, MESSAGE_LEN, Q_BITMAP, Q_BITMAP_LEN, Q_EPOCH,
    Q_MESSAGE, Q_SIGNED, Q_SLOT, Q_TOTAL, SIGNED_EVENT_DISC,
};
use alloc::vec::Vec;
use pinocchio::{
    cpi::{invoke_signed, Seed, Signer},
    error::ProgramError,
    instruction::{InstructionAccount, InstructionView},
    AccountView, Address, ProgramResult,
};

use crate::Error;

/// Fails `WrongPda` unless `event_authority` is the event authority PDA and
/// `program` is this program (the self-CPI needs it among the accounts).
pub fn check_accounts(
    program_id: &Address,
    event_authority: &AccountView,
    program: &AccountView,
) -> Result<(), Error> {
    if event_authority.address().as_array() != &EVENT_AUTHORITY || program.address() != program_id {
        return Err(Error::WrongPda);
    }
    Ok(())
}

/// The `FinalizedEvent` payload (`EMIT ‖ disc ‖ …`) for the quorum account
/// data `qd` at `quorum`. On the heap: the bitmap has no fixed bound.
#[inline(never)]
pub fn finalized(quorum: &Address, qd: &[u8]) -> Vec<u8> {
    let bitmap_len = u32::from_le_bytes(qd[Q_BITMAP_LEN..Q_BITMAP_LEN + 4].try_into().unwrap());
    let mut d = Vec::with_capacity(1 + finalized_event_len(bitmap_len as usize));
    d.push(EMIT);
    d.extend_from_slice(&FINALIZED_EVENT_DISC);
    d.extend_from_slice(quorum.as_ref());
    d.extend_from_slice(&qd[Q_SLOT..Q_SLOT + 8]);
    d.extend_from_slice(&qd[Q_EPOCH..Q_EPOCH + 8]);
    d.extend_from_slice(&qd[Q_SIGNED..Q_SIGNED + 8]);
    d.extend_from_slice(&qd[Q_TOTAL..Q_TOTAL + 8]);
    d.extend_from_slice(&qd[Q_MESSAGE..Q_MESSAGE + MESSAGE_LEN]);
    d.extend_from_slice(&bitmap_len.to_le_bytes());
    d.extend_from_slice(&qd[Q_BITMAP..]);
    d
}

/// The `SignedEvent` payload (`EMIT ‖ disc ‖ …`): `ranks` are the ranks this
/// batch added to the already-final quorum.
#[inline(never)]
pub fn signed(quorum: &Address, signed: u64, signers: u32, ranks: &[u16]) -> Vec<u8> {
    let mut d = Vec::with_capacity(1 + signed_event_len(ranks.len()));
    d.push(EMIT);
    d.extend_from_slice(&SIGNED_EVENT_DISC);
    d.extend_from_slice(quorum.as_ref());
    d.extend_from_slice(&signed.to_le_bytes());
    d.extend_from_slice(&signers.to_le_bytes());
    d.extend_from_slice(&(ranks.len() as u16).to_le_bytes());
    for r in ranks {
        d.extend_from_slice(&r.to_le_bytes());
    }
    d
}

/// Invokes `EMIT` on this program with `data`, signed by the event
/// authority. `event_authority` must have passed [`check_accounts`].
#[inline(never)]
pub fn emit(program_id: &Address, event_authority: &AccountView, data: &[u8]) -> ProgramResult {
    let accounts = [InstructionAccount::readonly_signer(
        event_authority.address(),
    )];
    let ix = InstructionView {
        program_id,
        data,
        accounts: &accounts,
    };
    let bump = [EVENT_AUTHORITY_BUMP];
    let seeds = [Seed::from(EVENT_AUTHORITY_SEED), Seed::from(&bump[..])];
    invoke_signed(&ix, &[event_authority], &[Signer::from(&seeds[..])])
}

/// `EMIT`. Accounts: event authority (signer). Data: the event. Does
/// nothing: the event lives in the inner instruction's data. Fails
/// `WrongPda` unless the event authority signed, which only this program
/// can arrange.
pub fn process_emit(accounts: &mut [AccountView], _data: &[u8]) -> ProgramResult {
    let [authority, ..] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    if authority.address().as_array() != &EVENT_AUTHORITY || !authority.is_signer() {
        return Err(Error::WrongPda.into());
    }
    Ok(())
}
