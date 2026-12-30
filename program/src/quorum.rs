//! Stake-weighted Falcon quorums over Afterglow checkpoint messages, and the
//! `Latest` account that records the newest finalized one.
//!
//! Stakes and the rank -> vote mapping come from the live epoch-stakes
//! program's `current` or `previous` account holding the message slot's
//! epoch; bit `i` of a quorum's bitmap is rank `i` of that stake set. The
//! only age bound is `open`'s: the message's `(slot, bank_hash)` must be in
//! this cluster's SlotHashes (the newest 512 slots). Otherwise staleness is
//! handled offchain.

use pinocchio::{
    cpi::Seed,
    error::ProgramError,
    sysvars::{get_sysvar, rent::Rent, slot_hashes::SLOTHASHES_ID, Sysvar},
    AccountView, Address, ProgramResult, Resize,
};
use pinocchio_system::instructions::Transfer;
use afterglow::stakes::{StakeSet, StakesError};
use afterglow::{
    quorum_len, FalconKey, Quorum, FALCON_SIG_LEN, LATEST_DISC, LATEST_LEN, LATEST_SEED, L_BUMP,
    L_MESSAGE, L_MESSAGE_HASH, L_QUORUM, L_SLOT, MAX_VERIFY, MESSAGE_BANK_HASH, MESSAGE_HEADER,
    MESSAGE_LEN, MESSAGE_SLOT, PREPARED_LEN, QUORUM_DISC, QUORUM_SEED, Q_BITMAP, Q_BITMAP_LEN,
    Q_BUMP, Q_EPOCH, Q_MESSAGE, Q_OPENER, Q_SIGNED, Q_SIGNERS, Q_SLOT, Q_STATUS, Q_TABLE, Q_TOTAL,
    THRESHOLD_BPS,
};
use solana_falcon512::{Falcon512PreparedPubkey, Falcon512Signature};

use crate::{bls, event, registry::create_pda, Error};

/// One verify item: `rank u16 LE ‖ signature[666]`.
const ITEM_LEN: usize = 2 + FALCON_SIG_LEN;

/// `MINIMUM_SLOTS_PER_EPOCH` of Agave's `EpochSchedule`.
const MINIMUM_SLOTS_PER_EPOCH: u64 = 32;

/// `solana_epoch_schedule::EpochSchedule` as the sysvar syscall writes it
/// (`repr(C)`; `warmup` is a `bool`, read as a byte).
#[repr(C)]
#[derive(Default)]
struct EpochSchedule {
    slots_per_epoch: u64,
    leader_schedule_slot_offset: u64,
    warmup: u8,
    first_normal_epoch: u64,
    first_normal_slot: u64,
}

impl EpochSchedule {
    fn get() -> Result<Self, ProgramError> {
        #[cfg(target_os = "solana")]
        {
            let mut s = Self::default();
            let rc = unsafe {
                pinocchio::syscalls::sol_get_epoch_schedule_sysvar(&mut s as *mut Self as *mut u8)
            };
            if rc != 0 {
                return Err(ProgramError::UnsupportedSysvar);
            }
            Ok(s)
        }
        #[cfg(not(target_os = "solana"))]
        unimplemented!("sol_get_epoch_schedule_sysvar is only available on-chain")
    }

    /// Agave's `EpochSchedule::get_epoch`, warmup included.
    fn epoch_of(&self, slot: u64) -> u64 {
        if slot < self.first_normal_slot {
            ((slot + MINIMUM_SLOTS_PER_EPOCH + 1)
                .next_power_of_two()
                .trailing_zeros()
                - MINIMUM_SLOTS_PER_EPOCH.trailing_zeros()
                - 1) as u64
        } else {
            let index = (slot - self.first_normal_slot)
                .checked_div(self.slots_per_epoch)
                .unwrap_or(0);
            self.first_normal_epoch + index
        }
    }
}

/// One SlotHashes entry: `slot u64 LE ‖ hash[32]`, after a `u64 LE` count.
const SLOT_HASH_ENTRY: usize = 40;

/// Entry `index` of this cluster's SlotHashes, read with `sol_get_sysvar`.
fn slot_hash_entry(index: u64) -> Result<[u8; SLOT_HASH_ENTRY], ProgramError> {
    let mut e = [0u8; SLOT_HASH_ENTRY];
    get_sysvar(&mut e, &SLOTHASHES_ID, 8 + index as usize * SLOT_HASH_ENTRY)?;
    Ok(e)
}

/// Fails `UnknownSlotHash` unless this cluster's SlotHashes sysvar (the
/// newest 512 `(slot, hash)` pairs, slots strictly decreasing, skipped slots
/// absent) holds `slot` with `bank_hash`. Reads a few 40-byte entries, never
/// the whole sysvar.
///
/// Entry `i` holds a slot `<= newest - i`, so `slot` can only be at an
/// index `<= newest - slot`; that index is exact when nothing in between was
/// skipped and is probed first. Each probe at `i` holding `s` also bounds
/// the index from the other side: `slot` is at most `slot - s` entries
/// before `i` (if `s < slot`) or `s - slot` after it (if `s > slot`).
fn check_slot_hash(slot: u64, bank_hash: &[u8]) -> Result<(), ProgramError> {
    let mut head = [0u8; 8 + SLOT_HASH_ENTRY];
    get_sysvar(&mut head, &SLOTHASHES_ID, 0)?;
    let len = le_u64(&head, 0);
    let newest = le_u64(&head, 8);
    if len == 0 || slot > newest {
        return Err(Error::UnknownSlotHash.into());
    }
    let (mut lo, mut hi) = (0, (newest - slot).min(len - 1));
    let mut i = hi;
    loop {
        let e = if i == 0 {
            head[8..].try_into().unwrap()
        } else {
            slot_hash_entry(i)?
        };
        let s = le_u64(&e, 0);
        if s == slot {
            return if e[8..] == *bank_hash {
                Ok(())
            } else {
                Err(Error::UnknownSlotHash.into())
            };
        }
        if s < slot {
            hi = i.checked_sub(1).ok_or(Error::UnknownSlotHash)?;
            lo = lo.max(i.saturating_sub(slot - s));
        } else {
            lo = i + 1;
            hi = hi.min(i.saturating_add(s - slot));
        }
        if lo > hi {
            return Err(Error::UnknownSlotHash.into());
        }
        i = lo + (hi - lo) / 2;
    }
}

/// The stake set in `data` of `table`, which must be the epoch-stakes
/// program's `current` or `previous` account (else `WrongTable`), non-empty
/// (else `TableNotFinal`: `previous` is zeroed after a skipped epoch) and for
/// `epoch` (else `WrongEpoch`).
fn stake_set<'a>(table: &AccountView, data: &'a [u8], epoch: u64) -> Result<StakeSet<'a>, Error> {
    let s = StakeSet::parse(table.address().as_array(), table.owner().as_array(), data).map_err(
        |e| match e {
            StakesError::WrongAddress | StakesError::WrongOwner | StakesError::BadLength => {
                Error::WrongTable
            }
        },
    )?;
    // No stake at all would make an empty quorum final.
    if s.is_empty() || s.total_stake() == 0 {
        return Err(Error::TableNotFinal);
    }
    if s.epoch() != epoch {
        return Err(Error::WrongEpoch);
    }
    Ok(s)
}

fn le_u64(d: &[u8], off: usize) -> u64 {
    u64::from_le_bytes(d[off..off + 8].try_into().unwrap())
}

fn le_u32(d: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(d[off..off + 4].try_into().unwrap())
}

/// Checks `latest` is the program's `["latest"]` PDA and returns its slot.
fn latest_slot(program_id: &Address, latest: &AccountView) -> Result<u64, Error> {
    latest_state(program_id, latest).map(|(slot, _)| slot)
}

/// Checks `latest` is the program's `["latest"]` PDA and returns its slot
/// and quorum.
fn latest_state(program_id: &Address, latest: &AccountView) -> Result<(u64, [u8; 32]), Error> {
    if !latest.owned_by(program_id) {
        return Err(Error::WrongPda);
    }
    let d = latest.try_borrow().map_err(|_| Error::WrongPda)?;
    if d.len() != LATEST_LEN || d[..8] != LATEST_DISC {
        return Err(Error::WrongPda);
    }
    let expected = Address::create_program_address(&[LATEST_SEED, &[d[L_BUMP]]], program_id)
        .map_err(|_| Error::WrongPda)?;
    if latest.address() != &expected {
        return Err(Error::WrongPda);
    }
    Ok((
        le_u64(&d, L_SLOT),
        d[L_QUORUM..L_QUORUM + 32].try_into().unwrap(),
    ))
}

/// Accounts: payer (signer, writable), latest PDA (writable), system program.
/// Creates `["latest"]` with slot 0 and zero quorum, hash and message. A
/// `Latest` created before it carried the message is grown in place.
pub fn init_latest(
    program_id: &Address,
    accounts: &mut [AccountView],
    data: &[u8],
) -> ProgramResult {
    let [payer, latest, _system, ..] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    if !data.is_empty() {
        return Err(Error::BadInstruction.into());
    }
    if !payer.is_signer() {
        return Err(ProgramError::MissingRequiredSignature);
    }
    let (expected, bump) = Address::find_program_address(&[LATEST_SEED], program_id);
    if latest.address() != &expected {
        return Err(Error::WrongPda.into());
    }
    if latest.owned_by(program_id) && latest.data_len() == L_MESSAGE {
        let rent = Rent::get()?.try_minimum_balance(LATEST_LEN)?;
        let short = rent.saturating_sub(latest.lamports());
        if short > 0 {
            Transfer {
                from: payer,
                to: latest,
                lamports: short,
            }
            .invoke()?;
        }
        return latest.resize(LATEST_LEN);
    }
    if latest.data_len() != 0 || !latest.owned_by(&pinocchio_system::ID) {
        return Err(Error::AlreadyInitialized.into());
    }
    let bump_seed = [bump];
    let seeds = [Seed::from(LATEST_SEED), Seed::from(&bump_seed[..])];
    create_pda(payer, latest, LATEST_LEN, program_id, &seeds)?;
    let mut d = latest.try_borrow_mut()?;
    d[..8].copy_from_slice(&LATEST_DISC);
    d[L_BUMP] = bump;
    Ok(())
}

/// Accounts: payer (signer, writable), quorum PDA (writable), epoch-stakes
/// `current` or `previous` (whichever holds the slot's epoch), latest,
/// system program. Data: the message, which must start with
/// `MESSAGE_HEADER`. The account's address is recorded in the quorum's
/// `table` field. Fails `Superseded` if the slot is not newer than Latest's,
/// and `UnknownSlotHash` unless this cluster's SlotHashes sysvar holds the
/// message's `(slot, bank_hash)`: that binds the quorum to this cluster (the
/// program id is shared across clusters) and proves the bank hash onchain.
pub fn open(program_id: &Address, accounts: &mut [AccountView], data: &[u8]) -> ProgramResult {
    let [payer, quorum, table, latest, _system, ..] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    if data.len() != MESSAGE_LEN || data[..MESSAGE_HEADER.len()] != MESSAGE_HEADER {
        return Err(Error::BadInstruction.into());
    }
    if !payer.is_signer() {
        return Err(ProgramError::MissingRequiredSignature);
    }
    let slot_le: [u8; 8] = data[MESSAGE_SLOT..MESSAGE_SLOT + 8].try_into().unwrap();
    let slot = u64::from_le_bytes(slot_le);
    if slot <= latest_slot(program_id, latest)? {
        return Err(Error::Superseded.into());
    }
    check_slot_hash(slot, &data[MESSAGE_BANK_HASH..MESSAGE_BANK_HASH + 32])?;
    let hash = bls::sha256(&[data]);
    let (expected, bump) =
        Address::find_program_address(&[QUORUM_SEED, &slot_le, &hash], program_id);
    if quorum.address() != &expected {
        return Err(Error::WrongPda.into());
    }
    if quorum.data_len() != 0 || !quorum.owned_by(&pinocchio_system::ID) {
        return Err(Error::AlreadyInitialized.into());
    }

    let epoch = EpochSchedule::get()?.epoch_of(slot);
    let (len, total) = {
        let d = table.try_borrow()?;
        let s = stake_set(table, &d, epoch)?;
        (s.len(), s.total_stake())
    };

    let bump_seed = [bump];
    let seeds = [
        Seed::from(QUORUM_SEED),
        Seed::from(&slot_le[..]),
        Seed::from(&hash[..]),
        Seed::from(&bump_seed[..]),
    ];
    create_pda(payer, quorum, quorum_len(len), program_id, &seeds)?;

    // signed_stake, signers, status and the bitmap stay zero.
    let mut d = quorum.try_borrow_mut()?;
    d[..8].copy_from_slice(&QUORUM_DISC);
    d[Q_SLOT..Q_SLOT + 8].copy_from_slice(&slot_le);
    d[Q_EPOCH..Q_EPOCH + 8].copy_from_slice(&epoch.to_le_bytes());
    d[Q_TABLE..Q_TABLE + 32].copy_from_slice(table.address().as_ref());
    d[Q_TOTAL..Q_TOTAL + 8].copy_from_slice(&total.to_le_bytes());
    d[Q_BUMP] = bump;
    d[Q_OPENER..Q_OPENER + 32].copy_from_slice(payer.address().as_ref());
    d[Q_MESSAGE..Q_MESSAGE + MESSAGE_LEN].copy_from_slice(data);
    d[Q_BITMAP_LEN..Q_BITMAP_LEN + 4].copy_from_slice(&(len as u32).to_le_bytes());
    Ok(())
}

/// Verifies `sig` over `msg` with a stored prepared key.
#[inline(never)]
fn verify_falcon(msg: &[u8], prepared: &[u8; PREPARED_LEN], sig: &[u8]) -> Result<(), Error> {
    let sig = Falcon512Signature::try_from_slice(sig).map_err(|_| Error::BadFalconSignature)?;
    let prepared = Falcon512PreparedPubkey::<false>::try_from_slice(prepared)
        .map_err(|_| Error::BadFalconKey)?;
    if sig.verify_with_prepared(msg, prepared) {
        Ok(())
    } else {
        Err(Error::BadFalconSignature)
    }
}

/// Accounts: quorum (writable), epoch-stakes `current` or `previous` holding
/// the quorum's epoch and total stake (not necessarily the account used at
/// open: after a rotation the set lives in `previous`), latest (writable),
/// event authority, this program (for the self-CPI), then one FalconKey per
/// item. Data: `1..=5 × (rank u16 LE ‖ signature[666])`.
///
/// Ranks already signed are skipped; for the others, a bad signature or a key
/// registered after the quorum's slot fails the transaction.
/// Verifying after the quorum is final is allowed and adds signers. A quorum
/// that is not final and whose slot is not newer than Latest's fails
/// `Superseded` before any signature is checked, so the batch that makes a
/// quorum final always moves Latest to it: one canonical finalization per
/// slot, and Latest only moves forward.
///
/// The batch that makes the quorum final emits a `FinalizedEvent` (the
/// quorum after the batch); a batch that adds signers to a quorum that was
/// already final emits a `SignedEvent` with the ranks it added. Other
/// batches emit nothing.
// Both lints come from a newer clippy than this code was written against.
// Rewriting the loop would change the SBF build and its stack frames, so
// they are allowed on this one function, not crate-wide.
#[allow(clippy::manual_is_multiple_of, clippy::chunks_exact_to_as_chunks)]
pub fn verify(program_id: &Address, accounts: &mut [AccountView], data: &[u8]) -> ProgramResult {
    let [quorum, table, latest, event_authority, program, keys @ ..] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    event::check_accounts(program_id, event_authority, program)?;
    if data.is_empty() || data.len() % ITEM_LEN != 0 {
        return Err(Error::BadInstruction.into());
    }
    let n = data.len() / ITEM_LEN;
    if n > MAX_VERIFY {
        return Err(Error::TooManySignatures.into());
    }
    if n != keys.len() {
        return Err(Error::BadInstruction.into());
    }
    let latest_slot = latest_slot(program_id, latest)?;

    let (quorum_owner, quorum_key) = (quorum.owner(), *quorum.address());
    let mut qd = quorum.try_borrow_mut()?;
    let (slot, epoch, bitmap_len) = {
        let q = Quorum::parse(quorum_owner.as_array(), &qd).map_err(|_| Error::NotOwned)?;
        (q.slot(), q.epoch(), q.bitmap_len())
    };
    if qd[Q_STATUS] == 0 && slot <= latest_slot {
        return Err(Error::Superseded.into());
    }
    let msg: [u8; MESSAGE_LEN] = qd[Q_MESSAGE..Q_MESSAGE + MESSAGE_LEN].try_into().unwrap();
    let td = table.try_borrow()?;
    let t = stake_set(table, &td, epoch)?;
    if t.total_stake() != le_u64(&qd, Q_TOTAL) {
        return Err(Error::WrongTable.into());
    }

    let mut signed = le_u64(&qd, Q_SIGNED);
    let mut signers = le_u32(&qd, Q_SIGNERS);
    let mut added = [0u16; MAX_VERIFY];
    let mut n_added = 0;
    for (item, key) in data.chunks_exact(ITEM_LEN).zip(keys) {
        let rank = u16::from_le_bytes([item[0], item[1]]) as usize;
        // A quorum passed as a key fails here: it is mutably borrowed, or
        // has the wrong discriminator.
        let kd = key.try_borrow().map_err(|_| Error::NotRegistered)?;
        let fk = FalconKey::parse(key.owner().as_array(), &kd).map_err(|_| Error::NotRegistered)?;
        let (vote, stake) = t.entry(rank).ok_or(Error::BadRank)?;
        if rank >= bitmap_len {
            return Err(Error::BadRank.into());
        }
        if vote != fk.vote() {
            return Err(Error::VoteMismatch.into());
        }
        let (byte, bit) = (Q_BITMAP + rank / 8, 1u8 << (rank % 8));
        if qd[byte] & bit != 0 {
            continue;
        }
        // A key has no authority over checkpoints from before it was installed.
        if fk.registered_slot() > slot {
            return Err(Error::NotRegistered.into());
        }
        verify_falcon(&msg, fk.prepared_key(), &item[2..])?;
        qd[byte] |= bit;
        signed = signed.saturating_add(stake);
        signers += 1;
        added[n_added] = rank as u16;
        n_added += 1;
    }
    qd[Q_SIGNED..Q_SIGNED + 8].copy_from_slice(&signed.to_le_bytes());
    qd[Q_SIGNERS..Q_SIGNERS + 4].copy_from_slice(&signers.to_le_bytes());

    let total = le_u64(&qd, Q_TOTAL);
    let meets = signed as u128 * 10_000 >= total as u128 * THRESHOLD_BPS as u128;
    let was_final = qd[Q_STATUS] != 0;
    if !was_final && meets {
        // `slot > latest_slot`: a non-final quorum at or below it failed above.
        qd[Q_STATUS] = 1;
        let mut ld = latest.try_borrow_mut()?;
        ld[L_SLOT..L_SLOT + 8].copy_from_slice(&slot.to_le_bytes());
        ld[L_QUORUM..L_QUORUM + 32].copy_from_slice(quorum_key.as_ref());
        ld[L_MESSAGE_HASH..L_MESSAGE_HASH + 32].copy_from_slice(&bls::sha256(&[&msg]));
        ld[L_MESSAGE..L_MESSAGE + MESSAGE_LEN].copy_from_slice(&msg);
    }
    let ev = if !was_final && meets {
        event::finalized(&quorum_key, &qd)
    } else if was_final && n_added > 0 {
        event::signed(&quorum_key, signed, signers, &added[..n_added])
    } else {
        return Ok(());
    };
    drop(qd);
    drop(td);
    event::emit(program_id, event_authority, &ev)
}

/// Accounts: quorum (writable), opener (writable), latest. Closes a quorum
/// (final or not) once Latest is at a newer slot, or at once if Latest is at
/// its slot but records another quorum (which can never finalize); rent goes
/// to the opener.
pub fn close(program_id: &Address, accounts: &mut [AccountView], data: &[u8]) -> ProgramResult {
    let [quorum, opener, latest, ..] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    if !data.is_empty() {
        return Err(Error::BadInstruction.into());
    }
    let (latest_slot, latest_quorum) = latest_state(program_id, latest)?;
    let (slot, quorum_opener) = {
        let d = quorum.try_borrow()?;
        let q = Quorum::parse(quorum.owner().as_array(), &d).map_err(|_| Error::NotOwned)?;
        (q.slot(), *q.opener())
    };
    if latest_slot < slot || (latest_slot == slot && quorum.address().as_array() == &latest_quorum)
    {
        return Err(Error::TooEarly.into());
    }
    if opener.address().as_array() != &quorum_opener {
        return Err(Error::WrongOpener.into());
    }
    opener.set_lamports(opener.lamports() + quorum.lamports());
    quorum.set_lamports(0);
    quorum.close()
}
