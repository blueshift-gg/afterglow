//! Falcon key registry: one `FalconKey` PDA per vote account.

use afterglow::{
    cancel_message, recovery_message, register_message, reregister_message, reregister_ready,
    rotate_message, BLS_SIG_LEN, FALCON_KEY_DISC, FALCON_KEY_LEN, FALCON_PK_LEN, FALCON_SEED,
    FALCON_SIG_LEN, FK_BLS_RECOVERY, FK_BUMP, FK_COUNTER, FK_PENDING_EPOCH, FK_PENDING_HASH,
    FK_PREPARED, FK_REGISTERED_SLOT, FK_VOTE, HINTS_LEN, PREPARED_LEN, ROTATE_COOLDOWN,
};
use pinocchio::{
    cpi::{Seed, Signer},
    error::ProgramError,
    sysvars::{clock::Clock, rent::Rent, Sysvar},
    AccountView, Address, ProgramResult,
};
use pinocchio_system::instructions::{Allocate, Assign, CreateAccount, Transfer};
use solana_falcon512::{Falcon512PreparedPubkey, Falcon512Pubkey, Falcon512Signature};

use crate::{bls, Error, VOTE_PROGRAM_ID};

/// The vote account's compressed BLS public key.
fn vote_bls_key(vote: &AccountView) -> Result<[u8; 48], Error> {
    if !vote.owned_by(&Address::new_from_array(VOTE_PROGRAM_ID)) {
        return Err(Error::NotVoteAccount);
    }
    let d = vote.try_borrow().map_err(|_| Error::NotVoteAccount)?;
    afterglow::vote_bls_key(&d)
        .ok_or(Error::NotVoteAccount)?
        .ok_or(Error::NoBlsKey)
}

/// The Falcon key in prepared (NTT) form, as stored.
#[inline(never)]
fn prepare_falcon(pk: &[u8]) -> Result<[u8; PREPARED_LEN], Error> {
    let prepared = Falcon512Pubkey::<false>::try_from_slice(pk)
        .and_then(|k| k.try_prepare_pubkey())
        .map_err(|_| Error::BadFalconKey)?;
    let mut out = [0u8; PREPARED_LEN];
    out.copy_from_slice(&prepared.as_bytes()[..]);
    Ok(out)
}

/// Creates the system-owned, empty PDA `account` with `space` bytes, owned by
/// `program_id`. Handles an address someone pre-funded (CreateAccount would
/// refuse it forever): top up, then allocate and assign.
pub(crate) fn create_pda(
    payer: &AccountView,
    account: &AccountView,
    space: usize,
    program_id: &Address,
    seeds: &[Seed],
) -> ProgramResult {
    let signer = Signer::from(seeds);
    let rent = Rent::get()?.try_minimum_balance(space)?;
    let funded = account.lamports();
    if funded == 0 {
        CreateAccount {
            from: payer,
            to: account,
            lamports: rent,
            space: space as u64,
            owner: program_id,
        }
        .invoke_signed(&[signer])
    } else {
        if funded < rent {
            Transfer {
                from: payer,
                to: account,
                lamports: rent - funded,
            }
            .invoke()?;
        }
        Allocate {
            account,
            space: space as u64,
        }
        .invoke_signed(core::slice::from_ref(&signer))?;
        Assign {
            account,
            owner: program_id,
        }
        .invoke_signed(&[signer])
    }
}

/// Accounts: payer (signer, writable), vote, falcon_key PDA (writable),
/// system program. Data: `falcon_pk[897] ‖ bls_sig[96] ‖ hints[576]`.
pub fn register(program_id: &Address, accounts: &mut [AccountView], data: &[u8]) -> ProgramResult {
    let [payer, vote, falcon_key, _system, ..] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    if data.len() != FALCON_PK_LEN + BLS_SIG_LEN + HINTS_LEN {
        return Err(Error::BadInstruction.into());
    }
    let (falcon_pk, rest) = data.split_at(FALCON_PK_LEN);
    let (sig, hints) = rest.split_at(BLS_SIG_LEN);
    let sig: &[u8; BLS_SIG_LEN] = sig.try_into().unwrap();
    let hints: &[u8; HINTS_LEN] = hints.try_into().unwrap();

    if !payer.is_signer() {
        return Err(ProgramError::MissingRequiredSignature);
    }
    let bls_pk = vote_bls_key(vote)?;

    // The canonical bump only: any other bump would be a second key.
    let (expected, bump) =
        Address::find_program_address(&[FALCON_SEED, vote.address().as_ref()], program_id);
    if falcon_key.address() != &expected {
        return Err(Error::WrongPda.into());
    }
    if falcon_key.data_len() != 0 || !falcon_key.owned_by(&pinocchio_system::ID) {
        return Err(Error::AlreadyRegistered.into());
    }

    let prepared = prepare_falcon(falcon_pk)?;
    let key_hash = bls::sha256(&[falcon_pk]);
    let msg = register_message(
        program_id.as_array(),
        vote.address().as_array(),
        &key_hash,
        0,
    );
    bls::verify_bls(&bls_pk, &msg, sig, hints)?;

    let bump_seed = [bump];
    let seeds = [
        Seed::from(FALCON_SEED),
        Seed::from(vote.address().as_ref()),
        Seed::from(&bump_seed[..]),
    ];
    create_pda(payer, falcon_key, FALCON_KEY_LEN, program_id, &seeds)?;

    let slot = Clock::get()?.slot;
    let mut d = falcon_key.try_borrow_mut()?;
    d[..8].copy_from_slice(&FALCON_KEY_DISC);
    d[FK_VOTE..FK_VOTE + 32].copy_from_slice(vote.address().as_ref());
    d[FK_COUNTER..FK_COUNTER + 8].copy_from_slice(&1u64.to_le_bytes());
    d[FK_REGISTERED_SLOT..FK_REGISTERED_SLOT + 8].copy_from_slice(&slot.to_le_bytes());
    // pending_key_hash and pending_epoch stay zero (fresh allocation).
    d[FK_BLS_RECOVERY] = 1;
    d[FK_BUMP] = bump;
    d[FK_PREPARED..FK_PREPARED + PREPARED_LEN].copy_from_slice(&prepared);
    Ok(())
}

/// Checks `falcon_key` is a registered key owned by this program at its
/// canonical PDA, and returns `(vote, counter)` from it.
fn load_key(program_id: &Address, falcon_key: &AccountView) -> Result<([u8; 32], u64), Error> {
    if !falcon_key.owned_by(program_id) {
        return Err(Error::NotRegistered);
    }
    let d = falcon_key.try_borrow().map_err(|_| Error::NotRegistered)?;
    if d.len() != FALCON_KEY_LEN || d[..8] != FALCON_KEY_DISC {
        return Err(Error::NotRegistered);
    }
    let vote: [u8; 32] = d[FK_VOTE..FK_VOTE + 32].try_into().unwrap();
    let counter = u64::from_le_bytes(d[FK_COUNTER..FK_COUNTER + 8].try_into().unwrap());
    let bump = [d[FK_BUMP]];
    let expected = Address::create_program_address(&[FALCON_SEED, &vote, &bump], program_id)
        .map_err(|_| Error::WrongPda)?;
    if falcon_key.address() != &expected {
        return Err(Error::WrongPda);
    }
    Ok((vote, counter))
}

fn le_u64(d: &[u8], off: usize) -> u64 {
    u64::from_le_bytes(d[off..off + 8].try_into().unwrap())
}

/// Verifies `sig` over `msg` against the stored prepared Falcon key.
#[inline(never)]
fn verify_falcon(falcon_key: &AccountView, msg: &[u8], sig: &[u8]) -> Result<(), Error> {
    let sig = Falcon512Signature::try_from_slice(sig).map_err(|_| Error::BadFalconSignature)?;
    let d = falcon_key.try_borrow().map_err(|_| Error::NotRegistered)?;
    let prepared = Falcon512PreparedPubkey::<false>::try_from_slice(
        &d[FK_PREPARED..FK_PREPARED + PREPARED_LEN],
    )
    .map_err(|_| Error::BadFalconKey)?;
    if sig.verify_with_prepared(msg, prepared) {
        Ok(())
    } else {
        Err(Error::BadFalconSignature)
    }
}

/// Installs `prepared` as the key, clears pending, stamps the slot.
fn install_key(d: &mut [u8], prepared: &[u8; PREPARED_LEN]) -> ProgramResult {
    let slot = Clock::get()?.slot;
    d[FK_REGISTERED_SLOT..FK_REGISTERED_SLOT + 8].copy_from_slice(&slot.to_le_bytes());
    d[FK_PENDING_HASH..FK_PENDING_HASH + 40].fill(0);
    d[FK_PREPARED..FK_PREPARED + PREPARED_LEN].copy_from_slice(prepared);
    Ok(())
}

fn bump_counter(d: &mut [u8], counter: u64) {
    d[FK_COUNTER..FK_COUNTER + 8].copy_from_slice(&(counter + 1).to_le_bytes());
}

/// Accounts: falcon_key (writable). Data: `new_pk[897] ‖ falcon_sig[666]`,
/// signed by the current Falcon key. Fails `TooEarly` within
/// `ROTATE_COOLDOWN` slots of the current key's installation, however it was
/// installed. `finish_reregister` has its own, longer delay.
pub fn rotate(program_id: &Address, accounts: &mut [AccountView], data: &[u8]) -> ProgramResult {
    let [falcon_key, ..] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    if data.len() != FALCON_PK_LEN + FALCON_SIG_LEN {
        return Err(Error::BadInstruction.into());
    }
    let (new_pk, sig) = data.split_at(FALCON_PK_LEN);
    let (vote, counter) = load_key(program_id, falcon_key)?;
    let installed = le_u64(&falcon_key.try_borrow()?, FK_REGISTERED_SLOT);
    if Clock::get()?.slot < installed.saturating_add(ROTATE_COOLDOWN) {
        return Err(Error::TooEarly.into());
    }
    let prepared = prepare_falcon(new_pk)?;
    let msg = rotate_message(
        program_id.as_array(),
        &vote,
        &bls::sha256(&[new_pk]),
        counter,
    );
    verify_falcon(falcon_key, &msg, sig)?;

    let mut d = falcon_key.try_borrow_mut()?;
    install_key(&mut d, &prepared)?;
    bump_counter(&mut d, counter);
    Ok(())
}

/// Accounts: falcon_key (writable), vote. Data:
/// `new_key_hash[32] ‖ bls_sig[96] ‖ hints[576]`, authorized by the vote
/// account's current BLS key.
pub fn request_reregister(
    program_id: &Address,
    accounts: &mut [AccountView],
    data: &[u8],
) -> ProgramResult {
    let [falcon_key, vote, ..] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    if data.len() != 32 + BLS_SIG_LEN + HINTS_LEN {
        return Err(Error::BadInstruction.into());
    }
    let (hash, rest) = data.split_at(32);
    let (sig, hints) = rest.split_at(BLS_SIG_LEN);
    let hash: &[u8; 32] = hash.try_into().unwrap();
    let sig: &[u8; BLS_SIG_LEN] = sig.try_into().unwrap();
    let hints: &[u8; HINTS_LEN] = hints.try_into().unwrap();
    if hash == &[0u8; 32] {
        return Err(Error::BadInstruction.into());
    }

    let (stored_vote, counter) = load_key(program_id, falcon_key)?;
    if vote.address().as_array() != &stored_vote {
        return Err(Error::VoteMismatch.into());
    }
    let epoch = Clock::get()?.epoch;
    {
        let d = falcon_key.try_borrow()?;
        if d[FK_BLS_RECOVERY] == 0 {
            return Err(Error::RecoveryDisabled.into());
        }
        // One request per epoch while it is pending. Each request bumps the
        // counter the Falcon actions sign over, so without this whoever
        // holds the BLS key could outrun every one of them, forever.
        if d[FK_PENDING_HASH..FK_PENDING_HASH + 32] != [0u8; 32]
            && le_u64(&d, FK_PENDING_EPOCH) == epoch
        {
            return Err(Error::TooEarly.into());
        }
    }
    let bls_pk = vote_bls_key(vote)?;
    let msg = reregister_message(program_id.as_array(), &stored_vote, hash, counter);
    bls::verify_bls(&bls_pk, &msg, sig, hints)?;

    let mut d = falcon_key.try_borrow_mut()?;
    d[FK_PENDING_HASH..FK_PENDING_HASH + 32].copy_from_slice(hash);
    d[FK_PENDING_EPOCH..FK_PENDING_EPOCH + 8].copy_from_slice(&epoch.to_le_bytes());
    bump_counter(&mut d, counter);
    Ok(())
}

fn pending_hash(falcon_key: &AccountView) -> Result<[u8; 32], Error> {
    let d = falcon_key.try_borrow().map_err(|_| Error::NotRegistered)?;
    let h: [u8; 32] = d[FK_PENDING_HASH..FK_PENDING_HASH + 32].try_into().unwrap();
    if h == [0u8; 32] {
        return Err(Error::NoPending);
    }
    Ok(h)
}

/// Accounts: falcon_key (writable). Data: `falcon_sig[666]` over the pending
/// hash, by the current Falcon key.
pub fn cancel_reregister(
    program_id: &Address,
    accounts: &mut [AccountView],
    data: &[u8],
) -> ProgramResult {
    let [falcon_key, ..] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    if data.len() != FALCON_SIG_LEN {
        return Err(Error::BadInstruction.into());
    }
    let (vote, counter) = load_key(program_id, falcon_key)?;
    let pending = pending_hash(falcon_key)?;
    let msg = cancel_message(program_id.as_array(), &vote, &pending, counter);
    verify_falcon(falcon_key, &msg, data)?;

    let mut d = falcon_key.try_borrow_mut()?;
    d[FK_PENDING_HASH..FK_PENDING_HASH + 40].fill(0);
    bump_counter(&mut d, counter);
    Ok(())
}

/// Accounts: falcon_key (writable). Data: `new_pk[897]`. Permissionless once
/// the delay has passed; the key must match the pending hash. Bumps the
/// counter like every other key change, so it names one key for good.
pub fn finish_reregister(
    program_id: &Address,
    accounts: &mut [AccountView],
    data: &[u8],
) -> ProgramResult {
    let [falcon_key, ..] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    if data.len() != FALCON_PK_LEN {
        return Err(Error::BadInstruction.into());
    }
    let (_, counter) = load_key(program_id, falcon_key)?;
    let pending = pending_hash(falcon_key)?;
    let pending_epoch = le_u64(&falcon_key.try_borrow()?, FK_PENDING_EPOCH);
    if !reregister_ready(pending_epoch, Clock::get()?.epoch) {
        return Err(Error::TooEarly.into());
    }
    if bls::sha256(&[data]) != pending {
        return Err(Error::PendingMismatch.into());
    }
    let prepared = prepare_falcon(data)?;
    let mut d = falcon_key.try_borrow_mut()?;
    install_key(&mut d, &prepared)?;
    bump_counter(&mut d, counter);
    Ok(())
}

/// Turns BLS recovery off, for good: nothing turns it back on, so whoever
/// steals the Falcon key cannot reopen that way in. Accounts: falcon_key
/// (writable). Data: `0u8 ‖ falcon_sig[666]` (the byte is the signed
/// message's `enabled`). Fails `RecoveryDisabled` if it is already off.
pub fn set_bls_recovery(
    program_id: &Address,
    accounts: &mut [AccountView],
    data: &[u8],
) -> ProgramResult {
    let [falcon_key, ..] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    if data.len() != 1 + FALCON_SIG_LEN || data[0] != 0 {
        return Err(Error::BadInstruction.into());
    }
    let (vote, counter) = load_key(program_id, falcon_key)?;
    let msg = recovery_message(program_id.as_array(), &vote, false, counter);
    verify_falcon(falcon_key, &msg, &data[1..])?;

    let mut d = falcon_key.try_borrow_mut()?;
    if d[FK_BLS_RECOVERY] == 0 {
        return Err(Error::RecoveryDisabled.into());
    }
    d[FK_BLS_RECOVERY] = 0;
    d[FK_PENDING_HASH..FK_PENDING_HASH + 40].fill(0);
    bump_counter(&mut d, counter);
    Ok(())
}
