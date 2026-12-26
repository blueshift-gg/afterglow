//! Falcon key registry: one `FalconKey` PDA per vote account.

use pinocchio::{
    account_info::AccountInfo,
    instruction::{Seed, Signer},
    program_error::ProgramError,
    pubkey::{find_program_address, Pubkey},
    sysvars::{clock::Clock, rent::Rent, Sysvar},
    ProgramResult,
};
use pinocchio_system::instructions::{Allocate, Assign, CreateAccount, Transfer};
use pq_quorum::{
    register_message, BLS_SIG_LEN, FALCON_KEY_DISC, FALCON_KEY_LEN, FALCON_PK_LEN, FALCON_SEED,
    FK_BLS_RECOVERY, FK_BUMP, FK_COUNTER, FK_PREPARED, FK_REGISTERED_SLOT, FK_VOTE, HINTS_LEN,
    PREPARED_LEN,
};
use solana_falcon512::Falcon512Pubkey;

use crate::{bls, Error, VOTE_PROGRAM_ID};

/// `VoteStateV4` discriminant.
const VOTE_STATE_V4: u32 = 3;
/// Offset of the `Option<[u8; 48]>` BLS key tag in `VoteStateV4`
/// (solana-vote-interface 10.0.0); the key follows it.
const VOTE_BLS_TAG: usize = 144;
const VOTE_BLS_KEY: usize = 145;

/// The vote account's compressed BLS public key.
fn vote_bls_key(vote: &AccountInfo) -> Result<[u8; 48], Error> {
    if vote.owner() != &VOTE_PROGRAM_ID {
        return Err(Error::NotVoteAccount);
    }
    let d = vote.try_borrow_data().map_err(|_| Error::NotVoteAccount)?;
    if d.len() < VOTE_BLS_KEY + 48 || d[..4] != VOTE_STATE_V4.to_le_bytes() {
        return Err(Error::NotVoteAccount);
    }
    if d[VOTE_BLS_TAG] != 1 {
        return Err(Error::NoBlsKey);
    }
    Ok(d[VOTE_BLS_KEY..VOTE_BLS_KEY + 48].try_into().unwrap())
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
fn create_pda(
    payer: &AccountInfo,
    account: &AccountInfo,
    space: usize,
    program_id: &Pubkey,
    seeds: &[Seed],
) -> ProgramResult {
    let signer = Signer::from(seeds);
    let rent = Rent::get()?.minimum_balance(space);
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
pub fn register(program_id: &Pubkey, accounts: &[AccountInfo], data: &[u8]) -> ProgramResult {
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
    let (expected, bump) = find_program_address(&[FALCON_SEED, vote.key()], program_id);
    if falcon_key.key() != &expected {
        return Err(Error::WrongPda.into());
    }
    if falcon_key.data_len() != 0 || falcon_key.owner() != &pinocchio_system::ID {
        return Err(Error::AlreadyRegistered.into());
    }

    let prepared = prepare_falcon(falcon_pk)?;
    let key_hash = bls::sha256(&[falcon_pk]);
    let msg = register_message(program_id, vote.key(), &key_hash, 0);
    bls::verify_bls(&bls_pk, &msg, sig, hints)?;

    let bump_seed = [bump];
    let seeds = [
        Seed::from(FALCON_SEED),
        Seed::from(vote.key().as_ref()),
        Seed::from(&bump_seed[..]),
    ];
    create_pda(payer, falcon_key, FALCON_KEY_LEN, program_id, &seeds)?;

    let slot = Clock::get()?.slot;
    let mut d = falcon_key.try_borrow_mut_data()?;
    d[..8].copy_from_slice(&FALCON_KEY_DISC);
    d[FK_VOTE..FK_VOTE + 32].copy_from_slice(vote.key());
    d[FK_COUNTER..FK_COUNTER + 8].copy_from_slice(&1u64.to_le_bytes());
    d[FK_REGISTERED_SLOT..FK_REGISTERED_SLOT + 8].copy_from_slice(&slot.to_le_bytes());
    // pending_key_hash and pending_epoch stay zero (fresh allocation).
    d[FK_BLS_RECOVERY] = 1;
    d[FK_BUMP] = bump;
    d[FK_PREPARED..FK_PREPARED + PREPARED_LEN].copy_from_slice(&prepared);
    Ok(())
}
