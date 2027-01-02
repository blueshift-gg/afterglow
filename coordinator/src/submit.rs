//! The paid endpoints: registrations and key actions submitted on
//! validators' behalf.
//!
//! Paid submissions are only for votes in the current stake set, at most one
//! BLS-authorized per vote per epoch (one that is refused or not confirmed
//! gives the allowance back), within a per-IP and a global rate. Falcon-signed
//! actions are as frequent as the program allows, no less: anyone can send one
//! without us. Everything the program checks is checked here
//! first (BLS and Falcon signatures, BLS hints, key state, re-registration
//! delay), and the transaction is then simulated, so a request the program
//! would reject costs no fee and cannot use up the vote's allowance. The global token is taken last, right
//! before sending, so refused requests don't spend it.

use std::str::FromStr;
use std::time::Instant;

use afterglow::{
    cancel_message, recovery_message, register_message, reregister_message, reregister_ready,
    rotate_message, FALCON_PK_LEN, FALCON_SIG_LEN, ID,
};
use afterglow_client::ix;
use afterglow_client::registration::SignedRegistration;
use afterglow_client::tx::{LIGHT_CU, REGISTER_CU, ROTATE_CU};
use afterglow_core::api::{KeyAction, KeyActionPost};
use solana_instruction::Instruction;
use solana_pubkey::Pubkey;
use solana_signature::Signature;

use crate::chain::{Chain, FalconKeyInfo, TxStatus};
use crate::state::{Auth, Inner, State};
use crate::tx::{send, simulate, Payer, Sent};
use crate::verify::{bls_valid, falcon_valid, prepare_falcon};

/// Why a paid submission was refused. `code()` is the wire code.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PaidReject {
    /// Malformed body, field or length.
    BadEncoding,
    /// The vote is not in the current stake set.
    NotStaked,
    /// Key action for a vote without a FalconKey.
    NotRegistered,
    /// Registration for a vote that already has a FalconKey.
    AlreadyRegistered,
    /// The BLS or Falcon signature (or the BLS hints) would not verify.
    BadSignature,
    /// The Falcon public key is not one the program can install.
    BadFalconKey,
    /// The vote account has no BLS key (not a V4 vote account).
    NoBlsKey,
    /// `request_reregister`, or disabling BLS recovery, while it is disabled.
    RecoveryDisabled,
    /// Enabling BLS recovery: once off, it stays off.
    OneWay,
    /// `cancel_reregister` / `finish_reregister` with nothing pending.
    NoPending,
    /// `finish_reregister` with a key other than the pending one.
    PendingMismatch,
    /// `finish_reregister` before the re-registration delay has passed, or
    /// `rotate` too soon after the last key change.
    TooEarly,
    /// The program rejected the transaction, simulated or sent.
    TransactionFailed,
    RateLimited,
    /// This vote already had a submission with this authorization this epoch.
    EpochLimit,
    /// No stake set published for the current epoch yet (retry later).
    NoStakeSet,
    /// RPC failed (retry later).
    ChainUnavailable,
    /// The coordinator has no payer configured.
    NoPayer,
}

impl PaidReject {
    pub fn code(self) -> &'static str {
        match self {
            PaidReject::BadEncoding => "BadEncoding",
            PaidReject::NotStaked => "NotStaked",
            PaidReject::NotRegistered => "NotRegistered",
            PaidReject::AlreadyRegistered => "AlreadyRegistered",
            PaidReject::BadSignature => "BadSignature",
            PaidReject::BadFalconKey => "BadFalconKey",
            PaidReject::NoBlsKey => "NoBlsKey",
            PaidReject::RecoveryDisabled => "RecoveryDisabled",
            PaidReject::OneWay => "OneWay",
            PaidReject::NoPending => "NoPending",
            PaidReject::PendingMismatch => "PendingMismatch",
            PaidReject::TooEarly => "TooEarly",
            PaidReject::TransactionFailed => "TransactionFailed",
            PaidReject::RateLimited => "RateLimited",
            PaidReject::EpochLimit => "EpochLimit",
            PaidReject::NoStakeSet => "NoStakeSet",
            PaidReject::ChainUnavailable => "ChainUnavailable",
            PaidReject::NoPayer => "NoPayer",
        }
    }
}

/// A paid transaction that was sent and did not fail.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Submitted {
    pub signature: Signature,
    /// False if it was not confirmed before its blockhash expired.
    pub confirmed: bool,
}

fn unavailable(e: anyhow::Error) -> PaidReject {
    tracing::warn!("rpc: {e:#}");
    PaidReject::ChainUnavailable
}

fn hex_array<const N: usize>(s: &str) -> Result<[u8; N], PaidReject> {
    let mut out = [0u8; N];
    if s.len() != 2 * N {
        return Err(PaidReject::BadEncoding);
    }
    hex::decode_to_slice(s, &mut out).map_err(|_| PaidReject::BadEncoding)?;
    Ok(out)
}

/// A hex Falcon public key the program can install.
fn falcon_pk(s: &str) -> Result<Vec<u8>, PaidReject> {
    let pk = hex_array::<FALCON_PK_LEN>(s)?.to_vec();
    checked_falcon_pk(&pk)?;
    Ok(pk)
}

fn checked_falcon_pk(pk: &[u8]) -> Result<(), PaidReject> {
    if pk.len() != FALCON_PK_LEN {
        return Err(PaidReject::BadEncoding);
    }
    prepare_falcon(pk)
        .map(|_| ())
        .ok_or(PaidReject::BadFalconKey)
}

fn sha256(data: &[u8]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    Sha256::digest(data).into()
}

/// The current epoch, if `vote` is in its stake set (or, before that set is
/// published, in the previous epoch's).
async fn current_epoch_if_staked(
    state: &State,
    chain: &impl Chain,
    vote: &Pubkey,
) -> Result<u64, PaidReject> {
    let tip = state.tip(chain).await.map_err(unavailable)?;
    let epoch = chain.epoch_of(tip.slot).await.map_err(unavailable)?;
    let mut set = state.stake_set(chain, epoch).await.map_err(unavailable)?;
    if set.is_none() && epoch > 0 {
        set = state
            .stake_set(chain, epoch - 1)
            .await
            .map_err(unavailable)?;
    }
    let set = set.ok_or(PaidReject::NoStakeSet)?;
    set.rank_of(vote).ok_or(PaidReject::NotStaked)?;
    Ok(epoch)
}

/// Checks a registration-style BLS authorization by `vote`'s BLS key.
async fn check_bls(
    chain: &impl Chain,
    reg: &SignedRegistration,
    msg: &[u8],
) -> Result<(), PaidReject> {
    let pk = chain
        .vote_bls_key(&reg.vote)
        .await
        .map_err(unavailable)?
        .ok_or(PaidReject::NoBlsKey)?;
    if !bls_valid(&pk, msg, &reg.bls_signature, &reg.hints) {
        return Err(PaidReject::BadSignature);
    }
    Ok(())
}

/// Refuses `who` once it has used its allowance for `epoch`. Checked before
/// the RPC reads and signature checks too, so a refused vote costs nothing.
fn allowance_left(g: &Inner, who: (Pubkey, Auth), epoch: u64) -> Result<(), PaidReject> {
    if g.paid.get(&who) == Some(&epoch) {
        return Err(match who.1 {
            // Another action of this key is being submitted.
            Auth::Falcon => PaidReject::RateLimited,
            Auth::Bls => PaidReject::EpochLimit,
        });
    }
    Ok(())
}

/// The program's `TooEarly`.
const TOO_EARLY: u32 = 12;

/// Simulates `ixs`, then sends them, using up the `(vote, authorization)` allowance `who` for
/// `epoch` unless the transaction is not confirmed or cannot be sent. One
/// that fails onchain cost the payer its fee, so it uses the allowance up:
/// otherwise a vote could race its own action onchain and make the payer
/// pay for a failing copy every second. A Falcon-signed action only holds its
/// allowance until it has ended: the next one is the program's to refuse.
async fn submit(
    state: &State,
    chain: &impl Chain,
    payer: &Payer,
    who: (Pubkey, Auth),
    epoch: u64,
    ixs: &[Instruction],
    cu_limit: u32,
) -> Result<Submitted, PaidReject> {
    {
        let mut g = state.lock();
        allowance_left(&g, who, epoch)?;
        g.paid.retain(|_, e| *e >= epoch);
        g.paid.insert(who, epoch);
    }
    let release = || {
        let mut g = state.lock();
        if g.paid.get(&who) == Some(&epoch) {
            g.paid.remove(&who);
        }
    };
    match simulate(state, chain, payer, ixs, cu_limit).await {
        Ok(TxStatus::Failed(code)) => {
            release();
            return Err(match code {
                Some(TOO_EARLY) => PaidReject::TooEarly,
                _ => PaidReject::TransactionFailed,
            });
        }
        Ok(_) => {}
        Err(e) => {
            release();
            return Err(unavailable(e));
        }
    }
    if !state.paid_limiter.try_take(&(), Instant::now()) {
        release();
        return Err(PaidReject::RateLimited);
    }
    let sent = send(state, chain, payer, ixs, cu_limit).await;
    if who.1 == Auth::Falcon {
        release();
    }
    match sent {
        Ok(Sent::Ok(signature)) => Ok(Submitted {
            signature,
            confirmed: true,
        }),
        // It may never land, so the vote may try again: a retry is checked
        // against the chain, which refuses it if this one landed after all.
        Ok(Sent::Unconfirmed(signature)) => {
            release();
            Ok(Submitted {
                signature,
                confirmed: false,
            })
        }
        Ok(Sent::Failed(..)) => Err(PaidReject::TransactionFailed),
        Err(e) => {
            release();
            Err(unavailable(e))
        }
    }
}

/// `POST /v1/registrations`: submits `register` for a staked, unregistered vote.
pub async fn register(
    state: &State,
    chain: &impl Chain,
    payer: Option<&Payer>,
    reg: SignedRegistration,
) -> Result<Submitted, PaidReject> {
    let payer = payer.ok_or(PaidReject::NoPayer)?;
    checked_falcon_pk(&reg.falcon_pubkey)?;
    let epoch = current_epoch_if_staked(state, chain, &reg.vote).await?;
    let who = (reg.vote, Auth::Bls);
    allowance_left(&state.lock(), who, epoch)?;
    if chain
        .falcon_key_info(&reg.vote)
        .await
        .map_err(unavailable)?
        .is_some()
    {
        return Err(PaidReject::AlreadyRegistered);
    }
    let msg = register_message(&ID, &reg.vote.to_bytes(), &sha256(&reg.falcon_pubkey), 0);
    check_bls(chain, &reg, &msg).await?;
    let i = ix::register(&payer.pubkey(), &reg);
    submit(state, chain, payer, who, epoch, &[i], REGISTER_CU).await
}

/// A parsed key action.
enum Action {
    Rotate(Vec<u8>, [u8; FALCON_SIG_LEN]),
    DisableBlsRecovery([u8; FALCON_SIG_LEN]),
    CancelReregister([u8; FALCON_SIG_LEN]),
    FinishReregister(Vec<u8>),
    RequestReregister(Box<SignedRegistration>),
}

impl Action {
    /// Whose allowance the action uses.
    fn auth(&self) -> Auth {
        match self {
            Action::Rotate(..) | Action::DisableBlsRecovery(..) | Action::CancelReregister(..) => {
                Auth::Falcon
            }
            Action::FinishReregister(..) | Action::RequestReregister(..) => Auth::Bls,
        }
    }
}

fn parse_action(vote: &Pubkey, a: KeyAction) -> Result<Action, PaidReject> {
    Ok(match a {
        KeyAction::Rotate {
            new_falcon_pubkey,
            signature,
        } => Action::Rotate(falcon_pk(&new_falcon_pubkey)?, hex_array(&signature)?),
        KeyAction::SetBlsRecovery { enabled, signature } => {
            if enabled {
                return Err(PaidReject::OneWay);
            }
            Action::DisableBlsRecovery(hex_array(&signature)?)
        }
        KeyAction::CancelReregister { signature } => {
            Action::CancelReregister(hex_array(&signature)?)
        }
        KeyAction::FinishReregister { new_falcon_pubkey } => {
            Action::FinishReregister(falcon_pk(&new_falcon_pubkey)?)
        }
        KeyAction::RequestReregister(reg) => {
            if reg.vote != *vote {
                return Err(PaidReject::BadEncoding);
            }
            checked_falcon_pk(&reg.falcon_pubkey)?;
            Action::RequestReregister(reg)
        }
    })
}

/// Checks `action` as the program would against `key`, at `epoch`, and
/// builds its instruction and CU limit.
async fn check_action(
    chain: &impl Chain,
    vote: &Pubkey,
    key: &FalconKeyInfo,
    epoch: u64,
    action: Action,
) -> Result<(Instruction, u32), PaidReject> {
    let v = vote.to_bytes();
    let falcon = |msg: &[u8], sig: &[u8; FALCON_SIG_LEN]| {
        if falcon_valid(&key.prepared, msg, sig) {
            Ok(())
        } else {
            Err(PaidReject::BadSignature)
        }
    };
    let pending = key.pending.ok_or(PaidReject::NoPending);
    Ok(match action {
        Action::Rotate(pk, sig) => {
            falcon(&rotate_message(&ID, &v, &sha256(&pk), key.counter), &sig)?;
            (ix::rotate(vote, &pk, &sig), ROTATE_CU)
        }
        Action::DisableBlsRecovery(sig) => {
            if !key.bls_recovery {
                return Err(PaidReject::RecoveryDisabled);
            }
            falcon(&recovery_message(&ID, &v, false, key.counter), &sig)?;
            (ix::set_bls_recovery(vote, false, &sig), LIGHT_CU)
        }
        Action::CancelReregister(sig) => {
            let (hash, _) = pending?;
            falcon(&cancel_message(&ID, &v, &hash, key.counter), &sig)?;
            (ix::cancel_reregister(vote, &sig), LIGHT_CU)
        }
        Action::FinishReregister(pk) => {
            let (hash, requested) = pending?;
            if !reregister_ready(requested, epoch) {
                return Err(PaidReject::TooEarly);
            }
            if sha256(&pk) != hash {
                return Err(PaidReject::PendingMismatch);
            }
            (ix::finish_reregister(vote, &pk), LIGHT_CU)
        }
        Action::RequestReregister(reg) => {
            if !key.bls_recovery {
                return Err(PaidReject::RecoveryDisabled);
            }
            // The program takes one request per epoch while it is pending.
            if key.pending.is_some_and(|(_, requested)| requested == epoch) {
                return Err(PaidReject::TooEarly);
            }
            let msg = reregister_message(&ID, &v, &sha256(&reg.falcon_pubkey), key.counter);
            check_bls(chain, &reg, &msg).await?;
            (ix::request_reregister(&reg), REGISTER_CU)
        }
    })
}

/// `POST /v1/key-actions`: submits a key-management instruction for a
/// staked, registered vote.
pub async fn key_action(
    state: &State,
    chain: &impl Chain,
    payer: Option<&Payer>,
    post: KeyActionPost,
) -> Result<Submitted, PaidReject> {
    let payer = payer.ok_or(PaidReject::NoPayer)?;
    let vote = Pubkey::from_str(&post.vote).map_err(|_| PaidReject::BadEncoding)?;
    let action = parse_action(&vote, post.action)?;
    let epoch = current_epoch_if_staked(state, chain, &vote).await?;
    let who = (vote, action.auth());
    allowance_left(&state.lock(), who, epoch)?;
    let key = chain
        .falcon_key_info(&vote)
        .await
        .map_err(unavailable)?
        .ok_or(PaidReject::NotRegistered)?;
    let (i, cu) = check_action(chain, &vote, &key, epoch, action).await?;
    submit(state, chain, payer, who, epoch, &[i], cu).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes_are_distinct() {
        use PaidReject::*;
        let all = [
            BadEncoding,
            NotStaked,
            NotRegistered,
            AlreadyRegistered,
            BadSignature,
            BadFalconKey,
            NoBlsKey,
            RecoveryDisabled,
            OneWay,
            NoPending,
            PendingMismatch,
            TooEarly,
            TransactionFailed,
            RateLimited,
            EpochLimit,
            NoStakeSet,
            ChainUnavailable,
            NoPayer,
        ];
        let codes: std::collections::HashSet<_> = all.iter().map(|r| r.code()).collect();
        assert_eq!(codes.len(), all.len());
    }
}
