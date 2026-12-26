//! Transactions the server pays for: sending and confirming them, and the
//! paid endpoints that submit registrations and key actions on validators'
//! behalf.
//!
//! Paid submissions are only for votes in the current stake set, at most one
//! per vote per epoch (a failed one gives the allowance back), within a
//! per-IP and a global rate. Falcon-signed actions (`rotate`,
//! `set_bls_recovery`) are checked against the registered key first, so a
//! forged one costs nothing and cannot use up the vote's allowance.

use std::str::FromStr;
use std::sync::atomic::Ordering::Relaxed;
use std::time::{Duration, Instant};

use afterglow::{
    recovery_message, rotate_message, FALCON_PK_LEN, FALCON_SIG_LEN, ID, PREPARED_LEN,
};
use afterglow_client::ix;
use afterglow_client::registration::SignedRegistration;
use afterglow_client::tx::{build_v1, DEFAULT_LOADED_DATA_LIMIT, LIGHT_CU, REGISTER_CU, ROTATE_CU};
use afterglow_core::api::{KeyAction, KeyActionPost};
use anyhow::Result;
use solana_falcon512::{Falcon512PreparedPubkey, Falcon512Signature};
use solana_hash::Hash;
use solana_instruction::Instruction;
use solana_keypair::Keypair;
use solana_pubkey::Pubkey;
use solana_signature::Signature;
use solana_signer::Signer as _;

use crate::chain::{Chain, TxStatus};
use crate::state::State;

/// The server's fee payer and how it sends.
pub struct Payer {
    pub keypair: Keypair,
    /// Total priority fee per transaction, lamports (0: none).
    pub priority_fee: u64,
    /// How long to wait for a confirmation before giving up on it.
    pub confirm_timeout: Duration,
    pub confirm_poll: Duration,
}

impl Payer {
    pub fn new(keypair: Keypair, priority_fee: u64) -> Self {
        Self {
            keypair,
            priority_fee,
            confirm_timeout: Duration::from_secs(30),
            confirm_poll: Duration::from_millis(500),
        }
    }

    pub fn pubkey(&self) -> Pubkey {
        Pubkey::new_from_array(self.keypair.pubkey().to_bytes())
    }
}

/// How a sent transaction ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Sent {
    Ok(Signature),
    /// Landed with an error.
    Failed(Signature),
    /// Not confirmed within `confirm_timeout` (it may still land).
    Unconfirmed(Signature),
}

/// Builds a TXv1 of `ixs` paid by `payer`, sends it and waits for it.
/// `Err` is a transport failure before the transaction was sent.
pub async fn send(
    state: &State,
    chain: &impl Chain,
    payer: &Payer,
    ixs: &[Instruction],
    cu_limit: u32,
) -> Result<Sent> {
    let blockhash = chain.latest_blockhash().await?;
    let tx = build_v1(
        &payer.keypair,
        ixs,
        Hash::new_from_array(blockhash),
        cu_limit,
        DEFAULT_LOADED_DATA_LIMIT,
        payer.priority_fee,
    )?;
    let sig = chain.send_v1(tx).await?;
    let start = Instant::now();
    loop {
        match chain.confirm(&sig).await {
            Ok(TxStatus::Ok) => return Ok(Sent::Ok(sig)),
            Ok(TxStatus::Failed) => {
                state.metrics.tx_failures.fetch_add(1, Relaxed);
                tracing::warn!(%sig, "transaction failed");
                return Ok(Sent::Failed(sig));
            }
            Ok(TxStatus::Pending) => {}
            Err(e) => tracing::warn!("rpc: {e:#}"),
        }
        if start.elapsed() >= payer.confirm_timeout {
            tracing::warn!(%sig, "transaction not confirmed in time");
            return Ok(Sent::Unconfirmed(sig));
        }
        tokio::time::sleep(payer.confirm_poll).await;
    }
}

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
    /// The Falcon signature does not verify under the registered key.
    BadSignature,
    /// The program rejected the transaction.
    TransactionFailed,
    RateLimited,
    /// This vote already had a submission this epoch.
    EpochLimit,
    /// No stake set published for the current epoch yet (retry later).
    NoStakeSet,
    /// RPC failed (retry later).
    ChainUnavailable,
    /// The server has no payer configured.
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
    /// False if it was not confirmed in time (it may still land).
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

fn falcon_pk(s: &str) -> Result<Vec<u8>, PaidReject> {
    Ok(hex_array::<FALCON_PK_LEN>(s)?.to_vec())
}

/// Checks a Falcon-512 signature over `msg` against a prepared key, as the
/// program does.
fn falcon_valid(prepared: &[u8; PREPARED_LEN], msg: &[u8], sig: &[u8; FALCON_SIG_LEN]) -> bool {
    let Ok(sig) = Falcon512Signature::try_from_slice(sig) else {
        return false;
    };
    let prepared = Falcon512PreparedPubkey::<false>::from_bytes(*prepared);
    prepared.validate() && sig.verify_with_prepared(msg, &prepared)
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

/// Sends `ixs` for `vote`, using up its allowance for `epoch` unless the
/// transaction fails or cannot be sent.
async fn submit(
    state: &State,
    chain: &impl Chain,
    payer: &Payer,
    vote: Pubkey,
    epoch: u64,
    ixs: &[Instruction],
    cu_limit: u32,
) -> Result<Submitted, PaidReject> {
    if !state.paid_limiter.try_take(&(), Instant::now()) {
        return Err(PaidReject::RateLimited);
    }
    {
        let mut g = state.lock();
        if g.paid.get(&vote) == Some(&epoch) {
            return Err(PaidReject::EpochLimit);
        }
        g.paid.retain(|_, e| *e >= epoch);
        g.paid.insert(vote, epoch);
    }
    let release = || {
        let mut g = state.lock();
        if g.paid.get(&vote) == Some(&epoch) {
            g.paid.remove(&vote);
        }
    };
    match send(state, chain, payer, ixs, cu_limit).await {
        Ok(Sent::Ok(signature)) => Ok(Submitted {
            signature,
            confirmed: true,
        }),
        Ok(Sent::Unconfirmed(signature)) => Ok(Submitted {
            signature,
            confirmed: false,
        }),
        Ok(Sent::Failed(_)) => {
            release();
            Err(PaidReject::TransactionFailed)
        }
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
    if reg.falcon_pubkey.len() != FALCON_PK_LEN {
        return Err(PaidReject::BadEncoding);
    }
    let epoch = current_epoch_if_staked(state, chain, &reg.vote).await?;
    if chain
        .falcon_key(&reg.vote)
        .await
        .map_err(unavailable)?
        .is_some()
    {
        return Err(PaidReject::AlreadyRegistered);
    }
    let i = ix::register(&payer.pubkey(), &reg);
    submit(state, chain, payer, reg.vote, epoch, &[i], REGISTER_CU).await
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

    // The instruction, and what the registered key must have signed.
    enum Signed {
        Rotate([u8; 32]),
        Recovery(bool),
    }
    let (i, cu, check) = match post.action {
        KeyAction::Rotate {
            new_falcon_pubkey,
            signature,
        } => {
            let pk = falcon_pk(&new_falcon_pubkey)?;
            let sig = hex_array(&signature)?;
            let check = (Signed::Rotate(sha256(&pk)), sig);
            (ix::rotate(&vote, &pk, &sig), ROTATE_CU, Some(check))
        }
        KeyAction::SetBlsRecovery { enabled, signature } => {
            let sig = hex_array(&signature)?;
            let check = (Signed::Recovery(enabled), sig);
            (
                ix::set_bls_recovery(&vote, enabled, &sig),
                LIGHT_CU,
                Some(check),
            )
        }
        KeyAction::CancelReregister { signature } => {
            // Signed over the pending key's hash; left to the program.
            let sig = hex_array(&signature)?;
            (ix::cancel_reregister(&vote, &sig), LIGHT_CU, None)
        }
        KeyAction::FinishReregister { new_falcon_pubkey } => {
            let pk = falcon_pk(&new_falcon_pubkey)?;
            (ix::finish_reregister(&vote, &pk), LIGHT_CU, None)
        }
        KeyAction::RequestReregister(reg) => {
            if reg.vote != vote || reg.falcon_pubkey.len() != FALCON_PK_LEN {
                return Err(PaidReject::BadEncoding);
            }
            (ix::request_reregister(&reg), REGISTER_CU, None)
        }
    };

    let epoch = current_epoch_if_staked(state, chain, &vote).await?;
    let (prepared, counter) = chain
        .falcon_key(&vote)
        .await
        .map_err(unavailable)?
        .ok_or(PaidReject::NotRegistered)?;
    if let Some((signed, sig)) = check {
        let v = vote.to_bytes();
        let ok = match signed {
            Signed::Rotate(hash) => {
                falcon_valid(&prepared, &rotate_message(&ID, &v, &hash, counter), &sig)
            }
            Signed::Recovery(on) => {
                falcon_valid(&prepared, &recovery_message(&ID, &v, on, counter), &sig)
            }
        };
        if !ok {
            return Err(PaidReject::BadSignature);
        }
    }
    submit(state, chain, payer, vote, epoch, &[i], cu).await
}
