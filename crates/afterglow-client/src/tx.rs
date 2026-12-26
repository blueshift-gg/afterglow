//! TXv1 (SIMD-0385) transaction encoding.

use solana_hash::Hash;
use solana_instruction::Instruction;
use solana_keypair::Keypair;
use solana_message::v1::{Message, TransactionConfig};
use solana_signer::Signer;

pub const MAX_TX_LEN: usize = 4096;

/// Measured: 5-signature verify peaks near 917k CU; the limit leaves ~30%
/// headroom. The priority fee is a fixed total (not per CU), so a higher
/// limit costs nothing.
pub const VERIFY_CU: u32 = 1_200_000;
/// Measured: register and request_reregister cost 275k-302k CU now (see the
/// README's live runs). The limit dates from the earlier 1.09M CU check and
/// is free without a priority fee; lower it with the next measured run.
pub const REGISTER_CU: u32 = 1_400_000;
/// Measured: rotate costs about 231k CU.
pub const ROTATE_CU: u32 = 300_000;
/// Open, close, init_latest, cancel/finish/recovery are light; this covers
/// the Falcon-verifying ones too.
pub const LIGHT_CU: u32 = 300_000;

/// Loaded-accounts-data limit for every afterglow transaction. The program's
/// own ProgramData account (about 292 KB) counts against it, on top of the
/// quorum, stake account (about 30 KB for 690 validators), latest and 5
/// keys; 128 KiB
/// failed live with `MaxLoadedAccountsDataSizeExceeded`.
pub const DEFAULT_LOADED_DATA_LIMIT: u32 = 512 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TxError {
    /// The serialized transaction is larger than the packet limit.
    TooLarge { len: usize, max: usize },
}

impl std::fmt::Display for TxError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            TxError::TooLarge { len, max } => {
                write!(f, "transaction is {len} bytes, over the {max} byte limit")
            }
        }
    }
}

impl std::error::Error for TxError {}

/// Compiles `ixs` into a v1 message paid and signed by `payer`, with the
/// compute-unit and loaded-accounts-data-size limits set, and returns the
/// wire bytes: the message (with version prefix) followed by one signature.
///
/// `priority_fee_lamports` is the total priority fee (SIMD-0385 config bits
/// 0-1); 0 leaves it unset. Errors if the serialized transaction exceeds
/// [`MAX_TX_LEN`]. Panics if the instructions cannot be compiled.
pub fn build_v1(
    payer: &Keypair,
    ixs: &[Instruction],
    blockhash: Hash,
    cu_limit: u32,
    loaded_data_limit: u32,
    priority_fee_lamports: u64,
) -> Result<Vec<u8>, TxError> {
    let mut config = TransactionConfig::empty()
        .with_compute_unit_limit(cu_limit)
        .with_loaded_accounts_data_size_limit(loaded_data_limit);
    if priority_fee_lamports > 0 {
        config = config.with_priority_fee(priority_fee_lamports);
    }
    let message = Message::try_compile_with_config(&payer.pubkey(), ixs, blockhash, config)
        .expect("compile v1 message");
    assert_eq!(
        message.header.num_required_signatures, 1,
        "payer must be the only signer"
    );
    let mut bytes = message.serialize();
    let sig = payer.sign_message(&bytes);
    bytes.extend_from_slice(sig.as_ref());
    if bytes.len() > MAX_TX_LEN {
        return Err(TxError::TooLarge {
            len: bytes.len(),
            max: MAX_TX_LEN,
        });
    }
    Ok(bytes)
}
