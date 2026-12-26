//! TXv1 (SIMD-0385) transaction encoding.

use solana_hash::Hash;
use solana_instruction::Instruction;
use solana_keypair::Keypair;
use solana_message::v1::{Message, TransactionConfig};
use solana_signer::Signer;

pub const MAX_TX_LEN: usize = 4096;

/// Measured: 5-signature verify peaks near 917k CU.
pub const VERIFY_CU: u32 = 1_000_000;
/// Measured: register and request_reregister peak near 1.09M CU.
pub const REGISTER_CU: u32 = 1_200_000;
/// Measured: rotate costs about 231k CU.
pub const ROTATE_CU: u32 = 300_000;
/// Open, close, init_latest, cancel/finish/recovery are light; this covers
/// the Falcon-verifying ones too.
pub const LIGHT_CU: u32 = 300_000;

/// Loaded-accounts-data limit for every pq-quorum transaction. The program's
/// own ProgramData account (about 195 KB) counts against it, on top of the
/// quorum, table (28 KB for 690 validators), latest and 5 keys; 128 KiB
/// failed live with `MaxLoadedAccountsDataSizeExceeded`.
pub const DEFAULT_LOADED_DATA_LIMIT: u32 = 512 * 1024;

/// Compiles `ixs` into a v1 message paid and signed by `payer`, with the
/// compute-unit and loaded-accounts-data-size limits set, and returns the
/// wire bytes: the message (with version prefix) followed by one signature.
///
/// Panics if the instructions cannot be compiled.
pub fn build_v1(
    payer: &Keypair,
    ixs: &[Instruction],
    blockhash: Hash,
    cu_limit: u32,
    loaded_data_limit: u32,
) -> Vec<u8> {
    let config = TransactionConfig::empty()
        .with_compute_unit_limit(cu_limit)
        .with_loaded_accounts_data_size_limit(loaded_data_limit);
    let message = Message::try_compile_with_config(&payer.pubkey(), ixs, blockhash, config)
        .expect("compile v1 message");
    assert_eq!(
        message.header.num_required_signatures, 1,
        "payer must be the only signer"
    );
    let mut bytes = message.serialize();
    let sig = payer.sign_message(&bytes);
    bytes.extend_from_slice(sig.as_ref());
    bytes
}
