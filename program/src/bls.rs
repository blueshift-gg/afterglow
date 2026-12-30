//! BLS verification ([`solana_bls::verify_with_hints`]) with Alpenglow's DST, mapped to
//! program errors, and the SHA-256 syscall.

use crate::Error;

pub use solana_bls::syscall::sha256;

/// Verifies the BLS signature `sig` over `msg` by `pk`. `BadHints` if the
/// hints do not prove `H(msg)`, `BadBlsSignature` if the key or signature is
/// invalid (or the identity) or the pairing check fails.
#[inline(never)]
pub fn verify_bls(
    pk: &[u8; 48],
    msg: &[u8],
    sig: &[u8; 96],
    hints: &[u8; 576],
) -> Result<(), Error> {
    solana_bls::verify_with_hints(pk, msg, sig, hints, afterglow::BLS_DST).map_err(|e| match e {
        solana_bls::VerifyError::BadHints => Error::BadHints,
        solana_bls::VerifyError::BadSignature => Error::BadBlsSignature,
    })
}
