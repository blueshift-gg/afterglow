//! Offchain versions of the program's signature checks, so the coordinator can
//! refuse what the program would reject before paying for it.

use afterglow::{BLS_DST, BLS_SIG_LEN, FALCON_SIG_LEN, HINTS_LEN, PREPARED_LEN};
use solana_bls_signatures::pubkey::{AsPubkeyAffine, PubkeyAffine, VerifySignature};
use solana_bls_signatures::{BlsError, PubkeyCompressed, SignatureCompressed};
use solana_falcon512::{Falcon512PreparedPubkey, Falcon512Pubkey, Falcon512Signature};

/// A Falcon-512 signature over `msg` under a prepared key.
pub fn falcon_valid(prepared: &[u8; PREPARED_LEN], msg: &[u8], sig: &[u8; FALCON_SIG_LEN]) -> bool {
    let Ok(sig) = Falcon512Signature::try_from_slice(sig) else {
        return false;
    };
    let prepared = Falcon512PreparedPubkey::<false>::from_bytes(*prepared);
    prepared.validate() && sig.verify_with_prepared(msg, &prepared)
}

/// A raw Falcon-512 public key in the prepared form the program stores;
/// `None` if the program would refuse it.
pub fn prepare_falcon(pk: &[u8]) -> Option<[u8; PREPARED_LEN]> {
    let prepared = Falcon512Pubkey::<false>::try_from_slice(pk)
        .and_then(|k| k.try_prepare_pubkey())
        .ok()?;
    Some(*prepared.as_bytes())
}

/// A vote account's BLS key, trusted as the vote program stored it (the
/// vote program checks its proof of possession, as the program assumes).
struct VoteBlsKey(PubkeyCompressed);

impl AsPubkeyAffine for VoteBlsKey {
    fn try_as_affine(&self) -> Result<PubkeyAffine, BlsError> {
        self.0.try_as_affine()
    }
}

impl VerifySignature for VoteBlsKey {}

/// What the program's `verify_bls` accepts: a BLS signature (POP DST) by
/// `pk` over `msg`, with `hints` exactly the hash-to-curve hints for `msg`.
pub fn bls_valid(
    pk: &[u8; 48],
    msg: &[u8],
    sig: &[u8; BLS_SIG_LEN],
    hints: &[u8; HINTS_LEN],
) -> bool {
    // The signature first: computing the hints is the slow part.
    VoteBlsKey(PubkeyCompressed(*pk))
        .verify_signature(&SignatureCompressed(*sig), msg)
        .is_ok()
        && solana_bls::compute::compute_hints(msg, BLS_DST).to_bytes() == *hints
}
