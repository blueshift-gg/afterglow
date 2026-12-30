//! Signing of registration payloads (BLS, by the voter) and key-management
//! payloads (Falcon, by the current key).

use afterglow::{
    cancel_message, recovery_message, register_message, reregister_message, rotate_message,
    BLS_DST, FALCON_SIG_LEN,
};
use pqcrypto_falcon::falcon512::{detached_sign, SecretKey};
use pqcrypto_traits::sign::DetachedSignature as _;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use solana_bls_signatures::{Keypair as BlsKeypair, SignatureCompressed};
use solana_keypair::Keypair;
use solana_pubkey::Pubkey;

const PROGRAM: [u8; 32] = afterglow::ID;

/// A Falcon key plus the BLS authorization for it. Binary fields serialize
/// as hex strings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct SignedRegistration {
    /// Vote account, base58.
    #[serde(with = "pubkey_str")]
    #[cfg_attr(feature = "openapi", schema(value_type = String, example = "7Np41oeYqPefeNQEHSv1UDhYrehxin3NStELsSKCT4K2"))]
    pub vote: Pubkey,
    /// Falcon-512 public key, 897 bytes, hex.
    #[serde(with = "hex_vec")]
    #[cfg_attr(feature = "openapi", schema(value_type = String, example = "<hex of the 897-byte public key>"))]
    pub falcon_pubkey: Vec<u8>,
    /// BLS signature by the vote's authorized voter over the registration message, 96 bytes, hex.
    #[serde(with = "hex_array")]
    #[cfg_attr(feature = "openapi", schema(value_type = String, example = "<hex of 96 bytes>"))]
    pub bls_signature: [u8; 96],
    /// BLS hints for the program's signature check, 576 bytes, hex.
    #[serde(with = "hex_array")]
    #[cfg_attr(feature = "openapi", schema(value_type = String, example = "<hex of 576 bytes>"))]
    pub hints: [u8; 576],
}

mod pubkey_str {
    use serde::{de::Error, Deserialize, Deserializer, Serializer};
    use solana_pubkey::Pubkey;

    pub fn serialize<S: Serializer>(v: &Pubkey, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&v.to_string())
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Pubkey, D::Error> {
        String::deserialize(d)?.parse().map_err(D::Error::custom)
    }
}

mod hex_vec {
    use serde::{de::Error, Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(v: &[u8], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&hex::encode(v))
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        hex::decode(String::deserialize(d)?).map_err(D::Error::custom)
    }
}

mod hex_array {
    use serde::{de::Error, Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer, const N: usize>(v: &[u8; N], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&hex::encode(v))
    }
    pub fn deserialize<'de, D: Deserializer<'de>, const N: usize>(
        d: D,
    ) -> Result<[u8; N], D::Error> {
        let v = hex::decode(String::deserialize(d)?).map_err(D::Error::custom)?;
        v.try_into()
            .map_err(|v: Vec<u8>| D::Error::custom(format!("expected {N} bytes, got {}", v.len())))
    }
}

fn sha256(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

/// The BLS key of the voter, derived as Alpenglow does.
pub fn bls_keypair(voter: &Keypair) -> BlsKeypair {
    BlsKeypair::derive_from_signer(voter, b"alpenglow").expect("BLS key derivation")
}

fn bls_authorize(
    voter: &Keypair,
    vote: Pubkey,
    falcon_pubkey: &[u8],
    msg: &[u8],
) -> SignedRegistration {
    let sig = SignatureCompressed::from(bls_keypair(voter).sign(msg)).0;
    let hints = solana_bls::compute::compute_hints(msg, BLS_DST).to_bytes();
    SignedRegistration {
        vote,
        falcon_pubkey: falcon_pubkey.to_vec(),
        bls_signature: sig,
        hints,
    }
}

/// First registration of `falcon_pubkey` for `vote` (counter 0).
pub fn sign_register(voter: &Keypair, vote: Pubkey, falcon_pubkey: &[u8]) -> SignedRegistration {
    let msg = register_message(&PROGRAM, &vote.to_bytes(), &sha256(falcon_pubkey), 0);
    bls_authorize(voter, vote, falcon_pubkey, &msg)
}

/// BLS-authorized re-registration to `new_falcon_pubkey`; `counter` is the
/// on-chain `FalconKey` counter.
pub fn sign_reregister(
    voter: &Keypair,
    vote: Pubkey,
    new_falcon_pubkey: &[u8],
    counter: u64,
) -> SignedRegistration {
    let msg = reregister_message(
        &PROGRAM,
        &vote.to_bytes(),
        &sha256(new_falcon_pubkey),
        counter,
    );
    bls_authorize(voter, vote, new_falcon_pubkey, &msg)
}

/// Detached Falcon-512 signature in the 666-byte zero-padded wire format.
pub fn falcon_sign(sk: &SecretKey, msg: &[u8]) -> [u8; FALCON_SIG_LEN] {
    let sig = detached_sign(msg, sk);
    let b = sig.as_bytes();
    assert_eq!(b[0], 0x39, "unexpected Falcon-512 signature header");
    assert!(b.len() <= FALCON_SIG_LEN);
    let mut out = [0u8; FALCON_SIG_LEN];
    out[..b.len()].copy_from_slice(b);
    out
}

pub fn sign_rotate(
    sk: &SecretKey,
    vote: &Pubkey,
    new_pk: &[u8],
    counter: u64,
) -> [u8; FALCON_SIG_LEN] {
    falcon_sign(
        sk,
        &rotate_message(&PROGRAM, &vote.to_bytes(), &sha256(new_pk), counter),
    )
}

pub fn sign_cancel(
    sk: &SecretKey,
    vote: &Pubkey,
    pending_hash: &[u8; 32],
    counter: u64,
) -> [u8; FALCON_SIG_LEN] {
    falcon_sign(
        sk,
        &cancel_message(&PROGRAM, &vote.to_bytes(), pending_hash, counter),
    )
}

pub fn sign_recovery(
    sk: &SecretKey,
    vote: &Pubkey,
    enabled: bool,
    counter: u64,
) -> [u8; FALCON_SIG_LEN] {
    falcon_sign(
        sk,
        &recovery_message(&PROGRAM, &vote.to_bytes(), enabled, counter),
    )
}
