//! Epoch registry: entry encoding and the chained registry hash.

use crate::registration::{self, RegistrationError};
use sha2::{Digest, Sha256};

const REGISTRY_DOMAIN: &[u8] = b"afterglow-registry";
const REGISTRY_VERSION: u8 = 1;
pub const MLDSA44_PK_LEN: usize = 1312;

/// One registered validator key in an epoch's registry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RegistryEntry {
    pub index: u32,
    pub identity: [u8; 32],
    pub stake: u64,
    pub mldsa44_public_key: Vec<u8>,
    pub registration_message: String,
    pub identity_signature: [u8; 64],
}

#[derive(Debug, PartialEq, Eq)]
pub enum RegistryError {
    Registration(RegistrationError),
    BadKeyLength,
    GenesisMismatch,
    IdentityMismatch,
    BadIdentitySignature,
}

impl std::fmt::Display for RegistryError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Registration(e) => write!(f, "invalid registration: {e}"),
            Self::BadKeyLength => write!(f, "ML-DSA-44 public key must be {MLDSA44_PK_LEN} bytes"),
            Self::GenesisMismatch => write!(f, "registration genesis does not match"),
            Self::IdentityMismatch => write!(f, "registration identity does not match entry"),
            Self::BadIdentitySignature => write!(f, "invalid identity signature"),
        }
    }
}

impl std::error::Error for RegistryError {}

impl RegistryEntry {
    /// index u32 LE || identity(32) || stake u64 LE || pk_len u16 LE || pk
    /// || msg_len u32 LE || msg UTF-8 || identity_signature(64)
    pub fn encode(&self) -> Vec<u8> {
        let msg = self.registration_message.as_bytes();
        let mut v =
            Vec::with_capacity(4 + 32 + 8 + 2 + self.mldsa44_public_key.len() + 4 + msg.len() + 64);
        v.extend_from_slice(&self.index.to_le_bytes());
        v.extend_from_slice(&self.identity);
        v.extend_from_slice(&self.stake.to_le_bytes());
        v.extend_from_slice(
            &u16::try_from(self.mldsa44_public_key.len())
                .expect("public key length fits u16")
                .to_le_bytes(),
        );
        v.extend_from_slice(&self.mldsa44_public_key);
        v.extend_from_slice(
            &u32::try_from(msg.len())
                .expect("message length fits u32")
                .to_le_bytes(),
        );
        v.extend_from_slice(msg);
        v.extend_from_slice(&self.identity_signature);
        v
    }
}

/// Starting value of the hash chain for an epoch.
pub fn registry_root(genesis: &[u8; 32], epoch: u64) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(REGISTRY_DOMAIN);
    h.update([REGISTRY_VERSION]);
    h.update(genesis);
    h.update(epoch.to_le_bytes());
    h.finalize().into()
}

/// One step of the chain: SHA-256(prev || entry.encode()).
pub fn chain(prev: &[u8; 32], entry: &RegistryEntry) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(prev);
    h.update(entry.encode());
    h.finalize().into()
}

/// Chain hash over `entries` in order, starting from [`registry_root`].
pub fn registry_hash(genesis: &[u8; 32], epoch: u64, entries: &[RegistryEntry]) -> [u8; 32] {
    entries
        .iter()
        .fold(registry_root(genesis, epoch), |h, e| chain(&h, e))
}

/// Check that the entry's registration message is well formed, matches the
/// genesis, key and identity, and carries a valid identity signature.
pub fn verify_entry(e: &RegistryEntry, genesis: &[u8; 32]) -> Result<(), RegistryError> {
    if e.mldsa44_public_key.len() != MLDSA44_PK_LEN {
        return Err(RegistryError::BadKeyLength);
    }
    let reg = registration::parse(&e.registration_message, e.mldsa44_public_key.clone())
        .map_err(RegistryError::Registration)?;
    if reg.genesis_hash != *genesis {
        return Err(RegistryError::GenesisMismatch);
    }
    if reg.identity != e.identity {
        return Err(RegistryError::IdentityMismatch);
    }
    if !registration::verify_identity_signature(
        &e.registration_message,
        &e.identity,
        &e.identity_signature,
    ) {
        return Err(RegistryError::BadIdentitySignature);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::registration::Registration;
    use solana_keypair::Keypair;
    use solana_signer::Signer;

    fn small() -> RegistryEntry {
        RegistryEntry {
            index: 0x01020304,
            identity: [0xAA; 32],
            stake: 0x1112131415161718,
            mldsa44_public_key: vec![0xBB; 3],
            registration_message: "hi".into(),
            identity_signature: [0xCC; 64],
        }
    }

    fn signed(index: u32, genesis: [u8; 32], kp: &Keypair) -> RegistryEntry {
        let identity = kp.pubkey().to_bytes();
        let pk = vec![index as u8; 1312];
        let msg = Registration {
            genesis_hash: genesis,
            identity,
            mldsa44_public_key: pk.clone(),
            api_token_sha256: [0; 32],
            timestamp: 1,
        }
        .to_message();
        let om = solana_offchain_message::OffchainMessage::new(0, msg.as_bytes()).unwrap();
        RegistryEntry {
            index,
            identity,
            stake: 5,
            mldsa44_public_key: pk,
            registration_message: msg,
            identity_signature: om.sign(kp).unwrap().into(),
        }
    }

    #[test]
    fn entry_encoding_layout() {
        let b = small().encode();
        assert_eq!(b.len(), 4 + 32 + 8 + 2 + 3 + 4 + 2 + 64);
        assert_eq!(&b[0..4], &[4, 3, 2, 1]);
        assert_eq!(&b[4..36], &[0xAA; 32]);
        assert_eq!(
            &b[36..44],
            &[0x18, 0x17, 0x16, 0x15, 0x14, 0x13, 0x12, 0x11]
        );
        assert_eq!(&b[44..46], &[3, 0]);
        assert_eq!(&b[46..49], &[0xBB; 3]);
        assert_eq!(&b[49..53], &[2, 0, 0, 0]);
        assert_eq!(&b[53..55], b"hi");
        assert_eq!(&b[55..], &[0xCC; 64]);
    }

    #[test]
    fn hash_chain_is_prefix_stable() {
        let g = [1u8; 32];
        let es: Vec<RegistryEntry> = (0..3)
            .map(|i| RegistryEntry {
                index: i,
                ..small()
            })
            .collect();
        let root = registry_root(&g, 9);
        let h2 = chain(&chain(&root, &es[0]), &es[1]);
        assert_eq!(registry_hash(&g, 9, &es[..2]), h2);
        assert_ne!(registry_hash(&g, 9, &es), h2);
        assert_eq!(registry_hash(&g, 9, &es), chain(&h2, &es[2]));
        assert_eq!(registry_hash(&g, 9, &[]), root);
        assert_ne!(registry_root(&g, 10), root);
        assert_ne!(registry_root(&[2; 32], 9), root);
    }

    #[test]
    fn registry_root_is_exact() {
        let mut h = Sha256::new();
        h.update(b"afterglow-registry\x01");
        h.update([1u8; 32]);
        h.update(9u64.to_le_bytes());
        assert_eq!(registry_root(&[1; 32], 9), <[u8; 32]>::from(h.finalize()));
    }

    #[test]
    fn verify_entry_rejects_wrong_genesis_identity_or_sig() {
        let kp = Keypair::new();
        let g = [3u8; 32];
        let e = signed(0, g, &kp);
        assert_eq!(verify_entry(&e, &g), Ok(()));
        assert_eq!(
            verify_entry(&e, &[4; 32]),
            Err(RegistryError::GenesisMismatch)
        );

        let mut bad = e.clone();
        bad.identity = [9; 32];
        assert_eq!(verify_entry(&bad, &g), Err(RegistryError::IdentityMismatch));

        let mut bad = e.clone();
        bad.identity_signature[0] ^= 1;
        assert_eq!(
            verify_entry(&bad, &g),
            Err(RegistryError::BadIdentitySignature)
        );

        let mut bad = e;
        bad.mldsa44_public_key[0] ^= 1;
        assert!(matches!(
            verify_entry(&bad, &g),
            Err(RegistryError::Registration(
                RegistrationError::KeyHashMismatch
            ))
        ));
    }

    #[test]
    fn verify_entry_rejects_wrong_key_length() {
        let kp = Keypair::new();
        let g = [3u8; 32];
        let mut e = signed(0, g, &kp);
        // Key whose hash matches the message, but with the wrong length.
        let pk = vec![0u8; 1311];
        e.registration_message = Registration {
            genesis_hash: g,
            identity: e.identity,
            mldsa44_public_key: pk.clone(),
            api_token_sha256: [0; 32],
            timestamp: 1,
        }
        .to_message();
        e.mldsa44_public_key = pk;
        assert_eq!(verify_entry(&e, &g), Err(RegistryError::BadKeyLength));
    }
}
