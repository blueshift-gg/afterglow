//! ML-DSA-44 signing and verification of attestations.

use crate::message::{ATTESTATION_DOMAIN, Attestation};
use ml_dsa::{
    EncodedSignature, EncodedVerifyingKey, Keypair, MlDsa44, Seed, Signature, SigningKey,
    VerifyingKey,
};

pub struct AttestationSigner {
    key: SigningKey<MlDsa44>,
}

impl AttestationSigner {
    pub fn from_seed(seed: [u8; 32]) -> Self {
        Self {
            key: SigningKey::<MlDsa44>::from_seed(&Seed::from(seed)),
        }
    }

    /// 1312-byte encoded verifying key.
    pub fn public_key(&self) -> Vec<u8> {
        self.key.verifying_key().encode().to_vec()
    }

    /// Deterministic 2420-byte signature over the attestation message.
    pub fn sign(&self, a: &Attestation, genesis: &[u8; 32]) -> Vec<u8> {
        let sig = self
            .key
            .expanded_key()
            .sign_deterministic(&a.message_bytes(genesis), ATTESTATION_DOMAIN)
            .expect("context is shorter than 256 bytes");
        sig.encode().to_vec()
    }
}

/// Returns false on any decode failure or signature mismatch.
pub fn verify_attestation(
    public_key: &[u8],
    a: &Attestation,
    genesis: &[u8; 32],
    signature: &[u8],
) -> bool {
    let Ok(pk) = EncodedVerifyingKey::<MlDsa44>::try_from(public_key) else {
        return false;
    };
    let Ok(sig) = EncodedSignature::<MlDsa44>::try_from(signature) else {
        return false;
    };
    let Some(sig) = Signature::<MlDsa44>::decode(&sig) else {
        return false;
    };
    VerifyingKey::<MlDsa44>::decode(&pk).verify_with_context(
        &a.message_bytes(genesis),
        ATTESTATION_DOMAIN,
        &sig,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::message::Attestation;

    fn att() -> Attestation {
        Attestation {
            slot: 42,
            block_id: [5; 32],
            bank_hash: [6; 32],
        }
    }

    #[test]
    fn sign_verify_roundtrip() {
        let s = AttestationSigner::from_seed([7; 32]);
        let pk = s.public_key();
        let sig = s.sign(&att(), &[9; 32]);
        assert_eq!(pk.len(), 1312);
        assert_eq!(sig.len(), 2420);
        assert!(verify_attestation(&pk, &att(), &[9; 32], &sig));
    }

    #[test]
    fn verify_rejects_tampering() {
        let s = AttestationSigner::from_seed([7; 32]);
        let pk = s.public_key();
        let g = [9u8; 32];
        let sig = s.sign(&att(), &g);
        let mut a = att();
        a.slot ^= 1;
        assert!(!verify_attestation(&pk, &a, &g, &sig));
        let mut a = att();
        a.block_id[0] ^= 1;
        assert!(!verify_attestation(&pk, &a, &g, &sig));
        let mut a = att();
        a.bank_hash[31] ^= 0x80;
        assert!(!verify_attestation(&pk, &a, &g, &sig));
        let mut g2 = g;
        g2[3] ^= 1;
        assert!(!verify_attestation(&pk, &att(), &g2, &sig));
        let mut sig2 = sig.clone();
        sig2[100] ^= 1;
        assert!(!verify_attestation(&pk, &att(), &g, &sig2));
    }

    #[test]
    fn verify_garbage_is_false_not_panic() {
        let s = AttestationSigner::from_seed([7; 32]);
        let sig = s.sign(&att(), &[9; 32]);
        let pk = s.public_key();
        assert!(!verify_attestation(&[], &att(), &[9; 32], &sig));
        assert!(!verify_attestation(&pk[..10], &att(), &[9; 32], &sig));
        assert!(!verify_attestation(&pk, &att(), &[9; 32], &[]));
        assert!(!verify_attestation(&pk, &att(), &[9; 32], &sig[..100]));
        assert!(!verify_attestation(&pk, &att(), &[9; 32], &[0xFF; 2420]));
    }

    #[test]
    fn deterministic() {
        let s = AttestationSigner::from_seed([7; 32]);
        assert_eq!(s.sign(&att(), &[9; 32]), s.sign(&att(), &[9; 32]));
    }
}
