//! Operator registration message binding a validator identity to an ML-DSA key.

use crate::encoding::decode_b58_32;
use sha2::{Digest, Sha256};
use solana_offchain_message::OffchainMessage;
use solana_pubkey::Pubkey;
use solana_signature::Signature;

const HEADER: &str = "afterglow-registration v2";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Registration {
    pub genesis_hash: [u8; 32],
    pub identity: [u8; 32],
    pub mldsa44_public_key: Vec<u8>,
    /// SHA-256 of the ingest API token (see `crate::token`).
    pub api_token_sha256: [u8; 32],
    pub timestamp: u64,
}

#[derive(Debug, PartialEq, Eq)]
pub enum RegistrationError {
    Malformed(&'static str),
    KeyHashMismatch,
}

impl std::fmt::Display for RegistrationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Malformed(w) => write!(f, "malformed registration message: {w}"),
            Self::KeyHashMismatch => {
                write!(f, "public key does not match mldsa44-sha256 in message")
            }
        }
    }
}

impl std::error::Error for RegistrationError {}

impl Registration {
    pub fn to_message(&self) -> String {
        format!(
            "{HEADER}\ngenesis: {}\nidentity: {}\nmldsa44-sha256: {}\napi-token-sha256: {}\ntimestamp: {}",
            bs58::encode(self.genesis_hash).into_string(),
            bs58::encode(self.identity).into_string(),
            hex::encode(Sha256::digest(&self.mldsa44_public_key)),
            hex::encode(self.api_token_sha256),
            self.timestamp,
        )
    }
}

fn b58_32(s: &str) -> Result<[u8; 32], RegistrationError> {
    decode_b58_32(s).ok_or(RegistrationError::Malformed("bad base58 32-byte value"))
}

pub fn parse(
    message: &str,
    mldsa44_public_key: Vec<u8>,
) -> Result<Registration, RegistrationError> {
    let lines: Vec<&str> = message.split('\n').collect();
    let [header, genesis, identity, hash, api_token, timestamp] = lines[..] else {
        return Err(RegistrationError::Malformed("expected 6 lines"));
    };
    if header != HEADER {
        return Err(RegistrationError::Malformed("unknown header"));
    }
    let genesis_hash = b58_32(
        genesis
            .strip_prefix("genesis: ")
            .ok_or(RegistrationError::Malformed("genesis line"))?,
    )?;
    let identity = b58_32(
        identity
            .strip_prefix("identity: ")
            .ok_or(RegistrationError::Malformed("identity line"))?,
    )?;
    let hash = hash
        .strip_prefix("mldsa44-sha256: ")
        .ok_or(RegistrationError::Malformed("hash line"))?;
    let api_token_sha256: [u8; 32] = api_token
        .strip_prefix("api-token-sha256: ")
        .and_then(|h| hex::decode(h).ok())
        .and_then(|b| b.try_into().ok())
        .ok_or(RegistrationError::Malformed("api-token line"))?;
    let timestamp = timestamp
        .strip_prefix("timestamp: ")
        .and_then(|t| t.parse::<u64>().ok())
        .ok_or(RegistrationError::Malformed("timestamp line"))?;
    if hash != hex::encode(Sha256::digest(&mldsa44_public_key)) {
        return Err(RegistrationError::KeyHashMismatch);
    }
    let r = Registration {
        genesis_hash,
        identity,
        mldsa44_public_key,
        api_token_sha256,
        timestamp,
    };
    // Reject non-canonical encodings (e.g. leading zeros, uppercase hex).
    if r.to_message() != message {
        return Err(RegistrationError::Malformed("non-canonical encoding"));
    }
    Ok(r)
}

/// Verify a Solana off-chain message (version 0) signature by the validator identity.
pub fn verify_identity_signature(message: &str, identity: &[u8; 32], signature: &[u8; 64]) -> bool {
    let Ok(om) = OffchainMessage::new(0, message.as_bytes()) else {
        return false;
    };
    om.verify(
        &Pubkey::new_from_array(*identity),
        &Signature::from(*signature),
    )
    .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use solana_keypair::Keypair;
    use solana_signer::Signer;

    fn reg() -> Registration {
        Registration {
            genesis_hash: [1; 32],
            identity: [2; 32],
            mldsa44_public_key: vec![3; 1312],
            api_token_sha256: [4; 32],
            timestamp: 1766400000,
        }
    }

    #[test]
    fn message_text_exact() {
        let expected = format!(
            "afterglow-registration v2\ngenesis: {}\nidentity: {}\nmldsa44-sha256: {}\napi-token-sha256: {}\ntimestamp: 1766400000",
            bs58::encode([1u8; 32]).into_string(),
            bs58::encode([2u8; 32]).into_string(),
            hex::encode(<sha2::Sha256 as sha2::Digest>::digest(vec![3u8; 1312])),
            hex::encode([4u8; 32]),
        );
        assert_eq!(reg().to_message(), expected);
        assert!(reg().to_message().len() < 1212);
        assert!(!reg().to_message().ends_with('\n'));
    }

    #[test]
    fn parse_roundtrip() {
        let r = reg();
        assert_eq!(
            parse(&r.to_message(), r.mldsa44_public_key.clone()).unwrap(),
            r
        );
    }

    #[test]
    fn parse_rejects_key_hash_mismatch() {
        let r = reg();
        assert!(matches!(
            parse(&r.to_message(), vec![4; 1312]),
            Err(RegistrationError::KeyHashMismatch)
        ));
    }

    #[test]
    fn parse_rejects_v1_header() {
        let m = reg()
            .to_message()
            .replace("afterglow-registration v2", "afterglow-registration v1");
        assert_eq!(
            parse(&m, vec![3; 1312]),
            Err(RegistrationError::Malformed("unknown header"))
        );
    }

    #[test]
    fn parse_rejects_uppercase_token_hash() {
        let m = reg().to_message();
        let lower = hex::encode([0xabu8; 32]);
        let r = Registration {
            api_token_sha256: [0xab; 32],
            ..reg()
        };
        let m2 = r.to_message().replace(&lower, &lower.to_uppercase());
        assert_ne!(m, m2);
        assert_eq!(
            parse(&m2, vec![3; 1312]),
            Err(RegistrationError::Malformed("non-canonical encoding"))
        );
    }

    #[test]
    fn parse_rejects_malformed_token_hash_line() {
        let m = reg().to_message();
        let line = format!("api-token-sha256: {}", hex::encode([4u8; 32]));
        let short = format!("api-token-sha256: {}", hex::encode([4u8; 31]));
        let long = format!("api-token-sha256: {}", hex::encode([4u8; 33]));
        let non_hex = format!("api-token-sha256: {}", "zz".repeat(32));
        let no_prefix = hex::encode([4u8; 32]);
        for bad in [short, long, non_hex, no_prefix] {
            let m2 = m.replace(&line, &bad);
            assert_ne!(m, m2);
            assert_eq!(
                parse(&m2, vec![3; 1312]),
                Err(RegistrationError::Malformed("api-token line")),
                "{bad}"
            );
        }
    }

    #[test]
    fn identity_signature_verifies() {
        let kp = Keypair::new();
        let identity: [u8; 32] = kp.pubkey().to_bytes();
        let msg = Registration { identity, ..reg() }.to_message();
        let om = solana_offchain_message::OffchainMessage::new(0, msg.as_bytes()).unwrap();
        let sig: [u8; 64] = om.sign(&kp).unwrap().into();
        assert!(verify_identity_signature(&msg, &identity, &sig));
        let altered = msg.replace("timestamp: 1766400000", "timestamp: 1766400001");
        assert!(!verify_identity_signature(&altered, &identity, &sig));
    }
}
