//! Wire types shared by the plugin, CLI and aggregator.

use crate::message::Attestation;
use serde::{Deserialize, Serialize};

pub const PATH_REGISTRATIONS: &str = "/v1/registrations";
pub const PATH_ATTESTATIONS: &str = "/v1/attestations";

#[derive(Debug, PartialEq, Eq)]
pub enum DecodeError {
    Base58(&'static str),
    Base64,
}

impl std::fmt::Display for DecodeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Base58(field) => write!(f, "{field} is not a base58 32-byte value"),
            Self::Base64 => write!(f, "signature is not valid base64"),
        }
    }
}

impl std::error::Error for DecodeError {}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegistrationRequest {
    pub message: String,
    /// base58, 64 bytes
    pub identity_signature: String,
    /// base64
    pub mldsa44_public_key: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AttestationWire {
    pub slot: u64,
    /// base58
    pub block_id: String,
    /// base58
    pub bank_hash: String,
    /// base64
    pub signature: String,
}

fn dec32(s: &str, field: &'static str) -> Result<[u8; 32], DecodeError> {
    bs58::decode(s)
        .into_vec()
        .ok()
        .and_then(|v| v.try_into().ok())
        .ok_or(DecodeError::Base58(field))
}

impl AttestationWire {
    pub fn new(a: &Attestation, sig: &[u8]) -> Self {
        use base64::{Engine, engine::general_purpose::STANDARD};
        Self {
            slot: a.slot,
            block_id: bs58::encode(a.block_id).into_string(),
            bank_hash: bs58::encode(a.bank_hash).into_string(),
            signature: STANDARD.encode(sig),
        }
    }

    pub fn decode(&self) -> Result<(Attestation, Vec<u8>), DecodeError> {
        use base64::{Engine, engine::general_purpose::STANDARD};
        let a = Attestation {
            slot: self.slot,
            block_id: dec32(&self.block_id, "block_id")?,
            bank_hash: dec32(&self.bank_hash, "bank_hash")?,
        };
        let sig = STANDARD.decode(&self.signature).map_err(|_| DecodeError::Base64)?;
        Ok((a, sig))
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AttestationBatch {
    /// base58
    pub identity: String,
    pub attestations: Vec<AttestationWire>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AttestationBatchResponse {
    pub queued: u32,
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn att() -> Attestation {
        Attestation { slot: 77, block_id: [1; 32], bank_hash: [2; 32] }
    }

    #[test]
    fn attestation_wire_roundtrip() {
        let w = AttestationWire::new(&att(), &[9, 8, 7]);
        let (a, s) = w.decode().unwrap();
        assert_eq!(a, att());
        assert_eq!(s, vec![9, 8, 7]);
        let mut bad = w.clone();
        bad.block_id = "not base58 !!".into();
        assert!(bad.decode().is_err());
        let mut short = w;
        short.bank_hash = bs58::encode([1u8; 31]).into_string();
        assert!(short.decode().is_err());
    }

    #[test]
    fn batch_json_shape() {
        let b = AttestationBatch {
            identity: bs58::encode([3u8; 32]).into_string(),
            attestations: vec![AttestationWire::new(&att(), &[1, 2, 3])],
        };
        assert_eq!(
            serde_json::to_value(&b).unwrap(),
            json!({
                "identity": bs58::encode([3u8; 32]).into_string(),
                "attestations": [{
                    "slot": 77,
                    "block_id": bs58::encode([1u8; 32]).into_string(),
                    "bank_hash": bs58::encode([2u8; 32]).into_string(),
                    "signature": "AQID",
                }]
            })
        );
        let back: AttestationBatch = serde_json::from_value(serde_json::to_value(&b).unwrap()).unwrap();
        assert_eq!(back, b);
        assert!(serde_json::from_value::<AttestationBatchResponse>(json!({"queued": 1, "x": 2})).is_err());
        assert_eq!(PATH_REGISTRATIONS, "/v1/registrations");
        assert_eq!(PATH_ATTESTATIONS, "/v1/attestations");
    }
}
