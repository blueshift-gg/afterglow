//! Wire types shared by the plugin, CLI and aggregator.

use crate::encoding::{b58_32, b58_64, b64};
use crate::message::Attestation;
use serde::{Deserialize, Serialize};

pub const PATH_REGISTRATIONS: &str = "/v1/registrations";
pub const PATH_ATTESTATIONS: &str = "/v1/attestations";

/// ML-DSA-44 signature length in bytes.
const SIGNATURE_LEN: usize = 2420;

#[derive(Debug, PartialEq, Eq)]
pub enum DecodeError {
    SignatureLength(usize),
}

impl std::fmt::Display for DecodeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::SignatureLength(n) => {
                write!(f, "signature has {n} bytes, expected {SIGNATURE_LEN}")
            }
        }
    }
}

impl std::error::Error for DecodeError {}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegistrationRequest {
    pub message: String,
    /// base58 on the wire
    #[serde(with = "b58_64")]
    pub identity_signature: [u8; 64],
    /// base64 on the wire
    #[serde(with = "b64")]
    pub mldsa44_public_key: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AttestationWire {
    pub slot: u64,
    #[serde(with = "b58_32")]
    pub block_id: [u8; 32],
    #[serde(with = "b58_32")]
    pub bank_hash: [u8; 32],
    /// base64 on the wire
    #[serde(with = "b64")]
    pub signature: Vec<u8>,
}

impl AttestationWire {
    pub fn new(a: &Attestation, sig: &[u8]) -> Self {
        Self {
            slot: a.slot,
            block_id: a.block_id,
            bank_hash: a.bank_hash,
            signature: sig.to_vec(),
        }
    }

    /// Fails if the signature is not 2420 bytes.
    pub fn decode(&self) -> Result<(Attestation, Vec<u8>), DecodeError> {
        if self.signature.len() != SIGNATURE_LEN {
            return Err(DecodeError::SignatureLength(self.signature.len()));
        }
        let a = Attestation {
            slot: self.slot,
            block_id: self.block_id,
            bank_hash: self.bank_hash,
        };
        Ok((a, self.signature.clone()))
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AttestationBatch {
    #[serde(with = "b58_32")]
    pub identity: [u8; 32],
    pub attestations: Vec<AttestationWire>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttestationBatchResponse {
    pub queued: u32,
    #[serde(default)]
    pub rejected: Vec<Rejected>,
}

/// An item of a batch that was refused, by its index in the request.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rejected {
    pub index: u32,
    pub reason: String,
}

/// Error body returned by every non-2xx aggregator response.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ErrorBody {
    pub error: String,
    pub message: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegistrationAccepted {
    /// base58 on the wire
    #[serde(with = "b58_32")]
    pub identity: [u8; 32],
    pub registration_id: i64,
    pub replaced: bool,
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn att() -> Attestation {
        Attestation {
            slot: 77,
            block_id: [1; 32],
            bank_hash: [2; 32],
        }
    }

    #[test]
    fn attestation_wire_roundtrip() {
        let w = AttestationWire::new(&att(), &[9; 2420]);
        let (a, s) = w.decode().unwrap();
        assert_eq!(a, att());
        assert_eq!(s, vec![9; 2420]);
        let short = AttestationWire::new(&att(), &[9, 8, 7]);
        assert_eq!(short.decode(), Err(DecodeError::SignatureLength(3)));
        let bad = json!({"slot":1,"block_id":"not base58 !!","bank_hash":bs58::encode([1u8; 32]).into_string(),"signature":"AQID"});
        assert!(serde_json::from_value::<AttestationWire>(bad).is_err());
        let short32 = json!({"slot":1,"block_id":bs58::encode([1u8; 31]).into_string(),"bank_hash":bs58::encode([1u8; 32]).into_string(),"signature":"AQID"});
        assert!(serde_json::from_value::<AttestationWire>(short32).is_err());
    }

    #[test]
    fn batch_json_shape() {
        let b = AttestationBatch {
            identity: [3; 32],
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
        let back: AttestationBatch =
            serde_json::from_value(serde_json::to_value(&b).unwrap()).unwrap();
        assert_eq!(back, b);
        assert_eq!(
            serde_json::from_value::<AttestationBatchResponse>(json!({"queued": 1, "x": 2}))
                .unwrap(),
            AttestationBatchResponse {
                queued: 1,
                rejected: vec![]
            }
        );
        assert_eq!(
            serde_json::to_value(AttestationBatchResponse {
                queued: 1,
                rejected: vec![Rejected {
                    index: 2,
                    reason: "unstaked".into()
                }]
            })
            .unwrap(),
            json!({"queued": 1, "rejected": [{"index": 2, "reason": "unstaked"}]})
        );
        let e: ErrorBody =
            serde_json::from_value(json!({"error":"a","message":"b","extra":1})).unwrap();
        assert_eq!(e.error, "a");
        let acc = RegistrationAccepted {
            identity: [4; 32],
            registration_id: 5,
            replaced: false,
        };
        assert_eq!(
            serde_json::to_value(&acc).unwrap(),
            json!({"identity": bs58::encode([4u8; 32]).into_string(), "registration_id": 5, "replaced": false})
        );
        assert_eq!(PATH_REGISTRATIONS, "/v1/registrations");
        assert_eq!(PATH_ATTESTATIONS, "/v1/attestations");
    }

    #[test]
    fn registration_request_json_shape() {
        let r = RegistrationRequest {
            message: "m".into(),
            identity_signature: [6; 64],
            mldsa44_public_key: vec![1, 2, 3],
        };
        let v = serde_json::to_value(&r).unwrap();
        assert_eq!(
            v,
            json!({"message":"m","identity_signature":bs58::encode([6u8; 64]).into_string(),"mldsa44_public_key":"AQID"})
        );
        assert_eq!(serde_json::from_value::<RegistrationRequest>(v).unwrap(), r);
    }
}
