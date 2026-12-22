//! Wire types shared by the plugin, CLI and aggregator.

use crate::bundle::Bundle;
use crate::encoding::{b58_32, b58_32_vec, b58_64, b64};
use crate::message::Attestation;
use crate::registry::RegistryEntry;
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

/// Signature tally for one `(block_id, bank_hash)` of a slot.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MessageTally {
    #[serde(with = "b58_32")]
    pub block_id: [u8; 32],
    #[serde(with = "b58_32")]
    pub bank_hash: [u8; 32],
    pub signed_stake: u64,
    pub signers: u32,
}

/// Where to fetch a finalized slot's bundle.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BundleRef {
    /// lowercase hex SHA-256 of the bundle bytes
    pub sha256: String,
    pub signed_stake: u64,
    pub path: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SlotStatusResponse {
    pub slot: u64,
    pub epoch: u64,
    pub status: String,
    pub reason: Option<String>,
    pub total_stake: Option<u64>,
    pub threshold_bps: u16,
    pub messages: Vec<MessageTally>,
    /// Finalized while a minority message exists.
    pub disputed: bool,
    #[serde(with = "b58_32_vec")]
    pub equivocators: Vec<[u8; 32]>,
    pub bundle: Option<BundleRef>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FinalizedSlot {
    pub slot: u64,
    #[serde(with = "b58_32")]
    pub block_id: [u8; 32],
    #[serde(with = "b58_32")]
    pub bank_hash: [u8; 32],
    /// lowercase hex
    pub bundle_sha256: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FinalizedPage {
    pub slots: Vec<FinalizedSlot>,
    pub next: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BundleSignerJson {
    pub index: u32,
    #[serde(with = "b64")]
    pub signature: Vec<u8>,
}

/// JSON view of a [`Bundle`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BundleJson {
    #[serde(with = "b58_32")]
    pub genesis_hash: [u8; 32],
    pub epoch: u64,
    pub slot: u64,
    #[serde(with = "b58_32")]
    pub block_id: [u8; 32],
    #[serde(with = "b58_32")]
    pub bank_hash: [u8; 32],
    pub threshold_bps: u16,
    pub total_stake: u64,
    pub signed_stake: u64,
    pub registry_len: u32,
    #[serde(with = "b58_32")]
    pub registry_hash: [u8; 32],
    pub signers: Vec<BundleSignerJson>,
}

impl From<&Bundle> for BundleJson {
    fn from(b: &Bundle) -> Self {
        Self {
            genesis_hash: b.genesis_hash,
            epoch: b.epoch,
            slot: b.attestation.slot,
            block_id: b.attestation.block_id,
            bank_hash: b.attestation.bank_hash,
            threshold_bps: b.threshold_bps,
            total_stake: b.total_stake,
            signed_stake: b.signed_stake,
            registry_len: b.registry_len,
            registry_hash: b.registry_hash,
            signers: b
                .signers
                .iter()
                .map(|(index, signature)| BundleSignerJson {
                    index: *index,
                    signature: signature.clone(),
                })
                .collect(),
        }
    }
}

impl BundleJson {
    pub fn to_bundle(&self) -> Bundle {
        Bundle {
            genesis_hash: self.genesis_hash,
            epoch: self.epoch,
            attestation: Attestation {
                slot: self.slot,
                block_id: self.block_id,
                bank_hash: self.bank_hash,
            },
            threshold_bps: self.threshold_bps,
            total_stake: self.total_stake,
            signed_stake: self.signed_stake,
            registry_len: self.registry_len,
            registry_hash: self.registry_hash,
            signers: self
                .signers
                .iter()
                .map(|s| (s.index, s.signature.clone()))
                .collect(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidatorInfo {
    #[serde(with = "b58_32")]
    pub identity: [u8; 32],
    pub registration_id: i64,
    #[serde(with = "b64")]
    pub mldsa44_public_key: Vec<u8>,
    pub timestamp: u64,
    pub invalid_signatures: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidatorsResponse {
    pub validators: Vec<ValidatorInfo>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StakeEntry {
    #[serde(with = "b58_32")]
    pub identity: [u8; 32],
    pub stake: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StakesResponse {
    pub epoch: u64,
    pub total_stake: u64,
    pub stakes: Vec<StakeEntry>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegistryEntryJson {
    pub index: u32,
    #[serde(with = "b58_32")]
    pub identity: [u8; 32],
    pub stake: u64,
    #[serde(with = "b64")]
    pub mldsa44_public_key: Vec<u8>,
    pub registration_message: String,
    #[serde(with = "b58_64")]
    pub identity_signature: [u8; 64],
}

impl RegistryEntryJson {
    pub fn from_entry(e: &RegistryEntry) -> Self {
        Self {
            index: e.index,
            identity: e.identity,
            stake: e.stake,
            mldsa44_public_key: e.mldsa44_public_key.clone(),
            registration_message: e.registration_message.clone(),
            identity_signature: e.identity_signature,
        }
    }

    pub fn to_entry(&self) -> RegistryEntry {
        RegistryEntry {
            index: self.index,
            identity: self.identity,
            stake: self.stake,
            mldsa44_public_key: self.mldsa44_public_key.clone(),
            registration_message: self.registration_message.clone(),
            identity_signature: self.identity_signature,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegistryResponse {
    pub epoch: u64,
    #[serde(with = "b58_32")]
    pub genesis_hash: [u8; 32],
    /// Registry hash after the last entry.
    #[serde(with = "b58_32")]
    pub hash: [u8; 32],
    pub entries: Vec<RegistryEntryJson>,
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
    fn bundle_json_roundtrip() {
        let b = Bundle {
            genesis_hash: [1; 32],
            epoch: 3,
            attestation: att(),
            threshold_bps: 6000,
            total_stake: 10,
            signed_stake: 7,
            registry_len: 4,
            registry_hash: [5; 32],
            signers: vec![(1, vec![9; 4]), (3, vec![8; 4])],
        };
        let j = BundleJson::from(&b);
        let v = serde_json::to_value(&j).unwrap();
        assert_eq!(v["signers"][0]["signature"], "CQkJCQ==");
        let back: BundleJson = serde_json::from_value(v).unwrap();
        assert_eq!(back.to_bundle(), b);
    }

    #[test]
    fn slot_status_equivocators_base58() {
        let r = SlotStatusResponse {
            slot: 1,
            epoch: 0,
            status: "pending".into(),
            reason: None,
            total_stake: None,
            threshold_bps: 6000,
            messages: vec![],
            disputed: false,
            equivocators: vec![[7; 32]],
            bundle: None,
        };
        let v = serde_json::to_value(&r).unwrap();
        assert_eq!(v["equivocators"][0], bs58::encode([7u8; 32]).into_string());
        assert_eq!(serde_json::from_value::<SlotStatusResponse>(v).unwrap(), r);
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
