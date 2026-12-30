//! HTTP wire types between sidecar and coordinator (JSON).
//!
//! Binary fields are strings: vote accounts and addresses in base58, hashes,
//! messages, keys and signatures in lowercase hex.

use serde::{Deserialize, Serialize};
#[cfg(feature = "openapi")]
use utoipa::ToSchema;

/// Body of `POST /v1/registrations`.
pub use afterglow_client::registration::SignedRegistration;

/// Body of `POST /v1/attestations`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
#[cfg_attr(feature = "openapi", schema(examples(json!({
    "vote": "7Np41oeYqPefeNQEHSv1UDhYrehxin3NStELsSKCT4K2",
    "slot": 1088,
    "message": "<hex of the 94-byte Afterglow v2 message>",
    "signature": "<hex of the 666-byte padded Falcon-512 signature>"
}))))]
pub struct AttestationPost {
    /// Vote account, base58.
    pub vote: String,
    pub slot: u64,
    /// The attestation message, hex.
    pub message: String,
    /// The 666-byte padded Falcon-512 signature, hex.
    pub signature: String,
}

/// Response of `POST /v1/attestations`: 202 when stored, and the same body
/// with 409 when this vote had already signed the checkpoint.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
#[cfg_attr(feature = "openapi", schema(examples(json!({
    "signed_stake": 6200000,
    "total_stake": 10000000,
    "boot_id": "9f1c2ab34d5e6f708192a3b4c5d6e7f8",
    "lock_recommended": false
}))))]
pub struct AttestationAccepted {
    /// Stake of the verified signatures the candidate holds.
    pub signed_stake: u64,
    pub total_stake: u64,
    /// Random per coordinator process (16 bytes, hex). When it changes, the
    /// coordinator restarted and lost what it held: re-post every signature
    /// still within `CANDIDATE_LIFETIME` slots (re-posting is not re-signing).
    pub boot_id: String,
    /// The vote's Falcon key has a signature in a quorum that finalized, and
    /// BLS recovery is still on: time to lock the key against BLS takeover.
    pub lock_recommended: bool,
}

/// Response of `GET /v1/boot`: the coordinator's boot id, the same value
/// [`AttestationAccepted::boot_id`] carries, so a sidecar can notice a
/// restart without waiting for its next post.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
#[cfg_attr(feature = "openapi", schema(examples(json!({"boot_id": "9f1c2ab34d5e6f708192a3b4c5d6e7f8"}))))]
pub struct BootId {
    pub boot_id: String,
}

/// Body of `POST /v1/key-actions`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
#[cfg_attr(feature = "openapi", schema(examples(json!({
    "vote": "7Np41oeYqPefeNQEHSv1UDhYrehxin3NStELsSKCT4K2",
    "action": {"type": "set_bls_recovery", "enabled": false, "signature": "<hex Falcon signature>"}
}))))]
pub struct KeyActionPost {
    /// Vote account, base58.
    pub vote: String,
    pub action: KeyAction,
}

/// A key-management action, signed by the current Falcon key (or, for
/// `request_reregister`, authorized by BLS). Serialized with a `"type"` tag
/// in snake_case, e.g. `{"type":"rotate","new_falcon_pubkey":"..","signature":".."}`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum KeyAction {
    Rotate {
        new_falcon_pubkey: String,
        signature: String,
    },
    SetBlsRecovery {
        enabled: bool,
        signature: String,
    },
    CancelReregister {
        signature: String,
    },
    FinishReregister {
        new_falcon_pubkey: String,
    },
    RequestReregister(Box<SignedRegistration>),
}

/// Response of `GET /v1/latest`: the onchain `Latest` account.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
#[cfg_attr(feature = "openapi", schema(examples(json!({
    "slot": 1024,
    "quorum": "Gk3rZ7q1ZQmK6bKXqZ5n2C9yq3wV8f1m4t7u5B6dJx2H",
    "message_hash": "3f2a9c0de1b84a77c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c"
}))))]
pub struct LatestResponse {
    pub slot: u64,
    /// Quorum account address, base58.
    pub quorum: String,
    /// Hex.
    pub message_hash: String,
}

/// Lifecycle of a checkpoint candidate on the coordinator.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
#[serde(rename_all = "snake_case")]
pub enum CheckpointState {
    /// Verified signatures hold less than 60% of the epoch's stake.
    Pending,
    /// Verified signatures hold 60% (the program's threshold): final
    /// offchain, not yet onchain.
    FinalOffchain,
    /// `Latest` points (or pointed) at this candidate's quorum.
    Finalized,
    /// Given up on after repeated failed finalization attempts.
    Expired,
    /// `Latest` reached the slot with another bank hash, or moved past it.
    Superseded,
}

/// Response of `GET /v1/checkpoints/:slot`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
#[cfg_attr(feature = "openapi", schema(examples(json!({
    "slot": 1088,
    "message_hash": "3f2a9c0de1b84a77c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c",
    "bank_hash": "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90",
    "signed_stake": 6200000,
    "locked_stake": 4100000,
    "signers": 41,
    "total_stake": 10000000,
    "state": "final_offchain"
}))))]
pub struct CheckpointStatus {
    pub slot: u64,
    /// Hex.
    pub message_hash: String,
    /// The attested bank hash, hex.
    pub bank_hash: String,
    pub signed_stake: u64,
    /// Signed stake whose Falcon keys are locked: BLS recovery off and no
    /// re-registration pending (as last fetched by the coordinator).
    pub locked_stake: u64,
    /// Verified signatures held.
    pub signers: u32,
    pub total_stake: u64,
    pub state: CheckpointState,
}

/// One `checkpoint` event of `GET /v1/stream`: a candidate's state or stake
/// changed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
#[cfg_attr(feature = "openapi", schema(examples(json!({
    "slot": 1088,
    "message_hash": "3f2a9c0de1b84a77c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c",
    "bank_hash": "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90",
    "state": "finalized",
    "signed_stake": 6200000,
    "locked_stake": 4100000,
    "total_stake": 10000000,
    "signers": 41,
    "tx": "5VERv8NMvzbJMEkV8xnrLkEaWRtSz9CosKDYjCJjBRnbJLgp8uirBgmQpjKhoR4tjF3ZpRzrFmBV6UjKdiSZkQUW"
}))))]
pub struct CheckpointEvent {
    pub slot: u64,
    /// Hex.
    pub message_hash: String,
    /// The attested bank hash, hex.
    pub bank_hash: String,
    pub state: CheckpointState,
    pub signed_stake: u64,
    pub locked_stake: u64,
    pub total_stake: u64,
    /// Verified signatures held.
    pub signers: u32,
    /// Signature of the transaction that finalized it, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tx: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, Value};

    fn roundtrip<T: Serialize + for<'de> Deserialize<'de> + PartialEq + std::fmt::Debug>(
        v: &T,
    ) -> Value {
        let j = serde_json::to_value(v).unwrap();
        assert_eq!(&serde_json::from_value::<T>(j.clone()).unwrap(), v);
        j
    }

    #[test]
    fn attestation_post_json() {
        let p = AttestationPost {
            vote: "Vote111111111111111111111111111111111111111".into(),
            slot: 63,
            message: "00".into(),
            signature: "ff".into(),
        };
        assert_eq!(
            roundtrip(&p),
            json!({"vote": p.vote, "slot": 63, "message": "00", "signature": "ff"})
        );
    }

    #[test]
    fn attestation_accepted_json() {
        let a = AttestationAccepted {
            signed_stake: 6,
            total_stake: 10,
            boot_id: "ab".into(),
            lock_recommended: true,
        };
        assert_eq!(
            roundtrip(&a),
            json!({"signed_stake": 6, "total_stake": 10, "boot_id": "ab", "lock_recommended": true})
        );
    }

    #[test]
    fn key_action_json_is_tagged() {
        let p = KeyActionPost {
            vote: "v".into(),
            action: KeyAction::SetBlsRecovery {
                enabled: true,
                signature: "ab".into(),
            },
        };
        assert_eq!(
            roundtrip(&p),
            json!({"vote": "v", "action": {"type": "set_bls_recovery", "enabled": true, "signature": "ab"}})
        );
        for a in [
            KeyAction::Rotate {
                new_falcon_pubkey: "01".into(),
                signature: "02".into(),
            },
            KeyAction::CancelReregister {
                signature: "03".into(),
            },
            KeyAction::FinishReregister {
                new_falcon_pubkey: "04".into(),
            },
        ] {
            roundtrip(&a);
        }
    }

    #[test]
    fn request_reregister_carries_signed_registration() {
        let reg = SignedRegistration {
            vote: Default::default(),
            falcon_pubkey: vec![9; 897],
            bls_signature: [1; 96],
            hints: [2; 576],
        };
        let j = roundtrip(&KeyAction::RequestReregister(Box::new(reg.clone())));
        assert_eq!(j["type"], "request_reregister");
        // Same fields as the standalone registration body.
        let mut standalone = serde_json::to_value(&reg).unwrap();
        standalone["type"] = json!("request_reregister");
        assert_eq!(j, standalone);
    }

    #[test]
    fn checkpoint_event_json() {
        let mut e = CheckpointEvent {
            slot: 127,
            message_hash: "aa".into(),
            bank_hash: "bb".into(),
            state: CheckpointState::Finalized,
            signed_stake: 6,
            locked_stake: 3,
            total_stake: 10,
            signers: 2,
            tx: None,
        };
        assert!(roundtrip(&e).get("tx").is_none());
        e.tx = Some("sig".into());
        assert_eq!(roundtrip(&e)["tx"], "sig");
    }

    #[test]
    fn checkpoint_status_json() {
        let s = CheckpointStatus {
            slot: 127,
            message_hash: "aa".into(),
            bank_hash: "bb".into(),
            signed_stake: 6,
            locked_stake: 3,
            signers: 2,
            total_stake: 10,
            state: CheckpointState::FinalOffchain,
        };
        assert_eq!(
            roundtrip(&s),
            json!({
                "slot": 127,
                "message_hash": "aa",
                "bank_hash": "bb",
                "signed_stake": 6,
                "locked_stake": 3,
                "signers": 2,
                "total_stake": 10,
                "state": "final_offchain",
            })
        );
        roundtrip(&LatestResponse {
            slot: 1,
            quorum: "q".into(),
            message_hash: "00".into(),
        });
    }

    #[test]
    fn checkpoint_state_json() {
        for (st, name) in [
            (CheckpointState::Pending, "pending"),
            (CheckpointState::FinalOffchain, "final_offchain"),
            (CheckpointState::Finalized, "finalized"),
            (CheckpointState::Expired, "expired"),
            (CheckpointState::Superseded, "superseded"),
        ] {
            assert_eq!(roundtrip(&st), json!(name));
        }
    }
}
