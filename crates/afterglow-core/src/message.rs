//! The 126-byte attestation message a validator signs with its Falcon key.

/// Domain separation tag prefixed to every attestation message.
pub const ATTESTATION_DOMAIN: &[u8; 21] = b"afterglow-attestation";
/// Attestation message format version.
pub const ATTESTATION_VERSION: u8 = 1;
/// Length of [`Attestation::message_bytes`].
pub const MESSAGE_LEN: usize = 126;

const VERSION_AT: usize = 21;
const GENESIS_AT: usize = 22;
const SLOT_AT: usize = 54;
const BLOCK_ID_AT: usize = 62;
const BANK_HASH_AT: usize = 94;

/// A validator's claim about a slot's block id and bank hash.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Attestation {
    pub slot: u64,
    pub block_id: [u8; 32],
    pub bank_hash: [u8; 32],
}

impl Attestation {
    /// `domain(21) ‖ version(1) ‖ genesis(32) ‖ slot LE(8) ‖ block_id(32) ‖ bank_hash(32)`
    pub fn message_bytes(&self, genesis_hash: &[u8; 32]) -> [u8; MESSAGE_LEN] {
        let mut m = [0u8; MESSAGE_LEN];
        m[..VERSION_AT].copy_from_slice(ATTESTATION_DOMAIN);
        m[VERSION_AT] = ATTESTATION_VERSION;
        m[GENESIS_AT..SLOT_AT].copy_from_slice(genesis_hash);
        m[SLOT_AT..BLOCK_ID_AT].copy_from_slice(&self.slot.to_le_bytes());
        m[BLOCK_ID_AT..BANK_HASH_AT].copy_from_slice(&self.block_id);
        m[BANK_HASH_AT..].copy_from_slice(&self.bank_hash);
        m
    }

    /// Inverse of [`Attestation::message_bytes`]. `None` if the domain,
    /// version or genesis hash does not match.
    pub fn parse(msg: &[u8; MESSAGE_LEN], genesis_hash: &[u8; 32]) -> Option<Attestation> {
        if &msg[..VERSION_AT] != ATTESTATION_DOMAIN
            || msg[VERSION_AT] != ATTESTATION_VERSION
            || &msg[GENESIS_AT..SLOT_AT] != genesis_hash
        {
            return None;
        }
        Some(Attestation {
            slot: u64::from_le_bytes(msg[SLOT_AT..BLOCK_ID_AT].try_into().unwrap()),
            block_id: msg[BLOCK_ID_AT..BANK_HASH_AT].try_into().unwrap(),
            bank_hash: msg[BANK_HASH_AT..].try_into().unwrap(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Attestation {
        Attestation {
            slot: 0x0102030405060708,
            block_id: [0xBB; 32],
            bank_hash: [0xCC; 32],
        }
    }

    #[test]
    fn message_layout_is_exact() {
        let m = sample().message_bytes(&[0xAA; 32]);
        assert_eq!(m.len(), 126);
        assert_eq!(&m[..21], b"afterglow-attestation");
        assert_eq!(m[21], 1);
        assert_eq!(&m[22..54], &[0xAA; 32]);
        assert_eq!(&m[54..62], &[8, 7, 6, 5, 4, 3, 2, 1]);
        assert_eq!(&m[62..94], &[0xBB; 32]);
        assert_eq!(&m[94..126], &[0xCC; 32]);
    }

    #[test]
    fn genesis_changes_message() {
        let a = Attestation {
            slot: 1,
            block_id: [0; 32],
            bank_hash: [0; 32],
        };
        assert_ne!(a.message_bytes(&[1; 32]), a.message_bytes(&[2; 32]));
    }

    #[test]
    fn parse_roundtrips() {
        let g = [0xAA; 32];
        assert_eq!(
            Attestation::parse(&sample().message_bytes(&g), &g),
            Some(sample())
        );
    }

    #[test]
    fn parse_rejects_wrong_genesis_or_prefix() {
        let g = [0xAA; 32];
        let m = sample().message_bytes(&g);
        assert_eq!(Attestation::parse(&m, &[0xAB; 32]), None);

        let mut bad_prefix = m;
        bad_prefix[0] ^= 1;
        assert_eq!(Attestation::parse(&bad_prefix, &g), None);

        let mut bad_version = m;
        bad_version[21] = 2;
        assert_eq!(Attestation::parse(&bad_version, &g), None);
    }
}
