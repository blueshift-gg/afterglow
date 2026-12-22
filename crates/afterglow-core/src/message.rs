/// Domain separation tag prefixed to every attestation message.
pub const ATTESTATION_DOMAIN: &[u8] = b"afterglow-attestation";
/// Attestation message format version.
pub const ATTESTATION_VERSION: u8 = 1;

/// A validator's claim about a slot's block id and bank hash.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Attestation {
    pub slot: u64,
    pub block_id: [u8; 32],
    pub bank_hash: [u8; 32],
}

impl Attestation {
    /// domain(21) || version(1) || genesis(32) || slot LE(8) || block_id(32) || bank_hash(32)
    pub fn message_bytes(&self, genesis_hash: &[u8; 32]) -> [u8; 126] {
        let mut m = [0u8; 126];
        m[..21].copy_from_slice(ATTESTATION_DOMAIN);
        m[21] = ATTESTATION_VERSION;
        m[22..54].copy_from_slice(genesis_hash);
        m[54..62].copy_from_slice(&self.slot.to_le_bytes());
        m[62..94].copy_from_slice(&self.block_id);
        m[94..126].copy_from_slice(&self.bank_hash);
        m
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn message_layout_is_exact() {
        let a = Attestation {
            slot: 0x0102030405060708,
            block_id: [0xBB; 32],
            bank_hash: [0xCC; 32],
        };
        let m = a.message_bytes(&[0xAA; 32]);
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
}
