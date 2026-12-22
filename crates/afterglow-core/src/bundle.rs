//! Binary attestation bundle (version 1) and offline verification.

use crate::crypto::verify_attestation;
use crate::message::Attestation;
use crate::registry::{MLDSA44_PK_LEN, RegistryEntry, registry_hash, verify_entry};
use std::collections::{HashMap, HashSet};

pub const BUNDLE_MAGIC: &[u8; 8] = b"AGLWBNDL";
pub const BUNDLE_VERSION: u8 = 1;
pub const SIGNATURE_LEN: usize = 2420;
/// magic + version + genesis + epoch + slot + block_id + bank_hash + threshold_bps
/// + total_stake + signed_stake + registry_len + registry_hash
const HEADER_LEN: usize = 8 + 1 + 32 + 8 + 8 + 32 + 32 + 2 + 8 + 8 + 4 + 32;

/// A quorum of ML-DSA signatures over one attestation, against one registry.
///
/// `signers` must be strictly ascending by index, each signature 2420 bytes.
/// `total_stake` and `signed_stake` are informational and never trusted by
/// [`verify_bundle`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Bundle {
    pub genesis_hash: [u8; 32],
    pub epoch: u64,
    pub attestation: Attestation,
    pub threshold_bps: u16,
    pub total_stake: u64,
    pub signed_stake: u64,
    pub registry_len: u32,
    pub registry_hash: [u8; 32],
    pub signers: Vec<(u32, Vec<u8>)>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum BundleError {
    Truncated,
    TrailingBytes,
    BadMagic,
    UnsupportedVersion(u8),
    PaddingBitsSet,
    IndexOutOfRange(u32),
    RegistryTooShort,
    RegistryHashMismatch,
    BadRegistryEntry(u32),
    BadSignature(u32),
    BelowThreshold { signed: u64, required: u64 },
}

impl std::fmt::Display for BundleError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Truncated => write!(f, "bundle is truncated"),
            Self::TrailingBytes => write!(f, "bundle has trailing bytes"),
            Self::BadMagic => write!(f, "bad bundle magic"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported bundle version {v}"),
            Self::PaddingBitsSet => write!(f, "signer bitmap has padding bits set"),
            Self::IndexOutOfRange(i) => write!(f, "signer index {i} is out of range"),
            Self::RegistryTooShort => write!(f, "registry is shorter than the bundle's"),
            Self::RegistryHashMismatch => write!(f, "registry hash does not match the bundle"),
            Self::BadRegistryEntry(i) => write!(f, "registry entry {i} is invalid"),
            Self::BadSignature(i) => write!(f, "signature of signer {i} is invalid"),
            Self::BelowThreshold { signed, required } => {
                write!(f, "signed stake {signed} is below required {required}")
            }
        }
    }
}

impl std::error::Error for BundleError {}

fn bitmap_len(registry_len: u32) -> usize {
    (registry_len as usize).div_ceil(8)
}

impl Bundle {
    pub fn encode(&self) -> Vec<u8> {
        debug_assert!(self.signers.windows(2).all(|w| w[0].0 < w[1].0));
        debug_assert!(
            self.signers
                .iter()
                .all(|(i, s)| { *i < self.registry_len && s.len() == SIGNATURE_LEN })
        );
        let mut v = Vec::with_capacity(
            HEADER_LEN + bitmap_len(self.registry_len) + self.signers.len() * SIGNATURE_LEN,
        );
        v.extend_from_slice(BUNDLE_MAGIC);
        v.push(BUNDLE_VERSION);
        v.extend_from_slice(&self.genesis_hash);
        v.extend_from_slice(&self.epoch.to_le_bytes());
        v.extend_from_slice(&self.attestation.slot.to_le_bytes());
        v.extend_from_slice(&self.attestation.block_id);
        v.extend_from_slice(&self.attestation.bank_hash);
        v.extend_from_slice(&self.threshold_bps.to_le_bytes());
        v.extend_from_slice(&self.total_stake.to_le_bytes());
        v.extend_from_slice(&self.signed_stake.to_le_bytes());
        v.extend_from_slice(&self.registry_len.to_le_bytes());
        v.extend_from_slice(&self.registry_hash);
        let mut bitmap = vec![0u8; bitmap_len(self.registry_len)];
        for (i, _) in &self.signers {
            bitmap[*i as usize / 8] |= 1 << (*i % 8);
        }
        v.extend_from_slice(&bitmap);
        for (_, sig) in &self.signers {
            v.extend_from_slice(sig);
        }
        v
    }

    pub fn decode(bytes: &[u8]) -> Result<Bundle, BundleError> {
        let mut r = Reader(bytes);
        if r.take(8)? != BUNDLE_MAGIC {
            return Err(BundleError::BadMagic);
        }
        let version = r.take(1)?[0];
        if version != BUNDLE_VERSION {
            return Err(BundleError::UnsupportedVersion(version));
        }
        let genesis_hash = r.array()?;
        let epoch = r.u64()?;
        let slot = r.u64()?;
        let block_id = r.array()?;
        let bank_hash = r.array()?;
        let threshold_bps = u16::from_le_bytes(r.array()?);
        let total_stake = r.u64()?;
        let signed_stake = r.u64()?;
        let registry_len = u32::from_le_bytes(r.array()?);
        let registry_hash = r.array()?;
        let bitmap = r.take(bitmap_len(registry_len))?;
        if registry_len % 8 != 0 && bitmap[bitmap.len() - 1] >> (registry_len % 8) != 0 {
            return Err(BundleError::PaddingBitsSet);
        }
        let indices: Vec<u32> = (0..registry_len)
            .filter(|&i| bitmap[i as usize / 8] >> (i % 8) & 1 == 1)
            .collect();
        let expected = indices.len() * SIGNATURE_LEN;
        if r.0.len() < expected {
            return Err(BundleError::Truncated);
        }
        if r.0.len() > expected {
            return Err(BundleError::TrailingBytes);
        }
        let signers = indices
            .into_iter()
            .zip(r.0.as_chunks::<SIGNATURE_LEN>().0)
            .map(|(i, s)| (i, s.to_vec()))
            .collect();
        Ok(Bundle {
            genesis_hash,
            epoch,
            attestation: Attestation {
                slot,
                block_id,
                bank_hash,
            },
            threshold_bps,
            total_stake,
            signed_stake,
            registry_len,
            registry_hash,
            signers,
        })
    }
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], BundleError> {
        if self.0.len() < n {
            return Err(BundleError::Truncated);
        }
        let (head, rest) = self.0.split_at(n);
        self.0 = rest;
        Ok(head)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], BundleError> {
        Ok(self.take(N)?.try_into().expect("take returned N bytes"))
    }

    fn u64(&mut self) -> Result<u64, BundleError> {
        Ok(u64::from_le_bytes(self.array()?))
    }
}

/// Verify a bundle offline against a registry and caller-trusted stakes.
///
/// Returns the verified signed stake: the sum of `trusted_stakes` over the
/// distinct identities of the signers. The bundle's own stake fields are ignored.
///
/// This function trusts the bundle's `genesis_hash` and `epoch`. Callers must
/// check that `b.genesis_hash` is the cluster they expect, and that `b.epoch`
/// equals the epoch of `b.attestation.slot` under that cluster's epoch
/// schedule; otherwise a bundle from another cluster or epoch (with a matching
/// registry and stakes) would verify.
pub fn verify_bundle(
    b: &Bundle,
    registry: &[RegistryEntry],
    trusted_stakes: &HashMap<[u8; 32], u64>,
    trusted_total: u64,
    min_threshold_bps: u16,
) -> Result<u64, BundleError> {
    let len = b.registry_len as usize;
    if registry.len() < len {
        return Err(BundleError::RegistryTooShort);
    }
    let prefix = &registry[..len];
    // Reject entries that cannot be encoded before hashing them (untrusted input).
    if let Some(i) = prefix.iter().enumerate().position(|(i, e)| {
        e.index as usize != i
            || e.mldsa44_public_key.len() != MLDSA44_PK_LEN
            || e.registration_message.len() > u32::MAX as usize
    }) {
        return Err(BundleError::BadRegistryEntry(i as u32));
    }
    if registry_hash(&b.genesis_hash, b.epoch, prefix) != b.registry_hash {
        return Err(BundleError::RegistryHashMismatch);
    }
    for e in prefix {
        verify_entry(e, &b.genesis_hash).map_err(|_| BundleError::BadRegistryEntry(e.index))?;
    }
    let mut identities = HashSet::new();
    let mut signed: u128 = 0;
    for (i, sig) in &b.signers {
        let Some(e) = prefix.get(*i as usize) else {
            return Err(BundleError::IndexOutOfRange(*i));
        };
        if !verify_attestation(&e.mldsa44_public_key, &b.attestation, &b.genesis_hash, sig) {
            return Err(BundleError::BadSignature(*i));
        }
        if identities.insert(e.identity) {
            signed += u128::from(trusted_stakes.get(&e.identity).copied().unwrap_or(0));
        }
    }
    let bps = u128::from(b.threshold_bps.max(min_threshold_bps));
    let needed = u128::from(trusted_total) * bps;
    if trusted_total == 0 || signed * 10_000 < needed {
        return Err(BundleError::BelowThreshold {
            signed: u64::try_from(signed).unwrap_or(u64::MAX),
            required: u64::try_from(needed.div_ceil(10_000)).unwrap_or(u64::MAX),
        });
    }
    Ok(u64::try_from(signed).unwrap_or(u64::MAX))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(signers: &[u32]) -> Bundle {
        Bundle {
            genesis_hash: [1; 32],
            epoch: 7,
            attestation: Attestation {
                slot: 99,
                block_id: [2; 32],
                bank_hash: [3; 32],
            },
            threshold_bps: 6000,
            total_stake: 1000,
            signed_stake: 700,
            registry_len: 10,
            registry_hash: [4; 32],
            signers: signers
                .iter()
                .map(|&i| (i, vec![i as u8 + 1; SIGNATURE_LEN]))
                .collect(),
        }
    }

    #[test]
    fn roundtrip() {
        let b = sample(&[0, 5, 9]);
        let bytes = b.encode();
        assert_eq!(
            bytes.len(),
            8 + 1 + 32 + 8 + 8 + 32 + 32 + 2 + 8 + 8 + 4 + 32 + 2 + 3 * 2420
        );
        assert_eq!(&bytes[..9], b"AGLWBNDL\x01");
        // bitmap: bits 0, 5 in byte 0; bit 9 -> byte 1 bit 1
        assert_eq!(
            &bytes[HEADER_LEN..HEADER_LEN + 2],
            &[0b0010_0001, 0b0000_0010]
        );
        assert_eq!(Bundle::decode(&bytes).unwrap(), b);
    }

    #[test]
    fn decode_rejects() {
        let bytes = sample(&[0, 5, 9]).encode();
        assert_eq!(
            Bundle::decode(&bytes[..bytes.len() - 1]),
            Err(BundleError::Truncated)
        );
        assert_eq!(Bundle::decode(&bytes[..20]), Err(BundleError::Truncated));
        assert_eq!(Bundle::decode(&[]), Err(BundleError::Truncated));

        let mut v = bytes.clone();
        v.push(0);
        assert_eq!(Bundle::decode(&v), Err(BundleError::TrailingBytes));

        let mut v = bytes.clone();
        v[0] = b'X';
        assert_eq!(Bundle::decode(&v), Err(BundleError::BadMagic));

        let mut v = bytes.clone();
        v[8] = 2;
        assert_eq!(Bundle::decode(&v), Err(BundleError::UnsupportedVersion(2)));

        // bit 10 is padding when registry_len == 10
        let mut v = bytes.clone();
        v[HEADER_LEN + 1] |= 1 << 2;
        assert_eq!(Bundle::decode(&v), Err(BundleError::PaddingBitsSet));

        // an extra bitmap bit without a signature, and a signature without a bit
        let mut v = bytes.clone();
        v[HEADER_LEN] |= 1 << 1;
        assert_eq!(Bundle::decode(&v), Err(BundleError::Truncated));
        let mut v = bytes.clone();
        v[HEADER_LEN] &= !1;
        assert_eq!(Bundle::decode(&v), Err(BundleError::TrailingBytes));
    }

    #[test]
    fn empty_registry_roundtrip() {
        let mut b = sample(&[]);
        b.registry_len = 0;
        assert_eq!(Bundle::decode(&b.encode()).unwrap(), b);
    }
}
